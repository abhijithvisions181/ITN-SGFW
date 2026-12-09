// ITN SecureGate OS — Stateful Packet Path & Policy Evaluation Engine
// Simulates Linux Netfilter packet traversal: Prerouting DNAT -> Routing/Multi-WAN -> Forward Policy -> Postrouting SNAT.

import type { FirewallRule, NatRule, SecureGateState, StaticRoute } from '../types.ts';
import { resolveNetworkValue } from './nftables_compiler.ts';

export interface PacketTraceInput {
  srcZone: string;
  dstZone: string;
  srcIp: string;
  dstIp: string;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  dstPort: number;
}

export interface PacketTraceResult {
  input: PacketTraceInput;
  preRoutingDnat: {
    matched: boolean;
    ruleName?: string;
    translatedDst?: string;
    translatedPort?: number;
  };
  routingDecision: {
    matchedCidr: string;
    gateway: string;
    egressInterface: string;
    metric: number;
  };
  firewallDecision: {
    verdict: 'ACCEPT' | 'DROP' | 'REJECT' | 'DEFAULT_DROP';
    matchedRuleId?: string;
    matchedRuleName?: string;
    matchedPriority?: number;
    inspectedBy: string[];
    evaluatedRulesCount: number;
  };
  postRoutingSnat: {
    matched: boolean;
    ruleName?: string;
    mode?: string;
  };
  stages: Array<{ stage: string; detail: string; status: 'PASS' | 'DROP' | 'TRANSLATED' | 'INFO' }>;
}

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val * 256) + n;
  }
  return val >>> 0;
}

export function ipMatchesCidr(ip: string, cidrExpr: string): boolean {
  const expr = cidrExpr.trim();
  if (!expr || expr.toLowerCase() === 'any') return true;
  const [netIp, prefixStr] = expr.split('/');
  const ipNum = ipv4ToUint32(ip);
  const netNum = ipv4ToUint32(netIp);
  if (ipNum === null || netNum === null) return false;
  const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
  if (Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
  if (prefix === 0) return true;
  const mask = (~((1 << (32 - prefix)) - 1)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function portMatchesService(serviceExpr: string, protocol: string, dstPort: number, state: SecureGateState): boolean {
  const s = serviceExpr.trim().toUpperCase();
  if (s === 'ANY') return true;

  const svcObj = state.serviceObjects.find((o) => o.name.toUpperCase() === s);
  if (svcObj) {
    if (svcObj.protocol !== 'ANY' && svcObj.protocol !== 'TCP_UDP' && svcObj.protocol !== protocol) return false;
    if (svcObj.protocol === 'TCP_UDP' && protocol !== 'TCP' && protocol !== 'UDP') return false;
    const [startStr, endStr] = svcObj.dstPortRange.split(/[:-]/);
    const start = Number(startStr);
    const end = endStr ? Number(endStr) : start;
    return dstPort >= start && dstPort <= end;
  }

  if (s === 'HTTPS') return protocol === 'TCP' && dstPort === 443;
  if (s === 'HTTP') return protocol === 'TCP' && dstPort === 80;
  if (s === 'SSH') return protocol === 'TCP' && dstPort === 22;
  if (s === 'DNS') return (protocol === 'TCP' || protocol === 'UDP') && dstPort === 53;
  if (s === 'ICMP' || s === 'PING') return protocol === 'ICMP';
  if (s === 'NTP') return protocol === 'UDP' && dstPort === 123;
  if (s.startsWith('TCP/')) return protocol === 'TCP' && dstPort === Number(s.slice(4));
  if (s.startsWith('UDP/')) return protocol === 'UDP' && dstPort === Number(s.slice(4));
  if (/^\d+$/.test(s)) return dstPort === Number(s);
  return false;
}

function selectRoute(dstIp: string, routes: StaticRoute[]): StaticRoute {
  const enabled = routes.filter((r) => r.enabled);
  const matching = enabled
    .filter((r) => ipMatchesCidr(dstIp, r.destinationCidr))
    .sort((a, b) => {
      const pA = Number(a.destinationCidr.split('/')[1] ?? 32);
      const pB = Number(b.destinationCidr.split('/')[1] ?? 32);
      if (pB !== pA) return pB - pA; // Longest prefix match
      return a.metric - b.metric;
    });
  return matching[0] ?? {
    id: 'default',
    destinationCidr: '0.0.0.0/0',
    gateway: 'direct',
    interfaceName: 'eth0',
    metric: 100,
    routingTable: 'main',
    enabled: true,
  };
}

export function traceFirewallPacket(input: PacketTraceInput, state: SecureGateState): PacketTraceResult {
  const stages: PacketTraceResult['stages'] = [];
  let effectiveDstIp = input.dstIp;
  let effectiveDstPort = input.dstPort;

  // 1. Prerouting DNAT
  const sortedNat = [...state.natRules].filter((n) => n.enabled).sort((a, b) => a.priority - b.priority);
  let matchedDnat: NatRule | undefined;
  for (const nat of sortedNat) {
    if (nat.natType !== 'DNAT' && nat.natType !== 'PORT_FORWARD' && nat.natType !== 'ONE_TO_ONE') continue;
    const dstMatch = ipMatchesCidr(effectiveDstIp, resolveNetworkValue(nat.origDst, state.networkObjects));
    const svcMatch = portMatchesService(nat.origService, input.protocol, effectiveDstPort, state);
    if (dstMatch && svcMatch && nat.translatedDst) {
      matchedDnat = nat;
      effectiveDstIp = nat.translatedDst;
      if (nat.translatedPort && /^\d+$/.test(nat.translatedPort)) {
        effectiveDstPort = Number(nat.translatedPort);
      }
      break;
    }
  }

  if (matchedDnat) {
    stages.push({
      stage: '1. Prerouting (DNAT)',
      detail: `Matched NAT #${matchedDnat.priority} "${matchedDnat.name}" -> translated destination to ${effectiveDstIp}:${effectiveDstPort}`,
      status: 'TRANSLATED',
    });
  } else {
    stages.push({
      stage: '1. Prerouting (DNAT)',
      detail: 'No DNAT/Port-Forward rule matched; destination unchanged.',
      status: 'INFO',
    });
  }

  // 2. Routing & Multi-WAN
  const route = selectRoute(effectiveDstIp, state.staticRoutes);
  stages.push({
    stage: '2. Routing Lookup (iproute2/FRR)',
    detail: `Longest-prefix match ${route.destinationCidr} via ${route.gateway} on ${route.interfaceName} (metric ${route.metric})`,
    status: 'INFO',
  });

  // 3. Forward Policy Evaluation
  const sortedRules = [...state.firewallRules].filter((r) => r.enabled).sort((a, b) => a.priority - b.priority);
  let matchedRule: FirewallRule | undefined;
  let evaluatedCount = 0;

  for (const rule of sortedRules) {
    evaluatedCount += 1;
    const srcZoneOk = rule.srcZone === 'Any' || rule.srcZone === input.srcZone;
    const dstZoneOk = rule.dstZone === 'Any' || rule.dstZone === input.dstZone;
    const srcIpOk = ipMatchesCidr(input.srcIp, resolveNetworkValue(rule.srcNetwork, state.networkObjects));
    const dstIpOk = ipMatchesCidr(effectiveDstIp, resolveNetworkValue(rule.dstNetwork, state.networkObjects));
    const svcOk = portMatchesService(rule.service, input.protocol, effectiveDstPort, state);

    if (srcZoneOk && dstZoneOk && srcIpOk && dstIpOk && svcOk) {
      matchedRule = rule;
      break;
    }
  }

  const inspectedBy: string[] = [];
  if (matchedRule && matchedRule.action === 'ACCEPT') {
    if (matchedRule.ipsPolicy !== 'None') inspectedBy.push(`Suricata IPS (${matchedRule.ipsPolicy})`);
    if (matchedRule.webPolicy !== 'None') inspectedBy.push(`Web Filter (${matchedRule.webPolicy})`);
    if (matchedRule.avPolicy !== 'None') inspectedBy.push(`ClamAV (${matchedRule.avPolicy})`);
    if (matchedRule.tlsInspectionPolicy !== 'None') inspectedBy.push(`TLS (${matchedRule.tlsInspectionPolicy})`);
  }

  const verdict = matchedRule ? matchedRule.action : 'DEFAULT_DROP';
  stages.push({
    stage: '3. Forward Chain (nftables)',
    detail: matchedRule
      ? `Matched Rule #${matchedRule.priority} "${matchedRule.name}" -> ${matchedRule.action}${inspectedBy.length ? ` [${inspectedBy.join(', ')}]` : ''}`
      : 'No explicit rule matched -> Fail-Closed Policy DEFAULT_DROP',
    status: verdict === 'ACCEPT' ? 'PASS' : 'DROP',
  });

  // 4. Postrouting SNAT
  let matchedSnat: NatRule | undefined;
  if (verdict === 'ACCEPT') {
    for (const nat of sortedNat) {
      if (nat.natType !== 'MASQUERADE' && nat.natType !== 'SNAT' && nat.natType !== 'ONE_TO_ONE') continue;
      const srcOk = ipMatchesCidr(input.srcIp, resolveNetworkValue(nat.origSrc, state.networkObjects));
      const ifOk = !nat.outboundInterface || nat.outboundInterface === 'Any' || nat.outboundInterface === route.interfaceName;
      if (srcOk && ifOk) {
        matchedSnat = nat;
        break;
      }
    }
  }

  if (matchedSnat) {
    stages.push({
      stage: '4. Postrouting (SNAT/Masquerade)',
      detail: `Applied NAT #${matchedSnat.priority} "${matchedSnat.name}" (${matchedSnat.natType}) on ${route.interfaceName}`,
      status: 'TRANSLATED',
    });
  } else {
    stages.push({
      stage: '4. Postrouting (SNAT/Masquerade)',
      detail: verdict === 'ACCEPT' ? 'No SNAT translation applied; original source IP preserved.' : 'Skipped due to packet drop.',
      status: 'INFO',
    });
  }

  return {
    input,
    preRoutingDnat: matchedDnat
      ? { matched: true, ruleName: matchedDnat.name, translatedDst: effectiveDstIp, translatedPort: effectiveDstPort }
      : { matched: false },
    routingDecision: {
      matchedCidr: route.destinationCidr,
      gateway: route.gateway,
      egressInterface: route.interfaceName,
      metric: route.metric,
    },
    firewallDecision: {
      verdict,
      matchedRuleId: matchedRule?.id,
      matchedRuleName: matchedRule?.name,
      matchedPriority: matchedRule?.priority,
      inspectedBy,
      evaluatedRulesCount: evaluatedCount,
    },
    postRoutingSnat: matchedSnat
      ? { matched: true, ruleName: matchedSnat.name, mode: matchedSnat.natType }
      : { matched: false },
    stages,
  };
}
