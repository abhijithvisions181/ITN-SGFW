// ITN SecureGate OS — Deterministic nftables & tc Compiler + Validator
// Supports IPv4/IPv6, Network/Service Object resolution, Zone binding, Fail-closed Suricata NFQUEUE,
// Squid Transparent HTTP/HTTPS NAT redirection, L7 DPI fwmark shaping, DNAT/SNAT/Masquerade, and tc HTB QoS.
// Never uses shell interpolation.

import type {
  AppControlRule,
  FirewallRule,
  IpsState,
  NatRule,
  NetworkInterface,
  NetworkObject,
  QosPolicy,
  SecurityZone,
  ServiceObject,
  TlsInspectionPolicy,
  WebFilterPolicy,
} from '../types.ts';

const IPV4_CIDR_RE = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/;
const IPV6_CIDR_RE = /^[0-9a-fA-F:]+(?:\/\d{1,3})?$/;
const SAFE_IDENT_RE = /^[a-zA-Z0-9._:/-]{1,64}$/;

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

export function isValidNetworkExpr(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed || trimmed.toLowerCase() === 'any') return true;
  if (IPV4_CIDR_RE.test(trimmed)) {
    const [ip, prefix] = trimmed.split('/');
    const octets = ip.split('.').map(Number);
    if (octets.some((o) => o < 0 || o > 255)) return false;
    if (prefix !== undefined && (Number(prefix) < 0 || Number(prefix) > 32)) return false;
    return true;
  }
  if (trimmed.includes(':') && IPV6_CIDR_RE.test(trimmed)) {
    const [, prefix] = trimmed.split('/');
    if (prefix !== undefined && (Number(prefix) < 0 || Number(prefix) > 128)) return false;
    return true;
  }
  return SAFE_IDENT_RE.test(trimmed);
}

export function validateFirewallRuleInput(
  rule: Partial<FirewallRule>,
  zones: SecurityZone[],
  networkObjects: NetworkObject[] = [],
): ValidationResult {
  const errors: string[] = [];
  if (!rule.name || rule.name.trim().length < 2 || rule.name.trim().length > 80) {
    errors.push('Rule name must be between 2 and 80 characters.');
  }
  const zoneNames = new Set(['Any', ...zones.map((z) => z.name)]);
  if (!rule.srcZone || !zoneNames.has(rule.srcZone)) {
    errors.push(`Unknown source zone: ${rule.srcZone ?? 'empty'}`);
  }
  if (!rule.dstZone || !zoneNames.has(rule.dstZone)) {
    errors.push(`Unknown destination zone: ${rule.dstZone ?? 'empty'}`);
  }

  const objNames = new Set(networkObjects.map((o) => o.name));
  const srcValid = rule.srcNetwork && (objNames.has(rule.srcNetwork) || isValidNetworkExpr(rule.srcNetwork));
  const dstValid = rule.dstNetwork && (objNames.has(rule.dstNetwork) || isValidNetworkExpr(rule.dstNetwork));
  if (!srcValid) {
    errors.push(`Invalid source network expression: ${rule.srcNetwork ?? 'empty'}`);
  }
  if (!dstValid) {
    errors.push(`Invalid destination network expression: ${rule.dstNetwork ?? 'empty'}`);
  }
  if (!rule.action || !['ACCEPT', 'DROP', 'REJECT'].includes(rule.action)) {
    errors.push('Action must be ACCEPT, DROP, or REJECT.');
  }
  if (rule.ipFamily && !['ipv4', 'ipv6', 'inet'].includes(rule.ipFamily)) {
    errors.push('IP family must be ipv4, ipv6, or inet.');
  }
  if (rule.priority !== undefined && (rule.priority < 1 || rule.priority > 9999)) {
    errors.push('Priority must be between 1 and 9999.');
  }
  return { valid: errors.length === 0, errors };
}

export function validateNatRuleInput(rule: Partial<NatRule>): ValidationResult {
  const errors: string[] = [];
  if (!rule.name || rule.name.trim().length < 2) {
    errors.push('NAT rule name must be at least 2 characters.');
  }
  if (!rule.natType || !['SNAT', 'DNAT', 'MASQUERADE', 'ONE_TO_ONE', 'PORT_FORWARD'].includes(rule.natType)) {
    errors.push('Invalid NAT type.');
  }
  if (rule.origSrc && !isValidNetworkExpr(rule.origSrc)) {
    errors.push(`Invalid original source CIDR: ${rule.origSrc}`);
  }
  if (rule.origDst && !isValidNetworkExpr(rule.origDst)) {
    errors.push(`Invalid original destination CIDR: ${rule.origDst}`);
  }
  if (rule.translatedSrc && !isValidNetworkExpr(rule.translatedSrc)) {
    errors.push(`Invalid translated source IP/CIDR: ${rule.translatedSrc}`);
  }
  if (rule.translatedDst && !isValidNetworkExpr(rule.translatedDst)) {
    errors.push(`Invalid translated destination IP/CIDR: ${rule.translatedDst}`);
  }
  return { valid: errors.length === 0, errors };
}

function zoneToInterfaces(zoneName: string, zones: SecurityZone[], interfaces: NetworkInterface[]): string[] {
  if (zoneName === 'Any') return [];
  const z = zones.find((item) => item.name === zoneName);
  if (!z) return [];
  return interfaces.filter((iface) => iface.zoneId === z.id && iface.adminUp).map((iface) => iface.linuxName);
}

export function resolveNetworkValue(expr: string, networkObjects: NetworkObject[]): string {
  const found = networkObjects.find((o) => o.name === expr.trim());
  return found ? found.value : expr.trim();
}

function formatAddrMatch(direction: 'saddr' | 'daddr', rawExpr: string, networkObjects: NetworkObject[]): string {
  const resolved = resolveNetworkValue(rawExpr, networkObjects);
  if (!resolved || resolved.toLowerCase() === 'any') return '';
  if (IPV4_CIDR_RE.test(resolved)) return `ip ${direction} ${resolved}`;
  if (resolved.includes(':') && IPV6_CIDR_RE.test(resolved)) return `ip6 ${direction} ${resolved}`;
  return '';
}

function serviceToNftMatch(service: string, serviceObjects: ServiceObject[] = []): string {
  const obj = serviceObjects.find((s) => s.name.toUpperCase() === service.trim().toUpperCase());
  if (obj) {
    const portExpr = obj.dstPortRange.replace(':', '-');
    if (obj.protocol === 'TCP') return `tcp dport ${portExpr}`;
    if (obj.protocol === 'UDP') return `udp dport ${portExpr}`;
    if (obj.protocol === 'TCP_UDP') return `meta l4proto { tcp, udp } th dport ${portExpr}`;
    if (obj.protocol === 'ICMP') return 'icmp type echo-request';
    return '';
  }

  const s = service.trim().toUpperCase();
  if (s === 'ANY') return '';
  if (s === 'HTTP') return 'tcp dport 80';
  if (s === 'HTTPS') return 'tcp dport 443';
  if (s === 'SSH') return 'tcp dport 22';
  if (s === 'DNS') return 'meta l4proto { tcp, udp } th dport 53';
  if (s === 'ICMP' || s === 'PING') return 'icmp type echo-request';
  if (s === 'NTP') return 'udp dport 123';
  if (s.startsWith('TCP/')) return `tcp dport ${s.slice(4).replace(':', '-').replace(/[^0-9,-]/g, '')}`;
  if (s.startsWith('UDP/')) return `udp dport ${s.slice(4).replace(':', '-').replace(/[^0-9,-]/g, '')}`;
  if (/^\d+(?:[:-]\d+)?$/.test(s)) return `tcp dport ${s.replace(':', '-')}`;
  return '';
}

export function compileNftablesRuleset(params: {
  hostname: string;
  managementPort: number;
  flowtableAcceleration: boolean;
  zones: SecurityZone[];
  interfaces: NetworkInterface[];
  firewallRules: FirewallRule[];
  natRules: NatRule[];
  qosPolicies: QosPolicy[];
  networkObjects?: NetworkObject[];
  serviceObjects?: ServiceObject[];
  ips?: IpsState;
  webFilterPolicies?: WebFilterPolicy[];
  tlsInspection?: TlsInspectionPolicy;
  appControlRules?: AppControlRule[];
}): string {
  const {
    hostname,
    managementPort,
    flowtableAcceleration,
    zones,
    interfaces,
    firewallRules,
    natRules,
    qosPolicies,
    networkObjects = [],
    serviceObjects = [],
    ips,
    webFilterPolicies = [],
    tlsInspection,
    appControlRules = [],
  } = params;

  const inlineIpsActive = Boolean(ips && ips.mode === 'INLINE_IPS' && ips.autoBlockEnabled);
  // Flowtable hardware offload bypasses Netfilter NFQUEUE; strictly disable it whenever inline IPS or L7 throttling is active
  const hasAppThrottle = appControlRules.some((a) => a.enabled && a.action === 'THROTTLE');
  const allowFlowtable = flowtableAcceleration && !inlineIpsActive && !hasAppThrottle;

  const lines: string[] = [
    '#!/usr/sbin/nft -f',
    `# ITN SecureGate OS — Compiled nftables configuration for ${hostname}`,
    `# IPS Inspection: ${inlineIpsActive ? 'INLINE_NFQUEUE_FAIL_CLOSED (q0-3, no bypass)' : 'PASSIVE_IDS'} | Flowtable Fastpath: ${allowFlowtable ? 'ENABLED' : 'DISABLED_FOR_INSPECTION'}`,
    'flush ruleset',
    '',
  ];

  if (networkObjects.length > 0) {
    lines.push('# Network Object Definitions');
    for (const obj of networkObjects) {
      if (IPV4_CIDR_RE.test(obj.value) || IPV6_CIDR_RE.test(obj.value)) {
        const safeVar = obj.name.replace(/[^a-zA-Z0-9_]/g, '_');
        lines.push(`define ${safeVar} = ${obj.value}`);
      }
    }
    lines.push('');
  }

  lines.push('table inet securegate {');

  const activeIfaces = interfaces.filter((i) => i.adminUp).map((i) => `"${i.linuxName}"`);
  if (allowFlowtable && activeIfaces.length > 0) {
    lines.push('  flowtable fastpath {');
    lines.push('    hook ingress priority 0;');
    lines.push(`    devices = { ${activeIfaces.join(', ')} };`);
    lines.push('  }');
    lines.push('');
  }

  const webFilterEnabled = webFilterPolicies.some((p) => p.enabled);
  const tlsEnabled = Boolean(tlsInspection?.enabled);

  lines.push('  chain input {');
  lines.push('    type filter hook input priority 0; policy drop;');
  lines.push('    ct state invalid counter drop');
  lines.push('    ct state established,related accept');
  lines.push('    iifname "lo" accept');

  for (const zone of zones) {
    const ifs = interfaces.filter((i) => i.zoneId === zone.id && i.adminUp).map((i) => `"${i.linuxName}"`);
    if (ifs.length === 0) continue;
    const ifExpr = ifs.length === 1 ? `iifname ${ifs[0]}` : `iifname { ${ifs.join(', ')} }`;
    if (zone.allowDeviceManagement) {
      lines.push(`    ${ifExpr} tcp dport ${managementPort} counter accept comment "Zone ${zone.name} HTTPS Admin"`);
    }
    if (zone.allowSsh) {
      lines.push(`    ${ifExpr} tcp dport 22 counter accept comment "Zone ${zone.name} SSH"`);
    }
    if (zone.allowPing) {
      lines.push(`    ${ifExpr} icmp type echo-request limit rate 10/second accept comment "Zone ${zone.name} Ping"`);
    }
    if (zone.type === 'LAN') {
      lines.push(`    ${ifExpr} meta l4proto { tcp, udp } th dport 53 counter accept comment "Zone ${zone.name} Unbound DNS"`);
      lines.push(`    ${ifExpr} udp dport 67 counter accept comment "Zone ${zone.name} Kea DHCP"`);
      if (webFilterEnabled) {
        lines.push(`    ${ifExpr} tcp dport 3128 counter accept comment "Zone ${zone.name} Transparent HTTP Proxy"`);
      }
      if (tlsEnabled) {
        lines.push(`    ${ifExpr} tcp dport 3129 counter accept comment "Zone ${zone.name} Transparent HTTPS TLS-Bump Proxy"`);
      }
    }
  }
  lines.push('    counter log prefix "SG_INPUT_DROP: " drop');
  lines.push('  }');
  lines.push('');

  lines.push('  chain forward {');
  lines.push('    type filter hook forward priority 0; policy drop;');
  if (allowFlowtable && activeIfaces.length > 0) {
    lines.push('    ip protocol { tcp, udp } flow add @fastpath');
  }
  lines.push('    ct state invalid counter drop');
  lines.push('    ct state established,related accept');

  const sortedRules = [...firewallRules].sort((a, b) => a.priority - b.priority);
  for (const rule of sortedRules) {
    if (!rule.enabled) {
      lines.push(`    # [DISABLED] #${rule.priority} ${rule.name}`);
      continue;
    }
    const parts: string[] = [];
    const srcIfs = zoneToInterfaces(rule.srcZone, zones, interfaces);
    const dstIfs = zoneToInterfaces(rule.dstZone, zones, interfaces);
    if (srcIfs.length === 1) parts.push(`iifname "${srcIfs[0]}"`);
    else if (srcIfs.length > 1) parts.push(`iifname { ${srcIfs.map((i) => `"${i}"`).join(', ')} }`);

    if (dstIfs.length === 1) parts.push(`oifname "${dstIfs[0]}"`);
    else if (dstIfs.length > 1) parts.push(`oifname { ${dstIfs.map((i) => `"${i}"`).join(', ')} }`);

    const sAddr = formatAddrMatch('saddr', rule.srcNetwork, networkObjects);
    if (sAddr) parts.push(sAddr);
    const dAddr = formatAddrMatch('daddr', rule.dstNetwork, networkObjects);
    if (dAddr) parts.push(dAddr);

    const svcMatch = serviceToNftMatch(rule.service, serviceObjects);
    if (svcMatch) parts.push(svcMatch);

    const actionVerb = rule.action.toLowerCase();
    const logClause = rule.logTraffic ? `log prefix "SG_RULE_${rule.priority}: " ` : '';
    const ipsMeta = rule.ipsPolicy !== 'None' && rule.action === 'ACCEPT' ? ` [IPS:${rule.ipsPolicy}]` : '';
    const safeComment = `${rule.name}${ipsMeta}`.replace(/"/g, '');
    const ruleLine = `${parts.join(' ')} counter ${logClause}${actionVerb} comment "${safeComment}"`.replace(/\s+/g, ' ').trim();
    lines.push(`    ${ruleLine}`);
  }

  lines.push('    counter log prefix "SG_FWD_DEFAULT_DROP: " drop');
  lines.push('  }');
  lines.push('');

  // Suricata Inline IPS NFQUEUE Inspection Hook (priority 1, executes on every packet permitted by chain forward; fail-closed)
  if (inlineIpsActive) {
    lines.push('  chain forward_ips {');
    lines.push('    type filter hook forward priority 1; policy drop;');
    lines.push('    # Every forwarded flow (new + established) passes through Suricata NFQUEUE queues 0-3.');
    lines.push('    # Deliberately omits "bypass" so if Suricata stops, Netfilter drops packets (fail-closed).');
    lines.push('    counter queue num 0-3 fanout comment "Suricata Inline IPS Fail-Closed Inspection"');
    lines.push('  }');
    lines.push('');
  }

  // QoS / L7 Throttling Packet Mark Restoration Hook (priority 2, propagates Suricata/policy ct mark -> skb mark for tc fw filter)
  lines.push('  chain postrouting_qos_mark {');
  lines.push('    type filter hook postrouting priority 2; policy accept;');
  lines.push('    ct mark != 0 meta mark set ct mark comment "Propagate DPI / IPS ct mark to tc HTB fw filter"');
  lines.push('  }');
  lines.push('');

  lines.push('  chain output {');
  lines.push('    type filter hook output priority 0; policy accept;');
  lines.push('  }');
  lines.push('}');
  lines.push('');

  // NAT Table (DNAT/SNAT/Masquerade + Transparent Web/TLS Proxy Redirection)
  lines.push('table ip securegate_nat {');
  lines.push('  chain prerouting {');
  lines.push('    type nat hook prerouting priority dstnat; policy accept;');

  const lanIfs = interfaces.filter((i) => i.zoneId === 'z-lan' && i.adminUp).map((i) => `"${i.linuxName}"`);
  if ((webFilterEnabled || tlsEnabled) && lanIfs.length > 0) {
    const lanExpr = lanIfs.length === 1 ? `iifname ${lanIfs[0]}` : `iifname { ${lanIfs.join(', ')} }`;
    lines.push('    # Transparent Proxy Redirection to Squid (Web Filter + ICAP ClamAV + TLS Bump)');
    lines.push(`    ${lanExpr} fib daddr type local return comment "Do not proxy traffic destined to firewall itself"`);
    if (webFilterEnabled) {
      lines.push(`    ${lanExpr} tcp dport 80 counter redirect to :3128 comment "Transparent HTTP Redirect -> Squid :3128"`);
    }
    if (tlsEnabled) {
      lines.push(`    ${lanExpr} tcp dport 443 counter redirect to :3129 comment "Transparent HTTPS Redirect -> Squid SSL-Bump :3129"`);
    }
  }

  const sortedNat = [...natRules].sort((a, b) => a.priority - b.priority);
  for (const nat of sortedNat) {
    if (!nat.enabled) continue;
    if (nat.natType === 'DNAT' || nat.natType === 'PORT_FORWARD' || nat.natType === 'ONE_TO_ONE') {
      const clauses: string[] = [];
      const dAddr = formatAddrMatch('daddr', nat.origDst, networkObjects);
      if (dAddr) clauses.push(dAddr);
      const svc = serviceToNftMatch(nat.origService, serviceObjects);
      if (svc) clauses.push(svc);
      const target = nat.translatedPort ? `${nat.translatedDst}:${nat.translatedPort}` : nat.translatedDst;
      if (target) {
        const logNat = nat.logNat ? `log prefix "SG_DNAT_${nat.priority}: " ` : '';
        lines.push(`    ${clauses.join(' ')} counter ${logNat}dnat to ${target} comment "${nat.name.replace(/"/g, '')}"`.replace(/\s+/g, ' ').trim());
      }
    }
  }
  lines.push('  }');
  lines.push('');

  lines.push('  chain postrouting {');
  lines.push('    type nat hook postrouting priority srcnat; policy accept;');
  for (const nat of sortedNat) {
    if (!nat.enabled) continue;
    if (nat.natType === 'MASQUERADE' || nat.natType === 'SNAT' || nat.natType === 'ONE_TO_ONE') {
      const clauses: string[] = [];
      const sAddr = formatAddrMatch('saddr', nat.origSrc, networkObjects);
      if (sAddr) clauses.push(sAddr);
      if (nat.outboundInterface && nat.outboundInterface !== 'Any') clauses.push(`oifname "${nat.outboundInterface}"`);
      if (nat.natType === 'MASQUERADE') {
        lines.push(`    ${clauses.join(' ')} counter masquerade comment "${nat.name.replace(/"/g, '')}"`.replace(/\s+/g, ' ').trim());
      } else if (nat.translatedSrc) {
        lines.push(`    ${clauses.join(' ')} counter snat to ${nat.translatedSrc} comment "${nat.name.replace(/"/g, '')}"`.replace(/\s+/g, ' ').trim());
      }
    }
    if (nat.natLoopback && nat.translatedDst) {
      const svc = serviceToNftMatch(nat.origService, serviceObjects);
      lines.push(
        `    ip daddr ${nat.translatedDst} ${svc} counter masquerade comment "${nat.name.replace(/"/g, '')} (NAT Loopback)"`.replace(/\s+/g, ' ').trim(),
      );
    }
  }
  lines.push('  }');
  lines.push('}');

  if (qosPolicies.some((q) => q.enabled)) {
    lines.push('');
    lines.push('# Linux Traffic Control (tc HTB) Shaping Plan:');
    for (const q of qosPolicies.filter((p) => p.enabled)) {
      lines.push(`# tc class add dev ${q.interfaceName} parent 1:1 classid 1:${q.priorityClass}0 htb rate ${q.guaranteedMbps}mbit ceil ${q.ceilingMbps}mbit # ${q.name}`);
    }
  }

  return lines.join('\n');
}
