// ITN SecureGate OS — AI Threat Triage, Security Posture Audit & Rule Explainer
// Uses the provider-independent AI adapter with deterministic local threat correlation fallback.

import { Type, type Schema } from '@google/genai';
import type { FirewallRule, SecureGateState } from '../../engine/types.ts';
import { invokePreferredAiStructured } from '../providers/provider_adapter.ts';

export interface ThreatFinding {
  id: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  category: string;
  title: string;
  evidence: string;
  recommendedAction: string;
  recommendedPrompt?: string;
}

export interface ThreatTriageReport {
  provider: string;
  generatedAt: string;
  overallRisk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  summary: string;
  correlatedAttackers: Array<{
    srcIp: string;
    eventCount: number;
    highestSeverity: string;
    engines: string[];
    recommendedPrompt: string;
  }>;
  findings: ThreatFinding[];
}

export interface RuleExplanationReport {
  provider: string;
  ruleId: string;
  ruleName: string;
  summary: string;
  securityNotes: string[];
  shadowingRisk: string;
}

function deterministicThreatTriage(state: SecureGateState): ThreatTriageReport {
  const ipMap = new Map<string, { count: number; highest: string; engines: Set<string> }>();
  const rank: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

  for (const evt of state.securityEvents) {
    const existing = ipMap.get(evt.srcIp) || { count: 0, highest: 'LOW', engines: new Set<string>() };
    existing.count += 1;
    if ((rank[evt.severity] || 0) > (rank[existing.highest] || 0)) {
      existing.highest = evt.severity;
    }
    existing.engines.add(evt.engine);
    ipMap.set(evt.srcIp, existing);
  }

  const correlatedAttackers = Array.from(ipMap.entries())
    .sort((a, b) => (rank[b[1].highest] || 0) - (rank[a[1].highest] || 0))
    .slice(0, 5)
    .map(([srcIp, info]) => ({
      srcIp,
      eventCount: info.count,
      highestSeverity: info.highest,
      engines: Array.from(info.engines),
      recommendedPrompt: `Block all traffic from ${srcIp}`,
    }));

  const findings: ThreatFinding[] = [];

  const wanMgmt = state.zones.find((z) => z.type === 'WAN' && (z.allowDeviceManagement || z.allowSsh));
  if (wanMgmt) {
    findings.push({
      id: 'find-wan-mgmt',
      severity: 'CRITICAL',
      category: 'ZONE_EXPOSURE',
      title: `Management interface exposed on WAN zone (${wanMgmt.name})`,
      evidence: `Zone "${wanMgmt.name}" currently allows ${wanMgmt.allowDeviceManagement ? 'HTTPS Admin' : ''} ${wanMgmt.allowSsh ? 'SSH' : ''}.`,
      recommendedAction: 'Disable WAN management and SSH immediately under Network & Zones.',
    });
  }

  if (state.ips.mode !== 'INLINE_IPS') {
    findings.push({
      id: 'find-ids-mode',
      severity: 'HIGH',
      category: 'IPS_POSTURE',
      title: 'Suricata running in passive IDS alert-only mode',
      evidence: `Mode is ${state.ips.mode}; matched exploit signatures generate alerts without inline NFQUEUE blocking.`,
      recommendedAction: 'Switch Suricata to Inline IPS mode for active exploit prevention.',
      recommendedPrompt: 'Switch Suricata engine to INLINE IPS mode',
    });
  }

  for (const attacker of correlatedAttackers) {
    if (attacker.highestSeverity === 'CRITICAL' || attacker.highestSeverity === 'HIGH') {
      findings.push({
        id: `find-ip-${attacker.srcIp}`,
        severity: attacker.highestSeverity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
        category: 'THREAT_CORRELATION',
        title: `Hostile activity detected from ${attacker.srcIp}`,
        evidence: `${attacker.eventCount} event(s) via ${attacker.engines.join(', ')}`,
        recommendedAction: `Add priority #1 DROP rule for ${attacker.srcIp} across all zones.`,
        recommendedPrompt: attacker.recommendedPrompt,
      });
    }
  }

  const offlineWan = state.wanGateways.find((g) => g.healthState !== 'ONLINE');
  if (offlineWan) {
    findings.push({
      id: `find-wan-${offlineWan.id}`,
      severity: 'MEDIUM',
      category: 'MULTI_WAN',
      title: `Uplink degradation on ${offlineWan.name} (${offlineWan.interfaceName})`,
      evidence: `Health probe ${offlineWan.probeTarget} reports ${offlineWan.healthState}.`,
      recommendedAction: 'Verify ISP link health and failover weight priorities.',
    });
  }

  if (!state.tlsInspection.enabled) {
    findings.push({
      id: 'find-tls-off',
      severity: 'LOW',
      category: 'TLS_INSPECTION',
      title: 'TLS Deep Inspection in SNI metadata-only mode',
      evidence: 'Encrypted HTTPS payloads are inspected by SNI/JA3 metadata without MITM CA decryption.',
      recommendedAction: 'Enable TLS Deep Inspection selectively once Appliance Inspection CA is deployed to endpoints.',
    });
  }

  const hasCrit = findings.some((f) => f.severity === 'CRITICAL');
  const hasHigh = findings.some((f) => f.severity === 'HIGH');
  const overallRisk = hasCrit ? 'CRITICAL' : hasHigh ? 'HIGH' : findings.some((f) => f.severity === 'MEDIUM') ? 'MEDIUM' : 'LOW';

  return {
    provider: 'SecureGate Deterministic Threat Triage Engine',
    generatedAt: new Date().toISOString(),
    overallRisk,
    summary: `Correlated ${state.securityEvents.length} security events across ${state.firewallRules.length} firewall policies and ${state.zones.length} zones (${findings.length} posture findings).`,
    correlatedAttackers,
    findings,
  };
}

export async function runAiThreatTriage(state: SecureGateState): Promise<ThreatTriageReport> {
  const baseline = deterministicThreatTriage(state);
  const preferred = state.aiSettings?.preferredProvider ?? 'AUTO';
  if (preferred === 'DETERMINISTIC') return baseline;

  const systemPrompt = `You are the ITN SecureGate OS Security Triage Analyst.
Analyze the firewall posture, Suricata/DNS events, zones, and Multi-WAN state.
Return ONLY valid JSON matching { "overallRisk": "LOW"|"MEDIUM"|"HIGH"|"CRITICAL", "summary": "...", "findings": [{ "id": "...", "severity": "LOW"|"MEDIUM"|"HIGH"|"CRITICAL", "category": "...", "title": "...", "evidence": "...", "recommendedAction": "...", "recommendedPrompt": "optional natural-language firewall command" }] }.`;

  const context = JSON.stringify({
    ipsMode: state.ips.mode,
    tlsEnabled: state.tlsInspection.enabled,
    wanManagementExposed: state.zones.some((z) => z.type === 'WAN' && (z.allowDeviceManagement || z.allowSsh)),
    gateways: state.wanGateways.map((g) => ({ name: g.name, role: g.role, health: g.healthState })),
    events: state.securityEvents.slice(0, 10),
    activeRuleCount: state.firewallRules.filter((r) => r.enabled).length,
  });

  const schema: Schema = {
    type: Type.OBJECT,
    properties: {
      overallRisk: { type: Type.STRING },
      summary: { type: Type.STRING },
      findings: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            id: { type: Type.STRING },
            severity: { type: Type.STRING },
            category: { type: Type.STRING },
            title: { type: Type.STRING },
            evidence: { type: Type.STRING },
            recommendedAction: { type: Type.STRING },
            recommendedPrompt: { type: Type.STRING },
          },
        },
      },
    },
  };

  const out = await invokePreferredAiStructured<{
    overallRisk?: ThreatTriageReport['overallRisk'];
    summary?: string;
    findings?: ThreatFinding[];
  }>(preferred, state.aiSettings?.customModel, systemPrompt, context, schema);

  if (!out || !out.data?.summary || !Array.isArray(out.data.findings)) {
    return baseline;
  }

  return {
    provider: out.provider,
    generatedAt: new Date().toISOString(),
    overallRisk: out.data.overallRisk || baseline.overallRisk,
    summary: out.data.summary,
    correlatedAttackers: baseline.correlatedAttackers,
    findings: out.data.findings.slice(0, 8),
  };
}

export async function explainFirewallRuleWithAi(
  rule: FirewallRule,
  state: SecureGateState,
): Promise<RuleExplanationReport> {
  const earlierBroadMatch = state.firewallRules.find(
    (r) =>
      r.enabled &&
      r.id !== rule.id &&
      r.priority < rule.priority &&
      (r.srcZone === rule.srcZone || r.srcZone === 'Any') &&
      (r.dstZone === rule.dstZone || r.dstZone === 'Any') &&
      r.srcNetwork === 'Any' &&
      r.service === 'Any',
  );

  const fallback: RuleExplanationReport = {
    provider: 'SecureGate Deterministic Rule Analyzer',
    ruleId: rule.id,
    ruleName: rule.name,
    summary: `Priority #${rule.priority} (${rule.enabled ? 'ENABLED' : 'DISABLED'}): ${rule.action} traffic from ${rule.srcZone} (${rule.srcNetwork}) to ${rule.dstZone} (${rule.dstNetwork}) on service ${rule.service}.`,
    securityNotes: [
      `Traffic logging: ${rule.logTraffic ? 'Enabled (recorded to nftables/conntrack log)' : 'Disabled'}`,
      `Attached inspection profiles: IPS=${rule.ipsPolicy}, Web=${rule.webPolicy}, TLS=${rule.tlsInspectionPolicy}, AV=${rule.avPolicy}`,
      rule.srcZone === 'WAN' && rule.action === 'ACCEPT'
        ? 'Inbound WAN rule: verify DNAT target and Strict DMZ IPS policy remain active.'
        : 'Internal/egress zone boundary rule aligned with least-privilege segmentation.',
    ],
    shadowingRisk: earlierBroadMatch
      ? `Potential shadow overlap with higher-priority rule #${earlierBroadMatch.priority} ("${earlierBroadMatch.name}").`
      : 'No higher-priority wildcard rule shadows this policy.',
  };

  const preferred = state.aiSettings?.preferredProvider ?? 'AUTO';
  if (preferred === 'DETERMINISTIC') return fallback;

  const schema: Schema = {
    type: Type.OBJECT,
    properties: {
      summary: { type: Type.STRING },
      securityNotes: { type: Type.ARRAY, items: { type: Type.STRING } },
      shadowingRisk: { type: Type.STRING },
    },
  };

  const out = await invokePreferredAiStructured<{
    summary?: string;
    securityNotes?: string[];
    shadowingRisk?: string;
  }>(
    preferred,
    state.aiSettings?.customModel,
    'You are an ITN SecureGate OS firewall auditor. Explain the rule impact, attached security profiles, and potential rule shadowing in concise plain English JSON: { "summary": "...", "securityNotes": ["..."], "shadowingRisk": "..." }.',
    JSON.stringify({ rule, earlierBroadMatch: earlierBroadMatch?.name || null }),
    schema,
  );

  if (!out || !out.data?.summary) return fallback;
  return {
    provider: out.provider,
    ruleId: rule.id,
    ruleName: rule.name,
    summary: out.data.summary,
    securityNotes: Array.isArray(out.data.securityNotes) && out.data.securityNotes.length > 0 ? out.data.securityNotes : fallback.securityNotes,
    shadowingRisk: out.data.shadowingRisk || fallback.shadowingRisk,
  };
}
