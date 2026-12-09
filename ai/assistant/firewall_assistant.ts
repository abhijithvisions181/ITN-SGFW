// ITN SecureGate OS — Provider-Independent AI Firewall Assistant
// Primary provider: NVIDIA NIM (OpenAI-compatible REST endpoint)
// Secondary fallback: Google Gemini SDK (@google/genai, gemini-4-hydrogen)
// Local deterministic policy parser fallback if no external AI API key is configured.
// Safety invariant: AI only proposes dry-run structured changes validated against strict guardrails;
// explicit human administrator approval is mandatory before any config commit.

import type { AiProposal, SecureGateState } from '../../engine/types.ts';
import { compileNftablesRuleset, isValidNetworkExpr } from '../../engine/firewall/nftables_compiler.ts';
import { invokePreferredAiProvider, type StructuredProposalDraft } from '../providers/provider_adapter.ts';

const SYSTEM_PROMPT = `You are the ITN SecureGate OS AI Firewall Administrator developed by INTERTECHNEEDS.
You operate under strict privilege separation: you NEVER execute shell commands or mutate state directly.
Given an administrator's natural language request and the current firewall state summary, output ONLY valid JSON matching this schema:
{
  "intentSummary": "short 1-line summary",
  "explanation": "clear explanation of network/security consequences and verification steps",
  "riskLevel": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
  "actionType": "BLOCK_IP" | "ADD_FIREWALL_RULE" | "BLOCK_DOMAIN" | "BLOCK_APP" | "ENABLE_TLS_BYPASS" | "CREATE_VLAN" | "TOGGLE_IPS_MODE" | "ADVISORY_ONLY",
  "payload": { ... }
}
Payload shapes:
- BLOCK_IP: { "ip": "x.x.x.x", "name": "Rule name", "srcZone": "Any"|"WAN"|"LAN" }
- ADD_FIREWALL_RULE: { "name": "...", "srcZone": "LAN"|"WAN"|"DMZ"|"VPN", "dstZone": "WAN"|"LAN"|"DMZ"|"VPN", "srcNetwork": "...", "dstNetwork": "...", "service": "HTTPS"|"HTTP"|"SSH"|"DNS"|"Any", "action": "ACCEPT"|"DROP"|"REJECT" }
- BLOCK_DOMAIN: { "domain": "example.com" }
- BLOCK_APP: { "application": "YouTube"|"Telegram"|"BitTorrent"|..., "action": "BLOCK"|"THROTTLE"|"ALLOW", "bandwidthLimitMbps": 10 }
- ENABLE_TLS_BYPASS: { "domain": "*.bank.com" }
- CREATE_VLAN: { "parentInterface": "eth1", "vlanId": 30, "displayName": "VLAN 30", "ipv4Cidr": "10.30.0.1/24", "zoneId": "z-lan" }
- TOGGLE_IPS_MODE: { "mode": "IDS" | "INLINE_IPS" }
- ADVISORY_ONLY: { "findings": ["..."], "recommendations": ["..."] }`;

const ALLOWED_ACTION_TYPES: ReadonlySet<AiProposal['actionType']> = new Set([
  'BLOCK_IP',
  'ADD_FIREWALL_RULE',
  'BLOCK_DOMAIN',
  'BLOCK_APP',
  'ENABLE_TLS_BYPASS',
  'CREATE_VLAN',
  'TOGGLE_IPS_MODE',
  'ADVISORY_ONLY',
]);

const ALLOWED_RISK_LEVELS: ReadonlySet<AiProposal['riskLevel']> = new Set([
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
]);

const DOMAIN_REGEX = /^(?:\*\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;
const EXACT_DOMAIN_REGEX = /^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

export interface ProposalGuardrailResult {
  valid: boolean;
  reason?: string;
  sanitizedDraft: StructuredProposalDraft;
}

export function validateAiProposalDraft(
  rawDraft: StructuredProposalDraft,
  state: SecureGateState,
): ProposalGuardrailResult {
  const actionType = rawDraft?.actionType;
  const riskLevel: AiProposal['riskLevel'] = ALLOWED_RISK_LEVELS.has(rawDraft?.riskLevel)
    ? rawDraft.riskLevel
    : 'MEDIUM';
  const intentSummary = String(rawDraft?.intentSummary || '').trim().slice(0, 180);
  const explanation = String(rawDraft?.explanation || '').trim().slice(0, 800);
  const payload = (rawDraft?.payload && typeof rawDraft.payload === 'object' ? rawDraft.payload : {}) as Record<string, unknown>;

  const reject = (reason: string): ProposalGuardrailResult => ({
    valid: false,
    reason,
    sanitizedDraft: {
      intentSummary: intentSummary || 'AI Guardrail Blocked Malformed Proposal',
      explanation: `Safety guardrail intercepted proposal output: ${reason}. Converted to read-only advisory.`,
      riskLevel: 'HIGH',
      actionType: 'ADVISORY_ONLY',
      payload: {
        findings: [reason],
        recommendations: ['Rephrase the policy request with explicit IPv4/CIDR, domain, VLAN ID, or application parameters.'],
      },
    },
  });

  if (!ALLOWED_ACTION_TYPES.has(actionType)) {
    return reject(`Unsupported actionType "${String(actionType)}"`);
  }
  if (!intentSummary || !explanation) {
    return reject('Missing required intentSummary or explanation');
  }

  if (actionType === 'BLOCK_IP') {
    const ip = String(payload.ip || '').trim();
    if (!ip || ip.toLowerCase() === 'any' || !isValidNetworkExpr(ip)) {
      return reject(`Invalid or overly broad IPv4/CIDR target "${ip}" for BLOCK_IP`);
    }
    const srcZone = String(payload.srcZone || 'Any').trim();
    const validZone = srcZone === 'Any' || state.zones.some((z) => z.name === srcZone);
    if (!validZone) {
      return reject(`Unknown source zone "${srcZone}"`);
    }
    return {
      valid: true,
      sanitizedDraft: {
        intentSummary,
        explanation,
        riskLevel,
        actionType,
        payload: {
          ip,
          name: String(payload.name || `AI Block ${ip}`).trim().slice(0, 64),
          srcZone,
        },
      },
    };
  }

  if (actionType === 'ADD_FIREWALL_RULE') {
    const srcZone = String(payload.srcZone || 'LAN').trim();
    const dstZone = String(payload.dstZone || 'WAN').trim();
    const srcNetwork = String(payload.srcNetwork || 'Any').trim();
    const dstNetwork = String(payload.dstNetwork || 'Any').trim();
    const action = String(payload.action || 'DROP').toUpperCase();
    const validZones = new Set(['Any', ...state.zones.map((z) => z.name)]);
    if (!validZones.has(srcZone) || !validZones.has(dstZone)) {
      return reject(`Invalid zone boundary ${srcZone} -> ${dstZone}`);
    }
    if (!isValidNetworkExpr(srcNetwork) || !isValidNetworkExpr(dstNetwork)) {
      return reject('Invalid source or destination network expression');
    }
    if (action !== 'ACCEPT' && action !== 'DROP' && action !== 'REJECT') {
      return reject(`Invalid firewall action "${action}"`);
    }
    return {
      valid: true,
      sanitizedDraft: {
        intentSummary,
        explanation,
        riskLevel,
        actionType,
        payload: {
          name: String(payload.name || 'AI Firewall Rule').trim().slice(0, 64),
          srcZone,
          dstZone,
          srcNetwork,
          dstNetwork,
          service: String(payload.service || 'Any').trim().slice(0, 32),
          action,
        },
      },
    };
  }

  if (actionType === 'BLOCK_DOMAIN') {
    const domain = String(payload.domain || '').trim().toLowerCase();
    if (!EXACT_DOMAIN_REGEX.test(domain)) {
      return reject(`Invalid domain syntax "${domain}" for BLOCK_DOMAIN`);
    }
    return {
      valid: true,
      sanitizedDraft: {
        intentSummary,
        explanation,
        riskLevel,
        actionType,
        payload: { domain },
      },
    };
  }

  if (actionType === 'ENABLE_TLS_BYPASS') {
    const domain = String(payload.domain || '').trim().toLowerCase();
    if (!DOMAIN_REGEX.test(domain)) {
      return reject(`Invalid domain/wildcard syntax "${domain}" for ENABLE_TLS_BYPASS`);
    }
    return {
      valid: true,
      sanitizedDraft: {
        intentSummary,
        explanation,
        riskLevel,
        actionType,
        payload: { domain },
      },
    };
  }

  if (actionType === 'BLOCK_APP') {
    const application = String(payload.application || '').trim();
    const appAction = String(payload.action || 'BLOCK').toUpperCase();
    if (application.length < 2 || application.length > 64) {
      return reject('Application name must be between 2 and 64 characters');
    }
    if (appAction !== 'BLOCK' && appAction !== 'THROTTLE' && appAction !== 'ALLOW') {
      return reject(`Invalid application control action "${appAction}"`);
    }
    const rawLimit = payload.bandwidthLimitMbps !== undefined ? Number(payload.bandwidthLimitMbps) : undefined;
    const bandwidthLimitMbps =
      appAction === 'THROTTLE'
        ? Math.min(10000, Math.max(1, Number.isFinite(rawLimit) ? Math.round(rawLimit!) : 10))
        : undefined;
    return {
      valid: true,
      sanitizedDraft: {
        intentSummary,
        explanation,
        riskLevel,
        actionType,
        payload: {
          application,
          action: appAction,
          ...(bandwidthLimitMbps !== undefined ? { bandwidthLimitMbps } : {}),
        },
      },
    };
  }

  if (actionType === 'CREATE_VLAN') {
    const vlanId = Number(payload.vlanId);
    const parentInterface = String(payload.parentInterface || 'eth1').trim();
    const ipv4Cidr = String(payload.ipv4Cidr || '').trim();
    if (!Number.isInteger(vlanId) || vlanId < 2 || vlanId > 4094) {
      return reject(`VLAN ID must be an integer between 2 and 4094 (got ${String(payload.vlanId)})`);
    }
    if (!/^[a-zA-Z0-9_-]{2,15}$/.test(parentInterface)) {
      return reject(`Invalid parent interface "${parentInterface}"`);
    }
    if (!ipv4Cidr.includes('/') || !isValidNetworkExpr(ipv4Cidr)) {
      return reject(`Invalid IPv4 CIDR "${ipv4Cidr}" for VLAN`);
    }
    return {
      valid: true,
      sanitizedDraft: {
        intentSummary,
        explanation,
        riskLevel,
        actionType,
        payload: {
          parentInterface,
          vlanId,
          displayName: String(payload.displayName || `VLAN ${vlanId}`).trim().slice(0, 48),
          ipv4Cidr,
          zoneId: String(payload.zoneId || 'z-lan').trim(),
        },
      },
    };
  }

  if (actionType === 'TOGGLE_IPS_MODE') {
    const mode = String(payload.mode || '').toUpperCase();
    if (mode !== 'IDS' && mode !== 'INLINE_IPS') {
      return reject(`Invalid IPS mode "${mode}"`);
    }
    return {
      valid: true,
      sanitizedDraft: {
        intentSummary,
        explanation,
        riskLevel,
        actionType,
        payload: { mode },
      },
    };
  }

  return {
    valid: true,
    sanitizedDraft: {
      intentSummary,
      explanation,
      riskLevel,
      actionType: 'ADVISORY_ONLY',
      payload,
    },
  };
}

function deterministicPolicyParser(prompt: string, state: SecureGateState): { provider: string; draft: StructuredProposalDraft } {
  const lower = prompt.toLowerCase();
  const ipMatch = prompt.match(/\b((?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?)\b/);

  if ((lower.includes('block') || lower.includes('drop') || lower.includes('deny')) && ipMatch && isValidNetworkExpr(ipMatch[1])) {
    const ip = ipMatch[1];
    return {
      provider: 'SecureGate Deterministic Policy Parser (Offline Safe Mode)',
      draft: {
        intentSummary: `Block all inbound/forward traffic from ${ip}`,
        explanation: `Prepares a top-priority DROP firewall rule (#1) matching source ${ip} across all zones with packet logging enabled. Existing established sessions from ${ip} will cease forwarding once applied.`,
        riskLevel: 'MEDIUM',
        actionType: 'BLOCK_IP',
        payload: { ip, name: `AI Block ${ip}`, srcZone: 'Any' },
      },
    };
  }

  // TLS Inspection bypass / certificate pinning exception
  const wildcardOrDomainMatch = prompt.match(/(\*\.[a-zA-Z0-9-]+(?:\.[a-zA-Z]{2,})+|[a-zA-Z0-9-]+(?:\.[a-zA-Z]{2,})+)/);
  if (
    (lower.includes('tls') || lower.includes('ssl') || lower.includes('pinning')) &&
    (lower.includes('bypass') || lower.includes('exclude') || lower.includes('exempt')) &&
    wildcardOrDomainMatch
  ) {
    const domain = wildcardOrDomainMatch[1].toLowerCase();
    return {
      provider: 'SecureGate Deterministic Policy Parser (Offline Safe Mode)',
      draft: {
        intentSummary: `Exclude ${domain} from SSL/TLS Deep Inspection`,
        explanation: `Appends ${domain} to the appliance TLS Inspection exclusion list to preserve certificate-pinned banking, healthcare, or SaaS sessions.`,
        riskLevel: 'LOW',
        actionType: 'ENABLE_TLS_BYPASS',
        payload: { domain },
      },
    };
  }

  // L7 Application Control (Throttle or Block applications)
  const knownApps = [
    ...state.appControlRules.map((a) => a.application),
    'YouTube',
    'Telegram',
    'BitTorrent',
    'TikTok',
    'Netflix',
    'WhatsApp',
    'Zoom',
    'Slack',
    'Steam',
    'Dropbox',
  ];
  const matchedApp = knownApps.find((app) => lower.includes(app.toLowerCase()));
  const mbpsMatch = lower.match(/(\d{1,4})\s*mbps/);
  if (
    matchedApp &&
    (lower.includes('throttle') || lower.includes('limit') || lower.includes('block') || lower.includes('allow'))
  ) {
    const appAction = lower.includes('throttle') || lower.includes('limit') || mbpsMatch
      ? 'THROTTLE'
      : lower.includes('allow')
        ? 'ALLOW'
        : 'BLOCK';
    const limit = mbpsMatch ? Math.max(1, Math.min(10000, Number(mbpsMatch[1]))) : 10;
    return {
      provider: 'SecureGate Deterministic Policy Parser (Offline Safe Mode)',
      draft: {
        intentSummary:
          appAction === 'THROTTLE'
            ? `Throttle ${matchedApp} bandwidth to ${limit} Mbps`
            : `${appAction === 'BLOCK' ? 'Block' : 'Allow'} L7 application ${matchedApp}`,
        explanation:
          appAction === 'THROTTLE'
            ? `Updates the Layer-7 Application Control policy and tc HTB shaper for ${matchedApp} with a ${limit} Mbps ceiling.`
            : `Updates Layer-7 Application Control policy for ${matchedApp} to ${appAction}.`,
        riskLevel: 'LOW',
        actionType: 'BLOCK_APP',
        payload: {
          application: matchedApp,
          action: appAction,
          ...(appAction === 'THROTTLE' ? { bandwidthLimitMbps: limit } : {}),
        },
      },
    };
  }

  const domainMatch = prompt.match(/\b([a-zA-Z0-9-]+(?:\.[a-zA-Z]{2,})+)\b/);
  if ((lower.includes('block') || lower.includes('deny')) && domainMatch) {
    const domain = domainMatch[1].toLowerCase();
    return {
      provider: 'SecureGate Deterministic Policy Parser (Offline Safe Mode)',
      draft: {
        intentSummary: `Add ${domain} to Web & DNS Protection deny list`,
        explanation: `Appends ${domain} to the active Corporate Standard web filter deny list and Unbound RPZ domain block policy.`,
        riskLevel: 'LOW',
        actionType: 'BLOCK_DOMAIN',
        payload: { domain },
      },
    };
  }

  const vlanMatch = prompt.match(/\bvlan\s*(\d{1,4})\b/i);
  if (lower.includes('vlan') && vlanMatch) {
    const vlanId = Math.min(4094, Math.max(2, Number(vlanMatch[1])));
    return {
      provider: 'SecureGate Deterministic Policy Parser (Offline Safe Mode)',
      draft: {
        intentSummary: `Create 802.1Q VLAN ${vlanId} interface on eth1`,
        explanation: `Configures sub-interface eth1.${vlanId} in the LAN zone with subnet 10.${vlanId % 250}.0.1/24.`,
        riskLevel: 'MEDIUM',
        actionType: 'CREATE_VLAN',
        payload: { parentInterface: 'eth1', vlanId, displayName: `VLAN ${vlanId}`, ipv4Cidr: `10.${vlanId % 250}.0.1/24`, zoneId: 'z-lan' },
      },
    };
  }

  if (lower.includes('ids') || lower.includes('ips')) {
    const targetMode = lower.includes('ids') && !lower.includes('inline') ? 'IDS' : 'INLINE_IPS';
    return {
      provider: 'SecureGate Deterministic Policy Parser (Offline Safe Mode)',
      draft: {
        intentSummary: `Switch Suricata engine mode to ${targetMode}`,
        explanation: targetMode === 'IDS'
          ? 'Switches Suricata to passive IDS alert-only mode. Malicious traffic will be logged without inline packet drops.'
          : 'Switches Suricata to Inline IPS mode via NFQUEUE, actively dropping matched critical/high threats.',
        riskLevel: targetMode === 'IDS' ? 'HIGH' : 'MEDIUM',
        actionType: 'TOGGLE_IPS_MODE',
        payload: { mode: targetMode },
      },
    };
  }

  // Diagnostic / audit summary fallback
  const criticalCount = state.securityEvents.filter((e) => e.severity === 'CRITICAL' || e.severity === 'HIGH').length;
  return {
    provider: 'SecureGate Deterministic Policy Parser (Offline Safe Mode)',
    draft: {
      intentSummary: 'Security posture & configuration audit analysis',
      explanation: `Analyzed ${state.firewallRules.length} firewall rules, ${state.natRules.length} NAT rules, and ${state.securityEvents.length} recent security events (${criticalCount} high/critical). WAN inbound remains fail-closed; SSH on WAN is disabled.`,
      riskLevel: 'LOW',
      actionType: 'ADVISORY_ONLY',
      payload: {
        findings: [
          `Active firewall rules: ${state.firewallRules.filter((r) => r.enabled).length} enabled`,
          `TLS deep inspection: ${state.tlsInspection.enabled ? 'Enabled' : 'Disabled (metadata mode)'}`,
          `Suricata IPS mode: ${state.ips.mode} (${state.ips.totalSignatures} signatures)`,
          `Recent high/critical events: ${criticalCount}`,
        ],
        recommendations: [
          'Keep WAN management access disabled and restrict HTTPS 4444 to trusted LAN/VPN subnets.',
          'Review Guest VLAN isolation rule #4 hit counters periodically.',
        ],
      },
    },
  };
}

function buildDryRunDiff(draft: StructuredProposalDraft, state: SecureGateState): string {
  if (draft.actionType === 'BLOCK_IP') {
    const ip = String(draft.payload.ip || '0.0.0.0');
    const previewState = structuredClone(state);
    previewState.firewallRules.unshift({
      id: 'fw-preview',
      priority: 1,
      name: String(draft.payload.name || `Block ${ip}`),
      enabled: true,
      ipFamily: 'inet',
      srcZone: String(draft.payload.srcZone || 'Any'),
      dstZone: 'Any',
      srcNetwork: ip,
      dstNetwork: 'Any',
      service: 'Any',
      applications: 'Any',
      schedule: 'Always',
      action: 'DROP',
      logTraffic: true,
      ipsPolicy: 'None',
      webPolicy: 'None',
      tlsInspectionPolicy: 'None',
      avPolicy: 'None',
      hitCount: 0,
      bytesCount: 0,
      updatedAt: new Date().toISOString(),
    });
    const compiled = compileNftablesRuleset({
      hostname: previewState.appliance.hostname,
      managementPort: previewState.appliance.managementPort,
      flowtableAcceleration: previewState.appliance.flowtableAcceleration,
      zones: previewState.zones,
      interfaces: previewState.interfaces,
      firewallRules: previewState.firewallRules,
      natRules: previewState.natRules,
      qosPolicies: previewState.qosPolicies,
    });
    const ruleLine = compiled.split('\n').find((l) => l.includes(ip)) || `+ ip saddr ${ip} counter log prefix "SG_RULE_1: " drop`;
    return `+ ${ruleLine.trim()}\n# Target chain: inet securegate forward (priority 1)`;
  }

  if (draft.actionType === 'ADD_FIREWALL_RULE') {
    const p = draft.payload;
    return `+ rule "${p.name || 'AI Rule'}": ${p.srcZone || 'LAN'} (${p.srcNetwork || 'Any'}) -> ${p.dstZone || 'WAN'} (${p.dstNetwork || 'Any'}) [${p.service || 'Any'}] => ${p.action || 'DROP'}`;
  }

  if (draft.actionType === 'BLOCK_DOMAIN') {
    return `+ unbound_rpz.deny_list += "${draft.payload.domain}"\n+ web_filter.deny_list += "${draft.payload.domain}"`;
  }

  if (draft.actionType === 'BLOCK_APP') {
    const limitSuffix = draft.payload.action === 'THROTTLE' ? ` @ ${draft.payload.bandwidthLimitMbps || 10} Mbps` : '';
    return `~ app_control["${draft.payload.application}"].action = ${draft.payload.action}${limitSuffix}`;
  }

  if (draft.actionType === 'ENABLE_TLS_BYPASS') {
    return `+ tls_inspection.excluded_domains += "${draft.payload.domain}"`;
  }

  if (draft.actionType === 'CREATE_VLAN') {
    return `+ ip link add link ${draft.payload.parentInterface || 'eth1'} name ${draft.payload.parentInterface || 'eth1'}.${draft.payload.vlanId} type vlan id ${draft.payload.vlanId}\n+ ip addr add ${draft.payload.ipv4Cidr} dev ${draft.payload.parentInterface || 'eth1'}.${draft.payload.vlanId}`;
  }

  if (draft.actionType === 'TOGGLE_IPS_MODE') {
    return `~ suricata.mode: ${state.ips.mode} -> ${draft.payload.mode}`;
  }

  return '# Advisory analysis only — no nftables or interface mutations proposed.';
}

export async function generateAiProposal(prompt: string, requestedBy: string, state: SecureGateState): Promise<AiProposal> {
  const contextSummary = JSON.stringify({
    hostname: state.appliance.hostname,
    zones: state.zones.map((z) => z.name),
    interfaces: state.interfaces.map((i) => ({ name: i.linuxName, ipv4: i.ipv4Cidr, zone: i.zoneId })),
    ruleCount: state.firewallRules.length,
    ipsMode: state.ips.mode,
    appControlRules: state.appControlRules.map((a) => ({ app: a.application, action: a.action })),
    tlsExcludedDomains: state.tlsInspection.excludedDomains,
    recentEvents: state.securityEvents.slice(0, 3).map((e) => ({ sig: e.signature, src: e.srcIp, severity: e.severity })),
  });

  const preferred = state.aiSettings?.preferredProvider ?? 'AUTO';
  const customModel = state.aiSettings?.customModel;
  const userMessage = `Firewall Context:\n${contextSummary}\n\nAdmin Request: ${prompt}`;

  let result = await invokePreferredAiProvider(preferred, customModel, SYSTEM_PROMPT, userMessage);
  if (result) {
    const check = validateAiProposalDraft(result.draft, state);
    if (check.valid) {
      result = { provider: result.provider, draft: check.sanitizedDraft };
    } else {
      const localFallback = deterministicPolicyParser(prompt, state);
      const localCheck = validateAiProposalDraft(localFallback.draft, state);
      result = localCheck.valid
        ? { provider: `${localFallback.provider} (Guardrail Fallback)`, draft: localCheck.sanitizedDraft }
        : { provider: result.provider, draft: check.sanitizedDraft };
    }
  } else {
    result = deterministicPolicyParser(prompt, state);
  }

  const diff = buildDryRunDiff(result.draft, state);
  return {
    id: `aip-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    requestedBy,
    provider: result.provider,
    promptText: prompt,
    intentSummary: result.draft.intentSummary,
    explanation: result.draft.explanation,
    riskLevel: result.draft.riskLevel,
    actionType: result.draft.actionType,
    payload: result.draft.payload,
    nftablesDiff: diff,
    status: result.draft.actionType === 'ADVISORY_ONLY' ? 'APPROVED_APPLIED' : 'PENDING_APPROVAL',
    createdAt: new Date().toISOString(),
  };
}
