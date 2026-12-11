// ITN SecureGate OS — Deep Packet Inspection & Encrypted Metadata Application Classifier
// Combines L7 byte-level protocol signatures, TLS/QUIC SNI+ALPN metadata, JA3 fingerprints,
// and port heuristics. Explicitly classifies unknown/encrypted flows as UNCLASSIFIED rather
// than using Squid delay_pools or domain-only guesses.

import type { AppControlRule, SecureGateState } from '../engine/types.ts';

export type DpiConfidence = 'L7_SIGNATURE' | 'SNI_METADATA' | 'PORT_HEURISTIC' | 'UNCLASSIFIED';

export interface DpiFlowInput {
  protocol: 'TCP' | 'UDP';
  srcIp?: string;
  dstIp?: string;
  dstPort: number;
  payloadHex?: string;
  payloadAscii?: string;
  tlsSni?: string;
  tlsAlpn?: string;
  ja3Hash?: string;
}

export interface DpiClassificationResult {
  application: string;
  category: string;
  confidence: DpiConfidence;
  classificationReason: string;
  canBeReliablyClassified: boolean;
  matchedSignatureId?: string;
  policyAction: 'ALLOW' | 'BLOCK' | 'THROTTLE';
  bandwidthLimitMbps?: number;
  kernelFwmark?: number;
}

export interface AppThrottleMarkPlan {
  ruleId: string;
  application: string;
  interfaceName: string;
  bandwidthLimitMbps: number;
  fwmark: number; // e.g. 0x30 (48)
  sniDomains: string[];
  suricataFlowbits?: string;
}

interface L7SignatureEntry {
  id: string;
  application: string;
  category: string;
  protocol: 'TCP' | 'UDP' | 'ANY';
  hexPrefix?: string;
  asciiSubstrings?: string[];
  sniSuffixes?: string[];
  ja3Hashes?: string[];
  wellKnownPorts?: number[];
  suricataRuleTemplate: (verb: 'drop' | 'alert', sid: number, ctMarkHex?: string) => string[];
}

const L7_SIGNATURE_DB: L7SignatureEntry[] = [
  {
    id: 'dpi-bittorrent',
    application: 'BitTorrent',
    category: 'P2P / File Sharing',
    protocol: 'ANY',
    hexPrefix: '13426974546f7272656e742070726f746f636f6c', // \x13BitTorrent protocol
    asciiSubstrings: ['BitTorrent protocol', 'd1:ad2:id20:', 'd1:rd2:id20:', 'get_peers', 'announce_peer'],
    sniSuffixes: ['bittorrent.com', 'utorrent.com'],
    wellKnownPorts: [6881, 6882, 6889],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI L7 BitTorrent Handshake"; flow:to_server; content:"|13|BitTorrent protocol"; depth:20; classtype:policy-violation; sid:${sid}; rev:2;)`,
      `${verb} udp $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI L7 BitTorrent DHT KRPC"; content:"d1:ad2:id20:"; offset:0; depth:24; classtype:policy-violation; sid:${sid + 1}; rev:2;)`,
    ],
  },
  {
    id: 'dpi-tor',
    application: 'Unauthorized Tor / Anonymizers',
    category: 'Tunneling / Proxy',
    protocol: 'TCP',
    asciiSubstrings: ['TOR1', 'certs', 'torproject.org', 'obfs4'],
    sniSuffixes: ['torproject.org'],
    ja3Hashes: ['e7d705a3286e19ea42f587b344ee6865'],
    wellKnownPorts: [9001, 9030, 9050, 9150],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI L7 Tor Directory/Relay TLS"; flow:to_server; tls.cert_subject; content:"CN=www."; content:".net"; distance:0; within:32; tls.sni; bsize:24; classtype:policy-violation; sid:${sid}; rev:2;)`,
      `${verb} tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI L7 Tor ORPort Socks/Handshake"; flow:to_server,established; app-layer-protocol:tls; content:"torproject"; nocase; sid:${sid + 1}; rev:2;)`,
    ],
  },
  {
    id: 'dpi-wireguard',
    application: 'WireGuard VPN',
    category: 'VPN / Tunneling',
    protocol: 'UDP',
    hexPrefix: '01000000', // WireGuard Message Type 1 (Handshake Initiation)
    wellKnownPorts: [51820],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} udp $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI L7 WireGuard Handshake Initiation"; content:"|01 00 00 00|"; offset:0; depth:4; dsize:148; sid:${sid}; rev:2;)`,
    ],
  },
  {
    id: 'dpi-openvpn',
    application: 'OpenVPN Tunnel',
    category: 'VPN / Tunneling',
    protocol: 'ANY',
    hexPrefix: '38', // P_CONTROL_HARD_RESET_CLIENT_V2 opcode (0x38 = 7 << 3)
    wellKnownPorts: [1194],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} udp $HOME_NET any -> $EXTERNAL_NET 1194 (msg:"SecureGate DPI L7 OpenVPN UDP Hard Reset"; content:"|38|"; offset:0; depth:1; sid:${sid}; rev:2;)`,
    ],
  },
  {
    id: 'dpi-ssh',
    application: 'SSH',
    category: 'Remote Administration',
    protocol: 'TCP',
    asciiSubstrings: ['SSH-2.0-', 'SSH-1.99-'],
    wellKnownPorts: [22],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} ssh $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI L7 SSH Protocol Banner"; flow:to_server; app-layer-protocol:ssh; sid:${sid}; rev:2;)`,
    ],
  },
  {
    id: 'dpi-doh',
    application: 'DNS-over-HTTPS',
    category: 'Encrypted DNS',
    protocol: 'TCP',
    asciiSubstrings: ['/dns-query', 'application/dns-message'],
    sniSuffixes: ['dns.google', 'cloudflare-dns.com', 'dns.quad9.net'],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} tls $HOME_NET any -> $EXTERNAL_NET 443 (msg:"SecureGate DPI Metadata DNS-over-HTTPS Provider"; tls.sni; content:"cloudflare-dns.com"; nocase; sid:${sid}; rev:2;)`,
      `${verb} tls $HOME_NET any -> $EXTERNAL_NET 443 (msg:"SecureGate DPI Metadata Google DoH"; tls.sni; content:"dns.google"; nocase; sid:${sid + 1}; rev:2;)`,
    ],
  },
  {
    id: 'dpi-youtube',
    application: 'YouTube',
    category: 'Streaming Media',
    protocol: 'ANY',
    sniSuffixes: ['youtube.com', 'googlevideo.com', 'ytimg.com', 'youtu.be'],
    suricataRuleTemplate: (verb, sid, ctMarkHex) => {
      const targetOpts = ctMarkHex ? `nfq_set_mark:${ctMarkHex}; ` : '';
      return [
        `${verb} tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI TLS SNI YouTube"; tls.sni; content:"googlevideo.com"; nocase; endswith; ${targetOpts}sid:${sid}; rev:2;)`,
        `${verb} tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI TLS SNI YouTube Web"; tls.sni; content:"youtube.com"; nocase; endswith; ${targetOpts}sid:${sid + 1}; rev:2;)`,
      ];
    },
  },
  {
    id: 'dpi-m365',
    application: 'Microsoft 365',
    category: 'Enterprise SaaS',
    protocol: 'TCP',
    sniSuffixes: ['office.com', 'microsoftonline.com', 'sharepoint.com', 'office365.com', 'teams.microsoft.com'],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI TLS SNI Microsoft 365"; tls.sni; content:"office.com"; nocase; endswith; sid:${sid}; rev:2;)`,
    ],
  },
  {
    id: 'dpi-zoom',
    application: 'Zoom Video',
    category: 'Collaboration',
    protocol: 'ANY',
    sniSuffixes: ['zoom.us', 'zoomgov.com'],
    wellKnownPorts: [8801, 8802],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI TLS SNI Zoom"; tls.sni; content:"zoom.us"; nocase; endswith; sid:${sid}; rev:2;)`,
    ],
  },
  {
    id: 'dpi-sip',
    application: 'SIP VoIP',
    category: 'Voice & Telephony',
    protocol: 'ANY',
    asciiSubstrings: ['INVITE sip:', 'REGISTER sip:', 'SIP/2.0'],
    wellKnownPorts: [5060, 5061],
    suricataRuleTemplate: (verb, sid) => [
      `${verb} sip $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate DPI L7 SIP VoIP"; app-layer-protocol:sip; sid:${sid}; rev:2;)`,
    ],
  },
];

function findMatchingAppRule(application: string, rules: AppControlRule[]): AppControlRule | undefined {
  const target = application.trim().toLowerCase();
  return rules.find(
    (r) =>
      r.enabled &&
      (r.application.toLowerCase() === target ||
        r.application.toLowerCase().includes(target) ||
        target.includes(r.application.toLowerCase())),
  );
}

export function getAppThrottleMarkPlans(state: SecureGateState): AppThrottleMarkPlan[] {
  const wanIfaces = state.interfaces.filter((i) => i.zoneId === 'z-wan' && i.adminUp);
  const primaryWan = wanIfaces[0]?.linuxName || state.interfaces[0]?.linuxName || 'eth0';
  const throttled = state.appControlRules.filter((r) => r.enabled && r.action === 'THROTTLE');

  return throttled.map((rule, idx) => {
    const sig = L7_SIGNATURE_DB.find(
      (s) =>
        s.application.toLowerCase() === rule.application.toLowerCase() ||
        rule.application.toLowerCase().includes(s.application.toLowerCase()),
    );
    return {
      ruleId: rule.id,
      application: rule.application,
      interfaceName: primaryWan,
      bandwidthLimitMbps: Math.max(1, Number(rule.bandwidthLimitMbps ?? 10)),
      fwmark: 0x30 + idx, // 48+ kernel ct mark for tc HTB fw filter
      sniDomains: sig?.sniSuffixes || [],
    };
  });
}

export function inspectFlowMetadataAndPayload(
  input: DpiFlowInput,
  state: SecureGateState,
): DpiClassificationResult {
  const hex = (input.payloadHex || '').replace(/\s+/g, '').toLowerCase();
  const ascii = input.payloadAscii || '';
  const sni = (input.tlsSni || '').trim().toLowerCase();
  const ja3 = (input.ja3Hash || '').trim().toLowerCase();

  // 1. Highest-confidence: Payload L7 signature byte / banner match
  for (const sig of L7_SIGNATURE_DB) {
    if (sig.protocol !== 'ANY' && sig.protocol !== input.protocol) continue;
    const hexMatch = Boolean(sig.hexPrefix && hex.startsWith(sig.hexPrefix.toLowerCase()));
    const asciiMatch = Boolean(
      sig.asciiSubstrings?.some(
        (sub) => ascii.includes(sub) || (hex.length >= 4 && Buffer.from(hex, 'hex').toString('utf8').includes(sub)),
      ),
    );
    if (hexMatch || asciiMatch) {
      const rule = findMatchingAppRule(sig.application, state.appControlRules);
      return {
        application: sig.application,
        category: sig.category,
        confidence: 'L7_SIGNATURE',
        classificationReason: hexMatch
          ? `Matched L7 binary preamble signature (0x${sig.hexPrefix}) on ${input.protocol}/${input.dstPort}.`
          : `Matched L7 protocol payload banner on ${input.protocol}/${input.dstPort}.`,
        canBeReliablyClassified: true,
        matchedSignatureId: sig.id,
        policyAction: rule?.action || 'ALLOW',
        bandwidthLimitMbps: rule?.bandwidthLimitMbps,
      };
    }
  }

  // 2. TLS/QUIC ClientHello SNI, ALPN, or JA3 encrypted metadata match
  if (sni || ja3) {
    for (const sig of L7_SIGNATURE_DB) {
      const sniHit = Boolean(sni && sig.sniSuffixes?.some((suf) => sni === suf || sni.endsWith(`.${suf}`)));
      const ja3Hit = Boolean(ja3 && sig.ja3Hashes?.includes(ja3));
      if (sniHit || ja3Hit) {
        const rule = findMatchingAppRule(sig.application, state.appControlRules);
        const plans = getAppThrottleMarkPlans(state);
        const plan = plans.find((p) => p.application.toLowerCase() === sig.application.toLowerCase());
        return {
          application: sig.application,
          category: sig.category,
          confidence: 'SNI_METADATA',
          classificationReason: sniHit
            ? `Matched encrypted handshake metadata TLS SNI="${sni}"${input.tlsAlpn ? ` ALPN="${input.tlsAlpn}"` : ''}.`
            : `Matched client TLS JA3 fingerprint ${ja3}.`,
          canBeReliablyClassified: true,
          matchedSignatureId: sig.id,
          policyAction: rule?.action || 'ALLOW',
          bandwidthLimitMbps: rule?.bandwidthLimitMbps,
          kernelFwmark: plan?.fwmark,
        };
      }
    }
  }

  // 3. Port heuristic (only if no opaque encrypted payload conflicts)
  if (!hex && !sni) {
    const portSig = L7_SIGNATURE_DB.find(
      (s) => (s.protocol === 'ANY' || s.protocol === input.protocol) && s.wellKnownPorts?.includes(input.dstPort),
    );
    if (portSig) {
      const rule = findMatchingAppRule(portSig.application, state.appControlRules);
      return {
        application: portSig.application,
        category: portSig.category,
        confidence: 'PORT_HEURISTIC',
        classificationReason: `Low-confidence port heuristic (${input.protocol}/${input.dstPort}); no L7 payload or TLS SNI available to confirm.`,
        canBeReliablyClassified: false,
        matchedSignatureId: portSig.id,
        policyAction: rule?.action || 'ALLOW',
        bandwidthLimitMbps: rule?.bandwidthLimitMbps,
      };
    }
  }

  // 4. Honest UNCLASSIFIED verdict — e.g. Encrypted CH / ECH, randomized obfuscated UDP, unknown proprietary protocols
  return {
    application: 'Unclassified Encrypted / Proprietary Flow',
    category: 'Unclassified',
    confidence: 'UNCLASSIFIED',
    classificationReason: sni
      ? `TLS flow SNI="${sni}" did not match any verified application signature in the DPI database.`
      : `Opaque ${input.protocol}/${input.dstPort} flow lacks cleartext L7 signature, unencrypted TLS SNI, or QUIC Initial metadata (may use ECH or custom encryption).`,
    canBeReliablyClassified: false,
    policyAction: 'ALLOW',
  };
}

export function compileAppDpiSuricataRules(state: SecureGateState, startSid = 9100000): string[] {
  const isInline = state.ips.mode === 'INLINE_IPS' && state.ips.autoBlockEnabled;
  const lines: string[] = [];
  let sid = startSid;

  const throttlePlans = getAppThrottleMarkPlans(state);
  const activeApps = state.appControlRules.filter((r) => r.enabled && r.action !== 'ALLOW');

  for (const app of activeApps) {
    const sig = L7_SIGNATURE_DB.find(
      (s) =>
        s.application.toLowerCase() === app.application.toLowerCase() ||
        app.application.toLowerCase().includes(s.application.toLowerCase()),
    );
    const verb: 'drop' | 'alert' = app.action === 'BLOCK' && isInline ? 'drop' : 'alert';
    const plan = throttlePlans.find((p) => p.ruleId === app.id);
    const markHex = plan ? `0x${plan.fwmark.toString(16)}/0xffffffff` : undefined;

    if (sig) {
      lines.push(`# DPI App Rule: ${app.application} [${app.action}] (${app.identificationConfidence})`);
      const generated = sig.suricataRuleTemplate(verb, sid, markHex);
      lines.push(...generated);
      sid += generated.length + 1;
    } else {
      const slug = app.application.replace(/[^a-zA-Z0-9.-]/g, '').toLowerCase();
      if (slug.length >= 2) {
        lines.push(`# Custom DPI Metadata Rule: ${app.application} [${app.action}]`);
        lines.push(
          `${verb} tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate Custom App Control [${app.action}] ${app.application.replace(/["\\;]/g, '')}"; tls.sni; content:"${slug}"; nocase; ${markHex ? `nfq_set_mark:${markHex}; ` : ''}sid:${sid++}; rev:1;)`,
        );
      }
    }
  }

  return lines;
}
