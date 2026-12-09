// ITN SecureGate OS — Security Services Engine (Suricata IPS, Web/DNS RPZ, L7 App Control, TLS Inspection, ClamAV)
// Compiles deterministic security daemon configurations and evaluates traffic targets against active policies.

import type { SecureGateState } from '../engine/types.ts';
import { compileAppDpiSuricataRules, inspectFlowMetadataAndPayload } from './app_dpi.ts';
import { categorizeAndEvaluateUrl } from './web_categorizer.ts';

export interface SecurityEvaluationInput {
  domain?: string;
  url?: string;
  application?: string;
  category?: string;
  fileSizeMb?: number;
  protocol?: 'TCP' | 'UDP';
  dstPort?: number;
  payloadHex?: string;
  tlsSni?: string;
}

export interface SecurityEvaluationStage {
  engine: 'DNS_RPZ' | 'WEB_FILTER' | 'APP_CONTROL' | 'TLS_INSPECTION' | 'SURICATA_IPS' | 'CLAMAV_AV';
  outcome: 'ALLOW' | 'BLOCK' | 'THROTTLE' | 'BYPASS' | 'INSPECT' | 'ALERT';
  detail: string;
}

export interface SecurityEvaluationResult {
  verdict: 'ALLOW' | 'BLOCK' | 'THROTTLE';
  summary: string;
  stages: SecurityEvaluationStage[];
}

function sanitizeRuleString(raw: string): string {
  return raw.replace(/["\\;\r\n]/g, '');
}

export function matchesDomainPattern(domain: string, pattern: string): boolean {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.$/, '');
  const cleanPattern = pattern.trim().toLowerCase().replace(/\.$/, '');
  if (!cleanDomain || !cleanPattern) return false;
  if (cleanPattern.startsWith('*.')) {
    const suffix = cleanPattern.slice(2);
    return cleanDomain === suffix || cleanDomain.endsWith(`.${suffix}`);
  }
  return cleanDomain === cleanPattern || cleanDomain.endsWith(`.${cleanPattern}`);
}

export function compileSuricataCustomRules(state: SecureGateState): string {
  const isInline = state.ips.mode === 'INLINE_IPS' && state.ips.autoBlockEnabled;
  const actionVerb = isInline ? 'drop' : 'alert';

  const lines: string[] = [
    `# ITN SecureGate OS — Auto-Generated Suricata IPS & L7 DPI Rules (${state.appliance.hostname})`,
    `# Mode: ${state.ips.mode} | Auto-Block: ${state.ips.autoBlockEnabled ? 'ENABLED' : 'DISABLED'} | NFQUEUE Fail-Open: no`,
    '',
  ];

  let sid = 9000100;

  // 1. IPS Policy baseline signature groups
  for (const pol of state.ips.policies) {
    if (!pol.enabled) continue;
    const polAction = state.ips.mode === 'INLINE_IPS' && pol.action === 'DROP' ? 'drop' : 'alert';
    lines.push(`# Policy: ${sanitizeRuleString(pol.name)} (Threshold ${pol.severityThreshold})`);
    lines.push(
      `${polAction} tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SecureGate IPS [${sanitizeRuleString(pol.name)}] Shellshock / Bash Env Header"; flow:established,to_server; content:"() {"; http_header; classtype:attempted-admin; priority:${pol.severityThreshold === 'CRITICAL' ? 1 : pol.severityThreshold === 'HIGH' ? 2 : 3}; sid:${sid++}; rev:2;)`,
    );
    lines.push(
      `${polAction} tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SecureGate IPS [${sanitizeRuleString(pol.name)}] JNDI Log4j Lookup"; flow:established,to_server; content:"${'${'}jndi:"; nocase; classtype:attempted-admin; priority:1; sid:${sid++}; rev:2;)`,
    );
  }

  // 2. Web Filter / DNS RPZ domain deny rules for TLS SNI and DNS inspection
  const denyDomains = state.webFilterPolicies.flatMap((p) => (p.enabled ? p.denyList : []));
  if (denyDomains.length > 0) {
    lines.push('');
    lines.push('# Web Filter Custom Deny Domains (TLS SNI & DNS Inspection)');
    for (const dom of denyDomains) {
      const safeDom = sanitizeRuleString(dom);
      lines.push(
        `${actionVerb} tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate Web Deny SNI ${safeDom}"; tls.sni; content:"${safeDom}"; nocase; endswith; sid:${sid++}; rev:2;)`,
      );
      lines.push(
        `${actionVerb} dns $HOME_NET any -> any 53 (msg:"SecureGate DNS Deny ${safeDom}"; dns.query; content:"${safeDom}"; nocase; endswith; sid:${sid++}; rev:2;)`,
      );
    }
  }

  // 3. Real L7 DPI + Encrypted Metadata Application Control Rules (BitTorrent, Tor, WireGuard, DoH, YouTube, etc.)
  const dpiRules = compileAppDpiSuricataRules(state, 9100000);
  if (dpiRules.length > 0) {
    lines.push('');
    lines.push('# L7 DPI Protocol Signatures & Encrypted Metadata (SNI / ALPN / NFQ Mark)');
    lines.push(...dpiRules);
  }

  return lines.join('\n');
}

export function compileClamavConfig(state: SecureGateState): string {
  const av = state.antivirus;
  return [
    `# ITN SecureGate OS — ClamAV Antivirus & ICAP Scanner Config (${state.appliance.hostname})`,
    `# Signature Database: ${av.signatureVersion} (Updated ${av.lastSignatureUpdate})`,
    'LocalSocket /run/clamav/clamd.ctl',
    'FixStaleSocket true',
    'LocalSocketMode 660',
    'User clamav',
    'TCPSocket 3310',
    'TCPAddr 127.0.0.1',
    'ScanPE true',
    'ScanELF true',
    'ScanOLE2 true',
    'ScanPDF true',
    'ScanHTML true',
    'ScanArchive true',
    `MaxScanSize ${av.maxScanSizeMb}M`,
    `MaxFileSize ${av.maxScanSizeMb}M`,
    `StreamMaxLength ${av.maxScanSizeMb}M`,
    '',
    '# SecureGate Proxy / ICAP Inspection Toggles',
    `# SCAN_HTTP_DOWNLOADS=${av.scanHttpDownloads ? 'yes' : 'no'}`,
    `# SCAN_SMTP_ATTACHMENTS=${av.scanSmtpAttachments ? 'yes' : 'no'}`,
    'DatabaseDirectory /var/lib/clamav',
    'LogFile /var/log/securegate/clamav/clamd.log',
    'LogTime true',
  ].join('\n');
}

export function compileTlsInspectionPolicyConfig(state: SecureGateState): string {
  const tls = state.tlsInspection;
  const lines = [
    `# ITN SecureGate OS — SSL/TLS Deep Inspection Policy (${state.appliance.hostname})`,
    `tls_inspection_enabled = ${tls.enabled ? 'yes' : 'no'}`,
    `ca_common_name = "${sanitizeRuleString(tls.caName)}"`,
    'ca_cert_path = "/etc/securegate/certs/tls-ca.crt"',
    'ca_key_path = "/etc/securegate/certs/tls-ca.key"',
    `min_tls_version = "${tls.minTlsVersion}"`,
    `fail_open_on_untrusted = ${tls.failOpenOnUntrusted ? 'yes' : 'no'}`,
    '',
    '# Certificate-Pinned & Privacy Exclusion Bypass Domains',
  ];

  for (const dom of tls.excludedDomains) {
    lines.push(`bypass_sni = "${sanitizeRuleString(dom)}"`);
  }
  return lines.join('\n');
}

export function evaluateSecurityPolicy(
  input: SecurityEvaluationInput,
  state: SecureGateState,
): SecurityEvaluationResult {
  const stages: SecurityEvaluationStage[] = [];
  let verdict: 'ALLOW' | 'BLOCK' | 'THROTTLE' = 'ALLOW';

  const targetUrlOrDomain = (input.url || input.domain || '').trim().toLowerCase();
  const application = (input.application || '').trim();
  const category = (input.category || '').trim();
  const fileSizeMb = Number(input.fileSizeMb ?? 0);

  // 1. Web Categorizer & Unbound DNS RPZ check
  if (targetUrlOrDomain) {
    const catResult = categorizeAndEvaluateUrl(targetUrlOrDomain, state, {
      explicitCategory: category || undefined,
    });
    if (catResult.verdict === 'BLOCK') {
      verdict = 'BLOCK';
      stages.push({
        engine:
          catResult.reason.includes('custom denylist') ||
          (catResult.matchedCategory !== 'Phishing' && catResult.matchedCategory !== 'Malware')
            ? 'WEB_FILTER'
            : 'DNS_RPZ',
        outcome: 'BLOCK',
        detail: `${catResult.reason} [Category: ${catResult.matchedCategory}, Reputation: ${catResult.reputationScore}/100 ${catResult.reputationLabel}]`,
      });
    } else {
      stages.push({
        engine: 'WEB_FILTER',
        outcome: 'ALLOW',
        detail: `${catResult.reason}`,
      });
    }
  }

  // 2. Real L7 Application Control & DPI classification
  if (input.payloadHex || input.tlsSni || input.dstPort) {
    const dpiRes = inspectFlowMetadataAndPayload(
      {
        protocol: input.protocol || 'TCP',
        dstPort: input.dstPort || 443,
        payloadHex: input.payloadHex,
        tlsSni: input.tlsSni || targetUrlOrDomain,
      },
      state,
    );
    if (dpiRes.policyAction === 'BLOCK') {
      verdict = 'BLOCK';
      stages.push({
        engine: 'APP_CONTROL',
        outcome: 'BLOCK',
        detail: `DPI detected "${dpiRes.application}" (${dpiRes.confidence}): ${dpiRes.classificationReason}`,
      });
    } else if (dpiRes.policyAction === 'THROTTLE') {
      if (verdict !== 'BLOCK') verdict = 'THROTTLE';
      stages.push({
        engine: 'APP_CONTROL',
        outcome: 'THROTTLE',
        detail: `DPI matched "${dpiRes.application}" (${dpiRes.confidence}); marked for ${dpiRes.bandwidthLimitMbps ?? 10} Mbps tc HTB cap.`,
      });
    } else {
      stages.push({
        engine: 'APP_CONTROL',
        outcome: 'ALLOW',
        detail: `${dpiRes.application} [${dpiRes.confidence}]: ${dpiRes.classificationReason}`,
      });
    }
  } else if (application) {
    const matchedApp = state.appControlRules.find(
      (r) => r.enabled && r.application.toLowerCase().includes(application.toLowerCase()),
    );
    if (matchedApp) {
      if (matchedApp.action === 'BLOCK') {
        verdict = 'BLOCK';
        stages.push({
          engine: 'APP_CONTROL',
          outcome: 'BLOCK',
          detail: `Blocked L7 application "${matchedApp.application}" (${matchedApp.identificationConfidence}).`,
        });
      } else if (matchedApp.action === 'THROTTLE') {
        if (verdict !== 'BLOCK') verdict = 'THROTTLE';
        stages.push({
          engine: 'APP_CONTROL',
          outcome: 'THROTTLE',
          detail: `Throttled "${matchedApp.application}" to ${matchedApp.bandwidthLimitMbps ?? 15} Mbps via Suricata ct mark + tc HTB.`,
        });
      } else {
        stages.push({
          engine: 'APP_CONTROL',
          outcome: 'ALLOW',
          detail: `Permitted "${matchedApp.application}" (${matchedApp.category}).`,
        });
      }
    } else {
      stages.push({
        engine: 'APP_CONTROL',
        outcome: 'ALLOW',
        detail: `No restrictive L7 signature rule matched "${application}".`,
      });
    }
  }

  // 3. TLS Inspection check
  if (targetUrlOrDomain) {
    const hostOnly = targetUrlOrDomain.replace(/^https?:\/\//, '').split('/')[0];
    if (!state.tlsInspection.enabled) {
      stages.push({
        engine: 'TLS_INSPECTION',
        outcome: 'BYPASS',
        detail: `TLS Deep Inspection is disabled; SNI metadata inspected passively (${state.tlsInspection.minTlsVersion}+).`,
      });
    } else {
      const excluded = state.tlsInspection.excludedDomains.find((pat) => matchesDomainPattern(hostOnly, pat));
      if (excluded) {
        stages.push({
          engine: 'TLS_INSPECTION',
          outcome: 'BYPASS',
          detail: `TLS decryption spliced/bypassed for pinned/sensitive host matching "${excluded}".`,
        });
      } else {
        stages.push({
          engine: 'TLS_INSPECTION',
          outcome: 'INSPECT',
          detail: `Decrypted on Squid :3129 via ${state.tlsInspection.caName} (min ${state.tlsInspection.minTlsVersion}, cert verification=${state.tlsInspection.failOpenOnUntrusted ? 'WARN' : 'STRICT_DROP'}).`,
        });
      }
    }
  }

  // 4. Suricata IPS posture
  const activePolicies = state.ips.policies.filter((p) => p.enabled);
  stages.push({
    engine: 'SURICATA_IPS',
    outcome: state.ips.mode === 'INLINE_IPS' ? 'INSPECT' : 'ALERT',
    detail: `${state.ips.mode === 'INLINE_IPS' ? 'Inline NFQUEUE (q0-3 fail-closed, flowtable offload disabled)' : 'Passive AF_PACKET alert'} across ${activePolicies.length} enabled IPS policy profile(s).`,
  });

  // 5. ClamAV ICAP Malware scan check
  if (fileSizeMb > 0) {
    if (!state.antivirus.scanHttpDownloads) {
      stages.push({
        engine: 'CLAMAV_AV',
        outcome: 'BYPASS',
        detail: 'HTTP download malware scanning is currently disabled.',
      });
    } else if (fileSizeMb > state.antivirus.maxScanSizeMb) {
      stages.push({
        engine: 'CLAMAV_AV',
        outcome: 'BYPASS',
        detail: `Payload (${fileSizeMb} MB) exceeds ClamAV MaxScanSize (${state.antivirus.maxScanSizeMb} MB); bypassed.`,
      });
    } else {
      stages.push({
        engine: 'CLAMAV_AV',
        outcome: 'INSPECT',
        detail: `Routed to Squid -> c-icap:1344 -> clamd socket for ${fileSizeMb} MB stream scan (${state.antivirus.signatureVersion}).`,
      });
    }
  }

  const summary =
    verdict === 'BLOCK'
      ? 'Traffic blocked by active Security Services enforcement.'
      : verdict === 'THROTTLE'
        ? 'Traffic permitted with L7 DPI + kernel tc HTB bandwidth shaping.'
        : 'Traffic permitted after passing active Security Services checks.';

  return { verdict, summary, stages };
}
