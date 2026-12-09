// ITN SecureGate OS — Security Services Engine (Suricata IPS, Web/DNS RPZ, L7 App Control, TLS Inspection, ClamAV)
// Compiles deterministic security daemon configurations and evaluates traffic targets against active policies.

import type { SecureGateState } from '../engine/types.ts';

export interface SecurityEvaluationInput {
  domain?: string;
  application?: string;
  category?: string;
  fileSizeMb?: number;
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
    `# ITN SecureGate OS — Auto-Generated Suricata Rules (${state.appliance.hostname})`,
    `# Mode: ${state.ips.mode} | Auto-Block: ${state.ips.autoBlockEnabled ? 'ENABLED' : 'DISABLED'}`,
    '',
  ];

  let sid = 9000100;

  // IPS Policy baseline signature groups
  for (const pol of state.ips.policies) {
    if (!pol.enabled) continue;
    const polAction = state.ips.mode === 'INLINE_IPS' && pol.action === 'DROP' ? 'drop' : 'alert';
    lines.push(`# Policy: ${sanitizeRuleString(pol.name)} (Threshold ${pol.severityThreshold})`);
    lines.push(
      `${polAction} tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SecureGate IPS [${sanitizeRuleString(pol.name)}] Exploit Signature Enforcement"; flow:established,to_server; classtype:attempted-admin; priority:${pol.severityThreshold === 'CRITICAL' ? 1 : pol.severityThreshold === 'HIGH' ? 2 : 3}; sid:${sid++}; rev:1;)`,
    );
  }

  // Web Filter / DNS RPZ domain deny rules for TLS SNI and DNS inspection
  const denyDomains = state.webFilterPolicies.flatMap((p) => (p.enabled ? p.denyList : []));
  if (denyDomains.length > 0) {
    lines.push('');
    lines.push('# Web Filter Custom Deny Domains (TLS SNI & DNS Inspection)');
    for (const dom of denyDomains) {
      const safeDom = sanitizeRuleString(dom);
      lines.push(
        `${actionVerb} tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate Web Deny SNI ${safeDom}"; tls.sni; content:"${safeDom}"; nocase; endswith; sid:${sid++}; rev:1;)`,
      );
      lines.push(
        `${actionVerb} dns $HOME_NET any -> any 53 (msg:"SecureGate DNS Deny ${safeDom}"; dns.query; content:"${safeDom}"; nocase; endswith; sid:${sid++}; rev:1;)`,
      );
    }
  }

  // L7 Application Control signatures
  const activeApps = state.appControlRules.filter((r) => r.enabled && r.action !== 'ALLOW');
  if (activeApps.length > 0) {
    lines.push('');
    lines.push('# L7 Application Control Enforcement');
    for (const app of activeApps) {
      const safeApp = sanitizeRuleString(app.application);
      const verb = app.action === 'BLOCK' && isInline ? 'drop' : 'alert';
      const keyword = safeApp.toLowerCase().includes('torrent')
        ? 'BitTorrent'
        : safeApp.toLowerCase().includes('tor')
          ? 'torproject'
          : safeApp.split(' ')[0].toLowerCase();
      lines.push(
        `${verb} tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"SecureGate App Control [${app.action}] ${safeApp}"; flow:to_server; content:"${keyword}"; nocase; sid:${sid++}; rev:1;)`,
      );
    }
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
    'User clamav',
    'ScanPE true',
    'ScanELF true',
    'ScanOLE2 true',
    'ScanPDF true',
    'ScanHTML true',
    'ScanArchive true',
    `MaxScanSize ${av.maxScanSizeMb}M`,
    `MaxFileSize ${av.maxScanSizeMb}M`,
    'StreamMaxLength 50M',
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
    'ca_cert_path = "/etc/securegate/pki/inspection-ca.crt"',
    'ca_key_path = "/etc/securegate/pki/inspection-ca.key"',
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

  const domain = (input.domain || '').trim().toLowerCase();
  const application = (input.application || '').trim();
  const category = (input.category || '').trim();
  const fileSizeMb = Number(input.fileSizeMb ?? 0);

  // 1. Unbound DNS RPZ blocklists + Web Filter allow/deny/category check
  const webPolicy = state.webFilterPolicies[0];
  const allowMatched = Boolean(domain && webPolicy?.allowList.some((p) => matchesDomainPattern(domain, p)));

  if (domain && !allowMatched) {
    const denyMatched = webPolicy?.enabled && webPolicy.denyList.some((p) => matchesDomainPattern(domain, p));
    if (denyMatched) {
      verdict = 'BLOCK';
      stages.push({
        engine: 'WEB_FILTER',
        outcome: 'BLOCK',
        detail: `Domain "${domain}" matched custom Web & DNS deny list (${webPolicy.inspectionScope}).`,
      });
    } else if (
      category &&
      webPolicy?.enabled &&
      webPolicy.blockedCategories.some((c) => c.toLowerCase() === category.toLowerCase())
    ) {
      verdict = 'BLOCK';
      stages.push({
        engine: 'WEB_FILTER',
        outcome: 'BLOCK',
        detail: `Category "${category}" is blocked under policy "${webPolicy.name}".`,
      });
    } else {
      const enabledFeeds = state.dns.blocklists.filter((b) => b.enabled);
      const rpzKeywordHit =
        enabledFeeds.find(
          (f) =>
            (f.category === 'Phishing' && domain.includes('phish')) ||
            (f.category === 'Malware' && (domain.includes('malware') || domain.includes('c2'))) ||
            (f.category === 'Cryptojacking' && domain.includes('miner')),
        ) || null;

      if (rpzKeywordHit) {
        verdict = 'BLOCK';
        stages.push({
          engine: 'DNS_RPZ',
          outcome: 'BLOCK',
          detail: `Unbound DNS RPZ returned NXDOMAIN via "${rpzKeywordHit.name}".`,
        });
      } else {
        stages.push({
          engine: 'DNS_RPZ',
          outcome: 'ALLOW',
          detail: `Passed ${enabledFeeds.length} active Unbound RPZ feeds${webPolicy?.safeBrowsing ? ' + Safe Browsing' : ''}.`,
        });
      }
    }
  } else if (domain && allowMatched) {
    stages.push({
      engine: 'WEB_FILTER',
      outcome: 'ALLOW',
      detail: `Domain "${domain}" explicitly permitted by Web Filter allowlist.`,
    });
  }

  // 2. L7 Application Control check
  if (application) {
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
          detail: `Throttled "${matchedApp.application}" to ${matchedApp.bandwidthLimitMbps ?? 15} Mbps ceiling.`,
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
  if (domain) {
    if (!state.tlsInspection.enabled) {
      stages.push({
        engine: 'TLS_INSPECTION',
        outcome: 'BYPASS',
        detail: `TLS Deep Inspection is disabled; SNI metadata inspected passively (${state.tlsInspection.minTlsVersion}+).`,
      });
    } else {
      const excluded = state.tlsInspection.excludedDomains.find((pat) => matchesDomainPattern(domain, pat));
      if (excluded) {
        stages.push({
          engine: 'TLS_INSPECTION',
          outcome: 'BYPASS',
          detail: `TLS decryption bypassed for pinned/sensitive host matching "${excluded}".`,
        });
      } else {
        stages.push({
          engine: 'TLS_INSPECTION',
          outcome: 'INSPECT',
          detail: `Decrypted via ${state.tlsInspection.caName} (min ${state.tlsInspection.minTlsVersion}).`,
        });
      }
    }
  }

  // 4. Suricata IPS posture
  const activePolicies = state.ips.policies.filter((p) => p.enabled);
  stages.push({
    engine: 'SURICATA_IPS',
    outcome: state.ips.mode === 'INLINE_IPS' ? 'INSPECT' : 'ALERT',
    detail: `${state.ips.mode === 'INLINE_IPS' ? 'Inline NFQUEUE drop' : 'Passive AF_PACKET alert'} across ${activePolicies.length} enabled IPS policy profile(s) (${state.ips.totalSignatures.toLocaleString()} signatures).`,
  });

  // 5. ClamAV Malware scan check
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
        detail: `Scanned ${fileSizeMb} MB stream against ClamAV ${state.antivirus.signatureVersion}.`,
      });
    }
  }

  const summary =
    verdict === 'BLOCK'
      ? 'Traffic blocked by active Security Services enforcement.'
      : verdict === 'THROTTLE'
        ? 'Traffic permitted with L7 Application Control bandwidth throttling.'
        : 'Traffic permitted after passing active Security Services checks.';

  return { verdict, summary, stages };
}
