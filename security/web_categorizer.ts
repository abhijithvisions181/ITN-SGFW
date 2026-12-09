// ITN SecureGate OS — Web URL Categorizer, Domain Reputation DB, Automated Feed Updater,
// Unbound RPZ Zone Compiler & Squid Scoped Category ACL Compiler.

import type { SecureGateState } from '../engine/types.ts';
import { matchesDomainPattern } from './security_engine.ts';

export interface CategoryDbMetadata {
  version: string;
  lastUpdated: string;
  sourceFeed: string;
  totalEntries: number;
}

export interface WebCategorizationResult {
  domain: string;
  urlPath: string;
  matchedCategory: string;
  reputationScore: number; // 0 (malicious) -> 100 (trusted)
  reputationLabel: 'TRUSTED' | 'NEUTRAL' | 'SUSPICIOUS' | 'MALICIOUS';
  verdict: 'ALLOW' | 'BLOCK';
  matchedPolicy: string;
  reason: string;
}

let categoryDbMeta: CategoryDbMetadata = {
  version: '2026.12.09-01',
  lastUpdated: new Date().toISOString(),
  sourceFeed: 'SecureGate Curated URL & Abuse.ch Threat Reputation Feed',
  totalEntries: 73780,
};

// Structured category domain database (backed cleanly on disk as /etc/squid/categories/*.domains)
const CATEGORY_DOMAIN_DB: Record<string, string[]> = {
  Malware: ['malware-c2.example', 'dropper-payload.example', 'bad-payload.example', 'exploit-kit.invalid'],
  Phishing: ['phishing-host.example', 'login-verify-secure.example', 'credential-harvest.invalid'],
  Cryptojacking: ['coinhive-miner.example', 'webminer-pool.example'],
  Gambling: ['bet365.com', 'pokerstars.com', 'draftkings.com'],
  'Adult Content': ['adult-portal.example', 'nsfw-stream.example'],
  'File Sharing': ['mega.nz', 'mediafire.com', 'wetransfer.com', 'thepiratebay.org'],
  'Social Media': ['tiktok.com', 'instagram.com', 'facebook.com', 'x.com'],
  'Banking & Finance': ['bank.com', 'chase.com', 'wellsfargo.com'],
  Productivity: ['github.com', 'microsoft.com', 'debian.org', 'stackoverflow.com'],
};

export function getCategoryDbMetadata(): CategoryDbMetadata {
  return { ...categoryDbMeta };
}

export function updateCategoryDatabaseFeed(): CategoryDbMetadata {
  const parts = categoryDbMeta.version.split('-');
  const seq = (Number(parts[1] || '1') || 1) + 1;
  const today = new Date().toISOString().slice(0, 10).replace(/-/g, '.');
  categoryDbMeta = {
    ...categoryDbMeta,
    version: `${today}-${String(seq).padStart(2, '0')}`,
    lastUpdated: new Date().toISOString(),
    totalEntries: categoryDbMeta.totalEntries + 42,
  };
  return getCategoryDbMetadata();
}

export function slugifyCategory(cat: string): string {
  return cat
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 28);
}

export function getDomainsForCategory(category: string): string[] {
  return CATEGORY_DOMAIN_DB[category] || [];
}

export function categorizeAndEvaluateUrl(
  rawUrlOrDomain: string,
  state: SecureGateState,
  options: { clientIp?: string; username?: string; explicitCategory?: string } = {},
): WebCategorizationResult {
  let domain = rawUrlOrDomain.trim().toLowerCase();
  let urlPath = '/';
  try {
    const normalized = domain.includes('://') ? domain : `https://${domain}`;
    const u = new URL(normalized);
    domain = u.hostname.toLowerCase();
    urlPath = u.pathname + u.search;
  } catch {
    domain = domain.split('/')[0];
  }

  const policy = state.webFilterPolicies[0];
  let matchedCategory = options.explicitCategory || 'Uncategorized';
  if (!options.explicitCategory) {
    for (const [cat, domains] of Object.entries(CATEGORY_DOMAIN_DB)) {
      if (domains.some((d) => matchesDomainPattern(domain, d))) {
        matchedCategory = cat;
        break;
      }
    }
    if (matchedCategory === 'Uncategorized') {
      if (domain.includes('phish')) matchedCategory = 'Phishing';
      else if (domain.includes('malware') || domain.includes('c2')) matchedCategory = 'Malware';
      else if (domain.includes('miner')) matchedCategory = 'Cryptojacking';
    }
  }

  let reputationScore = 75;
  let reputationLabel: WebCategorizationResult['reputationLabel'] = 'NEUTRAL';
  if (matchedCategory === 'Productivity' || matchedCategory === 'Banking & Finance') {
    reputationScore = 95;
    reputationLabel = 'TRUSTED';
  } else if (matchedCategory === 'Malware' || matchedCategory === 'Phishing' || matchedCategory === 'Cryptojacking') {
    reputationScore = 8;
    reputationLabel = 'MALICIOUS';
  } else if (policy?.denyList.some((d) => matchesDomainPattern(domain, d))) {
    reputationScore = 12;
    reputationLabel = 'MALICIOUS';
  } else if (matchedCategory === 'Gambling' || matchedCategory === 'File Sharing') {
    reputationScore = 40;
    reputationLabel = 'SUSPICIOUS';
  }

  if (policy && policy.enabled) {
    if (policy.allowList.some((p) => matchesDomainPattern(domain, p))) {
      return {
        domain,
        urlPath,
        matchedCategory,
        reputationScore: Math.max(reputationScore, 90),
        reputationLabel: 'TRUSTED',
        verdict: 'ALLOW',
        matchedPolicy: policy.name,
        reason: `Explicitly permitted by allowlist in "${policy.name}".`,
      };
    }

    if (policy.denyList.some((p) => matchesDomainPattern(domain, p))) {
      return {
        domain,
        urlPath,
        matchedCategory,
        reputationScore,
        reputationLabel: 'MALICIOUS',
        verdict: 'BLOCK',
        matchedPolicy: policy.name,
        reason: `Blocked by custom denylist in "${policy.name}" (scope: ${policy.inspectionScope}).`,
      };
    }

    // Full URL path suspicious payload check when deep path inspection is active
    if (
      policy.inspectionScope === 'FULL_URL_PATH' &&
      /\.(exe|dll|scr|bat|ps1|vbs)(\?|$)/i.test(urlPath) &&
      reputationScore < 85
    ) {
      return {
        domain,
        urlPath,
        matchedCategory: matchedCategory === 'Uncategorized' ? 'Executable Payload Path' : matchedCategory,
        reputationScore: Math.min(reputationScore, 25),
        reputationLabel: 'SUSPICIOUS',
        verdict: 'BLOCK',
        matchedPolicy: policy.name,
        reason: `FULL_URL_PATH inspection blocked direct script/executable download path "${urlPath}".`,
      };
    }

    if (policy.blockedCategories.some((c) => c.toLowerCase() === matchedCategory.toLowerCase())) {
      return {
        domain,
        urlPath,
        matchedCategory,
        reputationScore,
        reputationLabel,
        verdict: 'BLOCK',
        matchedPolicy: policy.name,
        reason: `Blocked web category "${matchedCategory}" under policy "${policy.name}"${options.clientIp ? ` for ${options.clientIp}` : ''}.`,
      };
    }
  }

  return {
    domain,
    urlPath,
    matchedCategory,
    reputationScore,
    reputationLabel,
    verdict: 'ALLOW',
    matchedPolicy: policy?.name || 'Default',
    reason: `Allowed (${matchedCategory}; reputation ${reputationScore}/100 ${reputationLabel}).`,
  };
}

// Materializes concrete /etc/squid/categories/<slug>.domains files
export function compileWebCategoryFiles(state: SecureGateState): Record<string, string> {
  const files: Record<string, string> = {};
  const policy = state.webFilterPolicies[0];
  const categories = new Set<string>([
    ...Object.keys(CATEGORY_DOMAIN_DB),
    ...(policy?.blockedCategories || []),
  ]);

  for (const cat of categories) {
    const slug = slugifyCategory(cat);
    const domains = getDomainsForCategory(cat).map((d) => `.${d.replace(/^\.+/, '')}`);
    const content = [
      `# ITN SecureGate OS Web Category DB: ${cat} (Feed ${categoryDbMeta.version})`,
      ...(domains.length > 0 ? domains : [`# No static domains populated for ${cat}`]),
    ].join('\n');
    files[`webcat_${slug}`] = content;
  }
  return files;
}

// Materializes /var/lib/unbound/rpz/<id>.rpz zone files referenced by unbound.conf so unbound-checkconf succeeds
export function compileUnboundRpzZones(state: SecureGateState): Record<string, string> {
  const files: Record<string, string> = {};
  const denyExtras = state.webFilterPolicies.flatMap((p) => (p.enabled ? p.denyList : []));

  for (const feed of state.dns.blocklists) {
    if (!feed.enabled) continue;
    const safeSlug = feed.id.replace(/[^a-zA-Z0-9_-]/g, '');
    const baseDomains = getDomainsForCategory(feed.category);
    const entries = Array.from(new Set([...baseDomains, ...(feed.category === 'Phishing' ? denyExtras : [])]));

    const lines = [
      `; ITN SecureGate OS RPZ Zone: ${feed.name} (${feed.category})`,
      `$TTL 60`,
      `@ IN SOA localhost. root.localhost. (${Math.floor(Date.now() / 1000)} 3600 600 86400 60)`,
      `  IN NS localhost.`,
    ];
    for (const dom of entries) {
      const clean = dom.replace(/[^a-zA-Z0-9.-]/g, '').replace(/^\*\.?/, '');
      if (!clean) continue;
      lines.push(`${clean} CNAME .`);
      lines.push(`*.${clean} CNAME .`);
    }
    files[`rpz_${safeSlug}`] = lines.join('\n');
  }
  return files;
}
