// ITN SecureGate OS — Unit Tests for Security Services Compilers & Policy Evaluator
// Run with: node --test tests/unit/security_engine.test.ts

import assert from 'node:assert/strict';
import test from 'node:test';
import { configStore } from '../../management/configd/store.ts';
import {
  compileClamavConfig,
  compileSuricataCustomRules,
  compileTlsInspectionPolicyConfig,
  evaluateSecurityPolicy,
  matchesDomainPattern,
} from '../../security/security_engine.ts';

test('matchesDomainPattern handles exact, subdomain, and wildcard patterns', () => {
  assert.equal(matchesDomainPattern('login.bank.com', '*.bank.com'), true);
  assert.equal(matchesDomainPattern('bank.com', '*.bank.com'), true);
  assert.equal(matchesDomainPattern('evilbank.com', '*.bank.com'), false);
  assert.equal(matchesDomainPattern('sub.github.com', 'github.com'), true);
});

test('compileSuricataCustomRules switches drop/alert verbs based on IPS mode and autoBlockEnabled', () => {
  const inlineState = structuredClone(configStore.getState());
  inlineState.ips.mode = 'INLINE_IPS';
  inlineState.ips.autoBlockEnabled = true;
  inlineState.webFilterPolicies[0].denyList = ['bad-payload.example'];

  const inlineRules = compileSuricataCustomRules(inlineState);
  assert.match(inlineRules, /drop tls \$HOME_NET any -> \$EXTERNAL_NET any.*bad-payload\.example/);
  assert.match(inlineRules, /drop dns \$HOME_NET any -> any 53.*bad-payload\.example/);
  assert.match(inlineRules, /drop tcp \$HOME_NET any -> \$EXTERNAL_NET any.*BitTorrent/);

  const idsState = structuredClone(inlineState);
  idsState.ips.mode = 'IDS';
  const idsRules = compileSuricataCustomRules(idsState);
  assert.doesNotMatch(idsRules, /^drop\s/m);
  assert.match(idsRules, /alert tls \$HOME_NET any -> \$EXTERNAL_NET any.*bad-payload\.example/);

  const noAutoBlockState = structuredClone(inlineState);
  noAutoBlockState.ips.autoBlockEnabled = false;
  const noAutoRules = compileSuricataCustomRules(noAutoBlockState);
  assert.match(noAutoRules, /alert dns \$HOME_NET any -> any 53.*bad-payload\.example/);
});

test('compileClamavConfig and compileTlsInspectionPolicyConfig reflect policy parameters', () => {
  const state = structuredClone(configStore.getState());
  state.antivirus.maxScanSizeMb = 64;
  state.antivirus.scanHttpDownloads = true;
  state.antivirus.scanSmtpAttachments = false;
  state.tlsInspection.enabled = true;
  state.tlsInspection.minTlsVersion = 'TLS1.3';
  state.tlsInspection.excludedDomains = ['*.bank.com', 'portal.gov.example'];

  const clamConf = compileClamavConfig(state);
  assert.match(clamConf, /MaxScanSize 64M/);
  assert.match(clamConf, /SCAN_HTTP_DOWNLOADS=yes/);
  assert.match(clamConf, /SCAN_SMTP_ATTACHMENTS=no/);

  const tlsConf = compileTlsInspectionPolicyConfig(state);
  assert.match(tlsConf, /tls_inspection_enabled = yes/);
  assert.match(tlsConf, /min_tls_version = "TLS1\.3"/);
  assert.match(tlsConf, /bypass_sni = "\*\.bank\.com"/);
  assert.match(tlsConf, /bypass_sni = "portal\.gov\.example"/);
});

test('evaluateSecurityPolicy enforces Web Filter denylist, allowlist override, L7 App Control, TLS pinning bypass, and ClamAV size limits', () => {
  const state = structuredClone(configStore.getState());
  state.webFilterPolicies[0].allowList = ['github.com'];
  state.webFilterPolicies[0].denyList = ['bad-payload.example'];
  state.tlsInspection.enabled = true;
  state.tlsInspection.excludedDomains = ['*.bank.com'];
  state.antivirus.scanHttpDownloads = true;
  state.antivirus.maxScanSizeMb = 25;

  const denyEval = evaluateSecurityPolicy({ domain: 'bad-payload.example' }, state);
  assert.equal(denyEval.verdict, 'BLOCK');
  assert.ok(denyEval.stages.some((s) => s.engine === 'WEB_FILTER' && s.outcome === 'BLOCK'));

  const allowEval = evaluateSecurityPolicy({ domain: 'api.github.com' }, state);
  assert.equal(allowEval.verdict, 'ALLOW');
  assert.ok(allowEval.stages.some((s) => s.engine === 'WEB_FILTER' && s.outcome === 'ALLOW'));
  assert.ok(allowEval.stages.some((s) => s.engine === 'TLS_INSPECTION' && s.outcome === 'INSPECT'));

  const pinnedEval = evaluateSecurityPolicy({ domain: 'login.bank.com' }, state);
  assert.equal(pinnedEval.verdict, 'ALLOW');
  assert.ok(pinnedEval.stages.some((s) => s.engine === 'TLS_INSPECTION' && s.outcome === 'BYPASS'));

  const torrentEval = evaluateSecurityPolicy({ application: 'BitTorrent' }, state);
  assert.equal(torrentEval.verdict, 'BLOCK');
  assert.ok(torrentEval.stages.some((s) => s.engine === 'APP_CONTROL' && s.outcome === 'BLOCK'));

  const youtubeEval = evaluateSecurityPolicy({ application: 'YouTube' }, state);
  assert.equal(youtubeEval.verdict, 'THROTTLE');
  assert.ok(youtubeEval.stages.some((s) => s.engine === 'APP_CONTROL' && s.outcome === 'THROTTLE'));

  const smallFileEval = evaluateSecurityPolicy({ fileSizeMb: 10 }, state);
  assert.ok(smallFileEval.stages.some((s) => s.engine === 'CLAMAV_AV' && s.outcome === 'INSPECT'));

  const largeFileEval = evaluateSecurityPolicy({ fileSizeMb: 60 }, state);
  assert.ok(largeFileEval.stages.some((s) => s.engine === 'CLAMAV_AV' && s.outcome === 'BYPASS'));
});
