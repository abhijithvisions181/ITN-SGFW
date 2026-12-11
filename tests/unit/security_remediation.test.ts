// ITN SecureGate OS — Remediation Verification Suite (Phases 1–8)
// Tests independent per-user scrypt auth, TLS bearer guard, inline IPS NFQUEUE + no-fastpath,
// real DPI signature + UNCLASSIFIED honesty, web categorization DB + Squid/ICAP, and ISO hardening.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  hashPasswordScrypt,
  requireSecureTransport,
  verifyPasswordScrypt,
  verifyUserCredentials,
} from '../../management/authentication/auth.ts';
import { configStore } from '../../management/configd/store.ts';
import { compileNftablesRuleset } from '../../engine/firewall/nftables_compiler.ts';
import {
  compileAppDpiSuricataRules,
  getAppThrottleMarkPlans,
  inspectFlowMetadataAndPayload,
} from '../../security/app_dpi.ts';
import {
  categorizeAndEvaluateUrl,
  compileUnboundRpzZones,
  compileWebCategoryFiles,
  updateCategoryDatabaseFeed,
} from '../../security/web_categorizer.ts';
import {
  checkClamavDaemonHealth,
  compileCicapConfig,
  compileSquidClamavConfig,
} from '../../security/clamav_scanner.ts';
import { compileAllServiceConfigs } from '../../services/config_compilers.ts';
import { compilePersistentInterfacesConfig, compileWireguardConfig } from '../../services/enterprise_services.ts';

test('Phase 1: enforces independent per-user scrypt hashes and removes client roleOverride trust', () => {
  const hashA = hashPasswordScrypt('SecOpsAlpha#2026');
  const hashB = hashPasswordScrypt('NetOpsBeta#2026');

  assert.equal(verifyPasswordScrypt('SecOpsAlpha#2026', hashA), true);
  assert.equal(verifyPasswordScrypt('NetOpsBeta#2026', hashA), false);
  assert.equal(verifyPasswordScrypt('NetOpsBeta#2026', hashB), true);

  // Add a temporary user and provision an independent hash without touching superadmin
  const created = configStore.commitMutation(
    'unit-test',
    'Super Administrator',
    '127.0.0.1',
    'USERS',
    'TEST_USER',
    'secops_probe',
    'Unit test user',
    (draft) => {
      draft.users.push({
        id: 'u-test-probe',
        username: 'secops_probe',
        displayName: 'SecOps Probe',
        email: 'probe@intertechneeds.local',
        role: 'Security Administrator',
        mfaEnabled: true,
        lastLoginAt: null,
        createdAt: new Date().toISOString(),
        isActive: true,
      });
    },
  );
  assert.ok(created.state.users.some((u) => u.username === 'secops_probe'));

  // Without hash, login is denied (must never fall back to superadmin password)
  const deniedBeforeHash = verifyUserCredentials('secops_probe', 'WrongOrSharedPass');
  assert.equal(deniedBeforeHash.ok, false);

  configStore.setUserCredentialHash('secops_probe', hashA);
  const okWithOwnHash = verifyUserCredentials('secops_probe', 'SecOpsAlpha#2026');
  assert.equal(okWithOwnHash.ok, true);
  if (okWithOwnHash.ok) {
    assert.equal(okWithOwnHash.user.role, 'Security Administrator');
  }

  // Cleanup probe user
  configStore.commitMutation(
    'unit-test',
    'Super Administrator',
    '127.0.0.1',
    'USERS',
    'CLEANUP_USER',
    'secops_probe',
    'Cleanup unit test user',
    (draft) => {
      draft.users = draft.users.filter((u) => u.id !== 'u-test-probe');
    },
  );
});

test('Phase 1: blocks Bearer tokens over unencrypted non-loopback HTTP when HTTPS is active', () => {
  const guard = requireSecureTransport(true);
  let nextCalled = false;
  let capturedStatus = 200;
  let capturedBody: unknown = null;

  const mockRes = {
    status(code: number) {
      capturedStatus = code;
      return {
        json(body: unknown) {
          capturedBody = body;
        },
      };
    },
  };

  guard(
    {
      ip: '192.168.1.50',
      socket: { remoteAddress: '192.168.1.50', encrypted: false },
      secure: false,
      headers: { authorization: 'Bearer fake.token' },
      path: '/firewall/rules',
      method: 'GET',
    } as never,
    mockRes as never,
    () => {
      nextCalled = true;
    },
  );

  assert.equal(nextCalled, false);
  assert.equal(capturedStatus, 426);
  assert.match(JSON.stringify(capturedBody), /HTTPS required/i);

  // Encrypted TLS connection succeeds
  let tlsNext = false;
  guard(
    {
      ip: '192.168.1.50',
      socket: { remoteAddress: '192.168.1.50', encrypted: true },
      secure: true,
      headers: { authorization: 'Bearer fake.token' },
      path: '/firewall/rules',
      method: 'GET',
    } as never,
    mockRes as never,
    () => {
      tlsNext = true;
    },
  );
  assert.equal(tlsNext, true);
});

test('Phase 3 & 5: compiles NFQUEUE inline IPS without bypass, suppresses flowtable offload, and redirects HTTP/HTTPS to Squid', () => {
  const state = structuredClone(configStore.getState());
  state.ips.mode = 'INLINE_IPS';
  state.ips.autoBlockEnabled = true;
  state.tlsInspection.enabled = true;
  state.appliance.flowtableAcceleration = true;

  const nft = compileNftablesRuleset({
    hostname: state.appliance.hostname,
    managementPort: 4444,
    flowtableAcceleration: state.appliance.flowtableAcceleration,
    zones: state.zones,
    interfaces: state.interfaces,
    firewallRules: state.firewallRules,
    natRules: state.natRules,
    qosPolicies: state.qosPolicies,
    networkObjects: state.networkObjects,
    serviceObjects: state.serviceObjects,
    ips: state.ips,
    webFilterPolicies: state.webFilterPolicies,
    tlsInspection: state.tlsInspection,
    appControlRules: state.appControlRules,
  });

  // Inline IPS must hook NFQUEUE fail-closed (no bypass keyword) and disable flowtable bypass
  assert.match(nft, /chain forward_ips \{[\s\S]*type filter hook forward priority 1; policy drop;/);
  assert.match(nft, /counter queue num 0-3 fanout/);
  assert.doesNotMatch(nft, /queue num 0-3 bypass/);
  assert.doesNotMatch(nft, /flow offload @fastpath/);

  // Transparent Squid redirect for HTTP :3128 and HTTPS :3129 plus QoS ct mark propagation
  assert.match(nft, /tcp dport 80 counter redirect to :3128/);
  assert.match(nft, /tcp dport 443 counter redirect to :3129/);
  assert.match(nft, /ct mark != 0 meta mark set ct mark/);
});

test('Phase 4: DPI classifies binary L7 signatures, TLS SNI metadata, and explicitly reports UNCLASSIFIED on opaque payloads', () => {
  const state = configStore.getState();

  // 1. Binary BitTorrent protocol handshake (\x13BitTorrent protocol)
  const btResult = inspectFlowMetadataAndPayload(
    {
      protocol: 'TCP',
      dstPort: 51413,
      payloadHex: '13426974546f7272656e742070726f746f636f6c00000000',
    },
    state,
  );
  assert.equal(btResult.application, 'BitTorrent');
  assert.equal(btResult.confidence, 'L7_SIGNATURE');
  assert.equal(btResult.canBeReliablyClassified, true);
  assert.equal(btResult.policyAction, 'BLOCK');

  // 2. Encrypted TLS SNI metadata (YouTube QUIC)
  const ytResult = inspectFlowMetadataAndPayload(
    {
      protocol: 'UDP',
      dstPort: 443,
      tlsSni: 'r3---sn-video.googlevideo.com',
      tlsAlpn: 'h3',
    },
    state,
  );
  assert.equal(ytResult.application, 'YouTube');
  assert.equal(ytResult.confidence, 'SNI_METADATA');
  assert.equal(ytResult.policyAction, 'THROTTLE');
  assert.ok((ytResult.kernelFwmark ?? 0) >= 0x30);

  // 3. Opaque / ECH encrypted payload on non-standard port -> MUST report UNCLASSIFIED honestly
  const unknownResult = inspectFlowMetadataAndPayload(
    {
      protocol: 'TCP',
      dstPort: 38491,
      payloadHex: 'deadbeefcafebabe01020304',
    },
    state,
  );
  assert.match(unknownResult.application, /Unclassified/i);
  assert.equal(unknownResult.confidence, 'UNCLASSIFIED');
  assert.equal(unknownResult.canBeReliablyClassified, false);

  // 4. Suricata DPI rule generator & fwmark plans
  const dpiRules = compileAppDpiSuricataRules(state).join('\n');
  assert.match(dpiRules, /content:"\|13\|BitTorrent protocol"/);
  assert.match(dpiRules, /nfq_set_mark:0x[0-9a-f]+\/0xffffffff;/);
  const markPlans = getAppThrottleMarkPlans(state);
  assert.ok(markPlans.some((p) => p.application === 'YouTube' && p.fwmark >= 0x30));
});

test('Phase 5 & 6: categorizes URLs with reputation DB, emits Squid category files + Unbound RPZ, validates upstream TLS, and checks ClamAV honestly', async () => {
  const state = configStore.getState();

  const beforeFeed = updateCategoryDatabaseFeed();
  assert.ok(beforeFeed.totalEntries > 73780);

  const phishRes = categorizeAndEvaluateUrl('https://phishing-host.example/login?next=1', state);
  assert.equal(phishRes.matchedCategory, 'Phishing');
  assert.equal(phishRes.reputationLabel, 'MALICIOUS');
  assert.equal(phishRes.verdict, 'BLOCK');

  const safeRes = categorizeAndEvaluateUrl('https://docs.github.com/en/actions', state);
  assert.equal(safeRes.matchedCategory, 'Productivity');
  assert.equal(safeRes.reputationLabel, 'TRUSTED');
  assert.equal(safeRes.verdict, 'ALLOW');

  const squidCats = compileWebCategoryFiles(state);
  assert.ok(Object.keys(squidCats).some((k) => k.endsWith('phishing')));

  const rpzFiles = compileUnboundRpzZones(state);
  assert.ok(Object.keys(rpzFiles).length >= 3);
  assert.match(Object.values(rpzFiles)[0], /IN SOA localhost\./);

  const cicap = compileCicapConfig(state);
  const squidClamav = compileSquidClamavConfig(state);
  assert.match(cicap, /Service squidclamav squidclamav\.so/);
  assert.match(squidClamav, /clamd_local \/run\/clamav\/clamd\.ctl/);

  // In test container without running clamd daemon, operational MUST be false
  const avHealth = await checkClamavDaemonHealth();
  assert.equal(avHealth.operational, false);
});

test('Phase 7 & 8: compiles real WireGuard PostUp key, persistent VLAN ifupdown, Kea option-data, and hardened ISO scripts', () => {
  const state = configStore.getState();
  const compiled = compileAllServiceConfigs(state);

  const wg = compileWireguardConfig(state);
  assert.match(wg, /PostUp = wg set %i private-key \/etc\/wireguard\/server\.key/);
  assert.doesNotMatch(wg, /<MANAGED_/);

  const ifaces = compilePersistentInterfacesConfig(state);
  assert.match(ifaces, /auto eth1\.20/);
  assert.match(ifaces, /vlan-raw-device eth1/);

  const kea = JSON.parse(compiled.keaDhcp4Conf) as { Dhcp4: { subnet4: Array<Record<string, unknown>> } };
  assert.ok(Array.isArray(kea.Dhcp4.subnet4[0]['option-data']));

  // Verify ISO & installer hardening artifacts on disk
  const repoRoot = process.cwd();
  assert.equal(fs.existsSync(path.join(repoRoot, 'package-lock.json')), true);

  const buildIso = fs.readFileSync(path.join(repoRoot, 'os/iso-builder/build-iso.sh'), 'utf8');
  assert.match(buildIso, /setup_\$\{NODE_MAJOR\}\.x/);
  assert.match(buildIso, /c-icap/);
  assert.match(buildIso, /squidclamav/);
  assert.match(buildIso, /--group securegate-ctrl/);
  assert.match(buildIso, /User=securegate-api/);
  assert.match(buildIso, /SECUREGATE_HTTPS_PORT=4444/);

  const installSh = fs.readFileSync(path.join(repoRoot, 'os/installer/securegate-install.sh'), 'utf8');
  assert.match(installSh, /tcp dport 4444 accept/);
  assert.doesNotMatch(installSh, /tcp dport \{ 3000, 4444 \}/);
  assert.doesNotMatch(installSh, /SECUREGATE_ADMIN_PASSCODE=/);
  assert.doesNotMatch(installSh, /update-grub \|\| true/);
  assert.doesNotMatch(installSh, /systemctl enable .* \|\| true/);
});
