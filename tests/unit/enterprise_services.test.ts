// ITN SecureGate OS — Unit Tests for Milestone 6 Enterprise Services
// Run with: node --test tests/unit/enterprise_services.test.ts

import assert from 'node:assert/strict';
import test from 'node:test';
import { configStore } from '../../management/configd/store.ts';
import { getAiProviderStatus } from '../../ai/providers/provider_adapter.ts';
import { compileKeepalivedConfig } from '../../services/config_compilers.ts';
import {
  compileOpenVpnServerConfig,
  compileWireguardConfig,
  getOfficialFirmwareCatalog,
  RBAC_MATRIX,
  renderClientVpnProfile,
  validateHaConfigInput,
  verifyFirmwarePackageSignature,
} from '../../services/enterprise_services.ts';

test('compiles OpenVPN server config, WireGuard wg0.conf, and downloadable client profiles', () => {
  const state = structuredClone(configStore.getState());
  state.openVpn.protocol = 'TCP';
  state.openVpn.port = 443;
  state.openVpn.tunnelNetwork = '10.8.50.0/24';

  const ovpn = compileOpenVpnServerConfig(state);
  assert.match(ovpn, /port 443/);
  assert.match(ovpn, /proto tcp/);
  assert.match(ovpn, /server 10\.8\.50\.0 255\.255\.255\.0/);

  const wg = compileWireguardConfig(state);
  assert.match(wg, /\[Interface\]/);
  assert.match(wg, /ListenPort = 51820/);
  assert.match(wg, /\[Peer\]/);
  assert.match(wg, /AllowedIPs = 10\.9\.0\.10\/32/);

  const profile = state.openVpn.profiles[0];
  const ovpnExport = renderClientVpnProfile(profile, state.openVpn, state.appliance.hostname, 'ovpn');
  assert.match(ovpnExport.filename, /\.ovpn$/);
  assert.match(ovpnExport.content, /proto tcp/);

  const wgExport = renderClientVpnProfile(profile, state.openVpn, state.appliance.hostname, 'wireguard');
  assert.match(wgExport.filename, /-wg0\.conf$/);
  assert.match(wgExport.content, /PersistentKeepalive = 25/);
});

test('validates Keepalived HA inputs and adjusts compiled Keepalived output for STANDALONE vs ACTIVE_PASSIVE', () => {
  const state = structuredClone(configStore.getState());

  const valid = validateHaConfigInput(
    { mode: 'ACTIVE_PASSIVE', virtualRouterId: 88, peerIp: '169.254.250.2', heartbeatInterface: 'eth3' },
    state.interfaces,
  );
  assert.equal(valid.valid, true);

  const badVrid = validateHaConfigInput({ virtualRouterId: 300 }, state.interfaces);
  assert.equal(badVrid.valid, false);

  const badPeerCidr = validateHaConfigInput({ peerIp: '169.254.250.2/30' }, state.interfaces);
  assert.equal(badPeerCidr.valid, false);

  const badIface = validateHaConfigInput({ heartbeatInterface: 'eth99' }, state.interfaces);
  assert.equal(badIface.valid, false);

  state.ha.mode = 'STANDALONE';
  const standaloneConf = compileKeepalivedConfig(state);
  assert.match(standaloneConf, /standalone single-node mode/i);
  assert.doesNotMatch(standaloneConf, /virtual_ipaddress/);
});

test('verifies official signed firmware catalog packages and rejects tampered checksums', () => {
  const catalog = getOfficialFirmwareCatalog();
  assert.ok(catalog.length >= 2);
  for (const pkg of catalog) {
    assert.equal(verifyFirmwarePackageSignature(pkg), true);
  }

  const tampered = { ...catalog[0], sha256: 'f'.repeat(64) };
  assert.equal(verifyFirmwarePackageSignature(tampered), false);

  const badSig = { ...catalog[0], signature: '0'.repeat(64) };
  assert.equal(verifyFirmwarePackageSignature(badSig), false);
});

test('exposes 5 RBAC roles and provider-independent AI adapter status', () => {
  assert.equal(RBAC_MATRIX.length, 5);
  assert.ok(RBAC_MATRIX.some((r) => r.role === 'Super Administrator' && r.permissions.includes('MANAGE_USERS')));
  assert.ok(RBAC_MATRIX.some((r) => r.role === 'Read-only Auditor' && r.permissions.length === 1));

  const status = getAiProviderStatus('NVIDIA_NIM', 'nvidia/llama-3.1-nemotron-70b-instruct');
  assert.equal(status.preferredProvider, 'NVIDIA_NIM');
  assert.equal(status.nvidiaNimModel, 'nvidia/llama-3.1-nemotron-70b-instruct');
  assert.equal(status.deterministicAvailable, true);
});
