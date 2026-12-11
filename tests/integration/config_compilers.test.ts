// ITN SecureGate OS — Integration Tests for Linux Daemon Config Compilers & Encrypted Backup/Restore
// Run with: node --test tests/integration/config_compilers.test.ts

import assert from 'node:assert/strict';
import test from 'node:test';
import { configStore } from '../../management/configd/store.ts';
import { compileAllServiceConfigs } from '../../services/config_compilers.ts';

test('compiles FRR, Kea DHCPv4, Unbound, Suricata, ClamAV, TLS inspection, strongSwan, and Keepalived from active state', () => {
  const state = configStore.getState();
  const compiled = compileAllServiceConfigs(state);

  assert.match(compiled.frrConf, /ip route 0\.0\.0\.0\/0 203\.0\.113\.9 eth0/);
  const kea = JSON.parse(compiled.keaDhcp4Conf) as { Dhcp4: { subnet4: unknown[] } };
  assert.ok(Array.isArray(kea.Dhcp4.subnet4) && kea.Dhcp4.subnet4.length >= 2);
  assert.match(compiled.unboundConf, /module-config: "respip validator iterator"/);
  assert.match(compiled.unboundConf, /forward-tls-upstream: yes/);
  assert.match(compiled.unboundConf, /rpz:/);
  assert.match(compiled.suricataYaml, /HTTP_PORTS:/);
  assert.match(compiled.suricataYaml, /nfq:/);
  assert.match(compiled.suricataCustomRules, /SecureGate IPS/);
  assert.match(compiled.clamavConf, /MaxScanSize/);
  assert.match(compiled.tlsInspectionConf, /tls_inspection_enabled =/);
  assert.match(compiled.swanctlConf, /HQ-to-Bangalore-DC/);
  assert.match(compiled.openVpnConf, /data-ciphers AES-256-GCM/);
  assert.match(compiled.wireguardConf, /ListenPort = 51820/);
  assert.match(compiled.keepalivedConf, /vrrp_instance SG_HA_GROUP/);
});

test('exports AES-256-GCM backup and rejects wrong passphrase on restore', () => {
  const exported = configStore.exportEncryptedBackup('StrongTestPass#2026');
  const bundleJson = Buffer.from(exported.payloadBase64, 'base64').toString('utf8');

  assert.throws(
    () => configStore.restoreEncryptedBackup(bundleJson, 'WrongPassphrase', 'tester', 'Super Administrator', '127.0.0.1'),
    /decryption failed/i,
  );

  const restored = configStore.restoreEncryptedBackup(bundleJson, 'StrongTestPass#2026', 'tester', 'Super Administrator', '127.0.0.1');
  assert.equal(restored.appliance.hostname, configStore.getState().appliance.hostname);
});
