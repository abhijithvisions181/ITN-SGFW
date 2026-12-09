// ITN SecureGate OS — Unit Tests for nftables Compiler & Validator
// Run with: node --test tests/unit/nftables_compiler.test.ts

import assert from 'node:assert/strict';
import test from 'node:test';
import {
  compileNftablesRuleset,
  isValidNetworkExpr,
  validateFirewallRuleInput,
} from '../../engine/firewall/nftables_compiler.ts';
import type { SecurityZone } from '../../engine/types.ts';

const ZONES: SecurityZone[] = [
  { id: 'z-wan', name: 'WAN', type: 'WAN', description: '', allowDeviceManagement: false, allowSsh: false, allowPing: false },
  { id: 'z-lan', name: 'LAN', type: 'LAN', description: '', allowDeviceManagement: true, allowSsh: true, allowPing: true },
];

test('validates IPv4 CIDRs and rejects malformed octets', () => {
  assert.equal(isValidNetworkExpr('192.168.1.0/24'), true);
  assert.equal(isValidNetworkExpr('Any'), true);
  assert.equal(isValidNetworkExpr('999.168.1.1/24'), false);
  assert.equal(isValidNetworkExpr('10.0.0.1/99'), false);
});

test('validates firewall rule inputs against defined zones', () => {
  const valid = validateFirewallRuleInput(
    {
      name: 'Allow LAN HTTPS',
      srcZone: 'LAN',
      dstZone: 'WAN',
      srcNetwork: '192.168.1.0/24',
      dstNetwork: 'Any',
      action: 'ACCEPT',
    },
    ZONES,
  );
  assert.equal(valid.valid, true);

  const invalid = validateFirewallRuleInput(
    {
      name: 'Bad Zone Rule',
      srcZone: 'NONEXISTENT',
      dstZone: 'WAN',
      srcNetwork: '192.168.1.0/24',
      dstNetwork: 'Any',
      action: 'ACCEPT',
    },
    ZONES,
  );
  assert.equal(invalid.valid, false);
});

test('compiles fail-closed nftables script with flowtable and NAT tables', () => {
  const nft = compileNftablesRuleset({
    hostname: 'sg-test',
    managementPort: 4444,
    flowtableAcceleration: true,
    zones: ZONES,
    interfaces: [
      {
        id: 'if-0', linuxName: 'eth0', displayName: 'WAN', zoneId: 'z-wan', nicType: 'ETHERNET',
        driver: 'ixgbe', macAddress: '00:11:22:33:44:55', addressMode: 'STATIC',
        ipv4Cidr: '203.0.113.10/29', mtu: 1500, linkSpeedMbps: 1000, adminUp: true, linkUp: true, rxMbps: 0, txMbps: 0,
      },
      {
        id: 'if-1', linuxName: 'eth1', displayName: 'LAN', zoneId: 'z-lan', nicType: 'ETHERNET',
        driver: 'igb', macAddress: '00:11:22:33:44:56', addressMode: 'STATIC',
        ipv4Cidr: '192.168.1.1/24', mtu: 1500, linkSpeedMbps: 1000, adminUp: true, linkUp: true, rxMbps: 0, txMbps: 0,
      },
    ],
    firewallRules: [
      {
        id: 'fw-1', priority: 1, name: 'Allow LAN Out', enabled: true, ipFamily: 'inet',
        srcZone: 'LAN', dstZone: 'WAN', srcNetwork: '192.168.1.0/24', dstNetwork: 'Any', service: 'HTTPS',
        applications: 'Any', schedule: 'Always', action: 'ACCEPT', logTraffic: true,
        ipsPolicy: 'None', webPolicy: 'None', tlsInspectionPolicy: 'None', avPolicy: 'None',
        hitCount: 0, bytesCount: 0, updatedAt: '',
      },
    ],
    natRules: [
      {
        id: 'nat-1', priority: 1, name: 'WAN Masq', enabled: true, natType: 'MASQUERADE',
        origSrc: '192.168.1.0/24', origDst: 'Any', origService: 'Any',
        translatedSrc: '', translatedDst: '', translatedPort: '', outboundInterface: 'eth0',
        natLoopback: false, logNat: false, hitCount: 0,
      },
    ],
    qosPolicies: [],
  });

  assert.match(nft, /table inet securegate/);
  assert.match(nft, /type filter hook input priority 0; policy drop;/);
  assert.match(nft, /tcp dport 4444 counter accept/);
  assert.match(nft, /table ip securegate_nat/);
  assert.match(nft, /masquerade/);
});
