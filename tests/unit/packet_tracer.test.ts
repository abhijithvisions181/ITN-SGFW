// ITN SecureGate OS — Milestone 3 Tests: Packet Trace Evaluator, IPv6/Object nftables & iproute2 Compiler
// Run with: node --test tests/unit/packet_tracer.test.ts

import assert from 'node:assert/strict';
import test from 'node:test';
import { configStore } from '../../management/configd/store.ts';
import { traceFirewallPacket, ipMatchesCidr } from '../../engine/firewall/packet_tracer.ts';
import { compileNftablesRuleset } from '../../engine/firewall/nftables_compiler.ts';
import { compileIproute2Script } from '../../engine/routing/iproute2_compiler.ts';

test('CIDR bitmask matching evaluates IPv4 containment accurately', () => {
  assert.equal(ipMatchesCidr('192.168.1.45', '192.168.1.0/24'), true);
  assert.equal(ipMatchesCidr('10.20.0.15', '192.168.1.0/24'), false);
  assert.equal(ipMatchesCidr('172.16.10.10', '172.16.10.10/32'), true);
});

test('traces LAN -> WAN HTTPS flow with Masquerade and IPS inspection', () => {
  const state = configStore.getState();
  const trace = traceFirewallPacket(
    { srcZone: 'LAN', dstZone: 'WAN', srcIp: '192.168.1.45', dstIp: '8.8.8.8', protocol: 'TCP', dstPort: 443 },
    state,
  );
  assert.equal(trace.firewallDecision.verdict, 'ACCEPT');
  assert.equal(trace.routingDecision.egressInterface, 'eth0');
  assert.equal(trace.postRoutingSnat.matched, true);
  assert.equal(trace.postRoutingSnat.mode, 'MASQUERADE');
});

test('drops Guest VLAN traffic targeting Corporate LAN via rule #4', () => {
  const state = configStore.getState();
  const trace = traceFirewallPacket(
    { srcZone: 'LAN', dstZone: 'LAN', srcIp: '10.20.0.88', dstIp: '192.168.1.10', protocol: 'TCP', dstPort: 445 },
    state,
  );
  assert.equal(trace.firewallDecision.verdict, 'DROP');
  assert.equal(trace.firewallDecision.matchedPriority, 4);
});

test('translates WAN -> DMZ HTTPS via DNAT before matching DMZ forward rule', () => {
  const state = configStore.getState();
  const trace = traceFirewallPacket(
    { srcZone: 'WAN', dstZone: 'DMZ', srcIp: '198.51.100.25', dstIp: '203.0.113.10', protocol: 'TCP', dstPort: 443 },
    state,
  );
  assert.equal(trace.preRoutingDnat.matched, true);
  assert.equal(trace.preRoutingDnat.translatedDst, '172.16.10.10');
  assert.equal(trace.firewallDecision.verdict, 'ACCEPT');
});

test('compiles named objects, IPv6 rules, NAT loopback, and iproute2 scripts', () => {
  const state = configStore.getState();
  const nft = compileNftablesRuleset({
    hostname: state.appliance.hostname,
    managementPort: 4444,
    flowtableAcceleration: true,
    zones: state.zones,
    interfaces: state.interfaces,
    firewallRules: [
      ...state.firewallRules,
      {
        id: 'fw-v6', priority: 99, name: 'Allow IPv6 LAN Out', enabled: true, ipFamily: 'ipv6',
        srcZone: 'LAN', dstZone: 'WAN', srcNetwork: '2001:db8:1::/64', dstNetwork: 'Any',
        service: 'HTTPS', applications: 'Any', schedule: 'Always', action: 'ACCEPT',
        logTraffic: false, ipsPolicy: 'None', webPolicy: 'None', tlsInspectionPolicy: 'None', avPolicy: 'None',
        hitCount: 0, bytesCount: 0, updatedAt: '',
      },
    ],
    natRules: state.natRules,
    qosPolicies: state.qosPolicies,
    networkObjects: state.networkObjects,
    serviceObjects: state.serviceObjects,
  });

  assert.match(nft, /define CORP_LAN_SUBNET = 192\.168\.1\.0\/24/);
  assert.match(nft, /ip6 saddr 2001:db8:1::\/64/);
  assert.match(nft, /NAT Loopback/);

  const ipScript = compileIproute2Script(state);
  assert.match(ipScript, /ip link add link "eth1" name "eth1\.20" type vlan id 20/);
  assert.match(ipScript, /tc qdisc replace dev "eth0" root handle 1: htb/);
});
