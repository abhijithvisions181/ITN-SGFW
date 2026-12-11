import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { configStore } from '../../management/configd/store.ts';
import { compileKeaDhcp4Config, compileSquidTlsAppConfig } from '../../services/config_compilers.ts';
import {
  mapDiscoveredNicsToInterfaces,
  parseKeaLeasesCsv,
  parseProcNetConntrack,
  parseSysfsDiscoveredNics,
  reconcileStateForHardwareNics,
} from '../../management/configd/linux_telemetry.ts';
import {
  buildApplianceApplyBundle,
  syncStateToLinuxAppliance,
} from '../../management/configd/linux_applier.ts';

test('compileSquidTlsAppConfig compiles TLS exclusions, upstream cert validation, web category files, and C-ICAP ClamAV scanning without delay_pools', () => {
  const state = structuredClone(configStore.getState());
  state.tlsInspection.enabled = true;
  const squidConf = compileSquidTlsAppConfig(state);

  assert.match(squidConf, /https_port 3129 intercept ssl-bump/);
  assert.match(squidConf, /ssl_bump splice tls_bypass_domains/);
  assert.match(squidConf, /sslproxy_cert_error deny all/);
  assert.match(squidConf, /acl web_allow_domains dstdomain/);
  assert.match(squidConf, /acl web_deny_domains dstdomain/);
  assert.match(squidConf, /acl web_cat_.*dstdomain "\/etc\/squid\/categories\//);
  assert.match(squidConf, /icap_enable on/);
  assert.match(squidConf, /icap:\/\/127\.0\.0\.1:1344\/squidclamav/);
  assert.doesNotMatch(squidConf, /^delay_pools\s/m);
});

test('parseProcNetConntrack extracts active kernel conntrack sessions cleanly', () => {
  const sample = [
    'ipv4     2 tcp      6 431995 ESTABLISHED src=192.168.1.42 dst=52.114.128.9 sport=51422 dport=443 packets=410 bytes=820400 src=52.114.128.9 dst=203.0.113.10 sport=443 dport=51422 packets=390 bytes=1240000 [ASSURED] mark=1 use=2',
    'ipv4     2 udp      17 118 src=192.168.1.114 dst=1.1.1.1 sport=55102 dport=53 packets=2 bytes=140 src=1.1.1.1 dst=203.0.113.10 sport=53 dport=55102 packets=2 bytes=280 [ASSURED] mark=0 use=2',
  ].join('\n');

  const rows = parseProcNetConntrack(sample, configStore.getState());
  assert.equal(rows.length, 2);
  assert.equal(rows[0].protocol, 'TCP');
  assert.equal(rows[0].srcIp, '192.168.1.42');
  assert.equal(rows[0].dstPort, 443);
  assert.equal(rows[0].zonePath, 'LAN -> WAN');
  assert.equal(rows[0].state, 'ESTABLISHED');
  assert.equal(rows[1].app, 'DNS');
});

test('parseSysfsDiscoveredNics & mapDiscoveredNicsToInterfaces discover PCI NICs while preserving VLANs', () => {
  const tmpSysfs = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-sysfs-'));
  try {
    // Physical NIC eth0 (igb)
    const eth0 = path.join(tmpSysfs, 'eth0');
    const eth0Dev = path.join(eth0, 'device');
    const igbDrv = path.join(tmpSysfs, '_drivers', 'igb');
    fs.mkdirSync(path.join(eth0, 'statistics'), { recursive: true });
    fs.mkdirSync(eth0Dev, { recursive: true });
    fs.mkdirSync(igbDrv, { recursive: true });
    fs.symlinkSync(igbDrv, path.join(eth0Dev, 'driver'));
    fs.writeFileSync(path.join(eth0, 'address'), '00:1a:8c:10:00:01\n');
    fs.writeFileSync(path.join(eth0, 'speed'), '1000\n');
    fs.writeFileSync(path.join(eth0, 'operstate'), 'up\n');
    fs.writeFileSync(path.join(eth0, 'mtu'), '1500\n');

    // Physical SFP+ NIC eth1 (ixgbe)
    const eth1 = path.join(tmpSysfs, 'eth1');
    const eth1Dev = path.join(eth1, 'device');
    const ixgbeDrv = path.join(tmpSysfs, '_drivers', 'ixgbe');
    fs.mkdirSync(path.join(eth1, 'statistics'), { recursive: true });
    fs.mkdirSync(eth1Dev, { recursive: true });
    fs.mkdirSync(ixgbeDrv, { recursive: true });
    fs.symlinkSync(ixgbeDrv, path.join(eth1Dev, 'driver'));
    fs.writeFileSync(path.join(eth1, 'address'), '00:1a:8c:10:00:02\n');
    fs.writeFileSync(path.join(eth1, 'speed'), '10000\n');
    fs.writeFileSync(path.join(eth1, 'operstate'), 'up\n');
    fs.writeFileSync(path.join(eth1, 'mtu'), '1500\n');

    // Virtual loopback without device/ should be ignored
    fs.mkdirSync(path.join(tmpSysfs, 'lo'), { recursive: true });

    const nics = parseSysfsDiscoveredNics(tmpSysfs);
    assert.equal(nics.length, 2);
    assert.equal(nics[0].linuxName, 'eth0');
    assert.equal(nics[0].driver, 'igb');
    assert.equal(nics[1].linuxName, 'eth1');
    assert.equal(nics[1].linkSpeedMbps, 10000);

    const mapped = mapDiscoveredNicsToInterfaces(nics, configStore.getState().interfaces);
    assert.ok(mapped.some((i) => i.linuxName === 'eth0' && i.macAddress === '00:1a:8c:10:00:01'));
    assert.ok(mapped.some((i) => i.nicType === 'VLAN'));
  } finally {
    fs.rmSync(tmpSysfs, { recursive: true, force: true });
  }
});

test('parseSysfsDiscoveredNics sorts enp6s0 before enp10s0, reports 0 Mbps when down, and prunes nonexistent eth1.20 demo VLAN', () => {
  const tmpSysfs = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-xg430-'));
  try {
    const igbDrv = path.join(tmpSysfs, '_drivers', 'igb');
    fs.mkdirSync(igbDrv, { recursive: true });

    for (const [name, state, speed, flags] of [
      ['enp10s0', 'down', '-1', '0x1002'],
      ['enp6s0', 'up', '1000', '0x1003'],
    ]) {
      const d = path.join(tmpSysfs, name);
      fs.mkdirSync(path.join(d, 'device'), { recursive: true });
      fs.mkdirSync(path.join(d, 'statistics'), { recursive: true });
      fs.symlinkSync(igbDrv, path.join(d, 'device', 'driver'));
      fs.writeFileSync(path.join(d, 'operstate'), `${state}\n`);
      fs.writeFileSync(path.join(d, 'speed'), `${speed}\n`);
      fs.writeFileSync(path.join(d, 'flags'), `${flags}\n`);
      fs.writeFileSync(path.join(d, 'address'), 'c8:4f:86:09:0f:50\n');
    }

    const nics = parseSysfsDiscoveredNics(tmpSysfs);
    assert.equal(nics[0].linuxName, 'enp6s0');
    assert.equal(nics[0].linkUp, true);
    assert.equal(nics[0].linkSpeedMbps, 1000);
    assert.equal(nics[1].linuxName, 'enp10s0');
    assert.equal(nics[1].linkUp, false);
    assert.equal(nics[1].adminUp, false);
    assert.equal(nics[1].linkSpeedMbps, 0);

    const mapped = mapDiscoveredNicsToInterfaces(nics, configStore.getState().interfaces);
    assert.equal(mapped[0].linuxName, 'enp6s0');
    assert.equal(mapped.some((i) => i.linuxName === 'eth1.20'), false);
  } finally {
    fs.rmSync(tmpSysfs, { recursive: true, force: true });
  }
});

test('buildApplianceApplyBundle & syncStateToLinuxAppliance write atomic OS configs inside staging directory', async () => {
  const stagingRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-stage-'));
  const prevEnv = process.env.SECUREGATE_CONF_STAGING_DIR;
  process.env.SECUREGATE_CONF_STAGING_DIR = stagingRoot;

  try {
    const state = configStore.getState();
    const bundle = buildApplianceApplyBundle(state, 'unit-test');
    assert.ok(bundle.nft_script.includes('table inet securegate'));
    assert.ok(bundle.interfaces.length >= 1);
    assert.ok(bundle.vlans.length >= 1);
    assert.ok(bundle.routes.length >= 1);
    assert.ok(bundle.qos.length >= 1);

    const sync = await syncStateToLinuxAppliance(state, 'unit-test');
    assert.equal(sync.mode, 'staging-dir');
    assert.equal(sync.success, true);
    assert.ok(sync.appliedTargets.includes('etc/nftables.conf'));
    assert.ok(sync.appliedTargets.includes('etc/squid/conf.d/securegate-tls-app.conf'));
    assert.ok(fs.existsSync(path.join(stagingRoot, 'etc/nftables.conf')));
    assert.ok(fs.existsSync(path.join(stagingRoot, 'etc/kea/kea-dhcp4.conf')));
    assert.ok(fs.existsSync(path.join(stagingRoot, 'etc/unbound/unbound.conf')));
    assert.ok(fs.existsSync(path.join(stagingRoot, 'etc/squid/conf.d/securegate-tls-app.conf')));
  } finally {
    if (prevEnv === undefined) delete process.env.SECUREGATE_CONF_STAGING_DIR;
    else process.env.SECUREGATE_CONF_STAGING_DIR = prevEnv;
    fs.rmSync(stagingRoot, { recursive: true, force: true });
  }
});

test('compileKeaDhcp4Config deduplicates interfaces and binds subnet4[].interface; compileSquidTlsAppConfig omits ssl-bump when disabled', () => {
  const state = structuredClone(configStore.getState());
  state.tlsInspection.enabled = false;
  state.dhcpScopes.push({
    id: 'dhcp-dup',
    name: 'Secondary Pool',
    interfaceName: 'eth1',
    subnetCidr: '192.168.2.0/24',
    rangeStart: '192.168.2.10',
    rangeEnd: '192.168.2.50',
    gateway: '192.168.2.1',
    dnsServers: '192.168.2.1',
    leaseSeconds: 3600,
    activeLeases: 0,
    enabled: true,
  });

  const keaParsed = JSON.parse(compileKeaDhcp4Config(state)) as {
    Dhcp4: {
      'interfaces-config': { interfaces: string[] };
      subnet4: Array<{ id: number; interface?: string; subnet: string }>;
    };
  };
  assert.deepEqual(keaParsed.Dhcp4['interfaces-config'].interfaces, ['eth1', 'eth1.20']);
  assert.equal(keaParsed.Dhcp4.subnet4[0].interface, 'eth1');
  assert.equal(keaParsed.Dhcp4.subnet4[1].interface, 'eth1.20');

  const squidNoTls = compileSquidTlsAppConfig(state);
  assert.doesNotMatch(squidNoTls, /https_port 3129/);
  assert.doesNotMatch(squidNoTls, /ssl_bump/);
  assert.match(squidNoTls, /icap_enable on/);
});

test('reconcileStateForHardwareNics clears stale eth0/eth1/eth3 demo references on real XG hardware and preserves valid VLAN/DHCP', () => {
  const draft = structuredClone(configStore.getState());
  draft.interfaces = [
    {
      id: 'if-hw-enp6s0',
      linuxName: 'enp6s0',
      displayName: 'Port1 — enp6s0 (igb)',
      zoneId: 'z-wan',
      nicType: 'ETHERNET',
      driver: 'igb',
      macAddress: 'c8:4f:86:09:0f:50',
      addressMode: 'STATIC',
      ipv4Cidr: '192.168.120.240/24',
      gatewayV4: '192.168.120.1',
      mtu: 1500,
      linkSpeedMbps: 1000,
      adminUp: true,
      linkUp: true,
      rxMbps: 0,
      txMbps: 0,
    },
    {
      id: 'if-hw-enp7s0',
      linuxName: 'enp7s0',
      displayName: 'Port2 — enp7s0 (igb)',
      zoneId: 'z-lan',
      nicType: 'ETHERNET',
      driver: 'igb',
      macAddress: 'c8:4f:86:09:0f:51',
      addressMode: 'STATIC',
      ipv4Cidr: '192.168.1.1',
      mtu: 1500,
      linkSpeedMbps: 1000,
      adminUp: true,
      linkUp: true,
      rxMbps: 0,
      txMbps: 0,
    },
    {
      id: 'if-vlan-30',
      linuxName: 'enp7s0.30',
      displayName: 'IoT Isolated VLAN',
      zoneId: 'z-lan',
      nicType: 'VLAN',
      driver: '8021q',
      macAddress: 'c8:4f:86:09:0f:51',
      addressMode: 'STATIC',
      ipv4Cidr: '10.30.0.1/24',
      mtu: 1500,
      linkSpeedMbps: 1000,
      adminUp: true,
      linkUp: true,
      vlanId: 30,
      parentInterface: 'enp7s0',
      rxMbps: 0,
      txMbps: 0,
    },
  ];
  draft.dhcpScopes.push({
    id: 'dhcp-30',
    name: 'IoT VLAN30',
    interfaceName: 'enp7s0.30',
    subnetCidr: '10.30.0.0/24',
    rangeStart: '10.30.0.50',
    rangeEnd: '10.30.0.200',
    gateway: '10.30.0.1',
    dnsServers: '10.30.0.1',
    leaseSeconds: 86400,
    activeLeases: 0,
    enabled: true,
  });

  const changed = reconcileStateForHardwareNics(draft);
  assert.equal(changed, true);
  assert.equal(draft.interfaces[1].ipv4Cidr, '192.168.1.1/24');
  assert.ok(draft.staticRoutes.every((r) => r.interfaceName === 'enp6s0'));
  assert.equal(draft.staticRoutes[0].gateway, '192.168.120.1');
  assert.equal(draft.wanGateways.length, 1);
  assert.equal(draft.wanGateways[0].interfaceName, 'enp6s0');
  assert.equal(draft.natRules[0].outboundInterface, 'enp6s0');
  assert.equal(draft.qosPolicies.length, 0);
  assert.equal(draft.dhcpScopes.length, 1);
  assert.equal(draft.dhcpScopes[0].interfaceName, 'enp7s0.30');
  assert.equal(draft.ha.mode, 'STANDALONE');
  assert.equal(draft.ha.heartbeatInterface, 'enp7s0');
});

test('parseKeaLeasesCsv counts only active non-expired leases per DHCP scope subnet', () => {
  const now = 1800000000;
  const csv = [
    'address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context',
    `10.30.0.50,aa:bb:cc:dd:ee:01,,86400,${now + 500},1,0,0,iot-cam1,0,`,
    `10.30.0.51,aa:bb:cc:dd:ee:02,,86400,${now + 500},1,0,0,iot-cam2,0,`,
    `10.30.0.52,aa:bb:cc:dd:ee:03,,86400,${now - 10},1,0,0,old-dev,0,`,
    `10.30.0.53,aa:bb:cc:dd:ee:04,,86400,${now + 500},1,0,0,reclaimed,2,`,
  ].join('\n');

  const counts = parseKeaLeasesCsv(
    csv,
    [
      {
        id: 'dhcp-30',
        name: 'VLAN 30',
        interfaceName: 'enp7s0.30',
        subnetCidr: '10.30.0.0/24',
        rangeStart: '10.30.0.50',
        rangeEnd: '10.30.0.200',
        gateway: '10.30.0.1',
        dnsServers: '10.30.0.1',
        leaseSeconds: 86400,
        activeLeases: 0,
        enabled: true,
      },
    ],
    now,
  );
  assert.equal(counts['dhcp-30'], 2);
});
