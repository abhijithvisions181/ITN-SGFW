// ITN SecureGate OS — Deterministic Linux Daemon Configuration Compilers
// Generates FRRouting, Kea DHCPv4, Unbound DNS, Suricata IPS, strongSwan swanctl, and Keepalived configs
// from the validated transactional SecureGateState.

import type { SecureGateState } from '../engine/types.ts';
import {
  compileClamavConfig,
  compileSuricataCustomRules,
  compileTlsInspectionPolicyConfig,
} from '../security/security_engine.ts';
import { compileOpenVpnServerConfig, compileWireguardConfig } from './enterprise_services.ts';

export interface CompiledServiceConfigs {
  frrConf: string;
  keaDhcp4Conf: string;
  unboundConf: string;
  suricataYaml: string;
  suricataCustomRules: string;
  clamavConf: string;
  tlsInspectionConf: string;
  swanctlConf: string;
  openVpnConf: string;
  wireguardConf: string;
  keepalivedConf: string;
}

export function compileFrrConfig(state: SecureGateState): string {
  const lines = [
    `! ITN SecureGate OS — FRRouting Configuration (${state.appliance.hostname})`,
    'frr version 8.4',
    'frr defaults traditional',
    `hostname ${state.appliance.hostname}`,
    'log syslog informational',
    'service integrated-vtysh-config',
    '!',
  ];

  for (const rt of state.staticRoutes) {
    if (!rt.enabled) continue;
    lines.push(`ip route ${rt.destinationCidr} ${rt.gateway} ${rt.interfaceName} ${rt.metric}`);
  }

  lines.push('!');
  lines.push('! Multi-WAN Gateway Failover Weight Plan');
  for (const gw of state.wanGateways) {
    lines.push(`! ${gw.name}: ${gw.interfaceName} -> ${gw.gatewayIp} [${gw.role}] weight=${gw.weight} probe=${gw.probeTarget}`);
  }
  lines.push('line vty');
  lines.push('!');
  return lines.join('\n');
}

export function compileKeaDhcp4Config(state: SecureGateState): string {
  const enabledScopes = state.dhcpScopes.filter((s) => s.enabled);
  const config = {
    Dhcp4: {
      'interfaces-config': {
        interfaces: enabledScopes.map((s) => s.interfaceName),
      },
      'lease-database': {
        type: 'memfile',
        persist: true,
        name: '/var/lib/kea/kea-leases4.csv',
      },
      'valid-lifetime': 86400,
      subnet4: enabledScopes.map((s, idx) => ({
        id: idx + 1,
        subnet: s.subnetCidr,
        pools: [{ pool: `${s.rangeStart} - ${s.rangeEnd}` }],
        option_data: [
          { name: 'routers', data: s.gateway },
          { name: 'domain-name-servers', data: s.dnsServers },
        ],
        'valid-lifetime': s.leaseSeconds,
      })),
    },
  };
  return JSON.stringify(config, null, 2);
}

export function compileUnboundConfig(state: SecureGateState): string {
  const lanInterfaces = state.interfaces.filter((i) => i.zoneId === 'z-lan' && i.adminUp);
  const lines = [
    `# ITN SecureGate OS — Unbound Recursive & Filtering DNS (${state.appliance.hostname})`,
    'server:',
    '  verbosity: 1',
    '  num-threads: 2',
    '  do-ip4: yes',
    '  do-ip6: yes',
    '  do-udp: yes',
    '  do-tcp: yes',
    `  msg-cache-size: ${Math.max(32, Math.floor(state.dns.cacheSizeMb / 2))}m`,
    `  rrset-cache-size: ${state.dns.cacheSizeMb}m`,
    '  harden-glue: yes',
    '  harden-dnssec-stripped: yes',
    '  hide-identity: yes',
    '  hide-version: yes',
  ];

  for (const iface of lanInterfaces) {
    const ipOnly = iface.ipv4Cidr.split('/')[0];
    lines.push(`  interface: ${ipOnly}`);
  }
  lines.push('  access-control: 127.0.0.0/8 allow');
  lines.push('  access-control: 192.168.0.0/16 allow');
  lines.push('  access-control: 10.0.0.0/8 allow');
  lines.push('  access-control: 0.0.0.0/0 refuse');
  lines.push('');
  lines.push('  # Internal DNS Authoritative Records');
  for (const rec of state.dns.internalRecords) {
    lines.push(`  local-data: "${rec.hostname}. IN ${rec.recordType} ${rec.value}"`);
  }

  const webAllow = state.webFilterPolicies.flatMap((p) => (p.enabled ? p.allowList : []));
  if (webAllow.length > 0) {
    lines.push('');
    lines.push('  # Web & DNS Explicit Allowlist Overrides');
    for (const dom of webAllow) {
      lines.push(`  local-zone: "${dom}." transparent`);
    }
  }

  const webDeny = state.webFilterPolicies.flatMap((p) => (p.enabled ? p.denyList : []));
  if (webDeny.length > 0) {
    lines.push('');
    lines.push('  # Web & DNS RPZ Custom Deny Domains');
    for (const dom of webDeny) {
      lines.push(`  local-zone: "${dom}." always_nxdomain`);
    }
  }

  const enabledFeeds = state.dns.blocklists.filter((b) => b.enabled);
  if (enabledFeeds.length > 0) {
    lines.push('');
    lines.push('# Active Unbound RPZ Threat Blocklist Feeds');
    for (const feed of enabledFeeds) {
      lines.push('rpz:');
      lines.push(`  name: "${feed.id}.rpz.securegate.local"`);
      lines.push(`  zonefile: "/var/lib/unbound/rpz/${feed.id}.rpz" # ${feed.name} (${feed.entries} entries)`);
      lines.push('  rpz-action-override: nxdomain');
    }
  }

  lines.push('');
  lines.push('forward-zone:');
  lines.push('  name: "."');
  lines.push(`  forward-tls-upstream: ${state.dns.dnsOverTls ? 'yes' : 'no'}`);
  for (const up of state.dns.upstreamServers) {
    lines.push(`  forward-addr: ${up}`);
  }
  return lines.join('\n');
}

export function compileSuricataConfig(state: SecureGateState): string {
  const wanIfaces = state.interfaces.filter((i) => i.zoneId === 'z-wan' && i.adminUp);
  const lines = [
    '%YAML 1.1',
    '---',
    `# ITN SecureGate OS — Suricata ${state.ips.mode === 'INLINE_IPS' ? 'Inline IPS (NFQUEUE)' : 'Passive IDS (AF_PACKET)'}`,
    'vars:',
    '  address-groups:',
    '    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"',
    '    EXTERNAL_NET: "!$HOME_NET"',
    'default-log-dir: /var/log/securegate/suricata/',
    'outputs:',
    '  - eve-log:',
    '      enabled: yes',
    '      filetype: regular',
    '      filename: eve.json',
    '      types:',
    '        - alert:',
    '            tagged-packets: yes',
    '        - dns',
    '        - tls:',
    '            extended: yes',
    '        - http',
  ];

  if (state.ips.mode === 'INLINE_IPS') {
    lines.push('nfq:');
    lines.push('  mode: accept');
    lines.push('  fail-open: no');
  } else {
    lines.push('af-packet:');
    for (const iface of wanIfaces) {
      lines.push(`  - interface: ${iface.linuxName}`);
      lines.push('    cluster-type: cluster_flow');
      lines.push('    defrag: yes');
    }
  }

  lines.push('default-rule-path: /var/lib/suricata/rules');
  lines.push('rule-files:');
  lines.push('  - suricata.rules');
  lines.push('  - securegate-custom.rules');
  return lines.join('\n');
}

export function compileSwanctlConfig(state: SecureGateState): string {
  const lines = [
    `# ITN SecureGate OS — strongSwan swanctl.conf (${state.appliance.hostname})`,
    'connections {',
  ];
  for (const tun of state.ipsecTunnels) {
    if (!tun.enabled) continue;
    const safeId = tun.name.replace(/[^a-zA-Z0-9_-]/g, '_');
    lines.push(`  ${safeId} {`);
    lines.push(`    version = ${tun.ikeVersion === 'IKEv1' ? '1' : '2'}`);
    lines.push(`    local_addrs = ${tun.localGateway}`);
    lines.push(`    remote_addrs = ${tun.remoteGateway}`);
    lines.push('    dpd_delay = 30s');
    lines.push('    local {');
    lines.push(`      auth = ${tun.authMethod === 'CERT' ? 'pubkey' : 'psk'}`);
    lines.push('    }');
    lines.push('    remote {');
    lines.push(`      auth = ${tun.authMethod === 'CERT' ? 'pubkey' : 'psk'}`);
    lines.push('    }');
    lines.push('    children {');
    lines.push(`      ${safeId}_net {`);
    lines.push(`        local_ts = ${tun.localSubnets}`);
    lines.push(`        remote_ts = ${tun.remoteSubnets}`);
    lines.push(`        dpd_action = ${tun.dpdAction}`);
    lines.push('        esp_proposals = aes256gcm16-sha256-modp2048');
    lines.push('      }');
    lines.push('    }');
    lines.push('  }');
  }
  lines.push('}');
  return lines.join('\n');
}

export function compileKeepalivedConfig(state: SecureGateState): string {
  if (state.ha.mode === 'STANDALONE') {
    return [
      `! ITN SecureGate OS — Keepalived VRRP HA (${state.ha.mode})`,
      '! Appliance running in standalone single-node mode; VRRP failover is standby/inactive.',
      `! Target Heartbeat Interface: ${state.ha.heartbeatInterface} | VRID: ${state.ha.virtualRouterId}`,
    ].join('\n');
  }
  const lan = state.interfaces.find((i) => i.zoneId === 'z-lan') ?? state.interfaces[0];
  const vip = lan ? lan.ipv4Cidr.split('/')[0] : '192.168.1.1';
  return [
    `! ITN SecureGate OS — Keepalived VRRP HA (${state.ha.mode})`,
    `! Config Sync: ${state.ha.configSyncEnabled ? 'ENABLED' : 'DISABLED'} | Conntrackd Session Sync: ${state.ha.sessionSyncSupported ? 'ENABLED' : 'DISABLED'}`,
    'global_defs {',
    `  router_id ${state.appliance.hostname}`,
    '  enable_script_security',
    '}',
    '',
    'vrrp_instance SG_HA_GROUP {',
    `  state ${state.ha.state === 'DISABLED' ? 'BACKUP' : state.ha.state}`,
    `  interface ${state.ha.heartbeatInterface}`,
    `  virtual_router_id ${state.ha.virtualRouterId}`,
    `  priority ${state.ha.state === 'MASTER' ? 150 : 100}`,
    '  advert_int 1',
    '  unicast_peer {',
    `    ${state.ha.peerIp}`,
    '  }',
    '  virtual_ipaddress {',
    `    ${vip}/24`,
    '  }',
    '}',
  ].join('\n');
}

export function compileAllServiceConfigs(state: SecureGateState): CompiledServiceConfigs {
  return {
    frrConf: compileFrrConfig(state),
    keaDhcp4Conf: compileKeaDhcp4Config(state),
    unboundConf: compileUnboundConfig(state),
    suricataYaml: compileSuricataConfig(state),
    suricataCustomRules: compileSuricataCustomRules(state),
    clamavConf: compileClamavConfig(state),
    tlsInspectionConf: compileTlsInspectionPolicyConfig(state),
    swanctlConf: compileSwanctlConfig(state),
    openVpnConf: compileOpenVpnServerConfig(state),
    wireguardConf: compileWireguardConfig(state),
    keepalivedConf: compileKeepalivedConfig(state),
  };
}
