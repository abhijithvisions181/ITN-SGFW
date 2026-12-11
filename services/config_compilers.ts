// ITN SecureGate OS — Deterministic Linux Daemon Configuration Compilers
// Generates FRRouting, Kea DHCPv4, Unbound DNS + RPZ, Suricata NFQUEUE IPS, c-icap + ClamAV,
// Squid Web Filter + TLS Bump, strongSwan swanctl, OpenVPN/WireGuard, Keepalived, and Persistent Interfaces.

import type { SecureGateState } from '../engine/types.ts';
import {
  compileClamavConfig,
  compileSuricataCustomRules,
  compileTlsInspectionPolicyConfig,
} from '../security/security_engine.ts';
import { compileCicapConfig, compileSquidClamavConfig, usesUbuntuVirusScanModule } from '../security/clamav_scanner.ts';
import { compileUnboundRpzZones, compileWebCategoryFiles, slugifyCategory } from '../security/web_categorizer.ts';
import {
  compileOpenVpnServerConfig,
  compilePersistentInterfacesConfig,
  compileWireguardConfig,
} from './enterprise_services.ts';

export interface CompiledServiceConfigs {
  frrConf: string;
  keaDhcp4Conf: string;
  unboundConf: string;
  rpzZones: Record<string, string>;
  suricataYaml: string;
  suricataDefaults: string;
  suricataCustomRules: string;
  clamavConf: string;
  cicapConf: string;
  squidClamavConf: string;
  tlsInspectionConf: string;
  squidTlsAppConf: string;
  webCategoryFiles: Record<string, string>;
  swanctlConf: string;
  openVpnConf: string;
  wireguardConf: string;
  keepalivedConf: string;
  interfacesCfg: string;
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
  const enabledScopes = state.dhcpScopes.filter((s) => s.enabled && s.interfaceName.trim());
  const interfaces = Array.from(new Set(enabledScopes.map((s) => s.interfaceName.trim())));
  const config = {
    Dhcp4: {
      'interfaces-config': {
        interfaces,
      },
      'lease-database': {
        type: 'memfile',
        persist: true,
        name: '/var/lib/kea/kea-leases4.csv',
      },
      'valid-lifetime': 86400,
      subnet4: enabledScopes.map((s, idx) => ({
        id: idx + 1,
        interface: s.interfaceName.trim(),
        subnet: s.subnetCidr.trim(),
        pools: [{ pool: `${s.rangeStart.trim()} - ${s.rangeEnd.trim()}` }],
        'option-data': [
          { name: 'routers', data: s.gateway.trim() },
          { name: 'domain-name-servers', data: (s.dnsServers || s.gateway).trim() },
        ],
        'valid-lifetime': s.leaseSeconds || 86400,
      })),
    },
  };
  return JSON.stringify(config, null, 2);
}

export function compileUnboundConfig(state: SecureGateState): string {
  const lanInterfaces = state.interfaces.filter((i) => i.zoneId === 'z-lan' && i.adminUp);
  const enabledFeeds = state.dns.blocklists.filter((b) => b.enabled);
  const lines = [
    `# ITN SecureGate OS — Unbound Recursive & Filtering DNS (${state.appliance.hostname})`,
    'server:',
    '  verbosity: 1',
    '  num-threads: 2',
    '  do-ip4: yes',
    '  do-ip6: yes',
    '  do-udp: yes',
    '  do-tcp: yes',
    ...(enabledFeeds.length > 0 ? ['  module-config: "respip validator iterator"'] : []),
    `  msg-cache-size: ${Math.max(32, Math.floor(state.dns.cacheSizeMb / 2))}m`,
    `  rrset-cache-size: ${state.dns.cacheSizeMb}m`,
    '  harden-glue: yes',
    '  harden-dnssec-stripped: yes',
    '  hide-identity: yes',
    '  hide-version: yes',
  ];

  const lanIps = Array.from(
    new Set(lanInterfaces.map((iface) => iface.ipv4Cidr.split('/')[0]).filter(Boolean)),
  );
  if (lanIps.length > 0) {
    lines.push('  interface: 127.0.0.1');
    for (const ipOnly of lanIps) {
      lines.push(`  interface: ${ipOnly}`);
    }
  }
  lines.push('  access-control: 127.0.0.0/8 allow');
  lines.push('  access-control: 192.168.0.0/16 allow');
  lines.push('  access-control: 10.0.0.0/8 allow');
  lines.push('  access-control: 172.16.0.0/12 allow');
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

  if (enabledFeeds.length > 0) {
    lines.push('');
    lines.push('# Active Unbound RPZ Threat Blocklist Feeds (files materialized by securegate-configd)');
    for (const feed of enabledFeeds) {
      const safeSlug = feed.id.replace(/[^a-zA-Z0-9_-]/g, '');
      lines.push('rpz:');
      lines.push(`  name: "${safeSlug}.rpz.securegate.local"`);
      lines.push(`  zonefile: "/var/lib/unbound/rpz/${safeSlug}.rpz"`);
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
  const inline = state.ips.mode === 'INLINE_IPS' && state.ips.autoBlockEnabled;
  const lines = [
    '%YAML 1.1',
    '---',
    `# ITN SecureGate OS — Suricata ${inline ? 'Inline IPS (NFQUEUE 0-3 Fail-Closed)' : 'Passive IDS (AF_PACKET)'}`,
    'vars:',
    '  address-groups:',
    '    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"',
    '    EXTERNAL_NET: "!$HOME_NET"',
    '    HTTP_SERVERS: "$HOME_NET"',
    '    SMTP_SERVERS: "$HOME_NET"',
    '    SQL_SERVERS: "$HOME_NET"',
    '    DNS_SERVERS: "$HOME_NET"',
    '    TELNET_SERVERS: "$HOME_NET"',
    '    AIM_SERVERS: "$EXTERNAL_NET"',
    '    DC_SERVERS: "$HOME_NET"',
    '    DNP3_SERVER: "$HOME_NET"',
    '    DNP3_CLIENT: "$HOME_NET"',
    '    MODBUS_CLIENT: "$HOME_NET"',
    '    MODBUS_SERVER: "$HOME_NET"',
    '    ENIP_CLIENT: "$HOME_NET"',
    '    ENIP_SERVER: "$HOME_NET"',
    '  port-groups:',
    '    HTTP_PORTS: "80"',
    '    SHELLCODE_PORTS: "!80"',
    '    ORACLE_PORTS: 1521',
    '    SSH_PORTS: 22',
    '    DNP3_PORTS: 20000',
    '    MODBUS_PORTS: 502',
    '    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"',
    '    FTP_PORTS: 21',
    '    GENEVE_PORTS: 6081',
    '    VXLAN_PORTS: 4789',
    '    TEREDO_PORTS: 3544',
    'default-log-dir: /var/log/securegate/suricata/',
    'app-layer:',
    '  protocols:',
    '    tls:',
    '      enabled: yes',
    '      detection-ports:',
    '        dp: 443',
    '    http:',
    '      enabled: yes',
    '    dns:',
    '      tcp:',
    '        enabled: yes',
    '      udp:',
    '        enabled: yes',
    '    ssh:',
    '      enabled: yes',
    '    sip:',
    '      enabled: yes',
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

  if (inline) {
    lines.push('nfq:');
    lines.push('  mode: accept');
    lines.push('  fail-open: no');
  } else {
    const fallbackIf = state.interfaces.find((i) => i.adminUp && (i.nicType === 'ETHERNET' || i.nicType === 'SFP_PLUS'));
    const afIfaces = wanIfaces.length > 0 ? wanIfaces : fallbackIf ? [fallbackIf] : [];
    lines.push('af-packet:');
    if (afIfaces.length > 0) {
      for (const iface of afIfaces) {
        lines.push(`  - interface: ${iface.linuxName}`);
        lines.push('    cluster-type: cluster_flow');
        lines.push('    defrag: yes');
      }
    } else {
      lines.push('  - interface: lo');
      lines.push('    cluster-type: cluster_flow');
    }
  }

  lines.push('default-rule-path: /var/lib/suricata/rules');
  lines.push('rule-files:');
  lines.push('  - suricata.rules');
  lines.push('  - securegate-custom.rules');
  return lines.join('\n');
}

export function compileSuricataDefaults(state: SecureGateState): string {
  const inline = state.ips.mode === 'INLINE_IPS' && state.ips.autoBlockEnabled;
  const primaryWan = state.interfaces.find((i) => i.zoneId === 'z-wan' && i.adminUp)?.linuxName || 'eth0';
  return [
    `# ITN SecureGate OS — Suricata Systemd Environment (${state.appliance.hostname})`,
    'RUN=yes',
    'SURCONF=/etc/suricata/suricata.yaml',
    inline ? 'LISTENMODE=nfqueue' : 'LISTENMODE=af-packet',
    inline ? 'NFQUEUE="-q 0 -q 1 -q 2 -q 3"' : `IFACE=${primaryWan}`,
  ].join('\n');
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
      '! Appliance running in standalone single-node mode; keepalived unit is stopped.',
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

function sanitizeAclDomain(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9*.-]/g, '').toLowerCase();
}

export function compileSquidTlsAppConfig(state: SecureGateState): string {
  const webPolicy = state.webFilterPolicies[0];
  const tls = state.tlsInspection;

  const lines = [
    `# ITN SecureGate OS — Squid Transparent Web Filter, TLS Inspection & ICAP AV Proxy (${state.appliance.hostname})`,
    '# Target: /etc/squid/conf.d/securegate-tls-app.conf',
    '# Note: L7 Application Control & Bandwidth Throttling run in Suricata NFQUEUE + nftables ct mark + tc HTB (not Squid delay_pools).',
    'http_port 3127',
    'http_port 3128 intercept',
  ];

  if (tls.enabled) {
    lines.push(
      `https_port 3129 intercept ssl-bump cert=/etc/securegate/certs/tls-ca.crt key=/etc/securegate/certs/tls-ca.key generate-host-certificates=on dynamic_cert_mem_cache_size=16MB options=NO_SSLv3,NO_TLSv1,NO_TLSv1_1${tls.minTlsVersion === 'TLS1.3' ? ',NO_TLSv1_2' : ''}`,
      'sslcrtd_program /usr/lib/squid/security_file_certgen -s /var/spool/squid/ssl_db -M 16MB',
      'tls_outgoing_options cafile=/etc/ssl/certs/ca-certificates.crt',
      tls.failOpenOnUntrusted ? 'sslproxy_cert_error allow all' : 'sslproxy_cert_error deny all',
      '',
      '# Certificate-Pinning & Exclusion Splice List',
    );
    const excluded = tls.excludedDomains.map((d) => sanitizeAclDomain(d.replace(/^\*\./, '.'))).filter(Boolean);
    if (excluded.length > 0) {
      lines.push(`acl tls_bypass_domains ssl::server_name ${excluded.join(' ')}`);
      lines.push('ssl_bump peek step1 all');
      lines.push('ssl_bump splice tls_bypass_domains');
    } else {
      lines.push('ssl_bump peek step1 all');
    }
    lines.push('ssl_bump bump all');
  } else {
    lines.push('# TLS Deep Inspection disabled (transparent HTTP filtering only; HTTPS routed directly via nftables)');
  }
  lines.push('');

  // Scoped LAN client network ACLs
  const lanCidrs = state.interfaces
    .filter((i) => i.zoneId === 'z-lan' && i.adminUp && i.ipv4Cidr)
    .map((i) => {
      const [ip, mask] = i.ipv4Cidr.split('/');
      const parts = ip.split('.');
      if (parts.length === 4 && mask === '24') {
        return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
      }
      return i.ipv4Cidr;
    });
  const uniqueSubnets = Array.from(new Set(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', ...lanCidrs]));
  lines.push(`acl localnet src ${uniqueSubnets.join(' ')}`);

  if (webPolicy?.enabled) {
    lines.push('# Web Filter Allowlist, Category DB & Denylist Enforcement');
    const allow = webPolicy.allowList.map((d) => sanitizeAclDomain(`.${d}`)).filter(Boolean);
    const deny = webPolicy.denyList.map((d) => sanitizeAclDomain(`.${d}`)).filter(Boolean);
    if (allow.length > 0) {
      lines.push(`acl web_allow_domains dstdomain ${allow.join(' ')}`);
      lines.push('http_access allow localnet web_allow_domains');
    }
    if (deny.length > 0) {
      lines.push(`acl web_deny_domains dstdomain ${deny.join(' ')}`);
      lines.push('http_access deny web_deny_domains');
    }
    for (const cat of webPolicy.blockedCategories) {
      const slug = slugifyCategory(cat);
      if (slug) {
        lines.push(`acl web_cat_${slug} dstdomain "/etc/squid/categories/${slug}.domains"`);
        lines.push(`http_access deny localnet web_cat_${slug}`);
      }
    }
    if (webPolicy.inspectionScope === 'FULL_URL_PATH') {
      lines.push('acl dangerous_url_ext urlpath_regex -i \\.(exe|scr|bat|ps1|vbs)$');
      lines.push('http_access deny localnet dangerous_url_ext');
    }
    lines.push('');
  }

  // Real ClamAV ICAP Proxy Integration (via c-icap + squidclamav / virus_scan)
  if (state.antivirus.scanHttpDownloads) {
    const icapServicePath = usesUbuntuVirusScanModule() ? 'antivirus' : 'squidclamav';
    lines.push('# Real ClamAV ICAP File Scanning Pipeline (c-icap)');
    lines.push('icap_enable on');
    lines.push('icap_send_client_ip on');
    lines.push('icap_send_client_username on');
    lines.push('icap_client_username_header X-Authenticated-User');
    lines.push('icap_preview_enable on');
    lines.push('icap_preview_size 1024');
    lines.push(`icap_service service_avi_req reqmod_precache icap://127.0.0.1:1344/${icapServicePath} bypass=0`);
    lines.push(`icap_service service_avi_resp respmod_precache icap://127.0.0.1:1344/${icapServicePath} bypass=0`);
    lines.push('adaptation_access service_avi_req allow localnet');
    lines.push('adaptation_access service_avi_resp allow localnet');
    lines.push('');
  } else {
    lines.push('# ClamAV HTTP ICAP download scanning disabled');
    lines.push('icap_enable off');
    lines.push('');
  }

  lines.push('http_access allow localnet');
  lines.push('http_access deny all');
  return lines.join('\n');
}

export function compileAllServiceConfigs(state: SecureGateState): CompiledServiceConfigs {
  return {
    frrConf: compileFrrConfig(state),
    keaDhcp4Conf: compileKeaDhcp4Config(state),
    unboundConf: compileUnboundConfig(state),
    rpzZones: compileUnboundRpzZones(state),
    suricataYaml: compileSuricataConfig(state),
    suricataDefaults: compileSuricataDefaults(state),
    suricataCustomRules: compileSuricataCustomRules(state),
    clamavConf: compileClamavConfig(state),
    cicapConf: compileCicapConfig(state),
    squidClamavConf: compileSquidClamavConfig(state),
    tlsInspectionConf: compileTlsInspectionPolicyConfig(state),
    squidTlsAppConf: compileSquidTlsAppConfig(state),
    webCategoryFiles: compileWebCategoryFiles(state),
    swanctlConf: compileSwanctlConfig(state),
    openVpnConf: compileOpenVpnServerConfig(state),
    wireguardConf: compileWireguardConfig(state),
    keepalivedConf: compileKeepalivedConfig(state),
    interfacesCfg: compilePersistentInterfacesConfig(state),
  };
}
