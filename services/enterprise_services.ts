// ITN SecureGate OS — Enterprise Services (OpenVPN/WireGuard Compilers, HA Validation, Signed Updates, RBAC Matrix)

import crypto from 'node:crypto';
import type { AdminRole, HaConfig, NetworkInterface, OpenVpnConfig, SecureGateState } from '../engine/types.ts';
import { isValidNetworkExpr } from '../engine/firewall/nftables_compiler.ts';

function sanitizeCfgValue(raw: string): string {
  return raw.replace(/[\r\n;#`$"\\]/g, '').trim();
}

export function compileOpenVpnServerConfig(state: SecureGateState): string {
  const ovpn = state.openVpn;
  const netParts = ovpn.tunnelNetwork.split('/');
  const netAddr = netParts[0] || '10.8.0.0';
  const netMask = netParts[1] === '24' ? '255.255.255.0' : '255.255.0.0';

  const lines = [
    `# ITN SecureGate OS — OpenVPN SSL VPN Server (${state.appliance.hostname})`,
    `# Service Status: ${ovpn.enabled ? 'ENABLED' : 'DISABLED'}`,
    `port ${ovpn.port}`,
    `proto ${ovpn.protocol.toLowerCase()}`,
    'dev tun0',
    'topology subnet',
    `server ${netAddr} ${netMask}`,
    'ca /etc/securegate/pki/vpn-ca.crt',
    'cert /etc/securegate/pki/vpn-server.crt',
    'key /etc/securegate/pki/vpn-server.key',
    'dh none',
    'ecdh-curve prime256v1',
    'tls-crypt /etc/securegate/pki/ta.key',
    'tls-version-min 1.2',
    'data-ciphers AES-256-GCM:CHACHA20-POLY1305',
    'keepalive 10 120',
    'persist-key',
    'persist-tun',
    'push "redirect-gateway def1 bypass-dhcp"',
    'push "dhcp-option DNS 192.168.1.1"',
    'user nobody',
    'group nogroup',
    'status /var/log/securegate/openvpn-status.log 10',
    'verb 3',
    '',
    `# Registered Remote Access Users (${ovpn.profiles.length})`,
    ...ovpn.profiles.map(
      (p) => `# client=${sanitizeCfgValue(p.username)} assigned_ip=${p.assignedIp} mfa=${p.mfaRequired ? 'required' : 'optional'} state=${p.status}`,
    ),
  ];

  return lines.join('\n');
}

export function compileWireguardConfig(state: SecureGateState): string {
  const ovpn = state.openVpn;
  const wgNet = ovpn.tunnelNetwork.replace(/^10\.8\./, '10.9.');
  const serverIp = wgNet.split('/')[0].replace(/\.0$/, '.1') + '/24';

  const lines = [
    `# ITN SecureGate OS — WireGuard Remote Access (${state.appliance.hostname})`,
    `# Service Enabled: ${ovpn.wireguardPreviewReady ? 'YES' : 'NO'}`,
    '[Interface]',
    `Address = ${serverIp}`,
    'ListenPort = 51820',
    'PostUp = wg set %i private-key /etc/wireguard/server.key',
    'MTU = 1420',
    '',
  ];

  ovpn.profiles.forEach((p, idx) => {
    const peerIp = p.assignedIp.replace(/^10\.8\./, '10.9.');
    const pubDigest = crypto.createHash('sha256').update(`wg:${p.id}:${p.username}`).digest('base64').slice(0, 43) + '=';
    lines.push(`# Peer ${idx + 1}: ${sanitizeCfgValue(p.username)} (MFA: ${p.mfaRequired ? 'ON' : 'OFF'})`);
    lines.push('[Peer]');
    lines.push(`PublicKey = ${pubDigest}`);
    lines.push(`AllowedIPs = ${peerIp}/32`);
    lines.push('PersistentKeepalive = 25');
    lines.push('');
  });

  return lines.join('\n');
}

export function compilePersistentInterfacesConfig(state: SecureGateState): string {
  const lines = [
    `# ITN SecureGate OS — Persistent Debian Network Interfaces (${state.appliance.hostname})`,
    '# Target: /etc/network/interfaces.d/securegate-ifaces.conf',
    '',
  ];

  for (const iface of state.interfaces) {
    if (!iface.linuxName) continue;
    if (iface.nicType === 'VLAN' && iface.parentInterface && iface.vlanId) {
      lines.push(iface.adminUp ? `auto ${iface.linuxName}` : `# disabled: ${iface.linuxName}`);
      lines.push(`iface ${iface.linuxName} inet static`);
      lines.push(`  vlan-raw-device ${iface.parentInterface}`);
      if (iface.ipv4Cidr) lines.push(`  address ${iface.ipv4Cidr}`);
      lines.push(`  mtu ${iface.mtu}`);
      lines.push('');
    } else if (iface.nicType === 'BRIDGE') {
      lines.push(iface.adminUp ? `auto ${iface.linuxName}` : `# disabled: ${iface.linuxName}`);
      lines.push(`iface ${iface.linuxName} inet static`);
      lines.push('  bridge_ports none');
      lines.push('  bridge_stp off');
      if (iface.ipv4Cidr) lines.push(`  address ${iface.ipv4Cidr}`);
      lines.push(`  mtu ${iface.mtu}`);
      lines.push('');
    } else if (iface.nicType === 'BOND') {
      lines.push(iface.adminUp ? `auto ${iface.linuxName}` : `# disabled: ${iface.linuxName}`);
      lines.push(`iface ${iface.linuxName} inet static`);
      lines.push('  bond-mode 802.3ad');
      lines.push('  bond-miimon 100');
      if (iface.ipv4Cidr) lines.push(`  address ${iface.ipv4Cidr}`);
      lines.push(`  mtu ${iface.mtu}`);
      lines.push('');
    } else if (iface.addressMode === 'DHCP') {
      lines.push(iface.adminUp ? `auto ${iface.linuxName}` : `# disabled: ${iface.linuxName}`);
      lines.push(`iface ${iface.linuxName} inet dhcp`);
      lines.push('');
    } else if (iface.ipv4Cidr) {
      lines.push(iface.adminUp ? `auto ${iface.linuxName}` : `# disabled: ${iface.linuxName}`);
      lines.push(`iface ${iface.linuxName} inet static`);
      lines.push(`  address ${iface.ipv4Cidr}`);
      if (iface.gatewayV4) lines.push(`  gateway ${iface.gatewayV4}`);
      lines.push(`  mtu ${iface.mtu}`);
      lines.push('');
    }
  }

  return lines.join('\n');
}

export function renderClientVpnProfile(
  profile: OpenVpnConfig['profiles'][number],
  openVpn: OpenVpnConfig,
  hostname: string,
  format: 'ovpn' | 'wireguard',
): { filename: string; content: string } {
  const safeUser = sanitizeCfgValue(profile.username).replace(/[^a-zA-Z0-9._-]/g, '_');
  if (format === 'wireguard') {
    const peerIp = profile.assignedIp.replace(/^10\.8\./, '10.9.');
    const serverPub = crypto.createHash('sha256').update(`wg-server:${hostname}`).digest('base64').slice(0, 43) + '=';
    return {
      filename: `securegate-${safeUser}-wg0.conf`,
      content: [
        `# ITN SecureGate OS WireGuard Client Profile for ${safeUser}`,
        '[Interface]',
        'PrivateKey = <GENERATE_LOCAL_CLIENT_PRIVATE_KEY>',
        `Address = ${peerIp}/32`,
        'DNS = 192.168.1.1',
        '',
        '[Peer]',
        `PublicKey = ${serverPub}`,
        `Endpoint = ${hostname}:51820`,
        'AllowedIPs = 192.168.1.0/24, 172.16.10.0/24',
        'PersistentKeepalive = 25',
      ].join('\n'),
    };
  }

  return {
    filename: `securegate-${safeUser}.ovpn`,
    content: [
      `# ITN SecureGate OS OpenVPN Client Profile (${safeUser})`,
      'client',
      'dev tun',
      `proto ${openVpn.protocol.toLowerCase()}`,
      `remote ${hostname} ${openVpn.port}`,
      'resolv-retry infinite',
      'nobind',
      'persist-key',
      'persist-tun',
      'remote-cert-tls server',
      'cipher AES-256-GCM',
      profile.mfaRequired ? 'auth-user-pass' : '# static-cert-auth',
      'verb 3',
      '<ca>',
      '# Install appliance VPN CA certificate here during endpoint provisioning',
      '</ca>',
    ].join('\n'),
  };
}

export function validateHaConfigInput(
  input: Partial<HaConfig>,
  interfaces: NetworkInterface[],
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (input.mode && input.mode !== 'STANDALONE' && input.mode !== 'ACTIVE_PASSIVE') {
    errors.push('HA mode must be STANDALONE or ACTIVE_PASSIVE.');
  }
  if (input.virtualRouterId !== undefined) {
    const vrid = Number(input.virtualRouterId);
    if (!Number.isInteger(vrid) || vrid < 1 || vrid > 255) {
      errors.push('Keepalived Virtual Router ID (VRID) must be an integer between 1 and 255.');
    }
  }
  if (input.peerIp !== undefined && (!input.peerIp.trim() || !isValidNetworkExpr(input.peerIp.trim()) || input.peerIp.includes('/'))) {
    errors.push('Peer heartbeat IP must be a valid single IPv4 address (without CIDR mask).');
  }
  if (input.heartbeatInterface !== undefined && !interfaces.some((i) => i.linuxName === input.heartbeatInterface)) {
    errors.push(`Heartbeat interface "${input.heartbeatInterface}" does not exist on this appliance.`);
  }
  return { valid: errors.length === 0, errors };
}

export interface FirmwareCatalogItem {
  id: string;
  version: string;
  channel: 'LTS' | 'SECURITY' | 'ENTERPRISE';
  releaseDate: string;
  packageSizeMb: number;
  summary: string;
  components: string[];
  sha256: string;
  signature: string;
}

const FIRMWARE_VERIFY_SECRET = process.env.SECUREGATE_UPDATE_VERIFY_KEY || 'ITN-SECUREGATE-OS-RELEASE-TRUST-ANCHOR-2026';

export function signFirmwareManifest(payload: {
  id: string;
  version: string;
  channel: string;
  sha256: string;
}): string {
  return crypto
    .createHmac('sha256', FIRMWARE_VERIFY_SECRET)
    .update(`${payload.id}|${payload.version}|${payload.channel}|${payload.sha256}`)
    .digest('hex');
}

export function verifyFirmwarePackageSignature(pkg: {
  id: string;
  version: string;
  channel: string;
  sha256: string;
  signature: string;
}): boolean {
  if (!/^[a-f0-9]{64}$/i.test(pkg.sha256) || !/^[a-f0-9]{64}$/i.test(pkg.signature)) {
    return false;
  }
  const expected = signFirmwareManifest({
    id: pkg.id,
    version: pkg.version,
    channel: pkg.channel,
    sha256: pkg.sha256,
  });
  const a = Buffer.from(pkg.signature.toLowerCase(), 'hex');
  const b = Buffer.from(expected.toLowerCase(), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function getOfficialFirmwareCatalog(): FirmwareCatalogItem[] {
  const baseCatalog: Array<Omit<FirmwareCatalogItem, 'signature'>> = [
    {
      id: 'fw-pkg-101',
      version: 'ITN SecureGate OS 1.0.1-SEC (Debian 12 Minimal)',
      channel: 'SECURITY',
      releaseDate: '2026-11-28',
      packageSizeMb: 42,
      summary: 'Kernel 6.1 LTS security maintenance, Suricata 7.0.8 NFQUEUE patch, and Unbound 1.21 DNSSEC hardening.',
      components: ['linux-image-6.1.119-sg', 'suricata-7.0.8', 'unbound-1.21.1', 'nftables-1.0.9'],
      sha256: crypto.createHash('sha256').update('itn-securegate-1.0.1-sec').digest('hex'),
    },
    {
      id: 'fw-pkg-110',
      version: 'ITN SecureGate OS 1.1.0-ENT (Debian 12 Minimal)',
      channel: 'ENTERPRISE',
      releaseDate: '2026-12-06',
      packageSizeMb: 86,
      summary: 'Native WireGuard kernel module support, FRRouting BFD Multi-WAN fast failover, and Keepalived conntrackd session sync.',
      components: ['wireguard-tools-1.0', 'frr-8.5-bfd', 'keepalived-2.3.1', 'conntrackd-1.4.8'],
      sha256: crypto.createHash('sha256').update('itn-securegate-1.1.0-ent').digest('hex'),
    },
  ];

  return baseCatalog.map((item) => ({
    ...item,
    signature: signFirmwareManifest(item),
  }));
}

export const RBAC_MATRIX: Array<{ role: AdminRole; scope: string; permissions: string[] }> = [
  {
    role: 'Super Administrator',
    scope: 'Unrestricted appliance ownership, RBAC & AI governance',
    permissions: ['READ_ALL', 'WRITE_FIREWALL', 'WRITE_NETWORK', 'WRITE_SECURITY', 'WRITE_VPN', 'WRITE_SYSTEM', 'APPROVE_AI', 'MANAGE_USERS'],
  },
  {
    role: 'Administrator',
    scope: 'Full policy, network, security, system & AI approval without RBAC user management',
    permissions: ['READ_ALL', 'WRITE_FIREWALL', 'WRITE_NETWORK', 'WRITE_SECURITY', 'WRITE_VPN', 'WRITE_SYSTEM', 'APPROVE_AI'],
  },
  {
    role: 'Network Administrator',
    scope: 'Interfaces, VLANs, routing, Multi-WAN, firewall, NAT, QoS & VPN tunnels',
    permissions: ['READ_ALL', 'WRITE_FIREWALL', 'WRITE_NETWORK', 'WRITE_VPN'],
  },
  {
    role: 'Security Administrator',
    scope: 'Suricata IPS, Web/DNS RPZ, App Control, TLS Inspection, ClamAV & AI approvals',
    permissions: ['READ_ALL', 'WRITE_FIREWALL', 'WRITE_SECURITY', 'APPROVE_AI'],
  },
  {
    role: 'Read-only Auditor',
    scope: 'Compliance inspection, log monitoring, diagnostics & config preview only',
    permissions: ['READ_ALL'],
  },
];
