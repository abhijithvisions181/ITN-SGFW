// ITN SecureGate OS — Transactional Configuration Store (securegate-configd Node engine)
// Handles atomic disk persistence, SHA-256 revisions, automatic rollback, and encrypted backups.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AiProposal,
  AuditLogEntry,
  ConfigRevision,
  SecureGateState,
} from '../../engine/types.ts';
import { compileNftablesRuleset } from '../../engine/firewall/nftables_compiler.ts';
import { type ApplianceSyncStatus, syncStateToLinuxAppliance } from './linux_applier.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.join(DATA_DIR, 'securegate-state.json');

function createInitialState(): SecureGateState {
  const now = new Date().toISOString();
  const baseState: Omit<SecureGateState, 'revisions'> = {
    appliance: {
      hostname: 'sg-core-gw01.intertechneeds.local',
      osVersion: 'ITN SecureGate OS 1.0 (Debian 12 Minimal)',
      kernelTarget: 'Linux 6.1 LTS x86_64 + nftables + XDP',
      managementPort: 4444,
      sshOnWan: false,
      activeRevisionNumber: 1,
      flowtableAcceleration: true,
    },
    zones: [
      { id: 'z-wan', name: 'WAN', type: 'WAN', description: 'Untrusted External Uplinks', allowDeviceManagement: false, allowSsh: false, allowPing: false },
      { id: 'z-lan', name: 'LAN', type: 'LAN', description: 'Trusted Corporate Internal Network', allowDeviceManagement: true, allowSsh: true, allowPing: true },
      { id: 'z-dmz', name: 'DMZ', type: 'DMZ', description: 'Public-Facing Demilitarized Servers', allowDeviceManagement: false, allowSsh: false, allowPing: true },
      { id: 'z-vpn', name: 'VPN', type: 'VPN', description: 'Encrypted IPsec & SSL VPN Tunnel Zone', allowDeviceManagement: false, allowSsh: false, allowPing: true },
    ],
    interfaces: [
      {
        id: 'if-eth0', linuxName: 'eth0', displayName: 'Port1 — Primary WAN', zoneId: 'z-wan', nicType: 'ETHERNET',
        driver: 'ixgbe (Intel 82599ES 10GbE)', macAddress: '00:1b:21:bb:4a:01', addressMode: 'STATIC',
        ipv4Cidr: '203.0.113.10/29', gatewayV4: '203.0.113.9', mtu: 1500, linkSpeedMbps: 10000,
        adminUp: true, linkUp: true, rxMbps: 418.4, txMbps: 192.7,
      },
      {
        id: 'if-eth1', linuxName: 'eth1', displayName: 'Port2 — Corporate LAN', zoneId: 'z-lan', nicType: 'ETHERNET',
        driver: 'igb (Intel I350 Gigabit)', macAddress: '00:1b:21:bb:4a:02', addressMode: 'STATIC',
        ipv4Cidr: '192.168.1.1/24', mtu: 1500, linkSpeedMbps: 1000,
        adminUp: true, linkUp: true, rxMbps: 342.1, txMbps: 511.8,
      },
      {
        id: 'if-eth2', linuxName: 'eth2', displayName: 'Port3 — DMZ Services', zoneId: 'z-dmz', nicType: 'ETHERNET',
        driver: 'igb (Intel I350 Gigabit)', macAddress: '00:1b:21:bb:4a:03', addressMode: 'STATIC',
        ipv4Cidr: '172.16.10.1/24', mtu: 1500, linkSpeedMbps: 1000,
        adminUp: true, linkUp: true, rxMbps: 64.2, txMbps: 118.5,
      },
      {
        id: 'if-eth3', linuxName: 'eth3', displayName: 'Port4 — Secondary WAN', zoneId: 'z-wan', nicType: 'ETHERNET',
        driver: 'virtio_net', macAddress: '52:54:00:8a:11:04', addressMode: 'DHCP',
        ipv4Cidr: '198.51.100.44/24', gatewayV4: '198.51.100.1', mtu: 1500, linkSpeedMbps: 1000,
        adminUp: true, linkUp: true, rxMbps: 42.0, txMbps: 18.6,
      },
      {
        id: 'if-vlan20', linuxName: 'eth1.20', displayName: 'VLAN 20 — Guest Wireless', zoneId: 'z-lan', nicType: 'VLAN',
        driver: '8021q', macAddress: '00:1b:21:bb:4a:02', addressMode: 'STATIC',
        ipv4Cidr: '10.20.0.1/24', mtu: 1500, linkSpeedMbps: 1000,
        adminUp: true, linkUp: true, vlanId: 20, parentInterface: 'eth1', rxMbps: 28.9, txMbps: 14.3,
      },
    ],
    networkObjects: [
      { id: 'obj-lan', name: 'CORP_LAN_SUBNET', type: 'SUBNET', value: '192.168.1.0/24', description: 'Primary internal corporate network' },
      { id: 'obj-guest', name: 'GUEST_VLAN20', type: 'SUBNET', value: '10.20.0.0/24', description: 'Isolated guest Wi-Fi VLAN' },
      { id: 'obj-dmz-web', name: 'DMZ_WEB_CLUSTER', type: 'HOST', value: '172.16.10.10', description: 'Public reverse proxy & portal host' },
      { id: 'obj-branch', name: 'REMOTE_BRANCH_BLR', type: 'SUBNET', value: '10.40.0.0/16', description: 'Branch office reachable over IPsec' },
    ],
    serviceObjects: [
      { id: 'svc-https', name: 'HTTPS', protocol: 'TCP', dstPortRange: '443', description: 'TLS Encrypted Web Traffic' },
      { id: 'svc-http', name: 'HTTP', protocol: 'TCP', dstPortRange: '80', description: 'Unencrypted Web Traffic' },
      { id: 'svc-dns', name: 'DNS', protocol: 'TCP_UDP', dstPortRange: '53', description: 'Domain Name Resolution' },
      { id: 'svc-ssh', name: 'SSH', protocol: 'TCP', dstPortRange: '22', description: 'Secure Shell Administration' },
    ],
    firewallRules: [
      {
        id: 'fw-1', priority: 1, name: 'Allow Corporate LAN to WAN (Inspected)', enabled: true, ipFamily: 'inet',
        srcZone: 'LAN', dstZone: 'WAN', srcNetwork: '192.168.1.0/24', dstNetwork: 'Any', service: 'HTTPS',
        applications: 'Microsoft 365, GitHub, Cloud SaaS', schedule: 'Always', action: 'ACCEPT', logTraffic: true,
        ipsPolicy: 'Balanced Security', webPolicy: 'Corporate Standard', tlsInspectionPolicy: 'Metadata Only', avPolicy: 'ClamAV Default',
        hitCount: 148920, bytesCount: 9481203112, updatedAt: now,
      },
      {
        id: 'fw-2', priority: 2, name: 'Allow LAN DNS to Local Unbound', enabled: true, ipFamily: 'inet',
        srcZone: 'LAN', dstZone: 'WAN', srcNetwork: '192.168.1.0/24', dstNetwork: 'Any', service: 'DNS',
        applications: 'DNS-over-TLS', schedule: 'Always', action: 'ACCEPT', logTraffic: false,
        ipsPolicy: 'Balanced Security', webPolicy: 'None', tlsInspectionPolicy: 'None', avPolicy: 'None',
        hitCount: 512044, bytesCount: 128412900, updatedAt: now,
      },
      {
        id: 'fw-3', priority: 3, name: 'Publish DMZ HTTPS Reverse Proxy', enabled: true, ipFamily: 'inet',
        srcZone: 'WAN', dstZone: 'DMZ', srcNetwork: 'Any', dstNetwork: '172.16.10.10/32', service: 'HTTPS',
        applications: 'Any', schedule: 'Always', action: 'ACCEPT', logTraffic: true,
        ipsPolicy: 'Strict DMZ Protection', webPolicy: 'None', tlsInspectionPolicy: 'None', avPolicy: 'ClamAV Default',
        hitCount: 28410, bytesCount: 1842100400, updatedAt: now,
      },
      {
        id: 'fw-4', priority: 4, name: 'Block Guest VLAN to Corporate LAN', enabled: true, ipFamily: 'inet',
        srcZone: 'LAN', dstZone: 'LAN', srcNetwork: '10.20.0.0/24', dstNetwork: '192.168.1.0/24', service: 'Any',
        applications: 'Any', schedule: 'Always', action: 'DROP', logTraffic: true,
        ipsPolicy: 'None', webPolicy: 'None', tlsInspectionPolicy: 'None', avPolicy: 'None',
        hitCount: 1942, bytesCount: 284120, updatedAt: now,
      },
      {
        id: 'fw-5', priority: 5, name: 'Allow Branch IPsec VPN Subnet', enabled: true, ipFamily: 'inet',
        srcZone: 'LAN', dstZone: 'VPN', srcNetwork: '192.168.1.0/24', dstNetwork: '10.40.0.0/16', service: 'Any',
        applications: 'Any', schedule: 'Always', action: 'ACCEPT', logTraffic: true,
        ipsPolicy: 'Balanced Security', webPolicy: 'None', tlsInspectionPolicy: 'None', avPolicy: 'None',
        hitCount: 41200, bytesCount: 3129041200, updatedAt: now,
      },
    ],
    natRules: [
      {
        id: 'nat-1', priority: 1, name: 'Corporate LAN Outbound Masquerade (WAN1)', enabled: true, natType: 'MASQUERADE',
        origSrc: '192.168.1.0/24', origDst: 'Any', origService: 'Any', translatedSrc: '', translatedDst: '',
        translatedPort: '', outboundInterface: 'eth0', natLoopback: false, logNat: false, hitCount: 312840,
      },
      {
        id: 'nat-2', priority: 2, name: 'DMZ Web Portal DNAT Port Forward', enabled: true, natType: 'PORT_FORWARD',
        origSrc: 'Any', origDst: '203.0.113.10/32', origService: 'HTTPS', translatedSrc: '', translatedDst: '172.16.10.10',
        translatedPort: '443', outboundInterface: 'eth2', natLoopback: true, logNat: true, hitCount: 28410,
      },
    ],
    staticRoutes: [
      { id: 'rt-1', destinationCidr: '0.0.0.0/0', gateway: '203.0.113.9', interfaceName: 'eth0', metric: 10, routingTable: 'main', enabled: true },
      { id: 'rt-2', destinationCidr: '10.40.0.0/16', gateway: '172.31.255.2', interfaceName: 'eth0', metric: 20, routingTable: 'main', enabled: true },
    ],
    wanGateways: [
      { id: 'gw-1', name: 'Fiber Primary (ISP-A)', interfaceName: 'eth0', gatewayIp: '203.0.113.9', role: 'ACTIVE', weight: 3, probeTarget: '1.1.1.1', healthState: 'ONLINE', latencyMs: 6.4, packetLossPct: 0.0 },
      { id: 'gw-2', name: 'LTE/Broadband Failover (ISP-B)', interfaceName: 'eth3', gatewayIp: '198.51.100.1', role: 'BACKUP', weight: 1, probeTarget: '8.8.8.8', healthState: 'ONLINE', latencyMs: 18.2, packetLossPct: 0.0 },
    ],
    dhcpScopes: [
      { id: 'dhcp-1', name: 'Corporate LAN Scope', interfaceName: 'eth1', subnetCidr: '192.168.1.0/24', rangeStart: '192.168.1.50', rangeEnd: '192.168.1.240', gateway: '192.168.1.1', dnsServers: '192.168.1.1', leaseSeconds: 86400, activeLeases: 84, enabled: true },
      { id: 'dhcp-2', name: 'Guest VLAN 20 Scope', interfaceName: 'eth1.20', subnetCidr: '10.20.0.0/24', rangeStart: '10.20.0.20', rangeEnd: '10.20.0.250', gateway: '10.20.0.1', dnsServers: '10.20.0.1', leaseSeconds: 7200, activeLeases: 19, enabled: true },
    ],
    dns: {
      mode: 'UNBOUND_RECURSIVE',
      upstreamServers: ['1.1.1.1@853', '9.9.9.9@853'],
      dnsOverTls: true,
      cacheSizeMb: 256,
      blocklists: [
        { id: 'bl-1', name: 'Emerging Threats Phishing RPZ', category: 'Phishing', entries: 48210, enabled: true },
        { id: 'bl-2', name: 'Abuse.ch Malware C2 Domains', category: 'Malware', entries: 19450, enabled: true },
        { id: 'bl-3', name: 'Cryptomining Pool Blocklist', category: 'Cryptojacking', entries: 6120, enabled: true },
      ],
      internalRecords: [
        { id: 'dns-1', hostname: 'portal.intertechneeds.local', recordType: 'A', value: '172.16.10.10' },
        { id: 'dns-2', hostname: 'fw01.intertechneeds.local', recordType: 'A', value: '192.168.1.1' },
      ],
    },
    ips: {
      mode: 'INLINE_IPS',
      rulesetSource: 'Emerging Threats Open + SecureGate Curated',
      lastUpdated: now,
      totalSignatures: 34890,
      autoBlockEnabled: true,
      policies: [
        { id: 'ips-1', name: 'Balanced Security', severityThreshold: 'HIGH', action: 'DROP', enabled: true },
        { id: 'ips-2', name: 'Strict DMZ Protection', severityThreshold: 'MEDIUM', action: 'DROP', enabled: true },
      ],
    },
    securityEvents: [
      { id: 'evt-1', timestamp: now, engine: 'SURICATA_IPS', severity: 'CRITICAL', signature: 'ET EXPLOIT Apache Log4j RCE Attempt (CVE-2021-44228)', srcIp: '185.220.101.42', dstIp: '172.16.10.10', dstPort: 443, protocol: 'TCP', actionTaken: 'DROPPED', zonePath: 'WAN -> DMZ' },
      { id: 'evt-2', timestamp: now, engine: 'SURICATA_IPS', severity: 'HIGH', signature: 'ET SCAN Potential SSH Brute Force Attack', srcIp: '45.155.205.91', dstIp: '203.0.113.10', dstPort: 22, protocol: 'TCP', actionTaken: 'BLOCKED', zonePath: 'WAN -> Firewall' },
      { id: 'evt-3', timestamp: now, engine: 'DNS_RPZ', severity: 'HIGH', signature: 'RPZ Block: Phishing Credential Harvester Domain', srcIp: '192.168.1.114', dstIp: '192.168.1.1', dstPort: 53, protocol: 'UDP', actionTaken: 'BLOCKED', zonePath: 'LAN -> DNS' },
      { id: 'evt-4', timestamp: now, engine: 'APP_CONTROL', severity: 'MEDIUM', signature: 'BitTorrent DHT Peer Discovery Blocked', srcIp: '10.20.0.88', dstIp: '198.51.100.77', dstPort: 6881, protocol: 'UDP', actionTaken: 'DROPPED', zonePath: 'LAN -> WAN' },
    ],
    webFilterPolicies: [
      {
        id: 'wf-1', name: 'Corporate Standard', inspectionScope: 'DNS_DOMAIN',
        blockedCategories: ['Malware', 'Phishing', 'Gambling', 'Adult Content', 'File Sharing'],
        allowList: ['github.com', 'microsoft.com', 'debian.org'], denyList: ['bad-payload.example'],
        safeBrowsing: true, schedule: 'Always', enabled: true,
      },
    ],
    appControlRules: [
      { id: 'app-1', application: 'BitTorrent', category: 'P2P / File Sharing', identificationConfidence: 'L7_SIGNATURE', action: 'BLOCK', enabled: true },
      { id: 'app-2', application: 'YouTube', category: 'Streaming Media', identificationConfidence: 'SNI_METADATA', action: 'THROTTLE', bandwidthLimitMbps: 15, enabled: true },
      { id: 'app-3', application: 'Microsoft 365', category: 'Enterprise SaaS', identificationConfidence: 'SNI_METADATA', action: 'ALLOW', enabled: true },
      { id: 'app-4', application: 'Unauthorized Tor / Anonymizers', category: 'Tunneling / Proxy', identificationConfidence: 'L7_SIGNATURE', action: 'BLOCK', enabled: true },
    ],
    tlsInspection: {
      enabled: false,
      caName: 'ITN-SecureGate-Internal-Inspection-CA',
      minTlsVersion: 'TLS1.2',
      failOpenOnUntrusted: false,
      excludedDomains: ['*.bank.com', 'accounts.google.com', 'apple.com', '*.microsoftonline.com'],
      pinningBypassNote: 'TLS interception requires installing the Appliance CA on client endpoints, impacts user privacy, and must exclude certificate-pinned banking, OS update, and healthcare applications.',
    },
    antivirus: {
      engine: 'CLAMAV',
      signatureVersion: 'Daily-27481',
      lastSignatureUpdate: now,
      scanHttpDownloads: true,
      scanSmtpAttachments: true,
      maxScanSizeMb: 50,
      quarantinedCount: 3,
    },
    ipsecTunnels: [
      {
        id: 'vpn-1', name: 'HQ-to-Bangalore-DC', ikeVersion: 'IKEv2', localGateway: '203.0.113.10',
        remoteGateway: '198.51.100.200', localSubnets: '192.168.1.0/24', remoteSubnets: '10.40.0.0/16',
        authMethod: 'CERT', dpdAction: 'restart', status: 'CONNECTED', rxBytes: 481294120, txBytes: 392019440, enabled: true,
      },
    ],
    openVpn: {
      enabled: true, protocol: 'UDP', port: 1194, tunnelNetwork: '10.8.0.0/24', wireguardPreviewReady: true,
      profiles: [
        { id: 'ovpn-1', username: 'netops.lead', assignedIp: '10.8.0.10', status: 'ACTIVE', mfaRequired: true },
        { id: 'ovpn-2', username: 'sec.auditor', assignedIp: '10.8.0.11', status: 'OFFLINE', mfaRequired: true },
      ],
    },
    qosPolicies: [
      { id: 'qos-1', name: 'VoIP & Video Conferencing Priority', interfaceName: 'eth0', matchTarget: 'SIP/RTP & Zoom', guaranteedMbps: 50, ceilingMbps: 200, priorityClass: 1, enabled: true },
      { id: 'qos-2', name: 'Guest VLAN Cap', interfaceName: 'eth0', matchTarget: '10.20.0.0/24', guaranteedMbps: 10, ceilingMbps: 50, priorityClass: 4, enabled: true },
    ],
    ha: {
      mode: 'ACTIVE_PASSIVE',
      engine: 'KEEPALIVED_VRRP',
      virtualRouterId: 51,
      peerIp: '169.254.250.2',
      heartbeatInterface: 'eth3',
      state: 'MASTER',
      configSyncEnabled: true,
      sessionSyncSupported: true,
      lastSyncAt: now,
    },
    users: [
      { id: 'u-1', username: 'superadmin', displayName: 'Primary Firewall Admin', email: 'secops@intertechneeds.local', role: 'Super Administrator', mfaEnabled: true, isActive: true, lastLoginAt: now, createdAt: now },
      { id: 'u-2', username: 'netadmin', displayName: 'Network Operations', email: 'netops@intertechneeds.local', role: 'Network Administrator', mfaEnabled: true, isActive: true, lastLoginAt: null, createdAt: now },
      { id: 'u-3', username: 'auditor', displayName: 'Compliance Auditor', email: 'audit@intertechneeds.local', role: 'Read-only Auditor', mfaEnabled: false, isActive: true, lastLoginAt: null, createdAt: now },
    ],
    aiProposals: [],
    auditLogs: [
      { id: 'aud-1', timestamp: now, actor: 'system', role: 'Super Administrator', sourceIp: '127.0.0.1', category: 'SYSTEM', action: 'INIT_BASELINE', target: 'securegate-configd', outcome: 'SUCCESS', details: 'Initialized fail-closed firewall baseline revision #1' },
    ],
    aiSettings: {
      preferredProvider: 'AUTO',
    },
    firmwareHistory: [],
  };

  const rendered = compileNftablesRuleset({
    hostname: baseState.appliance.hostname,
    managementPort: baseState.appliance.managementPort,
    flowtableAcceleration: baseState.appliance.flowtableAcceleration,
    zones: baseState.zones,
    interfaces: baseState.interfaces,
    firewallRules: baseState.firewallRules,
    natRules: baseState.natRules,
    qosPolicies: baseState.qosPolicies,
    networkObjects: baseState.networkObjects,
    serviceObjects: baseState.serviceObjects,
    ips: baseState.ips,
    webFilterPolicies: baseState.webFilterPolicies,
    tlsInspection: baseState.tlsInspection,
    appControlRules: baseState.appControlRules,
  });

  const digest = crypto.createHash('sha256').update(rendered).digest('hex');
  const firstRevision: ConfigRevision = {
    id: 'rev-1',
    revisionNumber: 1,
    actor: 'system',
    summary: 'Initial fail-closed NGFW baseline',
    sha256Digest: digest,
    nftablesRendered: rendered,
    createdAt: now,
  };

  return {
    ...baseState,
    revisions: [firstRevision],
  };
}

interface PersistedEnvelope {
  adminCredentialHash: string | null;
  userCredentialHashes?: Record<string, string>;
  state: SecureGateState;
  snapshots: Record<string, string>; // revisionId -> JSON serialized SecureGateState
}

export class ConfigStore {
  private envelope: PersistedEnvelope;

  constructor() {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    if (fs.existsSync(STATE_FILE)) {
      try {
        const raw = fs.readFileSync(STATE_FILE, 'utf8');
        this.envelope = JSON.parse(raw) as PersistedEnvelope;
        if (!this.envelope.userCredentialHashes) {
          this.envelope.userCredentialHashes = {};
        }
        if (this.envelope.adminCredentialHash && !this.envelope.userCredentialHashes['superadmin']) {
          this.envelope.userCredentialHashes['superadmin'] = this.envelope.adminCredentialHash;
        }
        if (!this.envelope.state.aiSettings) {
          this.envelope.state.aiSettings = { preferredProvider: 'AUTO' };
        }
        if (!Array.isArray(this.envelope.state.firmwareHistory)) {
          this.envelope.state.firmwareHistory = [];
        }
        return;
      } catch {
        // Corrupted file fallback
      }
    }
    const initial = createInitialState();
    this.envelope = {
      adminCredentialHash: null,
      userCredentialHashes: {},
      state: initial,
      snapshots: {
        'rev-1': JSON.stringify(initial),
      },
    };
    this.persistAtomic();
  }

  private persistAtomic(): void {
    const tmp = `${STATE_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.envelope, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, STATE_FILE);
  }

  getState(): SecureGateState {
    return this.envelope.state;
  }

  getSanitizedStateForClient(): SecureGateState {
    const s = this.envelope.state;
    const envSuperPass = Boolean(process.env.SECUREGATE_ADMIN_PASSCODE?.trim());
    return {
      ...s,
      users: s.users.map((u) => ({
        ...u,
        passwordConfigured: Boolean(
          this.getUserCredentialHash(u.username) || (u.username === 'superadmin' && envSuperPass),
        ),
      })),
    };
  }

  hasClaimedAdminPassword(): boolean {
    return Boolean(this.getUserCredentialHash('superadmin') || this.envelope.adminCredentialHash);
  }

  getAdminCredentialHash(): string | null {
    return this.getUserCredentialHash('superadmin') || this.envelope.adminCredentialHash;
  }

  setAdminCredentialHash(hash: string): void {
    this.envelope.adminCredentialHash = hash;
    this.setUserCredentialHash('superadmin', hash);
  }

  getUserCredentialHash(username: string): string | null {
    const clean = username.trim().toLowerCase();
    return this.envelope.userCredentialHashes?.[clean] ?? (clean === 'superadmin' ? this.envelope.adminCredentialHash : null);
  }

  setUserCredentialHash(username: string, hash: string): void {
    const clean = username.trim().toLowerCase();
    if (!this.envelope.userCredentialHashes) {
      this.envelope.userCredentialHashes = {};
    }
    this.envelope.userCredentialHashes[clean] = hash;
    if (clean === 'superadmin') {
      this.envelope.adminCredentialHash = hash;
    }
    this.persistAtomic();
  }

  deleteUserCredentialHash(username: string): void {
    const clean = username.trim().toLowerCase();
    if (this.envelope.userCredentialHashes && clean in this.envelope.userCredentialHashes) {
      delete this.envelope.userCredentialHashes[clean];
      this.persistAtomic();
    }
  }

  recordUserLogin(username: string): void {
    const clean = username.trim().toLowerCase();
    const target = this.envelope.state.users.find((u) => u.username.toLowerCase() === clean);
    if (target) {
      target.lastLoginAt = new Date().toISOString();
      this.persistAtomic();
    }
  }

  compileCurrentNftables(): string {
    const s = this.envelope.state;
    return compileNftablesRuleset({
      hostname: s.appliance.hostname,
      managementPort: s.appliance.managementPort,
      flowtableAcceleration: s.appliance.flowtableAcceleration,
      zones: s.zones,
      interfaces: s.interfaces,
      firewallRules: s.firewallRules,
      natRules: s.natRules,
      qosPolicies: s.qosPolicies,
      networkObjects: s.networkObjects,
      serviceObjects: s.serviceObjects,
      ips: s.ips,
      webFilterPolicies: s.webFilterPolicies,
      tlsInspection: s.tlsInspection,
      appControlRules: s.appControlRules,
    });
  }

  private applyMutationInternal(
    actor: string,
    role: string,
    sourceIp: string,
    category: string,
    action: string,
    target: string,
    summary: string,
    mutator: (draft: SecureGateState) => void,
    fireBackgroundSync: boolean,
  ): { revision: ConfigRevision; state: SecureGateState } {
    const previousState = structuredClone(this.envelope.state);
    const draft = structuredClone(this.envelope.state);

    try {
      mutator(draft);
      const nextRevNum = draft.appliance.activeRevisionNumber + 1;
      draft.appliance.activeRevisionNumber = nextRevNum;

      const rendered = compileNftablesRuleset({
        hostname: draft.appliance.hostname,
        managementPort: draft.appliance.managementPort,
        flowtableAcceleration: draft.appliance.flowtableAcceleration,
        zones: draft.zones,
        interfaces: draft.interfaces,
        firewallRules: draft.firewallRules,
        natRules: draft.natRules,
        qosPolicies: draft.qosPolicies,
        networkObjects: draft.networkObjects,
        serviceObjects: draft.serviceObjects,
        ips: draft.ips,
        webFilterPolicies: draft.webFilterPolicies,
        tlsInspection: draft.tlsInspection,
        appControlRules: draft.appControlRules,
      });

      const digest = crypto.createHash('sha256').update(rendered).digest('hex');
      const revId = `rev-${nextRevNum}`;
      const now = new Date().toISOString();

      const revision: ConfigRevision = {
        id: revId,
        revisionNumber: nextRevNum,
        actor,
        summary,
        sha256Digest: digest,
        nftablesRendered: rendered,
        createdAt: now,
      };

      const audit: AuditLogEntry = {
        id: `aud-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        timestamp: now,
        actor,
        role,
        sourceIp,
        category,
        action,
        target,
        outcome: 'SUCCESS',
        details: `${summary} (rev #${nextRevNum})`,
      };

      draft.revisions = [revision, ...draft.revisions].slice(0, 30);
      draft.auditLogs = [audit, ...draft.auditLogs].slice(0, 200);

      this.envelope.state = draft;
      this.envelope.snapshots[revId] = JSON.stringify(draft);
      this.persistAtomic();
      if (fireBackgroundSync) {
        void syncStateToLinuxAppliance(draft, actor);
      }

      return { revision, state: draft };
    } catch (err) {
      // Automatic transactional rollback
      this.envelope.state = previousState;
      throw err;
    }
  }

  commitMutation(
    actor: string,
    role: string,
    sourceIp: string,
    category: string,
    action: string,
    target: string,
    summary: string,
    mutator: (draft: SecureGateState) => void,
  ): { revision: ConfigRevision; state: SecureGateState } {
    return this.applyMutationInternal(actor, role, sourceIp, category, action, target, summary, mutator, true);
  }

  async commitMutationAndSync(
    actor: string,
    role: string,
    sourceIp: string,
    category: string,
    action: string,
    target: string,
    summary: string,
    mutator: (draft: SecureGateState) => void,
  ): Promise<{ revision: ConfigRevision; state: SecureGateState; applianceSync: ApplianceSyncStatus }> {
    const result = this.applyMutationInternal(actor, role, sourceIp, category, action, target, summary, mutator, false);
    const applianceSync = await syncStateToLinuxAppliance(result.state, actor);
    return { ...result, applianceSync };
  }

  rollbackToRevision(revisionId: string, actor: string, role: string, sourceIp: string): SecureGateState {
    const snap = this.envelope.snapshots[revisionId];
    if (!snap) {
      throw new Error(`Snapshot for revision ${revisionId} not found`);
    }
    const restored = JSON.parse(snap) as SecureGateState;
    const now = new Date().toISOString();
    const audit: AuditLogEntry = {
      id: `aud-${Date.now()}`,
      timestamp: now,
      actor,
      role,
      sourceIp,
      category: 'CONFIG_ROLLBACK',
      action: 'ROLLBACK',
      target: revisionId,
      outcome: 'ROLLED_BACK',
      details: `Rolled back configuration state to ${revisionId}`,
    };
    restored.auditLogs = [audit, ...this.envelope.state.auditLogs].slice(0, 200);
    this.envelope.state = restored;
    this.persistAtomic();
    void syncStateToLinuxAppliance(restored, actor);
    return restored;
  }

  recordAuditOnly(entry: Omit<AuditLogEntry, 'id' | 'timestamp'>): void {
    const audit: AuditLogEntry = {
      id: `aud-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      timestamp: new Date().toISOString(),
      ...entry,
    };
    this.envelope.state.auditLogs = [audit, ...this.envelope.state.auditLogs].slice(0, 200);
    this.persistAtomic();
  }

  addAiProposal(proposal: AiProposal): void {
    this.envelope.state.aiProposals = [proposal, ...this.envelope.state.aiProposals].slice(0, 50);
    this.persistAtomic();
  }

  updateAiProposal(id: string, updater: (p: AiProposal) => void): AiProposal | null {
    const found = this.envelope.state.aiProposals.find((p) => p.id === id);
    if (!found) return null;
    updater(found);
    this.persistAtomic();
    return found;
  }

  exportEncryptedBackup(passphrase: string): { filename: string; payloadBase64: string; sha256: string } {
    const salt = crypto.randomBytes(16);
    const key = crypto.scryptSync(passphrase, salt, 32);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const plaintext = Buffer.from(JSON.stringify(this.envelope.state), 'utf8');
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    const bundle = {
      format: 'ITN-SECUREGATE-BACKUP-V1',
      algorithm: 'aes-256-gcm',
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: encrypted.toString('base64'),
    };
    const serialized = JSON.stringify(bundle);
    return {
      filename: `securegate-backup-${this.envelope.state.appliance.hostname}-${Date.now()}.sgbak`,
      payloadBase64: Buffer.from(serialized, 'utf8').toString('base64'),
      sha256: crypto.createHash('sha256').update(serialized).digest('hex'),
    };
  }

  restoreEncryptedBackup(
    serializedBundle: string,
    passphrase: string,
    actor: string,
    role: string,
    sourceIp: string,
  ): SecureGateState {
    const parsed = JSON.parse(serializedBundle) as {
      format?: string;
      algorithm?: string;
      salt?: string;
      iv?: string;
      tag?: string;
      ciphertext?: string;
    };

    if (
      parsed.format !== 'ITN-SECUREGATE-BACKUP-V1' ||
      parsed.algorithm !== 'aes-256-gcm' ||
      !parsed.salt ||
      !parsed.iv ||
      !parsed.tag ||
      !parsed.ciphertext
    ) {
      throw new Error('Invalid ITN SecureGate encrypted backup format.');
    }

    const salt = Buffer.from(parsed.salt, 'base64');
    const iv = Buffer.from(parsed.iv, 'base64');
    const tag = Buffer.from(parsed.tag, 'base64');
    const ciphertext = Buffer.from(parsed.ciphertext, 'base64');

    const key = crypto.scryptSync(passphrase, salt, 32);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);

    let decrypted: string;
    try {
      decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    } catch {
      throw new Error('Backup decryption failed: incorrect passphrase or tampered archive.');
    }

    const restoredState = JSON.parse(decrypted) as SecureGateState;
    if (
      !restoredState.appliance ||
      !Array.isArray(restoredState.zones) ||
      !Array.isArray(restoredState.interfaces) ||
      !Array.isArray(restoredState.firewallRules)
    ) {
      throw new Error('Backup payload failed structural firewall schema validation.');
    }

    // Re-compile nftables to guarantee restored state is syntactically valid before switching
    compileNftablesRuleset({
      hostname: restoredState.appliance.hostname,
      managementPort: restoredState.appliance.managementPort,
      flowtableAcceleration: restoredState.appliance.flowtableAcceleration,
      zones: restoredState.zones,
      interfaces: restoredState.interfaces,
      firewallRules: restoredState.firewallRules,
      natRules: restoredState.natRules || [],
      qosPolicies: restoredState.qosPolicies || [],
      networkObjects: restoredState.networkObjects || [],
      serviceObjects: restoredState.serviceObjects || [],
      ips: restoredState.ips,
      webFilterPolicies: restoredState.webFilterPolicies || [],
      tlsInspection: restoredState.tlsInspection,
      appControlRules: restoredState.appControlRules || [],
    });

    const now = new Date().toISOString();
    const audit: AuditLogEntry = {
      id: `aud-${Date.now()}`,
      timestamp: now,
      actor,
      role,
      sourceIp,
      category: 'BACKUP',
      action: 'RESTORE_ENCRYPTED_BACKUP',
      target: restoredState.appliance.hostname,
      outcome: 'SUCCESS',
      details: `Restored encrypted configuration snapshot (rev #${restoredState.appliance.activeRevisionNumber})`,
    };
    restoredState.auditLogs = [audit, ...(restoredState.auditLogs || [])].slice(0, 200);
    this.envelope.state = restoredState;
    this.persistAtomic();
    void syncStateToLinuxAppliance(restoredState, actor);
    return restoredState;
  }
}

export const configStore = new ConfigStore();
