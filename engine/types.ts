// ITN SecureGate OS — Shared Domain & Control Plane Types
// Developed by INTERTECHNEEDS

export type AdminRole =
  | 'Super Administrator'
  | 'Administrator'
  | 'Network Administrator'
  | 'Security Administrator'
  | 'Read-only Auditor';

export interface UserAccount {
  id: string;
  username: string;
  displayName: string;
  email: string;
  role: AdminRole;
  mfaEnabled: boolean;
  isActive: boolean;
  passwordConfigured?: boolean;
  lastLoginAt: string | null;
  createdAt: string;
}

export type ZoneType = 'WAN' | 'LAN' | 'DMZ' | 'VPN' | 'CUSTOM';

export interface SecurityZone {
  id: string;
  name: string;
  type: ZoneType;
  description: string;
  allowDeviceManagement: boolean;
  allowSsh: boolean;
  allowPing: boolean;
}

export type NicType = 'ETHERNET' | 'VLAN' | 'BRIDGE' | 'BOND' | 'PPPOE' | 'SFP_PLUS';
export type AddressMode = 'STATIC' | 'DHCP' | 'PPPOE';

export interface NetworkInterface {
  id: string;
  linuxName: string;
  displayName: string;
  zoneId: string;
  nicType: NicType;
  driver: string;
  macAddress: string;
  addressMode: AddressMode;
  ipv4Cidr: string;
  ipv6Cidr?: string;
  gatewayV4?: string;
  mtu: number;
  linkSpeedMbps: number;
  adminUp: boolean;
  linkUp: boolean;
  vlanId?: number;
  parentInterface?: string;
  rxMbps: number;
  txMbps: number;
}

export interface NetworkObject {
  id: string;
  name: string;
  type: 'HOST' | 'SUBNET' | 'IP_RANGE' | 'FQDN' | 'GROUP';
  value: string;
  description: string;
}

export interface ServiceObject {
  id: string;
  name: string;
  protocol: 'TCP' | 'UDP' | 'TCP_UDP' | 'ICMP' | 'ANY';
  dstPortRange: string;
  description: string;
}

export interface FirewallRule {
  id: string;
  priority: number;
  name: string;
  enabled: boolean;
  ipFamily: 'ipv4' | 'ipv6' | 'inet';
  srcZone: string;
  dstZone: string;
  srcNetwork: string;
  dstNetwork: string;
  service: string;
  applications: string;
  schedule: string;
  action: 'ACCEPT' | 'DROP' | 'REJECT';
  logTraffic: boolean;
  ipsPolicy: string;
  webPolicy: string;
  tlsInspectionPolicy: string;
  avPolicy: string;
  hitCount: number;
  bytesCount: number;
  updatedAt: string;
}

export type NatType = 'SNAT' | 'DNAT' | 'MASQUERADE' | 'ONE_TO_ONE' | 'PORT_FORWARD';

export interface NatRule {
  id: string;
  priority: number;
  name: string;
  enabled: boolean;
  natType: NatType;
  origSrc: string;
  origDst: string;
  origService: string;
  translatedSrc: string;
  translatedDst: string;
  translatedPort: string;
  outboundInterface: string;
  natLoopback: boolean;
  logNat: boolean;
  hitCount: number;
}

export interface StaticRoute {
  id: string;
  destinationCidr: string;
  gateway: string;
  interfaceName: string;
  metric: number;
  routingTable: string;
  enabled: boolean;
}

export interface WanGateway {
  id: string;
  name: string;
  interfaceName: string;
  gatewayIp: string;
  role: 'ACTIVE' | 'BACKUP';
  weight: number;
  probeTarget: string;
  healthState: 'ONLINE' | 'DEGRADED' | 'OFFLINE';
  latencyMs: number;
  packetLossPct: number;
}

export interface DhcpScope {
  id: string;
  name: string;
  interfaceName: string;
  subnetCidr: string;
  rangeStart: string;
  rangeEnd: string;
  gateway: string;
  dnsServers: string;
  leaseSeconds: number;
  activeLeases: number;
  enabled: boolean;
}

export interface DnsConfig {
  mode: 'UNBOUND_RECURSIVE' | 'FORWARDER';
  upstreamServers: string[];
  dnsOverTls: boolean;
  cacheSizeMb: number;
  blocklists: { id: string; name: string; category: string; entries: number; enabled: boolean }[];
  internalRecords: { id: string; hostname: string; recordType: 'A' | 'AAAA' | 'CNAME'; value: string }[];
}

export interface IpsState {
  mode: 'IDS' | 'INLINE_IPS';
  rulesetSource: string;
  lastUpdated: string;
  totalSignatures: number;
  autoBlockEnabled: boolean;
  policies: { id: string; name: string; severityThreshold: 'CRITICAL' | 'HIGH' | 'MEDIUM'; action: 'DROP' | 'ALERT'; enabled: boolean }[];
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  engine: 'SURICATA_IPS' | 'WEB_FILTER' | 'APP_CONTROL' | 'CLAMAV' | 'DNS_RPZ' | 'NFTABLES';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  signature: string;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  protocol: string;
  actionTaken: 'BLOCKED' | 'DROPPED' | 'ALERTED' | 'QUARANTINED';
  zonePath: string;
}

export interface WebFilterPolicy {
  id: string;
  name: string;
  inspectionScope: 'DNS_DOMAIN' | 'FULL_URL_PATH';
  blockedCategories: string[];
  allowList: string[];
  denyList: string[];
  safeBrowsing: boolean;
  schedule: string;
  enabled: boolean;
}

export interface AppControlRule {
  id: string;
  application: string;
  category: string;
  identificationConfidence: 'L7_SIGNATURE' | 'SNI_METADATA' | 'PORT_HEURISTIC';
  action: 'ALLOW' | 'BLOCK' | 'THROTTLE';
  bandwidthLimitMbps?: number;
  enabled: boolean;
}

export interface TlsInspectionPolicy {
  enabled: boolean;
  caName: string;
  minTlsVersion: 'TLS1.2' | 'TLS1.3';
  failOpenOnUntrusted: boolean;
  excludedDomains: string[];
  pinningBypassNote: string;
}

export interface AntivirusConfig {
  engine: 'CLAMAV';
  signatureVersion: string;
  lastSignatureUpdate: string;
  scanHttpDownloads: boolean;
  scanSmtpAttachments: boolean;
  maxScanSizeMb: number;
  quarantinedCount: number;
}

export interface IpsecTunnel {
  id: string;
  name: string;
  ikeVersion: 'IKEv1' | 'IKEv2';
  localGateway: string;
  remoteGateway: string;
  localSubnets: string;
  remoteSubnets: string;
  authMethod: 'PSK' | 'CERT';
  dpdAction: 'restart' | 'clear';
  status: 'CONNECTED' | 'DISCONNECTED' | 'NEGOTIATING';
  rxBytes: number;
  txBytes: number;
  enabled: boolean;
}

export interface OpenVpnConfig {
  enabled: boolean;
  protocol: 'UDP' | 'TCP';
  port: number;
  tunnelNetwork: string;
  wireguardPreviewReady: boolean;
  profiles: { id: string; username: string; assignedIp: string; status: 'ACTIVE' | 'OFFLINE'; mfaRequired: boolean }[];
}

export interface QosPolicy {
  id: string;
  name: string;
  interfaceName: string;
  matchTarget: string;
  guaranteedMbps: number;
  ceilingMbps: number;
  priorityClass: 1 | 2 | 3 | 4;
  enabled: boolean;
}

export interface HaConfig {
  mode: 'STANDALONE' | 'ACTIVE_PASSIVE';
  engine: 'KEEPALIVED_VRRP';
  virtualRouterId: number;
  peerIp: string;
  heartbeatInterface: string;
  state: 'MASTER' | 'BACKUP' | 'DISABLED';
  configSyncEnabled: boolean;
  sessionSyncSupported: boolean;
  lastSyncAt: string;
}

export interface ConfigRevision {
  id: string;
  revisionNumber: number;
  actor: string;
  summary: string;
  sha256Digest: string;
  nftablesRendered: string;
  createdAt: string;
}

export interface AiProposal {
  id: string;
  requestedBy: string;
  provider: string;
  promptText: string;
  intentSummary: string;
  explanation: string;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  actionType:
    | 'ADD_FIREWALL_RULE'
    | 'BLOCK_IP'
    | 'BLOCK_DOMAIN'
    | 'CREATE_VLAN'
    | 'TOGGLE_IPS_MODE'
    | 'BLOCK_APP'
    | 'ENABLE_TLS_BYPASS'
    | 'ADVISORY_ONLY';
  payload: Record<string, unknown>;
  nftablesDiff: string;
  status: 'PENDING_APPROVAL' | 'APPROVED_APPLIED' | 'REJECTED' | 'ROLLED_BACK';
  approvedBy?: string;
  appliedRevisionId?: string;
  createdAt: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actor: string;
  role: string;
  sourceIp: string;
  category: string;
  action: string;
  target: string;
  outcome: 'SUCCESS' | 'DENIED' | 'FAILED' | 'ROLLED_BACK';
  details: string;
}

export type AiProviderPreference = 'AUTO' | 'NVIDIA_NIM' | 'OPENAI_COMPAT' | 'GEMINI' | 'DETERMINISTIC';

export interface FirmwareUpdateRecord {
  id: string;
  version: string;
  channel: 'LTS' | 'SECURITY' | 'ENTERPRISE';
  sha256: string;
  installedBy: string;
  installedAt: string;
  status: 'APPLIED' | 'ROLLED_BACK';
}

export interface SecureGateState {
  appliance: {
    hostname: string;
    osVersion: string;
    kernelTarget: string;
    managementPort: number;
    sshOnWan: boolean;
    activeRevisionNumber: number;
    flowtableAcceleration: boolean;
  };
  zones: SecurityZone[];
  interfaces: NetworkInterface[];
  networkObjects: NetworkObject[];
  serviceObjects: ServiceObject[];
  firewallRules: FirewallRule[];
  natRules: NatRule[];
  staticRoutes: StaticRoute[];
  wanGateways: WanGateway[];
  dhcpScopes: DhcpScope[];
  dns: DnsConfig;
  ips: IpsState;
  securityEvents: SecurityEvent[];
  webFilterPolicies: WebFilterPolicy[];
  appControlRules: AppControlRule[];
  tlsInspection: TlsInspectionConfigCompat;
  antivirus: AntivirusConfig;
  ipsecTunnels: IpsecTunnel[];
  openVpn: OpenVpnConfig;
  qosPolicies: QosPolicy[];
  ha: HaConfig;
  users: UserAccount[];
  revisions: ConfigRevision[];
  aiProposals: AiProposal[];
  auditLogs: AuditLogEntry[];
  aiSettings?: {
    preferredProvider: AiProviderPreference;
    customModel?: string;
  };
  firmwareHistory?: FirmwareUpdateRecord[];
}

export type TlsInspectionConfigCompat = TlsInspectionPolicy;
