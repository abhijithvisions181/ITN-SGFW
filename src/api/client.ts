// ITN SecureGate OS — Authenticated API Client (In-Memory Bearer Token)

import type {
  AdminRole,
  AiProposal,
  AiProviderPreference,
  FirmwareUpdateRecord,
  SecureGateState,
} from '../../engine/types';

export interface AuthStatusResponse {
  requiresSetup: boolean;
  envOverrideActive: boolean;
  httpsActive?: boolean;
  managementPort?: number;
  product: string;
  vendor: string;
}

export interface AuthUser {
  username: string;
  displayName: string;
  role: AdminRole;
}

export interface ApplianceSyncStatus {
  mode: 'configd-socket' | 'staging-dir' | 'preview-compiled';
  success: boolean;
  revisionNumber: number;
  nftSha256: string;
  syncedAt: string;
  appliedTargets: string[];
  warnings: string[];
  message: string;
  failedTargets?: string[];
  rolledBack?: boolean;
}

export interface SystemOverviewResponse {
  runtimeMode: 'linux-appliance' | 'development-simulation';
  runtimeNotice: string;
  applianceSync?: ApplianceSyncStatus;
  hostTelemetry: {
    cpuPercent: number;
    memoryPercent: number;
    memoryTotalGb: number;
    uptimeSeconds: number;
    nodePlatform: string;
  };
  throughputSummary: {
    rxMbps: number;
    txMbps: number;
    activeConnections: number;
    blockedThreats24h: number;
    activeVpnTunnels: number;
  };
  aiProviders: {
    preferredProvider: AiProviderPreference;
    nvidiaNimConfigured: boolean;
    nvidiaNimModel: string;
    openaiCompatConfigured: boolean;
    openaiCompatModel: string;
    geminiConfigured: boolean;
    geminiModel: string;
    deterministicAvailable: boolean;
  };
  state: SecureGateState;
}

export interface ThreatTriageReport {
  provider: string;
  generatedAt: string;
  overallRisk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  summary: string;
  correlatedAttackers: Array<{
    srcIp: string;
    eventCount: number;
    highestSeverity: string;
    engines: string[];
    recommendedPrompt: string;
  }>;
  findings: Array<{
    id: string;
    severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    category: string;
    title: string;
    evidence: string;
    recommendedAction: string;
    recommendedPrompt?: string;
  }>;
}

export interface RuleExplanationReport {
  provider: string;
  ruleId: string;
  ruleName: string;
  summary: string;
  securityNotes: string[];
  shadowingRisk: string;
}

export interface AiProviderProbeResult {
  activeRoute: string;
  preferredProvider: AiProviderPreference;
  liveExternalModelReachable: boolean;
  latencyMs: number;
  message: string;
}

export interface ReleaseCheckItem {
  id: string;
  category: string;
  title: string;
  status: 'PASS' | 'WARN' | 'FAIL';
  evidence: string;
  remediation?: string;
}

export interface ReleaseReadinessReport {
  product: string;
  version: string;
  vendor: string;
  evaluatedAt: string;
  overallStatus: 'READY_FOR_RELEASE' | 'WARNINGS_PRESENT' | 'BLOCKED';
  summary: {
    total: number;
    passCount: number;
    warnCount: number;
    failCount: number;
  };
  checks: ReleaseCheckItem[];
}

export interface SignedReleaseManifest {
  product: string;
  version: string;
  vendor: string;
  distributionBase: string;
  kernelTarget: string;
  isoTarget: string;
  generatedAt: string;
  activeRevisionNumber: number;
  nftablesSha256: string;
  artifacts: Array<{ path: string; bytes: number; sha256: string }>;
  manifestSha256: string;
  signature: string;
}

export interface ArtifactFile {
  id: string;
  title: string;
  path: string;
  category: string;
  content: string;
}

let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

async function apiRequest<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  headers.set('Content-Type', 'application/json');
  if (inMemoryToken) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }
  const res = await fetch(url, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getAuthStatus: () => apiRequest<AuthStatusResponse>('/api/v1/auth/status'),
  setupAdmin: (password: string, confirmPassword: string) =>
    apiRequest<{ token: string; user: AuthUser }>('/api/v1/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ password, confirmPassword }),
    }),
  login: (username: string, password: string) =>
    apiRequest<{ token: string; user: AuthUser }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  logout: () => apiRequest<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' }),
  getOverview: () => apiRequest<SystemOverviewResponse>('/api/v1/system/overview'),
  getNftablesPreview: () => apiRequest<{ nftables: string }>('/api/v1/firewall/nftables-preview'),
  getArtifacts: () => apiRequest<{ files: ArtifactFile[] }>('/api/v1/system/artifacts'),
  getReleaseReadiness: () =>
    apiRequest<{ readiness: ReleaseReadinessReport; manifest: SignedReleaseManifest }>('/api/v1/system/release-readiness'),
  getServiceConfigs: () =>
    apiRequest<{
      nftablesConf: string;
      iproute2Sh: string;
      frrConf: string;
      keaDhcp4Conf: string;
      unboundConf: string;
      suricataYaml: string;
      suricataDefaults?: string;
      suricataCustomRules: string;
      clamavConf: string;
      cicapConf?: string;
      squidClamavConf?: string;
      tlsInspectionConf: string;
      squidTlsAppConf: string;
      swanctlConf: string;
      openVpnConf: string;
      wireguardConf: string;
      keepalivedConf: string;
      interfacesCfg?: string;
    }>('/api/v1/system/service-configs'),
  applyOsConfigs: () =>
    apiRequest<{ syncStatus: ApplianceSyncStatus; state: SecureGateState }>('/api/v1/system/apply-os', {
      method: 'POST',
    }),
  rescanHardwareNics: () =>
    apiRequest<{ simulated: boolean; discoveredCount: number; message: string; state: SecureGateState; applianceSync?: ApplianceSyncStatus }>(
      '/api/v1/network/rescan-hardware',
      { method: 'POST' },
    ),
  updateHaConfig: (payload: {
    mode?: 'STANDALONE' | 'ACTIVE_PASSIVE';
    virtualRouterId?: number;
    peerIp?: string;
    heartbeatInterface?: string;
    configSyncEnabled?: boolean;
    sessionSyncSupported?: boolean;
  }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/system/ha', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  triggerHaSync: () =>
    apiRequest<{ state: SecureGateState }>('/api/v1/system/ha/sync', { method: 'POST' }),
  triggerHaFailover: () =>
    apiRequest<{ state: SecureGateState }>('/api/v1/system/ha/failover', { method: 'POST' }),
  getFirmwareUpdates: () =>
    apiRequest<{
      currentVersion: string;
      kernelTarget: string;
      catalog: Array<{
        id: string;
        version: string;
        channel: 'LTS' | 'SECURITY' | 'ENTERPRISE';
        releaseDate: string;
        packageSizeMb: number;
        summary: string;
        components: string[];
        sha256: string;
        signature: string;
      }>;
      history: FirmwareUpdateRecord[];
    }>('/api/v1/system/updates'),
  applyFirmwareUpdate: (payload: { packageId: string; sha256?: string; signature?: string }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/system/updates/verify-apply', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  exportBackup: (passphrase: string) =>
    apiRequest<{ filename: string; payloadBase64: string; sha256: string }>('/api/v1/system/backup', {
      method: 'POST',
      body: JSON.stringify({ passphrase }),
    }),
  restoreBackup: (bundleJson: string, passphrase: string) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/system/restore', {
      method: 'POST',
      body: JSON.stringify({ bundleJson, passphrase }),
    }),
  createFirewallRule: (rule: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/firewall/rules', {
      method: 'POST',
      body: JSON.stringify(rule),
    }),
  updateFirewallRule: (id: string, rule: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/firewall/rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify(rule),
    }),
  moveFirewallRule: (id: string, direction: 'up' | 'down') =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/firewall/rules/${id}/move`, {
      method: 'POST',
      body: JSON.stringify({ direction }),
    }),
  tracePacket: (payload: { srcZone: string; dstZone: string; srcIp: string; dstIp: string; protocol: string; dstPort: number }) =>
    apiRequest<{
      trace: {
        firewallDecision: { verdict: string; matchedRuleName?: string; matchedPriority?: number; inspectedBy: string[]; evaluatedRulesCount: number };
        routingDecision: { matchedCidr: string; gateway: string; egressInterface: string; metric: number };
        stages: Array<{ stage: string; detail: string; status: 'PASS' | 'DROP' | 'TRANSLATED' | 'INFO' }>;
      };
    }>('/api/v1/firewall/trace', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  toggleFirewallRule: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/firewall/rules/${id}/toggle`, { method: 'PATCH' }),
  deleteFirewallRule: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/firewall/rules/${id}`, { method: 'DELETE' }),
  rollbackRevision: (revisionId: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/firewall/rollback/${revisionId}`, { method: 'POST' }),
  createNatRule: (rule: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/nat/rules', {
      method: 'POST',
      body: JSON.stringify(rule),
    }),
  toggleNatRule: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/nat/rules/${id}/toggle`, { method: 'PATCH' }),
  deleteNatRule: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/nat/rules/${id}`, { method: 'DELETE' }),
  createVlan: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>('/api/v1/network/vlan', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  createBondBridge: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>('/api/v1/network/bond-bridge', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  createDhcpScope: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>('/api/v1/network/dhcp', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  toggleDhcpScope: (id: string) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>(`/api/v1/network/dhcp/${id}`, { method: 'PATCH' }),
  deleteDhcpScope: (id: string) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>(`/api/v1/network/dhcp/${id}`, { method: 'DELETE' }),
  updateInterface: (id: string, payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>(`/api/v1/network/interfaces/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteInterface: (id: string) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>(`/api/v1/network/interfaces/${id}`, { method: 'DELETE' }),
  updateZone: (id: string, payload: { allowDeviceManagement?: boolean; allowSsh?: boolean; allowPing?: boolean }) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>(`/api/v1/network/zones/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  getMonitorConnections: () =>
    apiRequest<{
      simulatedTelemetry: boolean;
      connections: Array<{
        id: string;
        srcIp: string;
        srcPort: number;
        dstIp: string;
        dstPort: number;
        protocol: string;
        zonePath: string;
        app: string;
        user: string;
        bytesMb: number;
        state: string;
        ruleId: string;
      }>;
      topApplications: Array<{ name: string; category: string; mbps: number; sharePct: number }>;
      topUsers: Array<{ user: string; ip: string; zone: string; totalGb: number }>;
      trafficSeries24h: Array<{ hour: string; rxMbps: number; txMbps: number; blocked: number }>;
    }>('/api/v1/monitor/connections'),
  updateMultiWan: (id: string, payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/network/multiwan/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  probeMultiWan: () =>
    apiRequest<{
      liveExecuted: boolean;
      probes: Array<{ id: string; name: string; healthState: string; latencyMs: number; detail: string }>;
      state: SecureGateState;
    }>('/api/v1/network/multiwan/probe', { method: 'POST' }),
  createNetworkObject: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/network/objects', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteNetworkObject: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/network/objects/${id}`, { method: 'DELETE' }),
  createServiceObject: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/network/services', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateDns: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>('/api/v1/network/dns', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  createRoute: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>('/api/v1/network/routes', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  toggleRoute: (id: string) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>(`/api/v1/network/routes/${id}/toggle`, { method: 'PATCH' }),
  deleteRoute: (id: string) =>
    apiRequest<{ state: SecureGateState; applianceSync?: ApplianceSyncStatus }>(`/api/v1/network/routes/${id}`, { method: 'DELETE' }),
  getRbacMatrix: () =>
    apiRequest<{ matrix: Array<{ role: AdminRole; scope: string; permissions: string[] }> }>('/api/v1/rbac/matrix'),
  createUser: (payload: { username: string; email: string; role: AdminRole; password: string; displayName?: string; mfaEnabled?: boolean }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateUser: (id: string, payload: { role?: AdminRole; isActive?: boolean; mfaEnabled?: boolean }) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/users/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  setUserPassword: (id: string, password: string) =>
    apiRequest<{ state: SecureGateState; ok: boolean }>(`/api/v1/users/${id}/password`, {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),
  deleteUser: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/users/${id}`, { method: 'DELETE' }),
  toggleUserMfa: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/users/${id}/mfa`, { method: 'PATCH' }),
  setIpsMode: (mode: 'IDS' | 'INLINE_IPS', autoBlockEnabled?: boolean) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/ips/mode', {
      method: 'PATCH',
      body: JSON.stringify({ mode, autoBlockEnabled }),
    }),
  createIpsPolicy: (payload: { name: string; severityThreshold: 'CRITICAL' | 'HIGH' | 'MEDIUM'; action: 'DROP' | 'ALERT' }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/ips/policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateIpsPolicy: (id: string, payload: { enabled?: boolean; action?: 'DROP' | 'ALERT'; severityThreshold?: 'CRITICAL' | 'HIGH' | 'MEDIUM' }) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/security/ips/policies/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  syncIpsSignatures: () =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/ips/update-signatures', { method: 'POST' }),
  addWebDenyDomain: (domain: string) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/web-filter/deny', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    }),
  removeWebDenyDomain: (domain: string) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/web-filter/deny/remove', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    }),
  addWebAllowDomain: (domain: string) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/web-filter/allow', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    }),
  removeWebAllowDomain: (domain: string) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/web-filter/allow/remove', {
      method: 'POST',
      body: JSON.stringify({ domain }),
    }),
  updateWebFilterSettings: (payload: { safeBrowsing?: boolean; inspectionScope?: 'DNS_DOMAIN' | 'FULL_URL_PATH'; toggleCategory?: string }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/web-filter/settings', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  toggleDnsBlocklist: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/security/dns-blocklists/${id}/toggle`, { method: 'PATCH' }),
  updateTlsInspection: (payload: {
    enabled?: boolean;
    minTlsVersion?: 'TLS1.2' | 'TLS1.3';
    failOpenOnUntrusted?: boolean;
    addExcludedDomain?: string;
    removeExcludedDomain?: string;
  }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/tls-inspection', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  updateAntivirus: (payload: { scanHttpDownloads?: boolean; scanSmtpAttachments?: boolean; maxScanSizeMb?: number; syncSignatures?: boolean }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/antivirus', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  createAppControlRule: (payload: {
    application: string;
    category: string;
    identificationConfidence: 'L7_SIGNATURE' | 'SNI_METADATA' | 'PORT_HEURISTIC';
    action: 'ALLOW' | 'BLOCK' | 'THROTTLE';
    bandwidthLimitMbps?: number;
  }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/security/app-control', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateAppAction: (id: string, payload: { action?: 'ALLOW' | 'BLOCK' | 'THROTTLE'; enabled?: boolean; bandwidthLimitMbps?: number }) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/security/app-control/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  updateWebCategoryDb: () =>
    apiRequest<{
      metadata: { version: string; lastUpdated: string; sourceFeed: string; totalEntries: number };
      state: SecureGateState;
    }>('/api/v1/security/web-filter/update-db', { method: 'POST' }),
  getWebCategoryDbStatus: () =>
    apiRequest<{ metadata: { version: string; lastUpdated: string; sourceFeed: string; totalEntries: number } }>(
      '/api/v1/security/web-filter/db-status',
    ),
  inspectAppFlow: (payload: { protocol: 'TCP' | 'UDP'; dstPort: number; payloadHex?: string; tlsSni?: string }) =>
    apiRequest<{
      classification: {
        application: string;
        category: string;
        confidence: 'L7_SIGNATURE' | 'SNI_METADATA' | 'PORT_HEURISTIC' | 'UNCLASSIFIED';
        classificationReason: string;
        canBeReliablyClassified: boolean;
        policyAction: string;
      };
    }>('/api/v1/security/app-control/inspect', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getAntivirusStatus: () =>
    apiRequest<{
      health: {
        operational: boolean;
        socketPath: string;
        daemonVersion: string | null;
        icapConfigured: boolean;
        checkedAt: string;
        detail: string;
      };
    }>('/api/v1/security/antivirus/status'),
  scanAntivirusSample: (sampleType: 'clean' | 'eicar') =>
    apiRequest<{
      scanResult: {
        executed: boolean;
        clean: boolean;
        signature: string | null;
        bytesScanned: number;
        detail: string;
      };
    }>('/api/v1/security/antivirus/scan-sample', {
      method: 'POST',
      body: JSON.stringify({ sampleType }),
    }),
  evaluateSecurityPolicy: (payload: { domain?: string; application?: string; category?: string; fileSizeMb?: number }) =>
    apiRequest<{
      evaluation: {
        verdict: 'ALLOW' | 'BLOCK' | 'THROTTLE';
        summary: string;
        stages: Array<{ engine: string; outcome: string; detail: string }>;
      };
    }>('/api/v1/security/evaluate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  createIpsecTunnel: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/vpn/ipsec', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateIpsecTunnel: (
    id: string,
    payload: {
      enabled?: boolean;
      status?: 'CONNECTED' | 'DISCONNECTED' | 'NEGOTIATING';
      ikeVersion?: 'IKEv1' | 'IKEv2';
      authMethod?: 'PSK' | 'CERT';
      dpdAction?: 'restart' | 'clear';
    },
  ) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/vpn/ipsec/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteIpsecTunnel: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/vpn/ipsec/${id}`, { method: 'DELETE' }),
  updateOpenVpnSettings: (payload: {
    enabled?: boolean;
    protocol?: 'UDP' | 'TCP';
    port?: number;
    tunnelNetwork?: string;
    wireguardPreviewReady?: boolean;
  }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/vpn/openvpn', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  createVpnProfile: (payload: { username: string; assignedIp: string; mfaRequired?: boolean }) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/vpn/openvpn/profiles', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateVpnProfile: (id: string, payload: { status?: 'ACTIVE' | 'OFFLINE'; mfaRequired?: boolean }) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/vpn/openvpn/profiles/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteVpnProfile: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/vpn/openvpn/profiles/${id}`, { method: 'DELETE' }),
  exportVpnProfile: (id: string, format: 'ovpn' | 'wireguard') =>
    apiRequest<{ filename: string; content: string }>(`/api/v1/vpn/openvpn/profiles/${id}/export?format=${format}`),
  createQosPolicy: (payload: Record<string, unknown>) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/qos/policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runDiagnostic: (tool: string, target: string) =>
    apiRequest<{ tool: string; target: string; output: string; executedAt: string }>('/api/v1/diagnostics/run', {
      method: 'POST',
      body: JSON.stringify({ tool, target }),
    }),
  proposeAiChange: (prompt: string) =>
    apiRequest<{ proposal: AiProposal }>('/api/v1/ai/propose', {
      method: 'POST',
      body: JSON.stringify({ prompt }),
    }),
  updateAiProvider: (preferredProvider: AiProviderPreference, customModel?: string) =>
    apiRequest<{ state: SecureGateState }>('/api/v1/ai/provider', {
      method: 'PATCH',
      body: JSON.stringify({ preferredProvider, customModel }),
    }),
  approveAiProposal: (id: string) =>
    apiRequest<{ state: SecureGateState }>(`/api/v1/ai/proposals/${id}/approve`, { method: 'POST' }),
  rollbackAiProposal: (id: string) =>
    apiRequest<{ state: SecureGateState; rolledBackTo: string }>(`/api/v1/ai/proposals/${id}/rollback`, { method: 'POST' }),
  rejectAiProposal: (id: string) =>
    apiRequest<{ proposal: AiProposal }>(`/api/v1/ai/proposals/${id}/reject`, { method: 'POST' }),
  runAiTriage: () =>
    apiRequest<{ triage: ThreatTriageReport }>('/api/v1/ai/triage', { method: 'POST' }),
  explainFirewallRule: (ruleId: string) =>
    apiRequest<{ explanation: RuleExplanationReport }>('/api/v1/ai/explain-rule', {
      method: 'POST',
      body: JSON.stringify({ ruleId }),
    }),
  probeAiProvider: () =>
    apiRequest<{ probe: AiProviderProbeResult }>('/api/v1/ai/provider/probe', { method: 'POST' }),
};
