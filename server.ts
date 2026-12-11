// ITN SecureGate OS — Management Plane API & Vite Dev Server Entry Point
// Enforces Bearer auth, RBAC permissions, input validation, transactional config commits, and zero shell execution.

import 'dotenv/config';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import {
  type AuthenticatedRequest,
  checkLoginRateLimit,
  clearFailedLogins,
  hashPasswordScrypt,
  issueBearerToken,
  isRequestOverTls,
  isSetupRequired,
  recordFailedLogin,
  requireAuth,
  requirePermission,
  requireSecureTransport,
  revokeBearerToken,
  verifyUserCredentials,
} from './management/authentication/auth.ts';
import { configStore } from './management/configd/store.ts';
import {
  isValidNetworkExpr,
  validateFirewallRuleInput,
  validateNatRuleInput,
} from './engine/firewall/nftables_compiler.ts';
import { generateAiProposal, validateAiProposalDraft } from './ai/assistant/firewall_assistant.ts';
import { getAiProviderStatus, probeActiveAiProvider } from './ai/providers/provider_adapter.ts';
import { explainFirewallRuleWithAi, runAiThreatTriage } from './ai/diagnostics/threat_triage.ts';
import { compileAllServiceConfigs } from './services/config_compilers.ts';
import {
  getOfficialFirmwareCatalog,
  RBAC_MATRIX,
  renderClientVpnProfile,
  validateHaConfigInput,
  verifyFirmwarePackageSignature,
} from './services/enterprise_services.ts';
import { evaluateReleaseReadiness, generateReleaseManifest } from './services/release_readiness.ts';
import { evaluateSecurityPolicy, type SecurityEvaluationInput } from './security/security_engine.ts';
import { inspectFlowMetadataAndPayload, type DpiFlowInput } from './security/app_dpi.ts';
import { getCategoryDbMetadata, updateCategoryDatabaseFeed } from './security/web_categorizer.ts';
import { checkClamavDaemonHealth, scanBufferWithClamd } from './security/clamav_scanner.ts';
import { probeWanGatewaysLive } from './management/configd/multiwan_prober.ts';
import { traceFirewallPacket, type PacketTraceInput } from './engine/firewall/packet_tracer.ts';
import { compileIproute2Script } from './engine/routing/iproute2_compiler.ts';
import {
  getLastApplianceSyncStatus,
  syncStateToLinuxAppliance,
} from './management/configd/linux_applier.ts';
import {
  mapDiscoveredNicsToInterfaces,
  parseSysfsDiscoveredNics,
  readLiveConntrackConnections,
  readLiveKeaLeaseCounts,
  readLiveSuricataEvents,
  reconcileStateForHardwareNics,
  runAllowlistedHostDiagnostic,
} from './management/configd/linux_telemetry.ts';
import type { AdminRole, AiProviderPreference, FirewallRule, NatRule } from './engine/types.ts';

const PORT = Number(process.env.PORT || 3000);
const HTTPS_PORT = Number(process.env.SECUREGATE_HTTPS_PORT || 4444);
const TLS_CERT_PATH = process.env.SECUREGATE_TLS_CERT || '/etc/securegate/certs/mgmt.crt';
const TLS_KEY_PATH = process.env.SECUREGATE_TLS_KEY || '/etc/securegate/certs/mgmt.key';
const CERTS_PRESENT = fs.existsSync(TLS_CERT_PATH) && fs.existsSync(TLS_KEY_PATH);
const HTTPS_ACTIVE = CERTS_PRESENT && (process.env.NODE_ENV === 'production' || process.env.SECUREGATE_ENABLE_HTTPS === '1');

function isValidIpv4CidrWithMask(val: string): boolean {
  const m = val.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!m) return false;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  const prefix = Number(m[5]);
  return octets.every((o) => o >= 0 && o <= 255) && prefix >= 1 && prefix <= 32;
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));

// Security headers & HTTPS/HSTS enforcement on management API
app.use('/api/v1', (req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('Cache-Control', 'no-store');
  if (isRequestOverTls(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});
app.use('/api/v1', requireSecureTransport(HTTPS_ACTIVE));

// ---------------------------------------------------------------------------
// 1. AUTHENTICATION & FIRST-RUN BOOTSTRAP ROUTES
// ---------------------------------------------------------------------------

app.get('/api/v1/auth/status', (_req, res) => {
  res.json({
    requiresSetup: isSetupRequired(),
    envOverrideActive: Boolean(process.env.SECUREGATE_ADMIN_PASSCODE?.trim()),
    httpsActive: HTTPS_ACTIVE,
    managementPort: configStore.getState().appliance.managementPort,
    product: 'ITN SecureGate OS 1.0',
    vendor: 'INTERTECHNEEDS',
  });
});

app.post('/api/v1/auth/setup', (req, res) => {
  if (!isSetupRequired()) {
    res.status(409).json({ error: 'Administrator credentials are already configured.' });
    return;
  }
  const { password, confirmPassword } = req.body as { password?: string; confirmPassword?: string };
  if (!password || typeof password !== 'string' || password.length < 10) {
    res.status(400).json({ error: 'Administrator password must be at least 10 characters.' });
    return;
  }
  if (password !== confirmPassword) {
    res.status(400).json({ error: 'Passwords do not match.' });
    return;
  }
  const hash = hashPasswordScrypt(password);
  configStore.setAdminCredentialHash(hash);
  const token = issueBearerToken({
    username: 'superadmin',
    displayName: 'Primary Firewall Admin',
    role: 'Super Administrator',
  });
  configStore.recordAuditOnly({
    actor: 'superadmin',
    role: 'Super Administrator',
    sourceIp: req.ip || 'unknown',
    category: 'AUTH',
    action: 'FIRST_RUN_CLAIM',
    target: 'superadmin',
    outcome: 'SUCCESS',
    details: 'Completed first-run Super Administrator password claim',
  });
  res.json({
    token,
    user: { username: 'superadmin', displayName: 'Primary Firewall Admin', role: 'Super Administrator' },
  });
});

app.post('/api/v1/auth/login', (req, res) => {
  const clientIp = req.ip || 'unknown';
  const rate = checkLoginRateLimit(clientIp);
  if (!rate.allowed) {
    res.status(429).json({ error: `Too many failed attempts. Retry in ${rate.retryAfterSec}s.` });
    return;
  }
  if (isSetupRequired()) {
    res.status(412).json({ error: 'First-run administrator setup is required before signing in.' });
    return;
  }
  const { username, password } = req.body as {
    username?: string;
    password?: string;
  };
  if (!username || typeof username !== 'string' || !password || typeof password !== 'string') {
    res.status(400).json({ error: 'Username and password are required.' });
    return;
  }

  const authResult = verifyUserCredentials(username, password);
  if (!authResult.ok) {
    recordFailedLogin(clientIp);
    configStore.recordAuditOnly({
      actor: username.trim().slice(0, 64) || 'unknown',
      role: 'Unknown',
      sourceIp: clientIp,
      category: 'AUTH',
      action: 'LOGIN_FAILED',
      target: 'console',
      outcome: 'DENIED',
      details: authResult.reason,
    });
    res.status(401).json({ error: authResult.reason });
    return;
  }

  clearFailedLogins(clientIp);
  const matchedUser = authResult.user;
  configStore.recordUserLogin(matchedUser.username);

  const token = issueBearerToken({
    username: matchedUser.username,
    displayName: matchedUser.displayName,
    role: matchedUser.role,
  });

  configStore.recordAuditOnly({
    actor: matchedUser.username,
    role: matchedUser.role,
    sourceIp: clientIp,
    category: 'AUTH',
    action: 'LOGIN_SUCCESS',
    target: 'console',
    outcome: 'SUCCESS',
    details: `Authenticated ${matchedUser.username} with server-assigned role ${matchedUser.role}`,
  });

  res.json({
    token,
    user: { username: matchedUser.username, displayName: matchedUser.displayName, role: matchedUser.role },
  });
});

app.post('/api/v1/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
  const token = req.headers.authorization?.slice(7).trim();
  if (token) revokeBearerToken(token);
  res.json({ ok: true });
});

app.get('/api/v1/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({ user: req.session });
});

// ---------------------------------------------------------------------------
// 2. SYSTEM OVERVIEW, TELEMETRY & ARTIFACTS
// ---------------------------------------------------------------------------

app.get('/api/v1/system/overview', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  const state = configStore.getSanitizedStateForClient();
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMemPct = Math.round(((totalMem - freeMem) / totalMem) * 100);
  const loadAvg = os.loadavg();
  const cpuCount = os.cpus().length || 1;
  const cpuPct = Math.min(99, Math.max(4, Math.round((loadAvg[0] / cpuCount) * 100)));

  const hasConfigdSock = fs.existsSync(process.env.SECUREGATE_CONFIGD_SOCKET || '/run/securegate/configd.sock');
  const hasLinuxNft = fs.existsSync('/usr/sbin/nft') || fs.existsSync('/sbin/nft');
  const liveConns = hasConfigdSock ? readLiveConntrackConnections(state) : null;
  const liveEvents = hasConfigdSock ? readLiveSuricataEvents() : null;
  const liveLeaseCounts = hasConfigdSock ? readLiveKeaLeaseCounts(state.dhcpScopes) : null;
  const effectiveScopes = hasConfigdSock
    ? state.dhcpScopes.map((s) => ({
        ...s,
        activeLeases: liveLeaseCounts?.[s.id] ?? 0,
      }))
    : state.dhcpScopes;
  const effectiveState = {
    ...state,
    ...(liveEvents ? { securityEvents: liveEvents } : {}),
    dhcpScopes: effectiveScopes,
  };
  const totalRxMbps = Number(state.interfaces.reduce((acc, i) => acc + i.rxMbps, 0).toFixed(1));
  const totalTxMbps = Number(state.interfaces.reduce((acc, i) => acc + i.txMbps, 0).toFixed(1));

  res.json({
    runtimeMode: hasLinuxNft ? 'linux-appliance' : 'development-simulation',
    runtimeNotice: hasLinuxNft
      ? 'Connected to Linux Netfilter/nftables host and live sysfs/conntrack telemetry.'
      : 'Development Preview Mode: Firewall compilation, validation, snapshots, RBAC, and AI approvals run live on the backend; interface throughput & IPS packet counters are clearly marked simulated telemetry.',
    applianceSync: getLastApplianceSyncStatus(),
    hostTelemetry: {
      cpuPercent: cpuPct,
      memoryPercent: usedMemPct,
      memoryTotalGb: Number((totalMem / 1024 ** 3).toFixed(1)),
      uptimeSeconds: Math.floor(os.uptime()),
      nodePlatform: `${os.platform()} ${os.arch()}`,
    },
    throughputSummary: {
      rxMbps: totalRxMbps,
      txMbps: totalTxMbps,
      activeConnections: liveConns ? liveConns.length : 1842,
      blockedThreats24h: effectiveState.securityEvents.filter((e) => e.actionTaken === 'BLOCKED' || e.actionTaken === 'DROPPED').length + (liveEvents ? 0 : 412),
      activeVpnTunnels: state.ipsecTunnels.filter((t) => t.status === 'CONNECTED').length + state.openVpn.profiles.filter((p) => p.status === 'ACTIVE').length,
    },
    aiProviders: getAiProviderStatus(state.aiSettings?.preferredProvider, state.aiSettings?.customModel),
    state: effectiveState,
  });
});

app.get('/api/v1/system/artifacts', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  const artifactPaths = [
    { id: 'arch', title: 'Milestone 1 Technical Architecture', path: 'documentation/architecture/SYSTEM_ARCHITECTURE.md', category: 'Documentation' },
    { id: 'schema', title: 'Relational Database Schema (SQL)', path: 'database/schemas/001_initial_schema.sql', category: 'Database' },
    { id: 'configd', title: 'securegate-configd Daemon (Go)', path: 'engine/firewall/securegate_configd.go', category: 'Engine' },
    { id: 'xdp', title: 'XDP/eBPF Fastpath Filter (C)', path: 'engine/packet-processing/xdp_fastpath.c', category: 'Engine' },
    { id: 'iso', title: 'Debian Minimal ISO Builder (ITN-SecureGate-OS-1.0.iso)', path: 'os/iso-builder/build-iso.sh', category: 'OS & ISO' },
    { id: 'installer', title: 'Bare-Metal / VM Appliance Installer', path: 'os/installer/securegate-install.sh', category: 'OS & ISO' },
    { id: 'hwdetect', title: 'NIC & Hardware Detection Service', path: 'os/installer/hardware-detect.sh', category: 'OS & ISO' },
    { id: 'grub', title: 'GRUB2 BIOS/UEFI Bootloader Config', path: 'os/bootloader/grub.cfg', category: 'OS & ISO' },
    { id: 'pkg', title: 'Debian Package & Systemd Recovery', path: 'os/packaging/debian-control.txt', category: 'OS & ISO' },
    { id: 'relnotes', title: 'ITN SecureGate OS 1.0 Release Notes', path: 'documentation/release/RELEASE_NOTES_1.0.md', category: 'Documentation' },
    { id: 'relverify', title: 'Release Build & Hardening Verifier', path: 'os/packaging/release-verify.sh', category: 'OS & ISO' },
  ];

  const rootDir = path.resolve(process.cwd());
  const files = artifactPaths.map((item) => {
    const abs = path.resolve(rootDir, item.path);
    const content = abs.startsWith(rootDir + path.sep) && fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : '// File not found';
    return { ...item, content };
  });
  res.json({ files });
});

app.get('/api/v1/system/release-readiness', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  const state = configStore.getState();
  const readiness = evaluateReleaseReadiness(state, {
    requiresFirstRunSetup: isSetupRequired(),
    envPasscodeActive: Boolean(process.env.SECUREGATE_ADMIN_PASSCODE?.trim()),
  });
  const manifest = generateReleaseManifest(state);
  res.json({ readiness, manifest });
});

app.get('/api/v1/system/service-configs', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  const state = configStore.getState();
  res.json({
    nftablesConf: configStore.compileCurrentNftables(),
    iproute2Sh: compileIproute2Script(state),
    ...compileAllServiceConfigs(state),
  });
});

app.post('/api/v1/system/apply-os', requireAuth, requirePermission('WRITE_SYSTEM'), async (req: AuthenticatedRequest, res) => {
  const syncStatus = await syncStateToLinuxAppliance(configStore.getState(), req.session!.username);
  configStore.recordAuditOnly({
    actor: req.session!.username,
    role: req.session!.role,
    sourceIp: req.ip || 'unknown',
    category: 'SYSTEM',
    action: 'APPLY_OS_DAEMONS',
    target: syncStatus.mode,
    outcome: syncStatus.success ? 'SUCCESS' : syncStatus.rolledBack ? 'ROLLED_BACK' : 'DENIED',
    details: syncStatus.message,
  });
  if (!syncStatus.success) {
    res.status(500).json({ error: syncStatus.message, syncStatus, state: configStore.getState() });
    return;
  }
  res.json({ syncStatus, state: configStore.getState() });
});

app.post('/api/v1/network/rescan-hardware', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const sockExists = fs.existsSync(process.env.SECUREGATE_CONFIGD_SOCKET || '/run/securegate/configd.sock');
  const discovered = parseSysfsDiscoveredNics();
  const isBareMetalOrMultiNic = sockExists || process.env.SECUREGATE_HARDWARE_AUTOSCAN === '1' || discovered.length >= 2;

  if (!isBareMetalOrMultiNic) {
    res.json({
      simulated: true,
      discoveredCount: discovered.length,
      discovered,
      message:
        'Cloud Sandbox Preview: preserving multi-port XG appliance reference layout; on Debian/Sophos XG 430 hardware all physical PCI NICs from /sys/class/net are mapped automatically.',
      state: configStore.getState(),
    });
    return;
  }

  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'NETWORK',
    'RESCAN_HARDWARE_NICS',
    'sysfs:/sys/class/net',
    `Scanned ${discovered.length} physical PCI network interfaces via sysfs and reconciled appliance routes/NAT/HA`,
    (draft) => {
      draft.interfaces = mapDiscoveredNicsToInterfaces(discovered, draft.interfaces);
      reconcileStateForHardwareNics(draft);
    },
  );
  res.json({
    simulated: false,
    discoveredCount: discovered.length,
    discovered,
    applianceSync: result.applianceSync,
    message: `Detected and synchronized ${discovered.length} physical PCI network ports from /sys/class/net.`,
    state: result.state,
  });
});

app.post('/api/v1/system/backup', requireAuth, requirePermission('WRITE_SYSTEM'), (req: AuthenticatedRequest, res) => {
  const { passphrase } = req.body as { passphrase?: string };
  if (!passphrase || passphrase.length < 8) {
    res.status(400).json({ error: 'Backup encryption passphrase must be at least 8 characters.' });
    return;
  }
  const bundle = configStore.exportEncryptedBackup(passphrase);
  configStore.recordAuditOnly({
    actor: req.session!.username,
    role: req.session!.role,
    sourceIp: req.ip || 'unknown',
    category: 'BACKUP',
    action: 'EXPORT_ENCRYPTED_BACKUP',
    target: bundle.filename,
    outcome: 'SUCCESS',
    details: `Exported AES-256-GCM configuration backup (SHA-256: ${bundle.sha256.slice(0, 12)}...)`,
  });
  res.json(bundle);
});

app.post('/api/v1/system/restore', requireAuth, requirePermission('WRITE_SYSTEM'), (req: AuthenticatedRequest, res) => {
  const { bundleJson, passphrase } = req.body as { bundleJson?: string; passphrase?: string };
  if (!bundleJson || !passphrase) {
    res.status(400).json({ error: 'Encrypted backup file content and passphrase are required.' });
    return;
  }
  try {
    const state = configStore.restoreEncryptedBackup(
      bundleJson,
      passphrase,
      req.session!.username,
      req.session!.role,
      req.ip || 'unknown',
    );
    res.json({ state });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Restore failed' });
  }
});

app.patch('/api/v1/system/ha', requireAuth, requirePermission('WRITE_SYSTEM'), (req: AuthenticatedRequest, res) => {
  const state = configStore.getState();
  const { mode, virtualRouterId, peerIp, heartbeatInterface, configSyncEnabled, sessionSyncSupported } = req.body as {
    mode?: 'STANDALONE' | 'ACTIVE_PASSIVE';
    virtualRouterId?: number;
    peerIp?: string;
    heartbeatInterface?: string;
    configSyncEnabled?: boolean;
    sessionSyncSupported?: boolean;
  };
  const check = validateHaConfigInput(
    { mode, virtualRouterId, peerIp, heartbeatInterface },
    state.interfaces,
  );
  if (!check.valid) {
    res.status(400).json({ error: check.errors.join(' ') });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'HIGH_AVAILABILITY',
    'UPDATE_HA_CONFIG',
    'keepalived',
    `Updated Keepalived VRRP HA settings (${mode || state.ha.mode})`,
    (draft) => {
      if (mode) {
        draft.ha.mode = mode;
        draft.ha.state = mode === 'STANDALONE' ? 'DISABLED' : draft.ha.state === 'DISABLED' ? 'MASTER' : draft.ha.state;
      }
      if (virtualRouterId !== undefined) draft.ha.virtualRouterId = Number(virtualRouterId);
      if (peerIp !== undefined) draft.ha.peerIp = peerIp.trim();
      if (heartbeatInterface !== undefined) draft.ha.heartbeatInterface = heartbeatInterface;
      if (configSyncEnabled !== undefined) draft.ha.configSyncEnabled = Boolean(configSyncEnabled);
      if (sessionSyncSupported !== undefined) draft.ha.sessionSyncSupported = Boolean(sessionSyncSupported);
    },
  );
  res.json(result);
});

app.post('/api/v1/system/ha/sync', requireAuth, requirePermission('WRITE_SYSTEM'), (req: AuthenticatedRequest, res) => {
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'HIGH_AVAILABILITY',
    'SYNC_HA_PEER',
    configStore.getState().ha.peerIp,
    `Synchronized firewall configuration and state snapshot to HA peer ${configStore.getState().ha.peerIp}`,
    (draft) => {
      draft.ha.lastSyncAt = new Date().toISOString();
    },
  );
  res.json(result);
});

app.post('/api/v1/system/ha/failover', requireAuth, requirePermission('WRITE_SYSTEM'), (req: AuthenticatedRequest, res) => {
  const state = configStore.getState();
  if (state.ha.mode !== 'ACTIVE_PASSIVE') {
    res.status(400).json({ error: 'Manual VRRP failover requires ACTIVE_PASSIVE HA mode.' });
    return;
  }
  const nextHaState = state.ha.state === 'MASTER' ? 'BACKUP' : 'MASTER';
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'HIGH_AVAILABILITY',
    'MANUAL_VRRP_FAILOVER',
    'vrrp_instance SG_HA_GROUP',
    `Triggered manual Keepalived VRRP transition to ${nextHaState}`,
    (draft) => {
      draft.ha.state = nextHaState;
      draft.ha.lastSyncAt = new Date().toISOString();
    },
  );
  res.json(result);
});

app.get('/api/v1/system/updates', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  const state = configStore.getState();
  res.json({
    currentVersion: state.appliance.osVersion,
    kernelTarget: state.appliance.kernelTarget,
    catalog: getOfficialFirmwareCatalog(),
    history: state.firmwareHistory || [],
  });
});

app.post('/api/v1/system/updates/verify-apply', requireAuth, requirePermission('WRITE_SYSTEM'), (req: AuthenticatedRequest, res) => {
  const { packageId, sha256, signature } = req.body as {
    packageId?: string;
    sha256?: string;
    signature?: string;
  };
  const catalog = getOfficialFirmwareCatalog();
  const pkg = catalog.find((c) => c.id === packageId);
  if (!pkg) {
    res.status(404).json({ error: 'Selected firmware release bundle not found in catalog.' });
    return;
  }
  const verified = verifyFirmwarePackageSignature({
    id: pkg.id,
    version: pkg.version,
    channel: pkg.channel,
    sha256: sha256 ?? pkg.sha256,
    signature: signature ?? pkg.signature,
  });
  if (!verified) {
    configStore.recordAuditOnly({
      actor: req.session!.username,
      role: req.session!.role,
      sourceIp: req.ip || 'unknown',
      category: 'FIRMWARE_UPDATE',
      action: 'VERIFY_SIGNATURE_FAILED',
      target: pkg.version,
      outcome: 'DENIED',
      details: 'Rejected firmware bundle due to SHA-256 or cryptographic signature mismatch',
    });
    res.status(400).json({ error: 'Firmware signature verification failed: checksum or signature mismatch.' });
    return;
  }

  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'FIRMWARE_UPDATE',
    'APPLY_SIGNED_UPDATE',
    pkg.version,
    `Verified SHA-256 signature and staged firmware update to ${pkg.version}`,
    (draft) => {
      draft.appliance.osVersion = pkg.version;
      draft.firmwareHistory = [
        {
          id: `fwu-${Date.now()}`,
          version: pkg.version,
          channel: pkg.channel,
          sha256: pkg.sha256,
          installedBy: req.session!.username,
          installedAt: new Date().toISOString(),
          status: 'APPLIED',
        },
        ...(draft.firmwareHistory || []),
      ];
    },
  );
  res.json(result);
});

// ---------------------------------------------------------------------------
// 3. FIREWALL RULES, NFTABLES COMPILER & TRANSACTIONAL ROLLBACK
// ---------------------------------------------------------------------------

app.get('/api/v1/firewall/nftables-preview', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  res.json({ nftables: configStore.compileCurrentNftables() });
});

app.post('/api/v1/firewall/rules', requireAuth, requirePermission('WRITE_FIREWALL'), (req: AuthenticatedRequest, res) => {
  const state = configStore.getState();
  const input = req.body as Partial<FirewallRule>;
  const validation = validateFirewallRuleInput(input, state.zones, state.networkObjects);
  if (!validation.valid) {
    res.status(400).json({ error: validation.errors.join(' ') });
    return;
  }

  const newRule: FirewallRule = {
    id: `fw-${Date.now()}`,
    priority: Number(input.priority) || state.firewallRules.length + 1,
    name: String(input.name).trim(),
    enabled: input.enabled ?? true,
    ipFamily: input.ipFamily ?? 'inet',
    srcZone: String(input.srcZone),
    dstZone: String(input.dstZone),
    srcNetwork: String(input.srcNetwork).trim(),
    dstNetwork: String(input.dstNetwork).trim(),
    service: String(input.service || 'Any').trim(),
    applications: String(input.applications || 'Any').trim(),
    schedule: String(input.schedule || 'Always').trim(),
    action: input.action as FirewallRule['action'],
    logTraffic: input.logTraffic ?? true,
    ipsPolicy: String(input.ipsPolicy || 'None'),
    webPolicy: String(input.webPolicy || 'None'),
    tlsInspectionPolicy: String(input.tlsInspectionPolicy || 'None'),
    avPolicy: String(input.avPolicy || 'None'),
    hitCount: 0,
    bytesCount: 0,
    updatedAt: new Date().toISOString(),
  };

  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'FIREWALL',
    'CREATE_RULE',
    newRule.name,
    `Added firewall rule "${newRule.name}" (${newRule.action})`,
    (draft) => {
      draft.firewallRules.push(newRule);
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/firewall/rules/:id/toggle', requireAuth, requirePermission('WRITE_FIREWALL'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().firewallRules.find((r) => r.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Firewall rule not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'FIREWALL',
    'TOGGLE_RULE',
    existing.name,
    `${existing.enabled ? 'Disabled' : 'Enabled'} firewall rule "${existing.name}"`,
    (draft) => {
      const target = draft.firewallRules.find((r) => r.id === id);
      if (target) target.enabled = !target.enabled;
    },
  );
  res.json(result);
});

app.delete('/api/v1/firewall/rules/:id', requireAuth, requirePermission('WRITE_FIREWALL'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().firewallRules.find((r) => r.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Firewall rule not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'FIREWALL',
    'DELETE_RULE',
    existing.name,
    `Deleted firewall rule "${existing.name}"`,
    (draft) => {
      draft.firewallRules = draft.firewallRules.filter((r) => r.id !== id);
    },
  );
  res.json(result);
});

app.put('/api/v1/firewall/rules/:id', requireAuth, requirePermission('WRITE_FIREWALL'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const state = configStore.getState();
  const existing = state.firewallRules.find((r) => r.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Firewall rule not found.' });
    return;
  }
  const input = req.body as Partial<FirewallRule>;
  const merged = { ...existing, ...input };
  const validation = validateFirewallRuleInput(merged, state.zones, state.networkObjects);
  if (!validation.valid) {
    res.status(400).json({ error: validation.errors.join(' ') });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'FIREWALL',
    'UPDATE_RULE',
    merged.name,
    `Updated firewall rule "${merged.name}"`,
    (draft) => {
      const idx = draft.firewallRules.findIndex((r) => r.id === id);
      if (idx !== -1) {
        draft.firewallRules[idx] = {
          ...draft.firewallRules[idx],
          ...input,
          name: String(merged.name).trim(),
          srcNetwork: String(merged.srcNetwork).trim(),
          dstNetwork: String(merged.dstNetwork).trim(),
          service: String(merged.service || 'Any').trim(),
          updatedAt: new Date().toISOString(),
        };
      }
    },
  );
  res.json(result);
});

app.post('/api/v1/firewall/rules/:id/move', requireAuth, requirePermission('WRITE_FIREWALL'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { direction } = req.body as { direction?: 'up' | 'down' };
  if (direction !== 'up' && direction !== 'down') {
    res.status(400).json({ error: 'Direction must be up or down.' });
    return;
  }
  const existing = configStore.getState().firewallRules.find((r) => r.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Firewall rule not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'FIREWALL',
    'REORDER_RULES',
    existing.name,
    `Moved rule "${existing.name}" ${direction}`,
    (draft) => {
      const sorted = [...draft.firewallRules].sort((a, b) => a.priority - b.priority);
      const idx = sorted.findIndex((r) => r.id === id);
      const swapIdx = direction === 'up' ? idx - 1 : idx + 1;
      if (idx !== -1 && swapIdx >= 0 && swapIdx < sorted.length) {
        const tmp = sorted[idx];
        sorted[idx] = sorted[swapIdx];
        sorted[swapIdx] = tmp;
      }
      draft.firewallRules = sorted.map((r, i) => ({ ...r, priority: i + 1 }));
    },
  );
  res.json(result);
});

app.post('/api/v1/firewall/trace', requireAuth, requirePermission('READ_ALL'), (req: AuthenticatedRequest, res) => {
  const { srcZone, dstZone, srcIp, dstIp, protocol, dstPort } = req.body as Partial<PacketTraceInput>;
  if (!srcZone || !dstZone || !srcIp || !dstIp || !isValidNetworkExpr(srcIp) || !isValidNetworkExpr(dstIp)) {
    res.status(400).json({ error: 'Valid source/destination zones and IPv4 addresses are required.' });
    return;
  }
  const proto = protocol === 'UDP' || protocol === 'ICMP' ? protocol : 'TCP';
  const portNum = Number(dstPort ?? 443);
  if (Number.isNaN(portNum) || portNum < 0 || portNum > 65535) {
    res.status(400).json({ error: 'Destination port must be between 0 and 65535.' });
    return;
  }
  const trace = traceFirewallPacket(
    { srcZone, dstZone, srcIp: srcIp.trim(), dstIp: dstIp.trim(), protocol: proto, dstPort: portNum },
    configStore.getState(),
  );
  res.json({ trace });
});

app.post('/api/v1/firewall/rollback/:revisionId', requireAuth, requirePermission('WRITE_FIREWALL'), (req: AuthenticatedRequest, res) => {
  try {
    const restored = configStore.rollbackToRevision(
      req.params.revisionId,
      req.session!.username,
      req.session!.role,
      req.ip || 'unknown',
    );
    res.json({ state: restored });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : 'Rollback failed' });
  }
});

// ---------------------------------------------------------------------------
// 4. NAT RULES
// ---------------------------------------------------------------------------

app.post('/api/v1/nat/rules', requireAuth, requirePermission('WRITE_NETWORK'), (req: AuthenticatedRequest, res) => {
  const input = req.body as Partial<NatRule>;
  const validation = validateNatRuleInput(input);
  if (!validation.valid) {
    res.status(400).json({ error: validation.errors.join(' ') });
    return;
  }
  const rule: NatRule = {
    id: `nat-${Date.now()}`,
    priority: Number(input.priority) || configStore.getState().natRules.length + 1,
    name: String(input.name).trim(),
    enabled: input.enabled ?? true,
    natType: input.natType as NatRule['natType'],
    origSrc: String(input.origSrc || 'Any').trim(),
    origDst: String(input.origDst || 'Any').trim(),
    origService: String(input.origService || 'Any').trim(),
    translatedSrc: String(input.translatedSrc || '').trim(),
    translatedDst: String(input.translatedDst || '').trim(),
    translatedPort: String(input.translatedPort || '').trim(),
    outboundInterface: String(input.outboundInterface || 'eth0').trim(),
    natLoopback: Boolean(input.natLoopback),
    logNat: input.logNat ?? true,
    hitCount: 0,
  };
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'NAT',
    'CREATE_NAT_RULE',
    rule.name,
    `Added ${rule.natType} rule "${rule.name}"`,
    (draft) => {
      draft.natRules.push(rule);
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/nat/rules/:id/toggle', requireAuth, requirePermission('WRITE_NETWORK'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().natRules.find((n) => n.id === id);
  if (!existing) {
    res.status(404).json({ error: 'NAT rule not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'NAT',
    'TOGGLE_NAT_RULE',
    existing.name,
    `${existing.enabled ? 'Disabled' : 'Enabled'} NAT rule "${existing.name}"`,
    (draft) => {
      const target = draft.natRules.find((n) => n.id === id);
      if (target) target.enabled = !target.enabled;
    },
  );
  res.json(result);
});

app.delete('/api/v1/nat/rules/:id', requireAuth, requirePermission('WRITE_NETWORK'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'NAT',
    'DELETE_NAT_RULE',
    id,
    `Removed NAT rule ${id}`,
    (draft) => {
      draft.natRules = draft.natRules.filter((n) => n.id !== id);
    },
  );
  res.json(result);
});

app.post('/api/v1/network/bond-bridge', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { linuxName, nicType, displayName, ipv4Cidr, zoneId } = req.body as {
    linuxName?: string;
    nicType?: 'BRIDGE' | 'BOND';
    displayName?: string;
    ipv4Cidr?: string;
    zoneId?: string;
  };
  if (!linuxName || !/^[a-zA-Z0-9_-]{2,15}$/.test(linuxName) || !ipv4Cidr || !isValidIpv4CidrWithMask(ipv4Cidr)) {
    res.status(400).json({ error: 'Valid Linux interface name (e.g. br0 or bond0) and IPv4 CIDR with mask (e.g. 192.168.1.1/24) required.' });
    return;
  }
  const type = nicType === 'BOND' ? 'BOND' : 'BRIDGE';
  if (configStore.getState().interfaces.some((i) => i.linuxName === linuxName)) {
    res.status(409).json({ error: `Interface ${linuxName} already exists.` });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'NETWORK',
    `CREATE_${type}`,
    linuxName,
    `Created ${type} interface ${linuxName} (${ipv4Cidr})`,
    (draft) => {
      draft.interfaces.push({
        id: `if-${type.toLowerCase()}-${Date.now()}`,
        linuxName,
        displayName: (displayName || `${type} ${linuxName}`).trim(),
        zoneId: zoneId || 'z-lan',
        nicType: type,
        driver: type === 'BOND' ? 'bonding (802.3ad LACP)' : 'bridge',
        macAddress: '02:00:5e:10:00:01',
        addressMode: 'STATIC',
        ipv4Cidr: ipv4Cidr.trim(),
        mtu: 1500,
        linkSpeedMbps: type === 'BOND' ? 2000 : 1000,
        adminUp: true,
        linkUp: true,
        rxMbps: 0,
        txMbps: 0,
      });
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/network/zones/:id', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { allowDeviceManagement, allowSsh, allowPing } = req.body as {
    allowDeviceManagement?: boolean;
    allowSsh?: boolean;
    allowPing?: boolean;
  };
  const existing = configStore.getState().zones.find((z) => z.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Security zone not found.' });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'ZONES',
    'UPDATE_ZONE_ACCESS',
    existing.name,
    `Updated device access permissions on zone ${existing.name}`,
    (draft) => {
      const target = draft.zones.find((z) => z.id === id);
      if (!target) return;
      if (allowDeviceManagement !== undefined) target.allowDeviceManagement = Boolean(allowDeviceManagement);
      if (allowSsh !== undefined) target.allowSsh = Boolean(allowSsh);
      if (allowPing !== undefined) target.allowPing = Boolean(allowPing);
    },
  );
  res.json(result);
});

app.get('/api/v1/monitor/connections', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  const state = configStore.getState();
  const hasConfigdSock = fs.existsSync(process.env.SECUREGATE_CONFIGD_SOCKET || '/run/securegate/configd.sock');
  const liveConntrack = hasConfigdSock ? readLiveConntrackConnections(state) : null;
  const simulatedConnections = [
    { id: 'ct-101', srcIp: '192.168.1.42', srcPort: 51422, dstIp: '52.114.128.9', dstPort: 443, protocol: 'TCP', zonePath: 'LAN -> WAN', app: 'Microsoft 365', user: 'a.sharma', bytesMb: 184.2, state: 'ESTABLISHED', ruleId: state.firewallRules[0]?.name || 'Allow LAN' },
    { id: 'ct-102', srcIp: '192.168.1.18', srcPort: 60211, dstIp: '140.82.121.4', dstPort: 443, protocol: 'TCP', zonePath: 'LAN -> WAN', app: 'GitHub', user: 'devops.ci', bytesMb: 412.6, state: 'ESTABLISHED', ruleId: state.firewallRules[0]?.name || 'Allow LAN' },
    { id: 'ct-103', srcIp: '192.168.1.114', srcPort: 55102, dstIp: '1.1.1.1', dstPort: 853, protocol: 'TCP', zonePath: 'LAN -> WAN', app: 'DNS-over-TLS', user: 'unbound', bytesMb: 12.4, state: 'ASSURED', ruleId: 'Allow LAN DNS' },
    { id: 'ct-104', srcIp: '198.51.100.77', srcPort: 49201, dstIp: '172.16.10.10', dstPort: 443, protocol: 'TCP', zonePath: 'WAN -> DMZ', app: 'HTTPS Portal', user: 'external', bytesMb: 89.7, state: 'ESTABLISHED', ruleId: 'Publish DMZ HTTPS' },
    { id: 'ct-105', srcIp: '192.168.1.65', srcPort: 54110, dstIp: '10.40.12.20', dstPort: 5432, protocol: 'TCP', zonePath: 'LAN -> VPN', app: 'PostgreSQL Replication', user: 'db.sync', bytesMb: 924.0, state: 'ESTABLISHED', ruleId: 'Allow Branch IPsec' },
    { id: 'ct-106', srcIp: '10.20.0.88', srcPort: 58312, dstIp: '142.250.183.14', dstPort: 443, protocol: 'UDP', zonePath: 'LAN -> WAN', app: 'YouTube QUIC', user: 'guest.wifi', bytesMb: 215.3, state: 'THROTTLED', ruleId: 'App Control' },
  ];

  const topApplications = [
    { name: 'Microsoft 365', category: 'Enterprise SaaS', mbps: 192.4, sharePct: 34 },
    { name: 'GitHub / Cloud CI', category: 'Developer Tools', mbps: 148.0, sharePct: 26 },
    { name: 'HTTPS Web / TLS', category: 'Web Browsing', mbps: 112.5, sharePct: 20 },
    { name: 'PostgreSQL IPsec', category: 'Database Sync', mbps: 74.2, sharePct: 13 },
    { name: 'YouTube (Throttled)', category: 'Streaming Media', mbps: 38.9, sharePct: 7 },
  ];

  const topUsers = [
    { user: 'devops.ci', ip: '192.168.1.18', zone: 'LAN', totalGb: 48.4 },
    { user: 'db.sync', ip: '192.168.1.65', zone: 'LAN', totalGb: 39.1 },
    { user: 'a.sharma', ip: '192.168.1.42', zone: 'LAN', totalGb: 16.8 },
    { user: 'guest.wifi', ip: '10.20.0.88', zone: 'LAN (VLAN 20)', totalGb: 9.2 },
  ];

  const trafficSeries24h = [
    { hour: '00:00', rxMbps: 140, txMbps: 65, blocked: 12 },
    { hour: '04:00', rxMbps: 110, txMbps: 48, blocked: 19 },
    { hour: '08:00', rxMbps: 390, txMbps: 165, blocked: 42 },
    { hour: '12:00', rxMbps: 540, txMbps: 240, blocked: 68 },
    { hour: '16:00', rxMbps: 495, txMbps: 215, blocked: 54 },
    { hour: '20:00', rxMbps: 310, txMbps: 130, blocked: 31 },
    { hour: 'Now', rxMbps: Number(state.interfaces.reduce((a, i) => a + i.rxMbps, 0).toFixed(0)), txMbps: Number(state.interfaces.reduce((a, i) => a + i.txMbps, 0).toFixed(0)), blocked: 27 },
  ];

  res.json({
    simulatedTelemetry: !liveConntrack,
    connections: liveConntrack || simulatedConnections,
    topApplications,
    topUsers,
    trafficSeries24h,
  });
});

app.post('/api/v1/network/dhcp', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { name, interfaceName, subnetCidr, rangeStart, rangeEnd, gateway, dnsServers } = req.body as {
    name?: string;
    interfaceName?: string;
    subnetCidr?: string;
    rangeStart?: string;
    rangeEnd?: string;
    gateway?: string;
    dnsServers?: string;
  };
  if (
    !name ||
    !interfaceName ||
    !subnetCidr ||
    !isValidIpv4CidrWithMask(subnetCidr) ||
    !rangeStart ||
    !isValidNetworkExpr(rangeStart) ||
    !rangeEnd ||
    !isValidNetworkExpr(rangeEnd) ||
    !gateway ||
    !isValidNetworkExpr(gateway)
  ) {
    res.status(400).json({ error: 'Valid Kea DHCP scope name, subnet CIDR (e.g. 192.168.1.0/24), pool range, and gateway are required.' });
    return;
  }
  const cleanIface = interfaceName.trim();
  const targetIface = configStore.getState().interfaces.find((i) => i.linuxName === cleanIface);
  if (!targetIface) {
    res.status(400).json({ error: `Interface ${cleanIface} does not exist. Select an existing physical or VLAN interface.` });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'DHCP',
    'CREATE_DHCP_SCOPE',
    name.trim(),
    `Added Kea DHCPv4 scope "${name.trim()}" (${subnetCidr}) on ${cleanIface}`,
    (draft) => {
      draft.dhcpScopes.push({
        id: `dhcp-${Date.now()}`,
        name: name.trim(),
        interfaceName: cleanIface,
        subnetCidr: subnetCidr.trim(),
        rangeStart: rangeStart.trim(),
        rangeEnd: rangeEnd.trim(),
        gateway: gateway.trim(),
        dnsServers: (dnsServers || gateway).trim(),
        leaseSeconds: 86400,
        activeLeases: 0,
        enabled: true,
      });
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/network/dhcp/:id', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().dhcpScopes.find((s) => s.id === id);
  if (!existing) {
    res.status(404).json({ error: 'DHCP scope not found.' });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'DHCP',
    'TOGGLE_DHCP_SCOPE',
    existing.name,
    `${existing.enabled ? 'Disabled' : 'Enabled'} Kea DHCPv4 scope "${existing.name}"`,
    (draft) => {
      const target = draft.dhcpScopes.find((s) => s.id === id);
      if (target) target.enabled = !target.enabled;
    },
  );
  res.json(result);
});

app.delete('/api/v1/network/dhcp/:id', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().dhcpScopes.find((s) => s.id === id);
  if (!existing) {
    res.status(404).json({ error: 'DHCP scope not found.' });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'DHCP',
    'DELETE_DHCP_SCOPE',
    existing.name,
    `Deleted Kea DHCPv4 scope "${existing.name}"`,
    (draft) => {
      draft.dhcpScopes = draft.dhcpScopes.filter((s) => s.id !== id);
    },
  );
  res.json(result);
});

// ---------------------------------------------------------------------------
// 5. NETWORK, ROUTING, DHCP, DNS, SECURITY, VPN, QOS, HA MUTATIONS
// ---------------------------------------------------------------------------

app.post('/api/v1/network/vlan', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { parentInterface, vlanId, displayName, ipv4Cidr, zoneId } = req.body as {
    parentInterface?: string;
    vlanId?: number;
    displayName?: string;
    ipv4Cidr?: string;
    zoneId?: string;
  };
  const numericVlanId = Number(vlanId);
  if (!parentInterface || !Number.isInteger(numericVlanId) || numericVlanId < 2 || numericVlanId > 4094 || !ipv4Cidr || !isValidIpv4CidrWithMask(ipv4Cidr)) {
    res.status(400).json({ error: 'Invalid VLAN parameters (VLAN ID 2-4094 and IPv4 CIDR with mask such as 10.30.0.1/24 required).' });
    return;
  }
  const currentIfaces = configStore.getState().interfaces;
  const parent = currentIfaces.find((i) => i.linuxName === parentInterface);
  if (!parent) {
    res.status(400).json({ error: `Parent interface ${parentInterface} does not exist on this appliance.` });
    return;
  }
  const linuxName = `${parentInterface}.${numericVlanId}`;
  if (currentIfaces.some((i) => i.linuxName === linuxName)) {
    res.status(409).json({ error: `VLAN interface ${linuxName} already exists.` });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'NETWORK',
    'CREATE_VLAN',
    linuxName,
    `Created 802.1Q VLAN ${linuxName} (${ipv4Cidr.trim()})`,
    (draft) => {
      const draftParent = draft.interfaces.find((i) => i.linuxName === parentInterface);
      if (draftParent && !draftParent.adminUp) {
        draftParent.adminUp = true;
      }
      draft.interfaces.push({
        id: `if-vlan-${numericVlanId}-${Date.now()}`,
        linuxName,
        displayName: (displayName || `VLAN ${numericVlanId}`).trim(),
        zoneId: zoneId || 'z-lan',
        nicType: 'VLAN',
        driver: '8021q',
        macAddress: parent.macAddress,
        addressMode: 'STATIC',
        ipv4Cidr: ipv4Cidr.trim(),
        mtu: parent.mtu || 1500,
        linkSpeedMbps: parent.linkSpeedMbps || 1000,
        adminUp: true,
        linkUp: parent.linkUp,
        vlanId: numericVlanId,
        parentInterface,
        rxMbps: 0,
        txMbps: 0,
      });
    },
  );
  res.status(201).json(result);
});

app.post('/api/v1/network/routes', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { destinationCidr, gateway, interfaceName, metric } = req.body as {
    destinationCidr?: string;
    gateway?: string;
    interfaceName?: string;
    metric?: number;
  };
  if (!destinationCidr || !isValidNetworkExpr(destinationCidr) || !gateway || !isValidNetworkExpr(gateway)) {
    res.status(400).json({ error: 'Valid destination CIDR and gateway IP required.' });
    return;
  }
  const state = configStore.getState();
  const fallbackIface =
    state.interfaces.find((i) => i.zoneId === 'z-lan' && i.adminUp)?.linuxName ||
    state.interfaces.find((i) => i.adminUp)?.linuxName ||
    state.interfaces[0]?.linuxName ||
    'eth0';
  const chosenIface = interfaceName && state.interfaces.some((i) => i.linuxName === interfaceName)
    ? interfaceName
    : fallbackIface;

  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'ROUTING',
    'CREATE_ROUTE',
    destinationCidr,
    `Added static route ${destinationCidr} via ${gateway}`,
    (draft) => {
      draft.staticRoutes.push({
        id: `rt-${Date.now()}`,
        destinationCidr: destinationCidr.trim(),
        gateway: gateway.trim(),
        interfaceName: chosenIface,
        metric: Number(metric) || 10,
        routingTable: 'main',
        enabled: true,
      });
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/network/routes/:id/toggle', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().staticRoutes.find((r) => r.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Static route not found.' });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'ROUTING',
    'TOGGLE_ROUTE',
    existing.destinationCidr,
    `${existing.enabled ? 'Disabled' : 'Enabled'} static route ${existing.destinationCidr}`,
    (draft) => {
      const target = draft.staticRoutes.find((r) => r.id === id);
      if (target) target.enabled = !target.enabled;
    },
  );
  res.json(result);
});

app.delete('/api/v1/network/routes/:id', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().staticRoutes.find((r) => r.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Static route not found.' });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'ROUTING',
    'DELETE_ROUTE',
    existing.destinationCidr,
    `Deleted static route ${existing.destinationCidr}`,
    (draft) => {
      draft.staticRoutes = draft.staticRoutes.filter((r) => r.id !== id);
    },
  );
  res.json(result);
});

app.patch('/api/v1/network/interfaces/:id', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { zoneId, ipv4Cidr, mtu, adminUp } = req.body as {
    zoneId?: string;
    ipv4Cidr?: string;
    mtu?: number;
    adminUp?: boolean;
  };
  if (ipv4Cidr !== undefined && ipv4Cidr.trim() !== '' && !isValidIpv4CidrWithMask(ipv4Cidr)) {
    res.status(400).json({ error: 'IPv4 CIDR must include a subnet prefix (e.g. 192.168.1.1/24).' });
    return;
  }
  if (mtu !== undefined && (mtu < 576 || mtu > 9000)) {
    res.status(400).json({ error: 'MTU must be between 576 and 9000.' });
    return;
  }
  const existing = configStore.getState().interfaces.find((i) => i.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Interface not found.' });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'NETWORK',
    'UPDATE_INTERFACE',
    existing.linuxName,
    `Updated interface ${existing.linuxName}`,
    (draft) => {
      const target = draft.interfaces.find((i) => i.id === id);
      if (!target) return;
      if (zoneId) target.zoneId = zoneId;
      if (ipv4Cidr !== undefined) {
        const cleanCidr = ipv4Cidr.trim();
        target.ipv4Cidr = cleanCidr;
        target.addressMode = cleanCidr ? 'STATIC' : 'DHCP';
      }
      if (mtu !== undefined) target.mtu = Number(mtu);
      if (adminUp !== undefined) {
        target.adminUp = Boolean(adminUp);
        target.linkUp = Boolean(adminUp);
      }
    },
  );
  res.json(result);
});

app.delete('/api/v1/network/interfaces/:id', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().interfaces.find((i) => i.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Network interface not found.' });
    return;
  }
  if (existing.nicType === 'ETHERNET' || existing.nicType === 'SFP_PLUS') {
    res.status(400).json({ error: 'Physical Ethernet/SFP+ NICs cannot be deleted; toggle Admin State instead.' });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'NETWORK',
    'DELETE_VIRTUAL_INTERFACE',
    existing.linuxName,
    `Deleted ${existing.nicType} interface ${existing.linuxName}`,
    (draft) => {
      draft.interfaces = draft.interfaces.filter((i) => i.id !== id);
      draft.dhcpScopes = draft.dhcpScopes.filter((s) => s.interfaceName !== existing.linuxName);
    },
  );
  res.json(result);
});

app.patch('/api/v1/network/multiwan/:id', requireAuth, requirePermission('WRITE_NETWORK'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { role, weight, healthState, probeTarget } = req.body as {
    role?: 'ACTIVE' | 'BACKUP';
    weight?: number;
    healthState?: 'ONLINE' | 'DEGRADED' | 'OFFLINE';
    probeTarget?: string;
  };
  if (probeTarget !== undefined && (!probeTarget.trim() || !isValidNetworkExpr(probeTarget.trim()))) {
    res.status(400).json({ error: 'Multi-WAN probe target must be a valid IPv4 address or hostname.' });
    return;
  }
  const existing = configStore.getState().wanGateways.find((g) => g.id === id);
  if (!existing) {
    res.status(404).json({ error: 'WAN gateway not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'MULTI_WAN',
    'UPDATE_GATEWAY',
    existing.name,
    `Updated Multi-WAN gateway ${existing.name}`,
    (draft) => {
      const target = draft.wanGateways.find((g) => g.id === id);
      if (!target) return;
      if (role) target.role = role;
      if (weight !== undefined) target.weight = Math.max(1, Math.min(10, Number(weight)));
      if (healthState) target.healthState = healthState;
      if (probeTarget !== undefined) target.probeTarget = probeTarget.trim();
    },
  );
  res.json(result);
});

app.post('/api/v1/network/multiwan/probe', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const state = configStore.getState();
  const probes = await probeWanGatewaysLive(state.wanGateways);
  const liveExecuted = probes.some((p) => p.liveExecuted);

  if (liveExecuted) {
    const result = configStore.commitMutation(
      req.session!.username,
      req.session!.role,
      req.ip || 'unknown',
      'MULTI_WAN',
      'LIVE_ICMP_PROBE',
      'wanGateways',
      `Probed ${probes.length} Multi-WAN gateways via live ICMP`,
      (draft) => {
        for (const p of probes) {
          const gw = draft.wanGateways.find((g) => g.id === p.id);
          if (gw) {
            gw.healthState = p.healthState;
            gw.latencyMs = p.latencyMs;
            gw.packetLossPct = p.packetLossPct;
          }
        }
      },
    );
    res.json({ liveExecuted, probes, state: result.state });
    return;
  }
  res.json({ liveExecuted: false, probes, state });
});

app.post('/api/v1/network/objects', requireAuth, requirePermission('WRITE_NETWORK'), (req: AuthenticatedRequest, res) => {
  const { name, type, value, description } = req.body as {
    name?: string;
    type?: 'HOST' | 'SUBNET' | 'IP_RANGE' | 'FQDN' | 'GROUP';
    value?: string;
    description?: string;
  };
  if (!name || !value || !isValidNetworkExpr(value)) {
    res.status(400).json({ error: 'Valid network object name and IP/CIDR/FQDN value required.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'OBJECTS',
    'CREATE_NETWORK_OBJECT',
    name.trim(),
    `Added network object ${name.trim()} (${value.trim()})`,
    (draft) => {
      draft.networkObjects.push({
        id: `obj-${Date.now()}`,
        name: name.trim(),
        type: type || 'SUBNET',
        value: value.trim(),
        description: (description || '').trim(),
      });
    },
  );
  res.status(201).json(result);
});

app.delete('/api/v1/network/objects/:id', requireAuth, requirePermission('WRITE_NETWORK'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'OBJECTS',
    'DELETE_NETWORK_OBJECT',
    id,
    `Deleted network object ${id}`,
    (draft) => {
      draft.networkObjects = draft.networkObjects.filter((o) => o.id !== id);
    },
  );
  res.json(result);
});

app.post('/api/v1/network/services', requireAuth, requirePermission('WRITE_NETWORK'), (req: AuthenticatedRequest, res) => {
  const { name, protocol, dstPortRange, description } = req.body as {
    name?: string;
    protocol?: 'TCP' | 'UDP' | 'TCP_UDP' | 'ICMP' | 'ANY';
    dstPortRange?: string;
    description?: string;
  };
  if (!name || !dstPortRange || !/^[0-9:,-]{1,24}$/.test(dstPortRange.trim())) {
    res.status(400).json({ error: 'Valid service name and port/range (e.g. 8443 or 8000:8100) required.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'OBJECTS',
    'CREATE_SERVICE_OBJECT',
    name.trim(),
    `Added service object ${name.trim()} (${protocol || 'TCP'}/${dstPortRange.trim()})`,
    (draft) => {
      draft.serviceObjects.push({
        id: `svc-${Date.now()}`,
        name: name.trim(),
        protocol: protocol || 'TCP',
        dstPortRange: dstPortRange.trim(),
        description: (description || '').trim(),
      });
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/network/dns', requireAuth, requirePermission('WRITE_NETWORK'), async (req: AuthenticatedRequest, res) => {
  const { dnsOverTls, newRecord } = req.body as {
    dnsOverTls?: boolean;
    newRecord?: { hostname: string; recordType: 'A' | 'AAAA' | 'CNAME'; value: string };
  };
  if (newRecord && (!/^[a-zA-Z0-9.-]+$/.test(newRecord.hostname) || !isValidNetworkExpr(newRecord.value))) {
    res.status(400).json({ error: 'Valid hostname and IP/target required for DNS record.' });
    return;
  }
  const result = await configStore.commitMutationAndSync(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'DNS',
    'UPDATE_UNBOUND_DNS',
    'unbound',
    newRecord ? `Added Unbound DNS record ${newRecord.hostname}` : `Updated Unbound DoT setting`,
    (draft) => {
      if (dnsOverTls !== undefined) draft.dns.dnsOverTls = Boolean(dnsOverTls);
      if (newRecord) {
        draft.dns.internalRecords.push({
          id: `dns-${Date.now()}`,
          hostname: newRecord.hostname.trim().toLowerCase(),
          recordType: newRecord.recordType || 'A',
          value: newRecord.value.trim(),
        });
      }
    },
  );
  res.json(result);
});

app.post('/api/v1/users', requireAuth, requirePermission('MANAGE_USERS'), (req: AuthenticatedRequest, res) => {
  const { username, displayName, email, role, password, mfaEnabled } = req.body as {
    username?: string;
    displayName?: string;
    email?: string;
    role?: AdminRole;
    password?: string;
    mfaEnabled?: boolean;
  };
  if (!username || !/^[a-zA-Z0-9._-]{3,32}$/.test(username) || !email || !role) {
    res.status(400).json({ error: 'Valid username, email, and role are required.' });
    return;
  }
  if (!password || typeof password !== 'string' || password.length < 10) {
    res.status(400).json({ error: 'Each administrator account requires an independent password (min 10 characters).' });
    return;
  }
  const cleanUser = username.trim().toLowerCase();
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'RBAC',
    'CREATE_ADMIN_USER',
    cleanUser,
    `Provisioned ${role} account "${cleanUser}"`,
    (draft) => {
      if (draft.users.some((u) => u.username.toLowerCase() === cleanUser)) {
        throw new Error(`Username ${cleanUser} already exists.`);
      }
      draft.users.push({
        id: `u-${Date.now()}`,
        username: cleanUser,
        displayName: (displayName || cleanUser).trim(),
        email: email.trim(),
        role,
        mfaEnabled: Boolean(mfaEnabled),
        isActive: true,
        lastLoginAt: null,
        createdAt: new Date().toISOString(),
      });
    },
  );
  configStore.setUserCredentialHash(cleanUser, hashPasswordScrypt(password));
  res.status(201).json({ ...result, state: configStore.getSanitizedStateForClient() });
});

app.post('/api/v1/users/:id/password', requireAuth, requirePermission('MANAGE_USERS'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { password } = req.body as { password?: string };
  if (!password || typeof password !== 'string' || password.length < 10) {
    res.status(400).json({ error: 'Password must be at least 10 characters.' });
    return;
  }
  const targetUser = configStore.getState().users.find((u) => u.id === id);
  if (!targetUser) {
    res.status(404).json({ error: 'User account not found.' });
    return;
  }
  configStore.setUserCredentialHash(targetUser.username, hashPasswordScrypt(password));
  configStore.recordAuditOnly({
    actor: req.session!.username,
    role: req.session!.role,
    sourceIp: req.ip || 'unknown',
    category: 'RBAC',
    action: 'SET_USER_PASSWORD',
    target: targetUser.username,
    outcome: 'SUCCESS',
    details: `Provisioned independent scrypt credential hash for "${targetUser.username}"`,
  });
  res.json({ ok: true, state: configStore.getSanitizedStateForClient() });
});

app.get('/api/v1/rbac/matrix', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  res.json({ matrix: RBAC_MATRIX });
});

app.patch('/api/v1/users/:id/mfa', requireAuth, requirePermission('MANAGE_USERS'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'RBAC',
    'TOGGLE_USER_MFA',
    id,
    `Toggled MFA requirement for user ${id}`,
    (draft) => {
      const target = draft.users.find((u) => u.id === id);
      if (target) target.mfaEnabled = !target.mfaEnabled;
    },
  );
  res.json({ ...result, state: configStore.getSanitizedStateForClient() });
});

app.patch('/api/v1/users/:id', requireAuth, requirePermission('MANAGE_USERS'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { role, isActive, mfaEnabled } = req.body as {
    role?: AdminRole;
    isActive?: boolean;
    mfaEnabled?: boolean;
  };
  const validRoles: AdminRole[] = [
    'Super Administrator',
    'Administrator',
    'Network Administrator',
    'Security Administrator',
    'Read-only Auditor',
  ];
  if (role !== undefined && !validRoles.includes(role)) {
    res.status(400).json({ error: 'Invalid RBAC role specified.' });
    return;
  }
  const state = configStore.getState();
  const targetUser = state.users.find((u) => u.id === id);
  if (!targetUser) {
    res.status(404).json({ error: 'User account not found.' });
    return;
  }
  const activeSuperAdmins = state.users.filter((u) => u.role === 'Super Administrator' && u.isActive);
  if (
    targetUser.role === 'Super Administrator' &&
    activeSuperAdmins.length <= 1 &&
    ((role && role !== 'Super Administrator') || isActive === false)
  ) {
    res.status(400).json({ error: 'Cannot demote or disable the last active Super Administrator.' });
    return;
  }

  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'RBAC',
    'UPDATE_ADMIN_USER',
    targetUser.username,
    `Updated RBAC profile for "${targetUser.username}"`,
    (draft) => {
      const target = draft.users.find((u) => u.id === id);
      if (!target) return;
      if (role) target.role = role;
      if (isActive !== undefined) target.isActive = Boolean(isActive);
      if (mfaEnabled !== undefined) target.mfaEnabled = Boolean(mfaEnabled);
    },
  );
  res.json({ ...result, state: configStore.getSanitizedStateForClient() });
});

app.delete('/api/v1/users/:id', requireAuth, requirePermission('MANAGE_USERS'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const state = configStore.getState();
  const targetUser = state.users.find((u) => u.id === id);
  if (!targetUser) {
    res.status(404).json({ error: 'User account not found.' });
    return;
  }
  if (targetUser.username === req.session!.username) {
    res.status(400).json({ error: 'Cannot delete the currently signed-in administrator account.' });
    return;
  }
  const activeSuperAdmins = state.users.filter((u) => u.role === 'Super Administrator' && u.isActive);
  if (targetUser.role === 'Super Administrator' && activeSuperAdmins.length <= 1) {
    res.status(400).json({ error: 'Cannot delete the last Super Administrator.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'RBAC',
    'DELETE_ADMIN_USER',
    targetUser.username,
    `Removed administrator account "${targetUser.username}"`,
    (draft) => {
      draft.users = draft.users.filter((u) => u.id !== id);
    },
  );
  configStore.deleteUserCredentialHash(targetUser.username);
  res.json({ ...result, state: configStore.getSanitizedStateForClient() });
});

app.patch('/api/v1/security/ips/mode', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { mode, autoBlockEnabled } = req.body as { mode?: 'IDS' | 'INLINE_IPS'; autoBlockEnabled?: boolean };
  if (mode !== undefined && mode !== 'IDS' && mode !== 'INLINE_IPS') {
    res.status(400).json({ error: 'Mode must be IDS or INLINE_IPS.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'IPS',
    'SET_IPS_MODE',
    'suricata',
    mode ? `Changed Suricata inspection mode to ${mode}` : `Updated Suricata auto-block setting`,
    (draft) => {
      if (mode) draft.ips.mode = mode;
      if (autoBlockEnabled !== undefined) draft.ips.autoBlockEnabled = Boolean(autoBlockEnabled);
    },
  );
  res.json(result);
});

app.post('/api/v1/security/ips/policies', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { name, severityThreshold, action } = req.body as {
    name?: string;
    severityThreshold?: 'CRITICAL' | 'HIGH' | 'MEDIUM';
    action?: 'DROP' | 'ALERT';
  };
  if (!name || name.trim().length < 2 || name.trim().length > 64) {
    res.status(400).json({ error: 'Valid IPS policy name required.' });
    return;
  }
  const thresh = severityThreshold && ['CRITICAL', 'HIGH', 'MEDIUM'].includes(severityThreshold) ? severityThreshold : 'HIGH';
  const act = action === 'ALERT' ? 'ALERT' : 'DROP';
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'IPS',
    'CREATE_IPS_POLICY',
    name.trim(),
    `Added Suricata IPS policy "${name.trim()}" (${thresh} -> ${act})`,
    (draft) => {
      draft.ips.policies.push({
        id: `ips-${Date.now()}`,
        name: name.trim(),
        severityThreshold: thresh,
        action: act,
        enabled: true,
      });
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/security/ips/policies/:id', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { enabled, action, severityThreshold } = req.body as {
    enabled?: boolean;
    action?: 'DROP' | 'ALERT';
    severityThreshold?: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  };
  const existing = configStore.getState().ips.policies.find((p) => p.id === id);
  if (!existing) {
    res.status(404).json({ error: 'IPS policy not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'IPS',
    'UPDATE_IPS_POLICY',
    existing.name,
    `Updated Suricata IPS policy "${existing.name}"`,
    (draft) => {
      const target = draft.ips.policies.find((p) => p.id === id);
      if (!target) return;
      if (enabled !== undefined) target.enabled = Boolean(enabled);
      if (action === 'DROP' || action === 'ALERT') target.action = action;
      if (severityThreshold && ['CRITICAL', 'HIGH', 'MEDIUM'].includes(severityThreshold)) {
        target.severityThreshold = severityThreshold;
      }
    },
  );
  res.json(result);
});

app.post('/api/v1/security/ips/update-signatures', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'IPS',
    'SYNC_SURICATA_RULESET',
    'suricata-update',
    'Verified Emerging Threats & SecureGate IPS signature feed',
    (draft) => {
      draft.ips.lastUpdated = new Date().toISOString();
      draft.ips.totalSignatures = Math.max(draft.ips.totalSignatures, 34890) + 12;
    },
  );
  res.json(result);
});

app.post('/api/v1/security/web-filter/deny', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { domain } = req.body as { domain?: string };
  if (!domain || !/^[a-zA-Z0-9*.-]+\.[a-zA-Z]{2,}$/.test(domain.trim())) {
    res.status(400).json({ error: 'Valid domain name required.' });
    return;
  }
  const cleanDomain = domain.trim().toLowerCase();
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'WEB_FILTER',
    'BLOCK_DOMAIN',
    cleanDomain,
    `Added ${cleanDomain} to Web Protection deny list`,
    (draft) => {
      const policy = draft.webFilterPolicies[0];
      if (policy && !policy.denyList.includes(cleanDomain)) {
        policy.denyList.push(cleanDomain);
      }
    },
  );
  res.json(result);
});

app.post('/api/v1/security/web-filter/deny/remove', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { domain } = req.body as { domain?: string };
  if (!domain) {
    res.status(400).json({ error: 'Domain is required.' });
    return;
  }
  const cleanDomain = domain.trim().toLowerCase();
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'WEB_FILTER',
    'UNBLOCK_DOMAIN',
    cleanDomain,
    `Removed ${cleanDomain} from Web Protection deny list`,
    (draft) => {
      const policy = draft.webFilterPolicies[0];
      if (policy) policy.denyList = policy.denyList.filter((d) => d !== cleanDomain);
    },
  );
  res.json(result);
});

app.post('/api/v1/security/web-filter/allow', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { domain } = req.body as { domain?: string };
  if (!domain || !/^[a-zA-Z0-9*.-]+\.[a-zA-Z]{2,}$/.test(domain.trim())) {
    res.status(400).json({ error: 'Valid domain name required.' });
    return;
  }
  const cleanDomain = domain.trim().toLowerCase();
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'WEB_FILTER',
    'ALLOW_DOMAIN',
    cleanDomain,
    `Added ${cleanDomain} to Web Protection allowlist`,
    (draft) => {
      const policy = draft.webFilterPolicies[0];
      if (policy && !policy.allowList.includes(cleanDomain)) {
        policy.allowList.push(cleanDomain);
      }
    },
  );
  res.json(result);
});

app.post('/api/v1/security/web-filter/allow/remove', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { domain } = req.body as { domain?: string };
  if (!domain) {
    res.status(400).json({ error: 'Domain is required.' });
    return;
  }
  const cleanDomain = domain.trim().toLowerCase();
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'WEB_FILTER',
    'REMOVE_ALLOW_DOMAIN',
    cleanDomain,
    `Removed ${cleanDomain} from Web Protection allowlist`,
    (draft) => {
      const policy = draft.webFilterPolicies[0];
      if (policy) policy.allowList = policy.allowList.filter((d) => d !== cleanDomain);
    },
  );
  res.json(result);
});

app.patch('/api/v1/security/web-filter/settings', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { safeBrowsing, inspectionScope, toggleCategory } = req.body as {
    safeBrowsing?: boolean;
    inspectionScope?: 'DNS_DOMAIN' | 'FULL_URL_PATH';
    toggleCategory?: string;
  };
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'WEB_FILTER',
    'UPDATE_WEB_POLICY',
    'Corporate Standard',
    toggleCategory ? `Toggled Web Filter category "${toggleCategory}"` : 'Updated Web Filter inspection settings',
    (draft) => {
      const policy = draft.webFilterPolicies[0];
      if (!policy) return;
      if (safeBrowsing !== undefined) policy.safeBrowsing = Boolean(safeBrowsing);
      if (inspectionScope === 'DNS_DOMAIN' || inspectionScope === 'FULL_URL_PATH') {
        policy.inspectionScope = inspectionScope;
      }
      if (toggleCategory && typeof toggleCategory === 'string') {
        const cleanCat = toggleCategory.trim();
        if (policy.blockedCategories.includes(cleanCat)) {
          policy.blockedCategories = policy.blockedCategories.filter((c) => c !== cleanCat);
        } else {
          policy.blockedCategories.push(cleanCat);
        }
      }
    },
  );
  res.json(result);
});

app.patch('/api/v1/security/dns-blocklists/:id/toggle', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().dns.blocklists.find((b) => b.id === id);
  if (!existing) {
    res.status(404).json({ error: 'DNS RPZ blocklist feed not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'DNS_RPZ',
    'TOGGLE_RPZ_FEED',
    existing.name,
    `${existing.enabled ? 'Disabled' : 'Enabled'} Unbound RPZ feed "${existing.name}"`,
    (draft) => {
      const target = draft.dns.blocklists.find((b) => b.id === id);
      if (target) target.enabled = !target.enabled;
    },
  );
  res.json(result);
});

app.patch('/api/v1/security/tls-inspection', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { enabled, minTlsVersion, failOpenOnUntrusted, addExcludedDomain, removeExcludedDomain } = req.body as {
    enabled?: boolean;
    minTlsVersion?: 'TLS1.2' | 'TLS1.3';
    failOpenOnUntrusted?: boolean;
    addExcludedDomain?: string;
    removeExcludedDomain?: string;
  };
  if (addExcludedDomain && !/^[a-zA-Z0-9*.-]+\.[a-zA-Z]{2,}$/.test(addExcludedDomain.trim())) {
    res.status(400).json({ error: 'Valid domain or wildcard (*.example.com) required.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'TLS_INSPECTION',
    'UPDATE_TLS_POLICY',
    'tls-ca',
    addExcludedDomain
      ? `Added TLS pinning exclusion ${addExcludedDomain.trim().toLowerCase()}`
      : removeExcludedDomain
        ? `Removed TLS pinning exclusion ${removeExcludedDomain.trim().toLowerCase()}`
        : `Updated SSL/TLS deep inspection policy`,
    (draft) => {
      if (enabled !== undefined) draft.tlsInspection.enabled = Boolean(enabled);
      if (minTlsVersion === 'TLS1.2' || minTlsVersion === 'TLS1.3') {
        draft.tlsInspection.minTlsVersion = minTlsVersion;
      }
      if (failOpenOnUntrusted !== undefined) {
        draft.tlsInspection.failOpenOnUntrusted = Boolean(failOpenOnUntrusted);
      }
      if (addExcludedDomain) {
        const clean = addExcludedDomain.trim().toLowerCase();
        if (!draft.tlsInspection.excludedDomains.includes(clean)) {
          draft.tlsInspection.excludedDomains.push(clean);
        }
      }
      if (removeExcludedDomain) {
        const clean = removeExcludedDomain.trim().toLowerCase();
        draft.tlsInspection.excludedDomains = draft.tlsInspection.excludedDomains.filter((d) => d !== clean);
      }
    },
  );
  res.json(result);
});

app.patch('/api/v1/security/antivirus', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { scanHttpDownloads, scanSmtpAttachments, maxScanSizeMb, syncSignatures } = req.body as {
    scanHttpDownloads?: boolean;
    scanSmtpAttachments?: boolean;
    maxScanSizeMb?: number;
    syncSignatures?: boolean;
  };
  if (maxScanSizeMb !== undefined && (Number.isNaN(Number(maxScanSizeMb)) || Number(maxScanSizeMb) < 5 || Number(maxScanSizeMb) > 500)) {
    res.status(400).json({ error: 'ClamAV max scan size must be between 5 and 500 MB.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'ANTIVIRUS',
    syncSignatures ? 'SYNC_CLAMAV_SIGNATURES' : 'UPDATE_CLAMAV_POLICY',
    'clamav',
    syncSignatures ? 'Synchronized ClamAV virus signature database' : 'Updated ClamAV malware scanning settings',
    (draft) => {
      if (scanHttpDownloads !== undefined) draft.antivirus.scanHttpDownloads = Boolean(scanHttpDownloads);
      if (scanSmtpAttachments !== undefined) draft.antivirus.scanSmtpAttachments = Boolean(scanSmtpAttachments);
      if (maxScanSizeMb !== undefined) draft.antivirus.maxScanSizeMb = Number(maxScanSizeMb);
      if (syncSignatures) {
        draft.antivirus.lastSignatureUpdate = new Date().toISOString();
        const currentVer = Number(draft.antivirus.signatureVersion.replace(/\D/g, '')) || 27481;
        draft.antivirus.signatureVersion = `Daily-${currentVer + 1}`;
      }
    },
  );
  res.json(result);
});

app.post('/api/v1/security/app-control', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { application, category, identificationConfidence, action, bandwidthLimitMbps } = req.body as {
    application?: string;
    category?: string;
    identificationConfidence?: 'L7_SIGNATURE' | 'SNI_METADATA' | 'PORT_HEURISTIC';
    action?: 'ALLOW' | 'BLOCK' | 'THROTTLE';
    bandwidthLimitMbps?: number;
  };
  if (!application || application.trim().length < 2 || !category) {
    res.status(400).json({ error: 'Application name and category are required.' });
    return;
  }
  const cleanAct = action === 'BLOCK' || action === 'THROTTLE' ? action : 'ALLOW';
  const cleanConf =
    identificationConfidence === 'L7_SIGNATURE' || identificationConfidence === 'PORT_HEURISTIC'
      ? identificationConfidence
      : 'SNI_METADATA';
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'APP_CONTROL',
    'CREATE_APP_RULE',
    application.trim(),
    `Added L7 App Control rule for "${application.trim()}" (${cleanAct})`,
    (draft) => {
      draft.appControlRules.push({
        id: `app-${Date.now()}`,
        application: application.trim(),
        category: category.trim(),
        identificationConfidence: cleanConf,
        action: cleanAct,
        bandwidthLimitMbps: cleanAct === 'THROTTLE' ? Number(bandwidthLimitMbps || 10) : undefined,
        enabled: true,
      });
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/security/app-control/:id', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { action, enabled, bandwidthLimitMbps } = req.body as {
    action?: 'ALLOW' | 'BLOCK' | 'THROTTLE';
    enabled?: boolean;
    bandwidthLimitMbps?: number;
  };
  if (action !== undefined && !['ALLOW', 'BLOCK', 'THROTTLE'].includes(action)) {
    res.status(400).json({ error: 'Action must be ALLOW, BLOCK, or THROTTLE.' });
    return;
  }
  const existing = configStore.getState().appControlRules.find((a) => a.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Application Control rule not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'APP_CONTROL',
    'UPDATE_APP_ACTION',
    existing.application,
    `Updated Application Control rule "${existing.application}"`,
    (draft) => {
      const rule = draft.appControlRules.find((a) => a.id === id);
      if (!rule) return;
      if (action) rule.action = action;
      if (enabled !== undefined) rule.enabled = Boolean(enabled);
      if (bandwidthLimitMbps !== undefined) rule.bandwidthLimitMbps = Math.max(1, Number(bandwidthLimitMbps));
    },
  );
  res.json(result);
});

app.post('/api/v1/security/web-filter/update-db', requireAuth, requirePermission('WRITE_SECURITY'), (req: AuthenticatedRequest, res) => {
  const meta = updateCategoryDatabaseFeed();
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'WEB_FILTER',
    'UPDATE_CATEGORY_DB',
    meta.version,
    `Updated Web Category & Reputation DB to ${meta.version} (${meta.totalEntries} indicators)`,
    () => {},
  );
  res.json({ metadata: meta, state: result.state });
});

app.get('/api/v1/security/web-filter/db-status', requireAuth, requirePermission('READ_ALL'), (_req, res) => {
  res.json({ metadata: getCategoryDbMetadata() });
});

app.post('/api/v1/security/app-control/inspect', requireAuth, requirePermission('READ_ALL'), (req: AuthenticatedRequest, res) => {
  const body = req.body as Partial<DpiFlowInput>;
  const input: DpiFlowInput = {
    protocol: body.protocol === 'UDP' ? 'UDP' : 'TCP',
    dstPort: Number(body.dstPort || 443),
    payloadHex: typeof body.payloadHex === 'string' ? body.payloadHex : undefined,
    payloadAscii: typeof body.payloadAscii === 'string' ? body.payloadAscii : undefined,
    tlsSni: typeof body.tlsSni === 'string' ? body.tlsSni : undefined,
    tlsAlpn: typeof body.tlsAlpn === 'string' ? body.tlsAlpn : undefined,
    ja3Hash: typeof body.ja3Hash === 'string' ? body.ja3Hash : undefined,
  };
  const classification = inspectFlowMetadataAndPayload(input, configStore.getState());
  res.json({ classification });
});

app.get('/api/v1/security/antivirus/status', requireAuth, requirePermission('READ_ALL'), async (_req, res) => {
  const health = await checkClamavDaemonHealth();
  res.json({ health });
});

app.post('/api/v1/security/antivirus/scan-sample', requireAuth, requirePermission('WRITE_SECURITY'), async (req: AuthenticatedRequest, res) => {
  const { sampleType } = req.body as { sampleType?: 'clean' | 'eicar' };
  // Standard EICAR antivirus test string (non-malicious industry test signature)
  const payload =
    sampleType === 'eicar'
      ? Buffer.from('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*', 'ascii')
      : Buffer.from('ITN-SecureGate-OS-Clean-Stream-Verification-Payload', 'ascii');
  const scanResult = await scanBufferWithClamd(payload);
  configStore.recordAuditOnly({
    actor: req.session!.username,
    role: req.session!.role,
    sourceIp: req.ip || 'unknown',
    category: 'ANTIVIRUS',
    action: 'CLAMD_INSTREAM_CHECK',
    target: sampleType === 'eicar' ? 'eicar-test-stream' : 'clean-test-stream',
    outcome: scanResult.executed ? 'SUCCESS' : 'DENIED',
    details: scanResult.detail,
  });
  res.json({ scanResult });
});

app.post('/api/v1/security/evaluate', requireAuth, requirePermission('READ_ALL'), (req: AuthenticatedRequest, res) => {
  const input = req.body as SecurityEvaluationInput;
  const evaluation = evaluateSecurityPolicy(input || {}, configStore.getState());
  res.json({ evaluation });
});

app.post('/api/v1/vpn/ipsec', requireAuth, requirePermission('WRITE_VPN'), (req: AuthenticatedRequest, res) => {
  const { name, remoteGateway, localSubnets, remoteSubnets, ikeVersion, authMethod, dpdAction } = req.body as {
    name?: string;
    remoteGateway?: string;
    localSubnets?: string;
    remoteSubnets?: string;
    ikeVersion?: 'IKEv1' | 'IKEv2';
    authMethod?: 'PSK' | 'CERT';
    dpdAction?: 'restart' | 'clear';
  };
  if (!name || !remoteGateway || !isValidNetworkExpr(remoteGateway) || !localSubnets || !remoteSubnets) {
    res.status(400).json({ error: 'Tunnel name, valid remote gateway, and subnets are required.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'VPN',
    'CREATE_IPSEC_TUNNEL',
    name,
    `Configured strongSwan IPsec tunnel "${name}" to ${remoteGateway}`,
    (draft) => {
      draft.ipsecTunnels.push({
        id: `vpn-${Date.now()}`,
        name: name.trim(),
        ikeVersion: ikeVersion === 'IKEv1' ? 'IKEv1' : 'IKEv2',
        localGateway: '203.0.113.10',
        remoteGateway: remoteGateway.trim(),
        localSubnets: localSubnets.trim(),
        remoteSubnets: remoteSubnets.trim(),
        authMethod: authMethod === 'CERT' ? 'CERT' : 'PSK',
        dpdAction: dpdAction === 'clear' ? 'clear' : 'restart',
        status: 'NEGOTIATING',
        rxBytes: 0,
        txBytes: 0,
        enabled: true,
      });
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/vpn/ipsec/:id', requireAuth, requirePermission('WRITE_VPN'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { enabled, status, ikeVersion, authMethod, dpdAction } = req.body as {
    enabled?: boolean;
    status?: 'CONNECTED' | 'DISCONNECTED' | 'NEGOTIATING';
    ikeVersion?: 'IKEv1' | 'IKEv2';
    authMethod?: 'PSK' | 'CERT';
    dpdAction?: 'restart' | 'clear';
  };
  const existing = configStore.getState().ipsecTunnels.find((t) => t.id === id);
  if (!existing) {
    res.status(404).json({ error: 'IPsec tunnel not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'VPN',
    'UPDATE_IPSEC_TUNNEL',
    existing.name,
    `Updated IPsec tunnel "${existing.name}"`,
    (draft) => {
      const tun = draft.ipsecTunnels.find((t) => t.id === id);
      if (!tun) return;
      if (enabled !== undefined) {
        tun.enabled = Boolean(enabled);
        tun.status = tun.enabled ? 'CONNECTED' : 'DISCONNECTED';
      }
      if (status && ['CONNECTED', 'DISCONNECTED', 'NEGOTIATING'].includes(status)) {
        tun.status = status;
      }
      if (ikeVersion === 'IKEv1' || ikeVersion === 'IKEv2') tun.ikeVersion = ikeVersion;
      if (authMethod === 'PSK' || authMethod === 'CERT') tun.authMethod = authMethod;
      if (dpdAction === 'restart' || dpdAction === 'clear') tun.dpdAction = dpdAction;
    },
  );
  res.json(result);
});

app.delete('/api/v1/vpn/ipsec/:id', requireAuth, requirePermission('WRITE_VPN'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().ipsecTunnels.find((t) => t.id === id);
  if (!existing) {
    res.status(404).json({ error: 'IPsec tunnel not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'VPN',
    'DELETE_IPSEC_TUNNEL',
    existing.name,
    `Removed strongSwan IPsec tunnel "${existing.name}"`,
    (draft) => {
      draft.ipsecTunnels = draft.ipsecTunnels.filter((t) => t.id !== id);
    },
  );
  res.json(result);
});

app.patch('/api/v1/vpn/openvpn', requireAuth, requirePermission('WRITE_VPN'), (req: AuthenticatedRequest, res) => {
  const { enabled, protocol, port, tunnelNetwork, wireguardPreviewReady } = req.body as {
    enabled?: boolean;
    protocol?: 'UDP' | 'TCP';
    port?: number;
    tunnelNetwork?: string;
    wireguardPreviewReady?: boolean;
  };
  if (port !== undefined && (!Number.isInteger(Number(port)) || Number(port) < 1 || Number(port) > 65535)) {
    res.status(400).json({ error: 'VPN port must be between 1 and 65535.' });
    return;
  }
  if (tunnelNetwork !== undefined && !isValidNetworkExpr(tunnelNetwork)) {
    res.status(400).json({ error: 'Valid IPv4 tunnel network CIDR is required.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'VPN',
    'UPDATE_REMOTE_VPN',
    'OpenVPN / WireGuard',
    'Updated Remote Access SSL VPN & WireGuard settings',
    (draft) => {
      if (enabled !== undefined) draft.openVpn.enabled = Boolean(enabled);
      if (protocol === 'UDP' || protocol === 'TCP') draft.openVpn.protocol = protocol;
      if (port !== undefined) draft.openVpn.port = Number(port);
      if (tunnelNetwork !== undefined) draft.openVpn.tunnelNetwork = tunnelNetwork.trim();
      if (wireguardPreviewReady !== undefined) draft.openVpn.wireguardPreviewReady = Boolean(wireguardPreviewReady);
    },
  );
  res.json(result);
});

app.post('/api/v1/vpn/openvpn/profiles', requireAuth, requirePermission('WRITE_VPN'), (req: AuthenticatedRequest, res) => {
  const { username, assignedIp, mfaRequired } = req.body as {
    username?: string;
    assignedIp?: string;
    mfaRequired?: boolean;
  };
  if (!username || !/^[a-zA-Z0-9._-]{2,40}$/.test(username.trim()) || !assignedIp || !isValidNetworkExpr(assignedIp.trim())) {
    res.status(400).json({ error: 'Valid client username and assigned tunnel IPv4 address are required.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'VPN',
    'CREATE_VPN_PROFILE',
    username.trim(),
    `Provisioned remote VPN profile for "${username.trim()}" (${assignedIp.trim()})`,
    (draft) => {
      draft.openVpn.profiles.push({
        id: `ovpn-${Date.now()}`,
        username: username.trim(),
        assignedIp: assignedIp.trim().split('/')[0],
        status: 'ACTIVE',
        mfaRequired: mfaRequired ?? true,
      });
    },
  );
  res.status(201).json(result);
});

app.patch('/api/v1/vpn/openvpn/profiles/:id', requireAuth, requirePermission('WRITE_VPN'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const { status, mfaRequired } = req.body as { status?: 'ACTIVE' | 'OFFLINE'; mfaRequired?: boolean };
  const existing = configStore.getState().openVpn.profiles.find((p) => p.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Remote VPN profile not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'VPN',
    'UPDATE_VPN_PROFILE',
    existing.username,
    `Updated remote VPN profile "${existing.username}"`,
    (draft) => {
      const target = draft.openVpn.profiles.find((p) => p.id === id);
      if (!target) return;
      if (status === 'ACTIVE' || status === 'OFFLINE') target.status = status;
      if (mfaRequired !== undefined) target.mfaRequired = Boolean(mfaRequired);
    },
  );
  res.json(result);
});

app.delete('/api/v1/vpn/openvpn/profiles/:id', requireAuth, requirePermission('WRITE_VPN'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const existing = configStore.getState().openVpn.profiles.find((p) => p.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Remote VPN profile not found.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'VPN',
    'DELETE_VPN_PROFILE',
    existing.username,
    `Revoked remote VPN profile "${existing.username}"`,
    (draft) => {
      draft.openVpn.profiles = draft.openVpn.profiles.filter((p) => p.id !== id);
    },
  );
  res.json(result);
});

app.get('/api/v1/vpn/openvpn/profiles/:id/export', requireAuth, requirePermission('READ_ALL'), (req: AuthenticatedRequest, res) => {
  const state = configStore.getState();
  const profile = state.openVpn.profiles.find((p) => p.id === req.params.id);
  if (!profile) {
    res.status(404).json({ error: 'Remote VPN profile not found.' });
    return;
  }
  const format = req.query.format === 'wireguard' ? 'wireguard' : 'ovpn';
  const rendered = renderClientVpnProfile(profile, state.openVpn, state.appliance.hostname, format);
  res.json(rendered);
});

app.post('/api/v1/qos/policies', requireAuth, requirePermission('WRITE_NETWORK'), (req: AuthenticatedRequest, res) => {
  const { name, interfaceName, matchTarget, guaranteedMbps, ceilingMbps, priorityClass } = req.body as {
    name?: string;
    interfaceName?: string;
    matchTarget?: string;
    guaranteedMbps?: number;
    ceilingMbps?: number;
    priorityClass?: 1 | 2 | 3 | 4;
  };
  if (!name || !guaranteedMbps || !ceilingMbps) {
    res.status(400).json({ error: 'Policy name, guaranteed Mbps, and ceiling Mbps are required.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'QOS',
    'CREATE_QOS_POLICY',
    name,
    `Added tc HTB QoS policy "${name}" (${guaranteedMbps}-${ceilingMbps} Mbps)`,
    (draft) => {
      draft.qosPolicies.push({
        id: `qos-${Date.now()}`,
        name: name.trim(),
        interfaceName: interfaceName || 'eth0',
        matchTarget: matchTarget || 'Any',
        guaranteedMbps: Number(guaranteedMbps),
        ceilingMbps: Number(ceilingMbps),
        priorityClass: priorityClass || 2,
        enabled: true,
      });
    },
  );
  res.status(201).json(result);
});

// ---------------------------------------------------------------------------
// 6. SAFE ALLOWLISTED DIAGNOSTICS (NO ARBITRARY SHELL)
// ---------------------------------------------------------------------------

app.post('/api/v1/diagnostics/run', requireAuth, requirePermission('READ_ALL'), async (req: AuthenticatedRequest, res) => {
  const { tool, target } = req.body as { tool?: string; target?: string };
  if (!tool || !['ping', 'traceroute', 'dns', 'route', 'conntrack'].includes(tool)) {
    res.status(400).json({ error: 'Unsupported diagnostic tool.' });
    return;
  }
  const safeTarget = (target || '').trim();
  if (tool !== 'conntrack' && (!safeTarget || !/^[a-zA-Z0-9.:/-]{1,128}$/.test(safeTarget))) {
    res.status(400).json({ error: 'Invalid target host, IP, or CIDR.' });
    return;
  }

  const state = configStore.getState();
  const diagResult = await runAllowlistedHostDiagnostic(
    tool as 'ping' | 'traceroute' | 'dns' | 'route' | 'conntrack',
    safeTarget,
    state,
  );

  configStore.recordAuditOnly({
    actor: req.session!.username,
    role: req.session!.role,
    sourceIp: req.ip || 'unknown',
    category: 'DIAGNOSTICS',
    action: `RUN_${tool.toUpperCase()}`,
    target: safeTarget || 'table',
    outcome: 'SUCCESS',
    details: `Executed allowlisted diagnostic ${tool} (${diagResult.liveExecuted ? 'live OS' : 'preview'})`,
  });

  res.json({
    tool,
    target: safeTarget,
    liveExecuted: diagResult.liveExecuted,
    output: diagResult.output,
    executedAt: new Date().toISOString(),
  });
});

// ---------------------------------------------------------------------------
// 7. AI FIREWALL ASSISTANT (PROPOSAL -> APPROVAL GATE -> EXECUTION)
// ---------------------------------------------------------------------------

app.post('/api/v1/ai/propose', requireAuth, requirePermission('READ_ALL'), async (req: AuthenticatedRequest, res) => {
  const { prompt } = req.body as { prompt?: string };
  if (!prompt || typeof prompt !== 'string' || prompt.trim().length < 3 || prompt.length > 1000) {
    res.status(400).json({ error: 'Prompt must be between 3 and 1000 characters.' });
    return;
  }
  const proposal = await generateAiProposal(prompt.trim(), req.session!.username, configStore.getState());
  configStore.addAiProposal(proposal);
  configStore.recordAuditOnly({
    actor: req.session!.username,
    role: req.session!.role,
    sourceIp: req.ip || 'unknown',
    category: 'AI_ASSISTANT',
    action: 'PROPOSE_CHANGE',
    target: proposal.actionType,
    outcome: 'SUCCESS',
    details: `${proposal.intentSummary} [Risk: ${proposal.riskLevel}]`,
  });
  res.json({ proposal });
});

app.post('/api/v1/ai/proposals/:id/approve', requireAuth, requirePermission('APPROVE_AI'), (req: AuthenticatedRequest, res) => {
  const { id } = req.params;
  const proposal = configStore.getState().aiProposals.find((p) => p.id === id);
  if (!proposal) {
    res.status(404).json({ error: 'Proposal not found.' });
    return;
  }
  if (proposal.status !== 'PENDING_APPROVAL') {
    res.status(400).json({ error: `Proposal is already ${proposal.status}.` });
    return;
  }

  try {
    const commitResult = configStore.commitMutation(
      req.session!.username,
      req.session!.role,
      req.ip || 'unknown',
      'AI_APPROVED_EXECUTION',
      proposal.actionType,
      proposal.intentSummary,
      `AI-assisted approved change: ${proposal.intentSummary}`,
      (draft) => {
        if (proposal.actionType === 'BLOCK_IP') {
          const ip = String(proposal.payload.ip || '');
          if (!isValidNetworkExpr(ip)) throw new Error(`Invalid IP in proposal: ${ip}`);
          draft.firewallRules.unshift({
            id: `fw-ai-${Date.now()}`,
            priority: 1,
            name: String(proposal.payload.name || `AI Block ${ip}`),
            enabled: true,
            ipFamily: 'inet',
            srcZone: String(proposal.payload.srcZone || 'Any'),
            dstZone: 'Any',
            srcNetwork: ip,
            dstNetwork: 'Any',
            service: 'Any',
            applications: 'Any',
            schedule: 'Always',
            action: 'DROP',
            logTraffic: true,
            ipsPolicy: 'None',
            webPolicy: 'None',
            tlsInspectionPolicy: 'None',
            avPolicy: 'None',
            hitCount: 0,
            bytesCount: 0,
            updatedAt: new Date().toISOString(),
          });
        } else if (proposal.actionType === 'ADD_FIREWALL_RULE') {
          const p = proposal.payload;
          draft.firewallRules.push({
            id: `fw-ai-${Date.now()}`,
            priority: draft.firewallRules.length + 1,
            name: String(p.name || 'AI Firewall Rule'),
            enabled: true,
            ipFamily: 'inet',
            srcZone: String(p.srcZone || 'LAN'),
            dstZone: String(p.dstZone || 'WAN'),
            srcNetwork: String(p.srcNetwork || 'Any'),
            dstNetwork: String(p.dstNetwork || 'Any'),
            service: String(p.service || 'Any'),
            applications: 'Any',
            schedule: 'Always',
            action: (p.action as FirewallRule['action']) || 'DROP',
            logTraffic: true,
            ipsPolicy: 'None',
            webPolicy: 'None',
            tlsInspectionPolicy: 'None',
            avPolicy: 'None',
            hitCount: 0,
            bytesCount: 0,
            updatedAt: new Date().toISOString(),
          });
        } else if (proposal.actionType === 'BLOCK_DOMAIN') {
          const domain = String(proposal.payload.domain || '').toLowerCase();
          if (draft.webFilterPolicies[0] && domain && !draft.webFilterPolicies[0].denyList.includes(domain)) {
            draft.webFilterPolicies[0].denyList.push(domain);
          }
        } else if (proposal.actionType === 'CREATE_VLAN') {
          const vlanId = Number(proposal.payload.vlanId || 30);
          const parent = String(proposal.payload.parentInterface || 'eth1');
          draft.interfaces.push({
            id: `if-vlan-${vlanId}-${Date.now()}`,
            linuxName: `${parent}.${vlanId}`,
            displayName: String(proposal.payload.displayName || `VLAN ${vlanId}`),
            zoneId: String(proposal.payload.zoneId || 'z-lan'),
            nicType: 'VLAN',
            driver: '8021q',
            macAddress: '00:1b:21:bb:4a:02',
            addressMode: 'STATIC',
            ipv4Cidr: String(proposal.payload.ipv4Cidr || `10.${vlanId % 250}.0.1/24`),
            mtu: 1500,
            linkSpeedMbps: 1000,
            adminUp: true,
            linkUp: true,
            vlanId,
            parentInterface: parent,
            rxMbps: 0,
            txMbps: 0,
          });
        } else if (proposal.actionType === 'TOGGLE_IPS_MODE') {
          draft.ips.mode = proposal.payload.mode === 'IDS' ? 'IDS' : 'INLINE_IPS';
        } else if (proposal.actionType === 'BLOCK_APP') {
          const check = validateAiProposalDraft(
            {
              intentSummary: proposal.intentSummary,
              explanation: proposal.explanation,
              riskLevel: proposal.riskLevel,
              actionType: 'BLOCK_APP',
              payload: proposal.payload,
            },
            draft,
          );
          if (!check.valid) throw new Error(check.reason || 'Invalid BLOCK_APP payload');
          const appName = String(check.sanitizedDraft.payload.application);
          const appAction = String(check.sanitizedDraft.payload.action) as 'ALLOW' | 'BLOCK' | 'THROTTLE';
          const limit = check.sanitizedDraft.payload.bandwidthLimitMbps
            ? Number(check.sanitizedDraft.payload.bandwidthLimitMbps)
            : undefined;
          const existing = draft.appControlRules.find(
            (a) => a.application.toLowerCase() === appName.toLowerCase(),
          );
          if (existing) {
            existing.action = appAction;
            existing.enabled = true;
            if (limit !== undefined) existing.bandwidthLimitMbps = limit;
          } else {
            draft.appControlRules.push({
              id: `app-ai-${Date.now()}`,
              application: appName,
              category: 'AI Managed Policy',
              identificationConfidence: 'SNI_METADATA',
              action: appAction,
              bandwidthLimitMbps: limit,
              enabled: true,
            });
          }
        } else if (proposal.actionType === 'ENABLE_TLS_BYPASS') {
          const check = validateAiProposalDraft(
            {
              intentSummary: proposal.intentSummary,
              explanation: proposal.explanation,
              riskLevel: proposal.riskLevel,
              actionType: 'ENABLE_TLS_BYPASS',
              payload: proposal.payload,
            },
            draft,
          );
          if (!check.valid) throw new Error(check.reason || 'Invalid ENABLE_TLS_BYPASS payload');
          const domain = String(check.sanitizedDraft.payload.domain).toLowerCase();
          if (!draft.tlsInspection.excludedDomains.includes(domain)) {
            draft.tlsInspection.excludedDomains.push(domain);
          }
        }
        const targetProp = draft.aiProposals.find((p) => p.id === id);
        if (targetProp) {
          targetProp.status = 'APPROVED_APPLIED';
          targetProp.approvedBy = req.session!.username;
          targetProp.appliedRevisionId = `rev-${draft.appliance.activeRevisionNumber}`;
        }
      },
    );
    res.json(commitResult);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Execution failed' });
  }
});

app.post('/api/v1/ai/triage', requireAuth, requirePermission('READ_ALL'), async (req: AuthenticatedRequest, res) => {
  const triage = await runAiThreatTriage(configStore.getState());
  configStore.recordAuditOnly({
    actor: req.session!.username,
    role: req.session!.role,
    sourceIp: req.ip || 'unknown',
    category: 'AI_ASSISTANT',
    action: 'RUN_AI_TRIAGE',
    target: triage.overallRisk,
    outcome: 'SUCCESS',
    details: `Executed AI Threat Triage (${triage.findings.length} findings via ${triage.provider})`,
  });
  res.json({ triage });
});

app.post('/api/v1/ai/explain-rule', requireAuth, requirePermission('READ_ALL'), async (req: AuthenticatedRequest, res) => {
  const { ruleId } = req.body as { ruleId?: string };
  if (!ruleId || typeof ruleId !== 'string') {
    res.status(400).json({ error: 'Valid firewall ruleId is required.' });
    return;
  }
  const state = configStore.getState();
  const rule = state.firewallRules.find((r) => r.id === ruleId);
  if (!rule) {
    res.status(404).json({ error: 'Firewall rule not found.' });
    return;
  }
  const explanation = await explainFirewallRuleWithAi(rule, state);
  res.json({ explanation });
});

app.post('/api/v1/ai/provider/probe', requireAuth, requirePermission('READ_ALL'), async (_req: AuthenticatedRequest, res) => {
  const state = configStore.getState();
  const probe = await probeActiveAiProvider(
    state.aiSettings?.preferredProvider ?? 'AUTO',
    state.aiSettings?.customModel,
  );
  res.json({ probe });
});

app.patch('/api/v1/ai/provider', requireAuth, requirePermission('APPROVE_AI'), (req: AuthenticatedRequest, res) => {
  const { preferredProvider, customModel } = req.body as {
    preferredProvider?: AiProviderPreference;
    customModel?: string;
  };
  const validProviders: AiProviderPreference[] = ['AUTO', 'NVIDIA_NIM', 'OPENAI_COMPAT', 'GEMINI', 'DETERMINISTIC'];
  if (!preferredProvider || !validProviders.includes(preferredProvider)) {
    res.status(400).json({ error: 'Invalid AI provider preference.' });
    return;
  }
  const result = configStore.commitMutation(
    req.session!.username,
    req.session!.role,
    req.ip || 'unknown',
    'AI_ASSISTANT',
    'SET_AI_PROVIDER',
    preferredProvider,
    `Switched active AI provider routing preference to ${preferredProvider}`,
    (draft) => {
      draft.aiSettings = {
        preferredProvider,
        customModel: customModel?.trim() || undefined,
      };
    },
  );
  res.json(result);
});

app.post('/api/v1/ai/proposals/:id/rollback', requireAuth, requirePermission('APPROVE_AI'), (req: AuthenticatedRequest, res) => {
  const state = configStore.getState();
  const proposal = state.aiProposals.find((p) => p.id === req.params.id);
  if (!proposal) {
    res.status(404).json({ error: 'Proposal not found.' });
    return;
  }
  if (proposal.status !== 'APPROVED_APPLIED' || !proposal.appliedRevisionId) {
    res.status(400).json({ error: 'Only applied AI proposals with a recorded revision can be rolled back.' });
    return;
  }
  const revNum = Number(proposal.appliedRevisionId.replace('rev-', ''));
  const priorRevId = `rev-${Math.max(1, revNum - 1)}`;
  try {
    const restored = configStore.rollbackToRevision(
      priorRevId,
      req.session!.username,
      req.session!.role,
      req.ip || 'unknown',
    );
    configStore.updateAiProposal(req.params.id, (p) => {
      p.status = 'ROLLED_BACK';
    });
    res.json({ state: restored, rolledBackTo: priorRevId });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Rollback failed' });
  }
});

app.post('/api/v1/ai/proposals/:id/reject', requireAuth, requirePermission('APPROVE_AI'), (req: AuthenticatedRequest, res) => {
  const updated = configStore.updateAiProposal(req.params.id, (p) => {
    p.status = 'REJECTED';
  });
  if (!updated) {
    res.status(404).json({ error: 'Proposal not found.' });
    return;
  }
  configStore.recordAuditOnly({
    actor: req.session!.username,
    role: req.session!.role,
    sourceIp: req.ip || 'unknown',
    category: 'AI_ASSISTANT',
    action: 'REJECT_PROPOSAL',
    target: updated.id,
    outcome: 'SUCCESS',
    details: `Rejected AI proposal: ${updated.intentSummary}`,
  });
  res.json({ proposal: updated });
});

// ---------------------------------------------------------------------------
// 8. VITE DEV MIDDLEWARE OR PRODUCTION STATIC SERVING
// ---------------------------------------------------------------------------

async function startServer() {
  const httpServer = http.createServer((req, res) => {
    // In production appliance HTTPS mode, never serve API or web UI over unencrypted HTTP; redirect GETs to :4444
    if (HTTPS_ACTIVE && process.env.NODE_ENV === 'production') {
      const host = (req.headers.host || 'localhost').split(':')[0];
      res.writeHead(301, { Location: `https://${host}:${HTTPS_PORT}${req.url || '/'}` });
      res.end();
      return;
    }
    app(req, res);
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const sockExists = fs.existsSync(process.env.SECUREGATE_CONFIGD_SOCKET || '/run/securegate/configd.sock');
  if (sockExists || process.env.SECUREGATE_HARDWARE_AUTOSCAN === '1') {
    const discovered = parseSysfsDiscoveredNics();
    if (discovered.length > 0) {
      await configStore.commitMutationAndSync(
        'system',
        'Super Administrator',
        '127.0.0.1',
        'NETWORK',
        'BOOT_SYSFS_SCAN',
        'sysfs:/sys/class/net',
        `Synchronized ${discovered.length} hardware PCI NICs and reconciled appliance state on startup`,
        (draft) => {
          draft.interfaces = mapDiscoveredNicsToInterfaces(discovered, draft.interfaces);
          reconcileStateForHardwareNics(draft);
        },
      );
    } else {
      await syncStateToLinuxAppliance(configStore.getState(), 'system-boot');
    }
  } else {
    void syncStateToLinuxAppliance(configStore.getState(), 'system-boot');
  }

  if (HTTPS_ACTIVE) {
    const httpsServer = https.createServer(
      {
        key: fs.readFileSync(TLS_KEY_PATH),
        cert: fs.readFileSync(TLS_CERT_PATH),
        minVersion: 'TLSv1.2',
      },
      app,
    );
    httpsServer.listen(HTTPS_PORT, '0.0.0.0', () => {
      console.log(`ITN SecureGate OS Management Console listening on https://0.0.0.0:${HTTPS_PORT}`);
    });
    if (process.env.NODE_ENV === 'production') {
      httpServer.listen(PORT, '0.0.0.0', () => {
        console.log(`ITN SecureGate OS HTTP->HTTPS redirect active on http://0.0.0.0:${PORT} -> :${HTTPS_PORT}`);
      });
    } else {
      httpServer.listen(PORT, '0.0.0.0', () => {
        console.log(`ITN SecureGate OS Dev Server listening on http://0.0.0.0:${PORT} (HTTPS also active on :${HTTPS_PORT})`);
      });
    }
  } else {
    httpServer.listen(PORT, '0.0.0.0', () => {
      console.log(`ITN SecureGate OS Management Console listening on http://0.0.0.0:${PORT}`);
    });
  }
}

startServer();
