// ITN SecureGate OS — Transactional Linux Appliance Applier Bridge
// Compiles complete service bundles and dispatches atomically to /run/securegate/configd.sock
// on real Linux hardware, writes safely into SECUREGATE_CONF_STAGING_DIR when configured,
// or records verified compiled status in cloud preview mode.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { SecureGateState } from '../../engine/types.ts';
import { compileNftablesRuleset } from '../../engine/firewall/nftables_compiler.ts';
import { compileIproute2Script } from '../../engine/routing/iproute2_compiler.ts';
import { compileAllServiceConfigs } from '../../services/config_compilers.ts';

export interface ApplianceApplyBundle {
  revision_id: string;
  actor: string;
  nft_script: string;
  configs: {
    frr: string;
    kea_dhcp4: string;
    unbound: string;
    suricata_yaml: string;
    suricata_rules: string;
    clamav: string;
    squid_tls_app: string;
    swanctl: string;
    openvpn: string;
    wireguard: string;
    keepalived: string;
  };
  vlans: Array<{
    parent_interface: string;
    vlan_id: number;
    linux_name: string;
    ipv4_cidr: string;
    admin_up: boolean;
  }>;
  routes: Array<{
    destination_cidr: string;
    gateway: string;
    interface_name: string;
    metric: number;
  }>;
  qos: Array<{
    interface_name: string;
    guaranteed_mbps: number;
    ceiling_mbps: number;
    priority_class: number;
  }>;
  iproute2Script: string;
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
}

const DEFAULT_CONFIGD_SOCK = '/run/securegate/configd.sock';

let lastSyncStatus: ApplianceSyncStatus = {
  mode: 'preview-compiled',
  success: true,
  revisionNumber: 1,
  nftSha256: '',
  syncedAt: new Date().toISOString(),
  appliedTargets: [],
  warnings: [],
  message: 'Initial compiled firewall state ready.',
};

export function getLastApplianceSyncStatus(): ApplianceSyncStatus {
  return lastSyncStatus;
}

export function buildApplianceApplyBundle(state: SecureGateState, actor = 'system'): ApplianceApplyBundle {
  const nftScript = compileNftablesRuleset({
    hostname: state.appliance.hostname,
    managementPort: state.appliance.managementPort,
    flowtableAcceleration: state.appliance.flowtableAcceleration,
    zones: state.zones,
    interfaces: state.interfaces,
    firewallRules: state.firewallRules,
    natRules: state.natRules,
    qosPolicies: state.qosPolicies,
    networkObjects: state.networkObjects,
    serviceObjects: state.serviceObjects,
  });
  const compiled = compileAllServiceConfigs(state);
  const iproute2Script = compileIproute2Script(state);

  const vlans = state.interfaces
    .filter((i) => i.nicType === 'VLAN' && i.parentInterface && i.vlanId)
    .map((i) => ({
      parent_interface: i.parentInterface!,
      vlan_id: i.vlanId!,
      linux_name: i.linuxName,
      ipv4_cidr: i.ipv4Cidr,
      admin_up: i.adminUp,
    }));

  const routes = state.staticRoutes
    .filter((r) => r.enabled)
    .map((r) => ({
      destination_cidr: r.destinationCidr,
      gateway: r.gateway,
      interface_name: r.interfaceName,
      metric: r.metric,
    }));

  const qos = state.qosPolicies
    .filter((q) => q.enabled)
    .map((q) => ({
      interface_name: q.interfaceName,
      guaranteed_mbps: q.guaranteedMbps,
      ceiling_mbps: q.ceilingMbps,
      priority_class: q.priorityClass,
    }));

  return {
    revision_id: `rev-${state.appliance.activeRevisionNumber}`,
    actor,
    nft_script: nftScript,
    configs: {
      frr: compiled.frrConf,
      kea_dhcp4: compiled.keaDhcp4Conf,
      unbound: compiled.unboundConf,
      suricata_yaml: compiled.suricataYaml,
      suricata_rules: compiled.suricataCustomRules,
      clamav: compiled.clamavConf,
      squid_tls_app: compiled.squidTlsAppConf,
      swanctl: compiled.swanctlConf,
      openvpn: compiled.openVpnConf,
      wireguard: compiled.wireguardConf,
      keepalived: compiled.keepalivedConf,
    },
    vlans,
    routes,
    qos,
    iproute2Script,
  };
}

function writeFileConfinedAtomic(baseDir: string, relPath: string, content: string): void {
  const absRoot = path.resolve(baseDir);
  const absTarget = path.resolve(absRoot, relPath);
  if (!absTarget.startsWith(absRoot + path.sep)) {
    throw new Error(`Refusing out-of-bounds staging write: ${relPath}`);
  }
  fs.mkdirSync(path.dirname(absTarget), { recursive: true });
  const tmp = `${absTarget}.tmp`;
  fs.writeFileSync(tmp, content, { mode: 0o640 });
  fs.renameSync(tmp, absTarget);
}

function postUnixSocket(sockPath: string, apiPath: string, bodyJson: string): Promise<{
  success: boolean;
  applied_services?: string[];
  warnings?: string[];
  message?: string;
}> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath: sockPath,
        path: apiPath,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(bodyJson),
        },
        timeout: 10000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          try {
            const parsed = JSON.parse(text) as {
              success: boolean;
              applied_services?: string[];
              warnings?: string[];
              message?: string;
            };
            resolve(parsed);
          } catch {
            reject(new Error(`Invalid JSON response from configd (${res.statusCode}): ${text}`));
          }
        });
      },
    );
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('securegate-configd Unix socket request timed out'));
    });
    req.write(bodyJson);
    req.end();
  });
}

export async function syncStateToLinuxAppliance(
  state: SecureGateState,
  actor = 'system',
): Promise<ApplianceSyncStatus> {
  const bundle = buildApplianceApplyBundle(state, actor);
  const nftSha256 = crypto.createHash('sha256').update(bundle.nft_script).digest('hex');
  const sockPath = process.env.SECUREGATE_CONFIGD_SOCKET || DEFAULT_CONFIGD_SOCK;

  if (fs.existsSync(sockPath)) {
    try {
      const payload = JSON.stringify({
        revision_id: bundle.revision_id,
        actor: bundle.actor,
        nft_script: bundle.nft_script,
        configs: bundle.configs,
        vlans: bundle.vlans,
        routes: bundle.routes,
        qos: bundle.qos,
      });
      const resp = await postUnixSocket(sockPath, '/v1/apply-bundle', payload);
      lastSyncStatus = {
        mode: 'configd-socket',
        success: Boolean(resp.success),
        revisionNumber: state.appliance.activeRevisionNumber,
        nftSha256,
        syncedAt: new Date().toISOString(),
        appliedTargets: resp.applied_services || ['nftables'],
        warnings: resp.warnings || [],
        message: resp.message || 'Committed cleanly via securegate-configd.',
      };
      return lastSyncStatus;
    } catch (err) {
      lastSyncStatus = {
        mode: 'configd-socket',
        success: false,
        revisionNumber: state.appliance.activeRevisionNumber,
        nftSha256,
        syncedAt: new Date().toISOString(),
        appliedTargets: [],
        warnings: [err instanceof Error ? err.message : 'configd apply error'],
        message: err instanceof Error ? err.message : 'configd socket communication failed',
      };
      return lastSyncStatus;
    }
  }

  const stagingDir = process.env.SECUREGATE_CONF_STAGING_DIR?.trim();
  if (stagingDir) {
    const fileMap: Record<string, string> = {
      'etc/nftables.conf': bundle.nft_script,
      'etc/securegate/iproute2-apply.sh': bundle.iproute2Script,
      'etc/frr/frr.conf': bundle.configs.frr,
      'etc/kea/kea-dhcp4.conf': bundle.configs.kea_dhcp4,
      'etc/unbound/unbound.conf': bundle.configs.unbound,
      'etc/suricata/suricata.yaml': bundle.configs.suricata_yaml,
      'var/lib/suricata/rules/securegate-custom.rules': bundle.configs.suricata_rules,
      'etc/clamav/clamd.conf': bundle.configs.clamav,
      'etc/squid/conf.d/securegate-tls-app.conf': bundle.configs.squid_tls_app,
      'etc/swanctl/swanctl.conf': bundle.configs.swanctl,
      'etc/openvpn/server/server.conf': bundle.configs.openvpn,
      'etc/wireguard/wg0.conf': bundle.configs.wireguard,
      'etc/keepalived/keepalived.conf': bundle.configs.keepalived,
    };
    const written: string[] = [];
    for (const [rel, content] of Object.entries(fileMap)) {
      writeFileConfinedAtomic(stagingDir, rel, content);
      written.push(rel);
    }
    lastSyncStatus = {
      mode: 'staging-dir',
      success: true,
      revisionNumber: state.appliance.activeRevisionNumber,
      nftSha256,
      syncedAt: new Date().toISOString(),
      appliedTargets: written,
      warnings: [],
      message: `Staged ${written.length} validated OS service configs into confined staging directory.`,
    };
    return lastSyncStatus;
  }

  lastSyncStatus = {
    mode: 'preview-compiled',
    success: true,
    revisionNumber: state.appliance.activeRevisionNumber,
    nftSha256,
    syncedAt: new Date().toISOString(),
    appliedTargets: Object.keys(bundle.configs),
    warnings: [],
    message: `Compiled revision #${state.appliance.activeRevisionNumber} (preview mode; securegate-configd socket activates on bare-metal Debian/XG 430 hardware).`,
  };
  return lastSyncStatus;
}
