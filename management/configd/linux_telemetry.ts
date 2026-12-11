// ITN SecureGate OS — Real Linux Host Sysfs, Conntrack, Suricata & Allowlisted Diagnostic Readers
// Reads directly from /sys/class/net, /proc/net/nf_conntrack, and /var/log/securegate/suricata/eve.json
// when running on a Linux firewall appliance (e.g., Sophos XG 430), with zero shell invocation.

import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import type { DhcpScope, NetworkInterface, SecureGateState, SecurityEvent } from '../../engine/types.ts';

const execFileAsync = promisify(execFile);

export interface LiveConnectionRow {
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
}

function classifyAppByPort(port: number, proto: string): string {
  if (port === 443 && proto === 'UDP') return 'QUIC / HTTPS';
  if (port === 443) return 'HTTPS / TLS';
  if (port === 80) return 'HTTP Web';
  if (port === 53 || port === 853) return port === 853 ? 'DNS-over-TLS' : 'DNS';
  if (port === 22) return 'SSH';
  if (port === 500 || port === 4500) return 'IPsec IKE/NAT-T';
  if (port === 1194) return 'OpenVPN';
  if (port === 51820) return 'WireGuard';
  if (port === 5432) return 'PostgreSQL';
  return `${proto}/${port}`;
}

export function parseProcNetConntrack(raw: string, state: SecureGateState): LiveConnectionRow[] {
  const lines = raw
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 100);

  const rows: LiveConnectionRow[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const protoMatch = line.match(/\b(tcp|udp|icmp)\b/i);
    const srcMatch = line.match(/\bsrc=([0-9a-fA-F.:]+)\b/);
    const dstMatch = line.match(/\bdst=([0-9a-fA-F.:]+)\b/);
    const sportMatch = line.match(/\bsport=(\d+)\b/);
    const dportMatch = line.match(/\bdport=(\d+)\b/);
    const bytesMatch = line.match(/\bbytes=(\d+)\b/);
    const stateMatch = line.match(/\b(ESTABLISHED|SYN_SENT|TIME_WAIT|ASSURED|UNREPLIED)\b/);

    if (!srcMatch || !dstMatch) continue;
    const protocol = (protoMatch?.[1] || 'TCP').toUpperCase();
    const dstPort = Number(dportMatch?.[1] || 0);
    const srcIp = srcMatch[1];
    const isPrivateSrc = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(srcIp);
    const isPrivateDst = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(dstMatch[1]);

    rows.push({
      id: `ct-live-${i + 1}`,
      srcIp,
      srcPort: Number(sportMatch?.[1] || 0),
      dstIp: dstMatch[1],
      dstPort,
      protocol,
      zonePath: isPrivateSrc && !isPrivateDst ? 'LAN -> WAN' : !isPrivateSrc && isPrivateDst ? 'WAN -> DMZ' : 'INTERNAL',
      app: classifyAppByPort(dstPort, protocol),
      user: 'kernel-conntrack',
      bytesMb: Number(((Number(bytesMatch?.[1] || 0)) / (1024 * 1024)).toFixed(2)),
      state: stateMatch?.[1] || (line.includes('[ASSURED]') ? 'ASSURED' : 'ACTIVE'),
      ruleId: state.firewallRules[0]?.name || 'nftables-forward',
    });
  }
  return rows;
}

export function readLiveConntrackConnections(state: SecureGateState): LiveConnectionRow[] | null {
  const paths = ['/proc/net/nf_conntrack', '/proc/net/ip_conntrack'];
  for (const p of paths) {
    if (fs.existsSync(p)) {
      try {
        const raw = fs.readFileSync(p, 'utf8');
        const parsed = parseProcNetConntrack(raw, state);
        if (parsed.length > 0) return parsed;
      } catch {
        return null;
      }
    }
  }
  return null;
}

export function readLiveSuricataEvents(): SecurityEvent[] | null {
  const evePath = '/var/log/securegate/suricata/eve.json';
  if (!fs.existsSync(evePath)) return null;
  try {
    const raw = fs.readFileSync(evePath, 'utf8');
    const lines = raw.split('\n').filter(Boolean).slice(-50).reverse();
    const events: SecurityEvent[] = [];
    for (let i = 0; i < lines.length; i++) {
      try {
        const obj = JSON.parse(lines[i]) as {
          timestamp?: string;
          event_type?: string;
          src_ip?: string;
          dest_ip?: string;
          dest_port?: number;
          proto?: string;
          alert?: { signature?: string; category?: string; severity?: number; action?: string };
        };
        if (obj.event_type !== 'alert' || !obj.alert) continue;
        const sevNum = obj.alert.severity ?? 2;
        const severity: SecurityEvent['severity'] =
          sevNum === 1 ? 'CRITICAL' : sevNum === 2 ? 'HIGH' : sevNum === 3 ? 'MEDIUM' : 'LOW';
        events.push({
          id: `eve-${i}-${Date.now()}`,
          timestamp: obj.timestamp || new Date().toISOString(),
          engine: 'SURICATA_IPS',
          severity,
          signature: obj.alert.signature || 'Suricata Alert',
          srcIp: obj.src_ip || '0.0.0.0',
          dstIp: obj.dest_ip || '0.0.0.0',
          dstPort: Number(obj.dest_port || 0),
          protocol: (obj.proto || 'TCP').toUpperCase(),
          actionTaken: obj.alert.action === 'blocked' ? 'BLOCKED' : 'ALERTED',
          zonePath: obj.alert.category || 'WAN -> Firewall',
        });
      } catch {
        // ignore malformed single eve line
      }
    }
    return events.length > 0 ? events : null;
  } catch {
    return null;
  }
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const oct = Number(part);
    if (oct < 0 || oct > 255) return null;
    num = (num << 8) | oct;
  }
  return num >>> 0;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [netIp, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  if (!netIp || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const ipNum = ipv4ToInt(ip);
  const netNum = ipv4ToInt(netIp);
  if (ipNum === null || netNum === null) return false;
  if (prefix === 0) return true;
  const mask = (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

export function parseKeaLeasesCsv(
  raw: string,
  scopes: DhcpScope[],
  nowEpochSec = Math.floor(Date.now() / 1000),
): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const s of scopes) {
    counts[s.id] = 0;
  }
  const activeIpByScope = new Map<string, Set<string>>();
  for (const s of scopes) {
    activeIpByScope.set(s.id, new Set());
  }

  const lines = raw.split('\n').map((l) => l.trim()).filter(Boolean);
  for (const line of lines) {
    if (line.startsWith('address,')) continue;
    const cols = line.split(',');
    if (cols.length < 5) continue;
    const addr = cols[0].trim();
    const expire = Number(cols[4].trim());
    const stateCode = cols.length >= 10 ? Number(cols[9].trim()) : 0; // Kea CSV column 9: 0=default/active, 1=declined, 2=expired-reclaimed
    if (!Number.isFinite(expire)) continue;

    for (const s of scopes) {
      if (!ipInCidr(addr, s.subnetCidr)) continue;
      const seen = activeIpByScope.get(s.id)!;
      if (stateCode === 0 && expire > nowEpochSec) {
        seen.add(addr);
      } else {
        seen.delete(addr);
      }
    }
  }

  for (const s of scopes) {
    counts[s.id] = activeIpByScope.get(s.id)?.size ?? 0;
  }
  return counts;
}

export function readLiveKeaLeaseCounts(scopes: DhcpScope[]): Record<string, number> | null {
  const leasePaths = ['/var/lib/kea/kea-leases4.csv', '/var/lib/kea/dhcp4.leases'];
  for (const p of leasePaths) {
    if (fs.existsSync(p)) {
      try {
        const raw = fs.readFileSync(p, 'utf8');
        return parseKeaLeasesCsv(raw, scopes);
      } catch {
        return null;
      }
    }
  }
  return null;
}

export interface DiscoveredNic {
  linuxName: string;
  macAddress: string;
  driver: string;
  linkSpeedMbps: number;
  adminUp: boolean;
  linkUp: boolean;
  mtu: number;
  rxBytes: number;
  txBytes: number;
  liveIpv4Cidr?: string;
  liveGatewayV4?: string;
}

function readLiveKernelIpMap(): { ipByDev: Map<string, string>; gwByDev: Map<string, string> } {
  const ipByDev = new Map<string, string>();
  const gwByDev = new Map<string, string>();
  const ipBin = fs.existsSync('/sbin/ip') ? '/sbin/ip' : fs.existsSync('/usr/sbin/ip') ? '/usr/sbin/ip' : '';
  if (!ipBin) return { ipByDev, gwByDev };

  try {
    const addrOut = execFileSync(ipBin, ['-o', '-4', 'addr', 'show', 'scope', 'global'], {
      encoding: 'utf8',
      timeout: 2000,
    });
    for (const line of addrOut.split('\n')) {
      const m = line.match(/^\d+:\s+([^\s@]+)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+\/\d+)/);
      if (m && !ipByDev.has(m[1])) {
        ipByDev.set(m[1], m[2]);
      }
    }
  } catch {
    // ignore if ip command fails
  }

  try {
    const routeOut = execFileSync(ipBin, ['-4', 'route', 'show', 'default'], {
      encoding: 'utf8',
      timeout: 2000,
    });
    for (const line of routeOut.split('\n')) {
      const gwMatch = line.match(/\bvia\s+(\d+\.\d+\.\d+\.\d+)/);
      const devMatch = line.match(/\bdev\s+(\S+)/);
      if (gwMatch && devMatch && !gwByDev.has(devMatch[1])) {
        gwByDev.set(devMatch[1], gwMatch[1]);
      }
    }
  } catch {
    // ignore if route command fails
  }

  return { ipByDev, gwByDev };
}

export function parseSysfsDiscoveredNics(sysNetBase = '/sys/class/net'): DiscoveredNic[] {
  if (!fs.existsSync(sysNetBase)) return [];
  const entries = fs.readdirSync(sysNetBase);
  const discovered: DiscoveredNic[] = [];
  const isRealHost = sysNetBase === '/sys/class/net';
  const { ipByDev, gwByDev } = isRealHost
    ? readLiveKernelIpMap()
    : { ipByDev: new Map<string, string>(), gwByDev: new Map<string, string>() };

  // Natural numeric sort so enp6s0..enp9s0 precede enp10s0..enp14s0f1
  const sortedEntries = entries.sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));

  for (const iface of sortedEntries) {
    if (iface === 'lo' || !/^[a-zA-Z0-9._-]{2,20}$/.test(iface)) continue;
    const ifaceDir = path.join(sysNetBase, iface);
    const deviceDir = path.join(ifaceDir, 'device');
    if (!fs.existsSync(deviceDir)) continue; // Physical PCI / USB NIC ports only

    const readSafe = (rel: string, fallback: string) => {
      try {
        return fs.readFileSync(path.join(ifaceDir, rel), 'utf8').trim();
      } catch {
        return fallback;
      }
    };

    let driver = 'unknown';
    try {
      const target = fs.readlinkSync(path.join(deviceDir, 'driver'));
      driver = path.basename(target);
    } catch {
      driver = 'linux-netdev';
    }

    const operstate = readSafe('operstate', 'down');
    const linkUp = operstate === 'up';
    const flagsHex = readSafe('flags', '');
    const flagsNum = flagsHex ? Number.parseInt(flagsHex, 16) : NaN;
    const adminUp = Number.isFinite(flagsNum) ? (flagsNum & 0x1) !== 0 : linkUp;

    const speedNum = Number(readSafe('speed', '0'));
    const linkSpeedMbps = linkUp && Number.isFinite(speedNum) && speedNum > 0 ? speedNum : 0;
    const mtuNum = Number(readSafe('mtu', '1500'));
    const rxBytes = Number(readSafe('statistics/rx_bytes', '0')) || 0;
    const txBytes = Number(readSafe('statistics/tx_bytes', '0')) || 0;

    discovered.push({
      linuxName: iface,
      macAddress: readSafe('address', '00:00:00:00:00:00'),
      driver,
      linkSpeedMbps,
      adminUp,
      linkUp,
      mtu: Number.isFinite(mtuNum) && mtuNum >= 576 ? mtuNum : 1500,
      rxBytes,
      txBytes,
      liveIpv4Cidr: ipByDev.get(iface),
      liveGatewayV4: gwByDev.get(iface),
    });
  }

  return discovered;
}

function isPlaceholderAutoIp(cidr: string): boolean {
  return cidr === '192.168.1.1/24' || cidr === '0.0.0.0/0' || /^10\.10\.\d+\.1\/24$/.test(cidr);
}

export function mapDiscoveredNicsToInterfaces(
  nics: DiscoveredNic[],
  existing: NetworkInterface[],
): NetworkInterface[] {
  const existingMap = new Map(existing.map((e) => [e.linuxName, e]));
  const physical = nics.map((nic, index): NetworkInterface => {
    const prev = existingMap.get(nic.linuxName);
    const isSfpDriver = /^(ixgbe|i40e|ice|mlx4_en|mlx5_core|bnxt_en|sfc)$/i.test(nic.driver);
    const nicType = isSfpDriver || nic.linkSpeedMbps >= 10000 ? 'SFP_PLUS' : 'ETHERNET';
    const hasLiveKernelIp = nic.liveIpv4Cidr !== undefined || nic.liveGatewayV4 !== undefined;
    const defaultPortLabel = `Port${index + 1} — ${nic.linuxName} (${nic.driver})`;

    if (prev) {
      const resolvedCidr =
        nic.liveIpv4Cidr !== undefined
          ? nic.liveIpv4Cidr
          : isPlaceholderAutoIp(prev.ipv4Cidr) && !nic.linkUp
            ? ''
            : prev.ipv4Cidr;

      return {
        ...prev,
        displayName: prev.displayName.startsWith('Port') ? defaultPortLabel : prev.displayName,
        nicType,
        macAddress: nic.macAddress,
        driver: nic.driver,
        linkSpeedMbps: nic.linkSpeedMbps,
        adminUp: nic.adminUp,
        linkUp: nic.linkUp,
        mtu: nic.mtu,
        ipv4Cidr: hasLiveKernelIp || isPlaceholderAutoIp(prev.ipv4Cidr) ? resolvedCidr : prev.ipv4Cidr,
        gatewayV4: nic.liveGatewayV4 !== undefined ? nic.liveGatewayV4 : prev.gatewayV4,
      };
    }

    const detectedGw = nic.liveGatewayV4;
    const detectedIp = nic.liveIpv4Cidr ?? '';
    const isWanCandidate = Boolean(detectedGw) && !detectedIp.startsWith('192.168.');

    return {
      id: `if-hw-${nic.linuxName}`,
      linuxName: nic.linuxName,
      displayName: defaultPortLabel,
      zoneId: isWanCandidate ? 'z-wan' : 'z-lan',
      nicType,
      driver: nic.driver,
      macAddress: nic.macAddress,
      addressMode: detectedIp ? 'STATIC' : 'DHCP',
      ipv4Cidr: detectedIp,
      gatewayV4: detectedGw,
      mtu: nic.mtu,
      linkSpeedMbps: nic.linkSpeedMbps,
      adminUp: nic.adminUp,
      linkUp: nic.linkUp,
      rxMbps: 0,
      txMbps: 0,
    };
  });

  // Preserve logical BOND, BRIDGE, and only VLANs whose parent NIC exists on discovered hardware
  const physicalNames = new Set(physical.map((p) => p.linuxName));
  const logical = existing.filter((i) => {
    if (i.nicType === 'BOND' || i.nicType === 'BRIDGE') return true;
    if (i.nicType === 'VLAN') {
      return !i.parentInterface || physicalNames.has(i.parentInterface);
    }
    return false;
  });
  return [...physical, ...logical];
}

export function reconcileStateForHardwareNics(draft: SecureGateState): boolean {
  let changed = false;
  const ifaceNames = new Set(draft.interfaces.map((i) => i.linuxName));
  if (ifaceNames.size === 0) return false;

  // 0. Heal any bare IPv4 addresses saved without CIDR prefix (e.g. "192.168.1.1" -> "192.168.1.1/24")
  for (const iface of draft.interfaces) {
    const trimmed = iface.ipv4Cidr.trim();
    if (trimmed && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(trimmed)) {
      iface.ipv4Cidr = `${trimmed}/24`;
      changed = true;
    }
  }

  const primaryWan =
    draft.interfaces.find((i) => i.zoneId === 'z-wan' && i.adminUp && i.gatewayV4) ||
    draft.interfaces.find((i) => i.zoneId === 'z-wan' && i.adminUp) ||
    draft.interfaces.find((i) => i.gatewayV4);
  const primaryLan =
    draft.interfaces.find((i) => i.zoneId === 'z-lan' && i.adminUp && i.nicType !== 'VLAN' && i.ipv4Cidr) ||
    draft.interfaces.find((i) => i.zoneId === 'z-lan' && i.adminUp && i.nicType !== 'VLAN') ||
    draft.interfaces.find((i) => i.zoneId === 'z-lan' && i.adminUp && i.ipv4Cidr) ||
    draft.interfaces.find((i) => i.zoneId === 'z-lan' && i.adminUp);

  // 1. Prune/repair staticRoutes referencing non-existent demo NICs (e.g. eth0)
  const validRoutes = draft.staticRoutes.filter((r) => ifaceNames.has(r.interfaceName));
  if (validRoutes.length !== draft.staticRoutes.length) {
    draft.staticRoutes = validRoutes;
    changed = true;
  }
  if (
    primaryWan?.gatewayV4 &&
    !draft.staticRoutes.some((r) => r.destinationCidr === '0.0.0.0/0' && ifaceNames.has(r.interfaceName))
  ) {
    draft.staticRoutes.unshift({
      id: 'rt-wan-default',
      destinationCidr: '0.0.0.0/0',
      gateway: primaryWan.gatewayV4,
      interfaceName: primaryWan.linuxName,
      metric: 10,
      routingTable: 'main',
      enabled: true,
    });
    changed = true;
  }

  // 2. Reconcile Multi-WAN gateways referencing removed demo NICs
  const validGws = draft.wanGateways.filter((g) => ifaceNames.has(g.interfaceName));
  if (validGws.length !== draft.wanGateways.length) {
    draft.wanGateways = validGws;
    changed = true;
  }
  if (draft.wanGateways.length === 0 && primaryWan?.gatewayV4) {
    draft.wanGateways.push({
      id: 'gw-1',
      name: `Primary WAN (${primaryWan.linuxName})`,
      interfaceName: primaryWan.linuxName,
      gatewayIp: primaryWan.gatewayV4,
      role: 'ACTIVE',
      weight: 3,
      probeTarget: '1.1.1.1',
      healthState: primaryWan.linkUp ? 'ONLINE' : 'OFFLINE',
      latencyMs: 0,
      packetLossPct: 0,
    });
    changed = true;
  }

  // 3. Reconcile NAT rules referencing removed demo NICs (e.g. eth0 -> enp6s0) & broad LAN->WAN Masquerade
  const hasDemo192Subnet = draft.interfaces.some((i) => i.ipv4Cidr.startsWith('192.168.1.'));
  const nextNat = draft.natRules.filter((n) => {
    if (n.id === 'nat-2' && !ifaceNames.has(n.outboundInterface)) {
      changed = true;
      return false;
    }
    return true;
  });
  for (const nat of nextNat) {
    if (nat.natType === 'MASQUERADE' && nat.outboundInterface && nat.outboundInterface !== 'Any' && !ifaceNames.has(nat.outboundInterface)) {
      if (primaryWan) {
        nat.outboundInterface = primaryWan.linuxName;
        if (nat.origSrc === '192.168.1.0/24' && !hasDemo192Subnet) {
          nat.origSrc = 'Any';
        }
        changed = true;
      }
    }
  }
  draft.natRules = nextNat;

  // 4. Reconcile firewall rules if demo 192.168.1.0/24 subnet does not exist on detected hardware
  if (!hasDemo192Subnet) {
    for (const rule of draft.firewallRules) {
      if (rule.id === 'fw-1' && rule.srcNetwork === '192.168.1.0/24') {
        rule.srcNetwork = 'Any';
        rule.service = 'Any';
        changed = true;
      } else if (rule.id === 'fw-2' && rule.srcNetwork === '192.168.1.0/24') {
        rule.srcNetwork = 'Any';
        changed = true;
      }
    }
  }

  // 5. Reconcile QoS policies referencing non-existent demo NICs
  const validQos = draft.qosPolicies.filter((q) => ifaceNames.has(q.interfaceName));
  if (validQos.length !== draft.qosPolicies.length) {
    draft.qosPolicies = validQos;
    changed = true;
  }

  // 6. Prune stale DHCP scopes on removed demo NICs (e.g. eth1, eth1.20)
  const validScopes = draft.dhcpScopes.filter((s) => ifaceNames.has(s.interfaceName));
  if (validScopes.length !== draft.dhcpScopes.length) {
    draft.dhcpScopes = validScopes;
    changed = true;
  }

  // 7. Reconcile HA heartbeat interface if pointing to non-existent eth3
  if (draft.ha.heartbeatInterface && !ifaceNames.has(draft.ha.heartbeatInterface)) {
    draft.ha.mode = 'STANDALONE';
    draft.ha.state = 'DISABLED';
    draft.ha.heartbeatInterface = primaryLan?.linuxName || primaryWan?.linuxName || draft.interfaces[0].linuxName;
    changed = true;
  }

  return changed;
}

export async function runAllowlistedHostDiagnostic(
  tool: 'ping' | 'traceroute' | 'dns' | 'route' | 'conntrack',
  safeTarget: string,
  state: SecureGateState,
): Promise<{ liveExecuted: boolean; output: string }> {
  const hasIp = fs.existsSync('/sbin/ip') || fs.existsSync('/usr/sbin/ip');
  const hasPing = fs.existsSync('/bin/ping') || fs.existsSync('/usr/bin/ping');
  const hasTraceroute = fs.existsSync('/usr/bin/traceroute') || fs.existsSync('/usr/sbin/traceroute');
  const hasConntrack = fs.existsSync('/usr/sbin/conntrack') || fs.existsSync('/sbin/conntrack');
  const hasUnboundHost = fs.existsSync('/usr/bin/unbound-host');

  try {
    if (tool === 'route' && hasIp) {
      const bin = fs.existsSync('/sbin/ip') ? '/sbin/ip' : '/usr/sbin/ip';
      const { stdout } = await execFileAsync(bin, ['route', 'get', safeTarget.split('/')[0]], { timeout: 4000 });
      return { liveExecuted: true, output: stdout.trim() };
    }
    if (tool === 'ping' && hasPing) {
      const bin = fs.existsSync('/bin/ping') ? '/bin/ping' : '/usr/bin/ping';
      const { stdout } = await execFileAsync(bin, ['-c', '4', '-W', '2', safeTarget], { timeout: 10000 });
      return { liveExecuted: true, output: stdout.trim() };
    }
    if (tool === 'traceroute' && hasTraceroute) {
      const bin = fs.existsSync('/usr/bin/traceroute') ? '/usr/bin/traceroute' : '/usr/sbin/traceroute';
      const { stdout } = await execFileAsync(bin, ['-n', '-m', '10', '-w', '2', safeTarget], { timeout: 12000 });
      return { liveExecuted: true, output: stdout.trim() };
    }
    if (tool === 'conntrack' && hasConntrack) {
      const bin = fs.existsSync('/usr/sbin/conntrack') ? '/usr/sbin/conntrack' : '/sbin/conntrack';
      const { stdout } = await execFileAsync(bin, ['-L'], { timeout: 5000 });
      return { liveExecuted: true, output: stdout.split('\n').slice(0, 40).join('\n').trim() || 'No active conntrack entries.' };
    }
    if (tool === 'dns' && hasUnboundHost) {
      const { stdout } = await execFileAsync('/usr/bin/unbound-host', ['-C', '/etc/unbound/unbound.conf', safeTarget], { timeout: 5000 });
      return { liveExecuted: true, output: stdout.trim() };
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Host diagnostic command error';
    if (fs.existsSync('/run/securegate/configd.sock')) {
      return { liveExecuted: true, output: msg };
    }
  }

  // Deterministic preview fallback when running inside cloud sandbox without raw host networking
  if (tool === 'route') {
    const matched = state.staticRoutes.find((r) => safeTarget.startsWith(r.destinationCidr.split('/')[0].slice(0, 5))) ?? state.staticRoutes[0];
    return {
      liveExecuted: false,
      output: `Route lookup for ${safeTarget} (Preview Simulation):\n  Matched Route: ${matched.destinationCidr} via ${matched.gateway}\n  Egress Interface: ${matched.interfaceName} (metric ${matched.metric}, table ${matched.routingTable})`,
    };
  }
  if (tool === 'dns') {
    const internal = state.dns.internalRecords.find((r) => r.hostname === safeTarget);
    return {
      liveExecuted: false,
      output: internal
        ? `Unbound Internal Authority Hit:\n  ${internal.hostname} IN ${internal.recordType} ${internal.value} (TTL 60s)`
        : `Unbound Recursive Lookup (DoT ${state.dns.dnsOverTls ? 'Enabled' : 'Disabled'}):\n  Query: ${safeTarget}\n  Upstream: ${state.dns.upstreamServers.join(', ')}\n  RPZ Policy Status: Clean (not matched in ${state.dns.blocklists.length} active feeds)`,
    };
  }
  if (tool === 'conntrack') {
    return {
      liveExecuted: false,
      output: `Active Conntrack Entries Sample (Preview Simulation):\ntcp 6 431995 ESTABLISHED src=192.168.1.42 dst=52.114.128.9 sport=51422 dport=443 [ASSURED] mark=0x1\ntcp 6 431880 ESTABLISHED src=192.168.1.18 dst=140.82.121.4 sport=60211 dport=443 [ASSURED] mark=0x1\nudp 17 118 ASSURED src=192.168.1.114 dst=1.1.1.1 sport=55102 dport=853`,
    };
  }
  if (tool === 'ping') {
    return {
      liveExecuted: false,
      output: `ICMP Probe Simulation (Sandbox container lacks raw ICMP socket):\nPING ${safeTarget} via eth0 (203.0.113.10): 56 data bytes\n4 packets transmitted, 4 simulated responses, 0% packet loss, avg rtt 6.4 ms`,
    };
  }
  return {
    liveExecuted: false,
    output: `Traceroute Simulation to ${safeTarget}:\n 1  203.0.113.9 (ISP-A Gateway)  1.4 ms\n 2  100.64.12.1 (Core Transit)   4.8 ms\n 3  ${safeTarget}                9.2 ms`,
  };
}
