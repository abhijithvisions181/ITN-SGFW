// ITN SecureGate OS — Live Multi-WAN Gateway Health Prober
// Uses execFile (zero shell) with /bin/ping to test real WAN gateway probeTargets on Linux hosts.

import { execFile } from 'node:child_process';
import fs from 'node:fs';
import { promisify } from 'node:util';
import type { WanGateway } from '../../engine/types.ts';

const execFileAsync = promisify(execFile);

export interface GatewayProbeOutcome {
  id: string;
  name: string;
  probeTarget: string;
  liveExecuted: boolean;
  healthState: 'ONLINE' | 'DEGRADED' | 'OFFLINE';
  latencyMs: number;
  packetLossPct: number;
  detail: string;
}

export async function probeWanGatewaysLive(gateways: WanGateway[]): Promise<GatewayProbeOutcome[]> {
  const pingBin = fs.existsSync('/bin/ping') ? '/bin/ping' : fs.existsSync('/usr/bin/ping') ? '/usr/bin/ping' : '';
  const hasNetfilter = fs.existsSync('/run/securegate/configd.sock') || fs.existsSync('/usr/sbin/nft');

  const results: GatewayProbeOutcome[] = [];
  for (const gw of gateways) {
    if (!pingBin || !hasNetfilter) {
      results.push({
        id: gw.id,
        name: gw.name,
        probeTarget: gw.probeTarget,
        liveExecuted: false,
        healthState: gw.healthState,
        latencyMs: gw.latencyMs,
        packetLossPct: gw.packetLossPct,
        detail: 'Preview container without live appliance configd socket; preserving configured gateway state.',
      });
      continue;
    }

    const safeTarget = gw.probeTarget.replace(/[^a-zA-Z0-9.-]/g, '');
    const safeIface = gw.interfaceName.replace(/[^a-zA-Z0-9._-]/g, '');
    try {
      const { stdout } = await execFileAsync(pingBin, ['-I', safeIface, '-c', '2', '-W', '2', safeTarget], {
        timeout: 6000,
      });
      const rttMatch = stdout.match(/rtt [^=]+= [\d.]+\/([\d.]+)\//);
      const lossMatch = stdout.match(/(\d+(?:\.\d+)?)% packet loss/);
      const latency = rttMatch ? Number(rttMatch[1]) : gw.latencyMs;
      const loss = lossMatch ? Number(lossMatch[1]) : 0;
      const health: GatewayProbeOutcome['healthState'] =
        loss >= 100 ? 'OFFLINE' : loss > 0 || latency > 150 ? 'DEGRADED' : 'ONLINE';
      results.push({
        id: gw.id,
        name: gw.name,
        probeTarget: safeTarget,
        liveExecuted: true,
        healthState: health,
        latencyMs: Number(latency.toFixed(1)),
        packetLossPct: loss,
        detail: `Live ICMP probe via ${safeIface} -> ${safeTarget}: ${latency.toFixed(1)}ms, ${loss}% loss.`,
      });
    } catch (err) {
      results.push({
        id: gw.id,
        name: gw.name,
        probeTarget: safeTarget,
        liveExecuted: true,
        healthState: 'OFFLINE',
        latencyMs: 0,
        packetLossPct: 100,
        detail: `ICMP probe failed via ${safeIface} -> ${safeTarget}: ${err instanceof Error ? err.message : 'unreachable'}`,
      });
    }
  }
  return results;
}
