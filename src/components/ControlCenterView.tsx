import React, { useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  HardDrive,
  Lock,
  Network,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { api, type SystemOverviewResponse } from '../api/client';

interface ControlCenterViewProps {
  overview: SystemOverviewResponse;
  onNavigate: (tab: string) => void;
}

type MonitorData = Awaited<ReturnType<typeof api.getMonitorConnections>>;

function formatUptime(sec: number): string {
  const days = Math.floor(sec / 86400);
  const hrs = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  return `${days}d ${hrs}h ${mins}m`;
}

export function ControlCenterView({ overview, onNavigate }: ControlCenterViewProps) {
  const { state, hostTelemetry, throughputSummary, runtimeMode, runtimeNotice } = overview;
  const [monitorData, setMonitorData] = useState<MonitorData | null>(null);
  const [monitorError, setMonitorError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .getMonitorConnections()
      .then((res) => {
        if (active) {
          setMonitorData(res);
          setMonitorError(null);
        }
      })
      .catch((err) => {
        if (active) {
          setMonitorError(err instanceof Error ? err.message : 'Unable to load telemetry series');
        }
      });
    return () => {
      active = false;
    };
  }, [state.appliance.activeRevisionNumber]);

  const series = monitorData?.trafficSeries24h || [];
  const maxMbps = Math.max(100, ...series.map((pt) => Math.max(pt.rxMbps, pt.txMbps)));
  const maxBlocked = Math.max(10, ...series.map((pt) => pt.blocked));
  const peakRx = series.length > 0 ? Math.max(...series.map((s) => s.rxMbps)) : throughputSummary.rxMbps;
  const peakTx = series.length > 0 ? Math.max(...series.map((s) => s.txMbps)) : throughputSummary.txMbps;

  const chartW = 680;
  const chartH = 170;
  const padX = 28;
  const padY = 16;
  const innerW = chartW - padX * 2;
  const innerH = chartH - padY * 2;

  const toX = (idx: number) =>
    series.length <= 1 ? padX : padX + (idx / (series.length - 1)) * innerW;
  const toY = (val: number) => padY + innerH - (val / maxMbps) * innerH;

  const rxPoints = series.map((pt, i) => `${toX(i).toFixed(1)},${toY(pt.rxMbps).toFixed(1)}`).join(' ');
  const txPoints = series.map((pt, i) => `${toX(i).toFixed(1)},${toY(pt.txMbps).toFixed(1)}`).join(' ');
  const rxAreaPoints =
    series.length > 0
      ? `${padX},${padY + innerH} ${rxPoints} ${toX(series.length - 1).toFixed(1)},${padY + innerH}`
      : '';

  return (
    <div className="space-y-6">
      {/* Explicit Runtime Mode Transparency Notice */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 px-4 py-3 bg-[#0D1322] border border-slate-800 rounded-lg">
        <div className="space-y-0.5">
          <div className="text-xs font-medium text-blue-400">
            {runtimeMode === 'linux-appliance' ? 'Linux Netfilter Appliance Mode' : 'Development Preview Mode · Simulated Data-Plane Counters'}
          </div>
          <p className="text-xs text-slate-400">{runtimeNotice}</p>
        </div>
        <button
          onClick={() => onNavigate('system')}
          className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md whitespace-nowrap shrink-0 transition-colors"
        >
          Inspect OS & ISO Scripts
        </button>
      </div>

      {/* Primary KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Host CPU & Memory</span>
            <Cpu className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-2xl font-semibold text-white font-mono tabular-nums">
            {hostTelemetry.cpuPercent}% <span className="text-sm font-normal text-slate-400">/ {hostTelemetry.memoryPercent}% RAM</span>
          </div>
          <div className="mt-2 text-xs text-slate-500">
            {hostTelemetry.memoryTotalGb} GB RAM · Up {formatUptime(hostTelemetry.uptimeSeconds)}
          </div>
        </div>

        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Aggregate Throughput</span>
            <Activity className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-semibold text-white font-mono tabular-nums">
            {throughputSummary.rxMbps} <span className="text-sm font-normal text-slate-400">Mbps Rx</span>
          </div>
          <div className="mt-2 text-xs text-slate-500 font-mono tabular-nums">
            Tx {throughputSummary.txMbps} Mbps · {throughputSummary.activeConnections} active conntrack flows
          </div>
        </div>

        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Security Engines</span>
            <ShieldAlert className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-semibold text-white font-mono tabular-nums">
            {throughputSummary.blockedThreats24h} <span className="text-sm font-normal text-slate-400">Blocked</span>
          </div>
          <div className="mt-2 text-xs text-slate-500">
            Suricata {state.ips.mode === 'INLINE_IPS' ? 'Inline IPS' : 'IDS'} · ClamAV {state.antivirus.signatureVersion}
          </div>
        </div>

        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Control Plane & VPN</span>
            <Lock className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-2xl font-semibold text-white font-mono tabular-nums">
            Rev #{state.appliance.activeRevisionNumber}
          </div>
          <div className="mt-2 text-xs text-slate-500">
            {throughputSummary.activeVpnTunnels} active VPN sessions · HA {state.ha.state}
          </div>
        </div>
      </div>

      {/* 24-Hour Traffic Chart + Top Applications + Top Users */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6 bg-[#0D1322] border border-slate-800 rounded-lg p-5 flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div>
              <h2 className="text-sm font-semibold text-white">24-Hour Throughput & Blocked Threats</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                {monitorData?.simulatedTelemetry ? 'Simulated 24h WAN/LAN telemetry' : 'Live interface & IPS counters'}
              </p>
            </div>
            <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums">
              <span className="text-blue-400">Rx Peak {peakRx}M</span>
              <span className="text-emerald-400">Tx Peak {peakTx}M</span>
              <span className="text-amber-400">Blocked</span>
            </div>
          </div>

          {monitorError ? (
            <div className="py-10 text-center text-xs text-red-400">{monitorError}</div>
          ) : series.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">Loading 24h traffic telemetry...</div>
          ) : (
            <div className="bg-[#070B14] border border-slate-800 rounded-md p-3">
              <svg viewBox={`0 0 ${chartW} ${chartH}`} className="w-full h-44">
                <defs>
                  <linearGradient id="rxFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#2563EB" stopOpacity="0.28" />
                    <stop offset="100%" stopColor="#2563EB" stopOpacity="0.02" />
                  </linearGradient>
                </defs>
                {[0.25, 0.5, 0.75, 1].map((ratio) => {
                  const y = padY + innerH - ratio * innerH;
                  return (
                    <g key={ratio}>
                      <line x1={padX} y1={y} x2={chartW - padX} y2={y} stroke="#1E293B" strokeDasharray="3 3" />
                      <text x={2} y={y + 3} fill="#64748B" fontSize="9" fontFamily="monospace">
                        {Math.round(maxMbps * ratio)}
                      </text>
                    </g>
                  );
                })}
                {series.map((pt, i) => {
                  const barH = (pt.blocked / maxBlocked) * (innerH * 0.45);
                  const x = toX(i);
                  return (
                    <rect
                      key={pt.hour}
                      x={x - 3}
                      y={padY + innerH - barH}
                      width="6"
                      height={barH}
                      fill="#F59E0B"
                      opacity="0.35"
                      rx="1"
                    />
                  );
                })}
                <polygon points={rxAreaPoints} fill="url(#rxFill)" />
                <polyline fill="none" stroke="#3B82F6" strokeWidth="2" points={rxPoints} />
                <polyline fill="none" stroke="#10B981" strokeWidth="1.75" points={txPoints} />
                {series
                  .filter((_, idx) => idx % 4 === 0 || idx === series.length - 1)
                  .map((pt) => {
                    const idx = series.indexOf(pt);
                    return (
                      <text
                        key={pt.hour}
                        x={toX(idx)}
                        y={chartH - 2}
                        textAnchor="middle"
                        fill="#64748B"
                        fontSize="9"
                        fontFamily="monospace"
                      >
                        {pt.hour}
                      </text>
                    );
                  })}
              </svg>
            </div>
          )}

          <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
            <span>Conntrack Capacity: {throughputSummary.activeConnections} / 65,536 flows</span>
            <button onClick={() => onNavigate('monitor')} className="text-blue-400 hover:text-blue-300 font-medium">
              Inspect Live Conntrack
            </button>
          </div>
        </div>

        {/* Top Applications */}
        <div className="lg:col-span-3 bg-[#0D1322] border border-slate-800 rounded-lg p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold text-white">Top Applications</h2>
              <button onClick={() => onNavigate('protect')} className="text-xs text-blue-400 hover:text-blue-300">
                App Policy
              </button>
            </div>
            <div className="space-y-3">
              {(monitorData?.topApplications || []).map((app) => (
                <div key={app.name} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-200 font-medium truncate">{app.name}</span>
                    <span className="font-mono tabular-nums text-slate-400">{app.mbps} Mbps · {app.sharePct}%</span>
                  </div>
                  <div className="h-1.5 w-full bg-[#070B14] rounded-full overflow-hidden">
                    <div className="h-full bg-blue-600 rounded-full" style={{ width: `${Math.min(100, app.sharePct)}%` }} />
                  </div>
                  <div className="text-[11px] text-slate-500">{app.category}</div>
                </div>
              ))}
              {!monitorData && !monitorError && (
                <div className="text-xs text-slate-500 py-6">Loading application breakdown...</div>
              )}
            </div>
          </div>
        </div>

        {/* Top Users / Endpoints */}
        <div className="lg:col-span-3 bg-[#0D1322] border border-slate-800 rounded-lg p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold text-white">Top Users & Endpoints</h2>
              <button onClick={() => onNavigate('monitor')} className="text-xs text-blue-400 hover:text-blue-300">
                Traffic Report
              </button>
            </div>
            <div className="divide-y divide-slate-800/70">
              {(monitorData?.topUsers || []).map((u) => (
                <div key={u.user + u.ip} className="py-2.5 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <div className="text-slate-200 font-medium truncate">{u.user}</div>
                    <div className="text-slate-500 font-mono truncate">{u.ip} · {u.zone}</div>
                  </div>
                  <div className="text-right font-mono tabular-nums text-blue-400 shrink-0">
                    {u.totalGb} GB
                  </div>
                </div>
              ))}
              {!monitorData && !monitorError && (
                <div className="text-xs text-slate-500 py-6">Loading endpoint counters...</div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Physical Appliance Port Matrix + Zone Topology */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 bg-[#0D1322] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Hardware Interface Front Panel</h2>
              <p className="text-xs text-slate-400 mt-0.5">{state.appliance.hostname} · {state.appliance.osVersion}</p>
            </div>
            <button
              onClick={() => onNavigate('network')}
              className="text-xs text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap"
            >
              Manage Interfaces
            </button>
          </div>

          <div className="bg-[#070B14] border border-slate-800 rounded-md p-4">
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
              {state.interfaces.map((iface) => {
                const zone = state.zones.find((z) => z.id === iface.zoneId);
                return (
                  <div
                    key={iface.id}
                    className="border border-slate-800 bg-[#0D1322] rounded-md p-3 flex flex-col justify-between"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono font-semibold text-white">{iface.linuxName}</span>
                      <span className={iface.linkUp ? 'text-emerald-400 text-[11px]' : 'text-red-400 text-[11px]'}>
                        {iface.linkUp ? 'UP' : 'DOWN'}
                      </span>
                    </div>
                    <div className="my-3 flex items-center justify-center">
                      <svg viewBox="0 0 48 34" className="w-12 h-8">
                        <rect x="2" y="2" width="44" height="30" rx="3" fill="#070B14" stroke={iface.linkUp ? '#2563EB' : '#475569'} strokeWidth="2" />
                        <rect x="10" y="9" width="28" height="14" rx="1.5" fill="#1E293B" />
                        <rect x="16" y="23" width="16" height="5" fill="#0F172A" />
                        <circle cx="8" cy="7" r="2" fill={iface.linkUp ? '#10B981' : '#64748B'} />
                      </svg>
                    </div>
                    <div className="text-[11px] text-slate-300 font-medium truncate">{zone?.name || 'UNASSIGNED'}</div>
                    <div className="text-[11px] text-slate-500 font-mono truncate mt-0.5">{iface.ipv4Cidr}</div>
                    <div className="text-[11px] text-slate-500 font-mono mt-1">{iface.linkSpeedMbps}M</div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Multi-WAN Gateway Status */}
          <div className="mt-4 pt-4 border-t border-slate-800/80">
            <div className="text-xs font-medium text-slate-300 mb-2.5">Multi-WAN Gateway Health Probes</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {state.wanGateways.map((gw) => (
                <div key={gw.id} className="flex items-center justify-between px-3 py-2.5 bg-[#070B14] border border-slate-800 rounded-md text-xs">
                  <div>
                    <div className="font-medium text-slate-200">{gw.name}</div>
                    <div className="text-slate-500 font-mono">{gw.interfaceName} · {gw.gatewayIp} · Weight {gw.weight}</div>
                  </div>
                  <div className="text-right font-mono tabular-nums">
                    <div className="text-emerald-400">{gw.healthState}</div>
                    <div className="text-slate-500">{gw.latencyMs} ms</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Security & Zone Policy Topology */}
        <div className="lg:col-span-5 bg-[#0D1322] border border-slate-800 rounded-lg p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-sm font-semibold text-white">Zone & Inspection Pipeline</h2>
              <button
                onClick={() => onNavigate('firewall')}
                className="text-xs text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap"
              >
                Firewall Rules ({state.firewallRules.length})
              </button>
            </div>

            <div className="bg-[#070B14] border border-slate-800 rounded-md p-4">
              <svg viewBox="0 0 360 190" className="w-full h-44">
                <defs>
                  <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#3B82F6" />
                  </marker>
                </defs>
                {/* LAN */}
                <rect x="12" y="20" width="90" height="48" rx="6" fill="#0D1322" stroke="#1E3A8A" strokeWidth="1.5" />
                <text x="57" y="40" textAnchor="middle" fill="#E2E8F0" fontSize="11" fontWeight="600">LAN Zone</text>
                <text x="57" y="56" textAnchor="middle" fill="#94A3B8" fontSize="9">192.168.1.0/24</text>

                {/* DMZ */}
                <rect x="12" y="120" width="90" height="48" rx="6" fill="#0D1322" stroke="#1E3A8A" strokeWidth="1.5" />
                <text x="57" y="140" textAnchor="middle" fill="#E2E8F0" fontSize="11" fontWeight="600">DMZ Zone</text>
                <text x="57" y="156" textAnchor="middle" fill="#94A3B8" fontSize="9">172.16.10.0/24</text>

                {/* Core Engine */}
                <rect x="135" y="45" width="96" height="96" rx="8" fill="#111C33" stroke="#2563EB" strokeWidth="1.5" />
                <text x="183" y="75" textAnchor="middle" fill="#FFFFFF" fontSize="11" fontWeight="600">SecureGate</text>
                <text x="183" y="92" textAnchor="middle" fill="#60A5FA" fontSize="9">nftables + Conntrack</text>
                <text x="183" y="108" textAnchor="middle" fill="#94A3B8" fontSize="9">Suricata IPS · ClamAV</text>
                <text x="183" y="124" textAnchor="middle" fill="#94A3B8" fontSize="9">Flowtable {state.appliance.flowtableAcceleration ? 'ON' : 'OFF'}</text>

                {/* WAN */}
                <rect x="258" y="20" width="90" height="48" rx="6" fill="#0D1322" stroke="#DC2626" strokeWidth="1.5" />
                <text x="303" y="40" textAnchor="middle" fill="#E2E8F0" fontSize="11" fontWeight="600">WAN Uplinks</text>
                <text x="303" y="56" textAnchor="middle" fill="#94A3B8" fontSize="9">Fail-Closed Drop</text>

                {/* VPN */}
                <rect x="258" y="120" width="90" height="48" rx="6" fill="#0D1322" stroke="#059669" strokeWidth="1.5" />
                <text x="303" y="140" textAnchor="middle" fill="#E2E8F0" fontSize="11" fontWeight="600">IPsec / SSL VPN</text>
                <text x="303" y="156" textAnchor="middle" fill="#94A3B8" fontSize="9">{state.ipsecTunnels.length} Tunnel(s)</text>

                <line x1="102" y1="44" x2="133" y2="75" stroke="#3B82F6" strokeWidth="1.5" markerEnd="url(#arrow)" />
                <line x1="102" y1="144" x2="133" y2="115" stroke="#3B82F6" strokeWidth="1.5" markerEnd="url(#arrow)" />
                <line x1="231" y1="75" x2="256" y2="44" stroke="#3B82F6" strokeWidth="1.5" markerEnd="url(#arrow)" />
                <line x1="231" y1="115" x2="256" y2="144" stroke="#3B82F6" strokeWidth="1.5" markerEnd="url(#arrow)" />
              </svg>
            </div>
          </div>

          <div className="mt-4 space-y-2 text-xs">
            <div className="flex items-center justify-between py-1.5 border-b border-slate-800/80">
              <span className="text-slate-400">Management Plane Binding</span>
              <span className="font-mono text-slate-200">LAN Only · Port {state.appliance.managementPort}</span>
            </div>
            <div className="flex items-center justify-between py-1.5 border-b border-slate-800/80">
              <span className="text-slate-400">WAN SSH Administration</span>
              <span className="font-mono text-emerald-400">{state.appliance.sshOnWan ? 'ENABLED' : 'DISABLED (HARDENED)'}</span>
            </div>
            <div className="flex items-center justify-between py-1.5">
              <span className="text-slate-400">AI Firewall Assistant</span>
              <button onClick={() => onNavigate('ai')} className="text-blue-400 hover:text-blue-300 font-medium">
                Open Assistant
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Recent Security Events & Active Services Table */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white">Recent Threat & IPS Events</h2>
            <button onClick={() => onNavigate('monitor')} className="text-xs text-blue-400 hover:text-blue-300">
              View All Events
            </button>
          </div>
          <div className="divide-y divide-slate-800/70">
            {state.securityEvents.slice(0, 4).map((evt) => (
              <div key={evt.id} className="py-2.5 flex items-start justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <div className="font-medium text-slate-200 truncate">{evt.signature}</div>
                  <div className="text-slate-500 font-mono mt-0.5">
                    {evt.srcIp} → {evt.dstIp}:{evt.dstPort} · {evt.zonePath}
                  </div>
                </div>
                <div className="text-right shrink-0">
                  <div className={evt.severity === 'CRITICAL' ? 'text-red-400 font-semibold' : evt.severity === 'HIGH' ? 'text-amber-400 font-semibold' : 'text-slate-300'}>
                    {evt.severity}
                  </div>
                  <div className="text-slate-500 font-mono">{evt.actionTaken}</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white">Core OS Daemons & Architecture</h2>
            <span className="text-xs text-slate-500 font-mono">systemd targets</span>
          </div>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            {[
              { name: 'securegate-configd', detail: `Rev #${state.appliance.activeRevisionNumber} · Transactional`, icon: Terminal },
              { name: 'nftables + conntrack', detail: `${state.firewallRules.length} FW / ${state.natRules.length} NAT rules`, icon: ShieldCheck },
              { name: 'Suricata IPS / Zeek', detail: `${state.ips.totalSignatures.toLocaleString()} signatures`, icon: ShieldAlert },
              { name: 'Unbound + Kea DHCP', detail: `${state.dhcpScopes.length} scopes · DoT ${state.dns.dnsOverTls ? 'ON' : 'OFF'}`, icon: Network },
              { name: 'strongSwan + OpenVPN', detail: `${state.ipsecTunnels.length} IPsec · ${state.openVpn.profiles.length} SSL`, icon: Lock },
              { name: 'Keepalived + tc QoS', detail: `HA ${state.ha.state} · ${state.qosPolicies.length} shapers`, icon: HardDrive },
            ].map((svc) => {
              const Icon = svc.icon;
              return (
                <div key={svc.name} className="p-3 bg-[#070B14] border border-slate-800 rounded-md flex items-start gap-2.5">
                  <Icon className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                  <div className="min-w-0">
                    <div className="font-mono text-slate-200 truncate">{svc.name}</div>
                    <div className="text-slate-500 truncate mt-0.5">{svc.detail}</div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}

