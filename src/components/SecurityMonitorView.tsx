import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Download, Printer, RefreshCw, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';
import type { SecureGateState } from '../../engine/types';

interface SecurityMonitorViewProps {
  mode: 'protect' | 'monitor';
  state: SecureGateState;
  onStateUpdated: () => Promise<void>;
}

type MonitorTab = 'connections' | 'traffic' | 'events' | 'audit';
type ProtectTab = 'ips' | 'web_dns' | 'app_control' | 'tls_av' | 'simulator';
type MonitorData = Awaited<ReturnType<typeof api.getMonitorConnections>>;
type EvalResult = Awaited<ReturnType<typeof api.evaluateSecurityPolicy>>['evaluation'];

const WEB_CATEGORY_CATALOG = [
  'Malware',
  'Phishing',
  'Gambling',
  'Adult Content',
  'File Sharing',
  'Social Media',
  'Cryptojacking',
];

export function SecurityMonitorView({ mode, state, onStateUpdated }: SecurityMonitorViewProps) {
  const [protectTab, setProtectTab] = useState<ProtectTab>('ips');
  const [denyDomain, setDenyDomain] = useState('');
  const [allowDomain, setAllowDomain] = useState('');
  const [ipsPolicyName, setIpsPolicyName] = useState('');
  const [ipsSeverity, setIpsSeverity] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM'>('HIGH');
  const [ipsAction, setIpsAction] = useState<'DROP' | 'ALERT'>('DROP');

  const [newAppName, setNewAppName] = useState('');
  const [newAppCategory, setNewAppCategory] = useState('Collaboration');
  const [newAppConfidence, setNewAppConfidence] = useState<'L7_SIGNATURE' | 'SNI_METADATA' | 'PORT_HEURISTIC'>('SNI_METADATA');
  const [newAppAction, setNewAppAction] = useState<'ALLOW' | 'BLOCK' | 'THROTTLE'>('THROTTLE');
  const [newAppLimit, setNewAppLimit] = useState('25');

  const [tlsExcludedInput, setTlsExcludedInput] = useState('');

  // Simulator & live security config preview
  const [simDomain, setSimDomain] = useState('login.bank.com');
  const [simApp, setSimApp] = useState('YouTube');
  const [simCategory, setSimCategory] = useState('');
  const [simFileMb, setSimFileMb] = useState('12');
  const [simResult, setSimResult] = useState<EvalResult | null>(null);
  const [secConfigs, setSecConfigs] = useState<{
    suricataCustomRules: string;
    clamavConf: string;
    tlsInspectionConf: string;
  } | null>(null);
  const [secConfigPreviewKey, setSecConfigPreviewKey] = useState<'suricataCustomRules' | 'clamavConf' | 'tlsInspectionConf'>('suricataCustomRules');

  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);
  const [avHealth, setAvHealth] = useState<{
    operational: boolean;
    socketPath: string;
    daemonVersion: string | null;
    icapConfigured: boolean;
    detail: string;
  } | null>(null);
  const [dpiSni, setDpiSni] = useState('r3---sn-video.googlevideo.com');
  const [dpiHex, setDpiHex] = useState('');
  const [dpiPort, setDpiPort] = useState('443');
  const [dpiResult, setDpiResult] = useState<Awaited<ReturnType<typeof api.inspectAppFlow>>['classification'] | null>(null);

  // Monitor & Logs state
  const [monitorTab, setMonitorTab] = useState<MonitorTab>('connections');
  const [monitorData, setMonitorData] = useState<MonitorData | null>(null);
  const [monitorError, setMonitorError] = useState<string | null>(null);
  const [connSearch, setConnSearch] = useState('');
  const [connProtoFilter, setConnProtoFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM'>('ALL');
  const [eventSearch, setEventSearch] = useState('');
  const [logFilter, setLogFilter] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState<'ALL' | 'SUCCESS' | 'DENIED' | 'ROLLED_BACK'>('ALL');

  const loadConnections = useCallback(async () => {
    try {
      const res = await api.getMonitorConnections();
      setMonitorData(res);
      setMonitorError(null);
    } catch (err) {
      setMonitorError(err instanceof Error ? err.message : 'Unable to load conntrack telemetry');
    }
  }, []);

  useEffect(() => {
    if (mode === 'monitor') {
      loadConnections();
    }
  }, [mode, loadConnections]);

  useEffect(() => {
    if (mode === 'protect' && protectTab === 'simulator') {
      api
        .getServiceConfigs()
        .then((cfg) =>
          setSecConfigs({
            suricataCustomRules: cfg.suricataCustomRules,
            clamavConf: cfg.clamavConf,
            tlsInspectionConf: cfg.tlsInspectionConf,
          }),
        )
        .catch(() => {});
    }
    if (mode === 'protect' && protectTab === 'tls_av') {
      api
        .getAntivirusStatus()
        .then((res) => setAvHealth(res.health))
        .catch(() => {});
    }
  }, [mode, protectTab, state.appliance.activeRevisionNumber]);

  const runMutation = async (fn: () => Promise<unknown>, okMsg: string) => {
    setBusy(true);
    setFeedback(null);
    try {
      await fn();
      await onStateUpdated();
      setFeedback({ type: 'ok', msg: okMsg });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Security policy update failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleAddDeny = async (e: React.FormEvent) => {
    e.preventDefault();
    await runMutation(async () => {
      await api.addWebDenyDomain(denyDomain);
      setDenyDomain('');
    }, `Added ${denyDomain.trim().toLowerCase()} to Web & DNS RPZ deny list.`);
  };

  const handleAddAllow = async (e: React.FormEvent) => {
    e.preventDefault();
    await runMutation(async () => {
      await api.addWebAllowDomain(allowDomain);
      setAllowDomain('');
    }, `Added ${allowDomain.trim().toLowerCase()} to Web Filter allowlist.`);
  };

  const handleCreateIpsPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    await runMutation(async () => {
      await api.createIpsPolicy({ name: ipsPolicyName, severityThreshold: ipsSeverity, action: ipsAction });
      setIpsPolicyName('');
    }, `Created Suricata IPS policy "${ipsPolicyName}".`);
  };

  const handleCreateAppRule = async (e: React.FormEvent) => {
    e.preventDefault();
    await runMutation(async () => {
      await api.createAppControlRule({
        application: newAppName,
        category: newAppCategory,
        identificationConfidence: newAppConfidence,
        action: newAppAction,
        bandwidthLimitMbps: newAppAction === 'THROTTLE' ? Number(newAppLimit || 15) : undefined,
      });
      setNewAppName('');
    }, `Added L7 App Control rule for "${newAppName}".`);
  };

  const handleAddTlsExclusion = async (e: React.FormEvent) => {
    e.preventDefault();
    await runMutation(async () => {
      await api.updateTlsInspection({ addExcludedDomain: tlsExcludedInput });
      setTlsExcludedInput('');
    }, `Added ${tlsExcludedInput.trim().toLowerCase()} to TLS pinning bypass list.`);
  };

  const handleEvaluatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.evaluateSecurityPolicy({
        domain: simDomain.trim() || undefined,
        application: simApp.trim() || undefined,
        category: simCategory.trim() || undefined,
        fileSizeMb: Number(simFileMb) || 0,
      });
      setSimResult(res.evaluation);
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Policy evaluation failed' });
    } finally {
      setBusy(false);
    }
  };

  const exportCsv = () => {
    const header = 'Timestamp,Engine,Severity,Signature,SourceIP,DestIP,DestPort,Action,ZonePath\n';
    const rows = state.securityEvents
      .map((e) => `"${e.timestamp}","${e.engine}","${e.severity}","${e.signature.replace(/"/g, '')}","${e.srcIp}","${e.dstIp}",${e.dstPort},"${e.actionTaken}","${e.zonePath}"`)
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `securegate-security-events-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportTrafficCsv = () => {
    if (!monitorData) return;
    const header = 'Hour,RxMbps,TxMbps,BlockedThreats\n';
    const rows = monitorData.trafficSeries24h
      .map((pt) => `"${pt.hour}",${pt.rxMbps},${pt.txMbps},${pt.blocked}`)
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `securegate-traffic-report-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (mode === 'monitor') {
    const filteredConnections = (monitorData?.connections || []).filter((c) => {
      const protoOk = connProtoFilter === 'ALL' || c.protocol === connProtoFilter;
      const q = connSearch.trim().toLowerCase();
      const textOk =
        !q ||
        `${c.srcIp} ${c.dstIp} ${c.app} ${c.user} ${c.zonePath} ${c.ruleId}`.toLowerCase().includes(q);
      return protoOk && textOk;
    });

    const filteredEvents = state.securityEvents.filter((evt) => {
      const sevOk = severityFilter === 'ALL' || evt.severity === severityFilter;
      const q = eventSearch.trim().toLowerCase();
      const textOk =
        !q ||
        `${evt.engine} ${evt.signature} ${evt.srcIp} ${evt.dstIp} ${evt.zonePath}`.toLowerCase().includes(q);
      return sevOk && textOk;
    });

    const filteredAudit = state.auditLogs.filter((l) => {
      const outcomeOk = outcomeFilter === 'ALL' || l.outcome === outcomeFilter;
      const textOk = `${l.actor} ${l.category} ${l.action} ${l.details}`
        .toLowerCase()
        .includes(logFilter.toLowerCase());
      return outcomeOk && textOk;
    });

    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D1322] border border-slate-800 rounded-lg">
            {[
              { id: 'connections', label: `Live Connections (${monitorData?.connections.length ?? 0})` },
              { id: 'traffic', label: 'Traffic & Reports' },
              { id: 'events', label: `Security Events (${state.securityEvents.length})` },
              { id: 'audit', label: `Audit & System Logs (${state.auditLogs.length})` },
            ].map((t) => (
              <button
                key={t.id}
                onClick={() => setMonitorTab(t.id as MonitorTab)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  monitorTab === t.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {monitorData?.simulatedTelemetry && (
            <span className="text-xs text-slate-400 font-mono">
              Development Simulation · Conntrack & Flow Counters
            </span>
          )}
        </div>

        {monitorTab === 'connections' && (
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Live Connection Tracking Table (conntrack)</h2>
                <p className="text-xs text-slate-400 mt-0.5">Active stateful sessions evaluated by nftables and DPI engines</p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={connSearch}
                  onChange={(e) => setConnSearch(e.target.value)}
                  placeholder="Search IP, app, user, zone..."
                  className="px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white w-52"
                />
                <select
                  value={connProtoFilter}
                  onChange={(e) => setConnProtoFilter(e.target.value)}
                  className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-slate-200"
                >
                  <option value="ALL">All Protocols</option>
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                </select>
                <button
                  onClick={loadConnections}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-white rounded-md inline-flex items-center gap-1.5"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Refresh</span>
                </button>
              </div>
            </div>

            {monitorError && (
              <div className="px-3 py-2 bg-red-950/30 border border-red-800/50 rounded text-xs text-red-300">
                {monitorError}
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2.5 pr-4 font-medium">Flow Endpoint</th>
                    <th className="py-2.5 pr-4 font-medium">Proto</th>
                    <th className="py-2.5 pr-4 font-medium">Zone Path</th>
                    <th className="py-2.5 pr-4 font-medium">Application / User</th>
                    <th className="py-2.5 pr-4 font-medium">Rule</th>
                    <th className="py-2.5 pr-4 font-medium text-right">Volume</th>
                    <th className="py-2.5 font-medium text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredConnections.map((c) => (
                    <tr key={c.id}>
                      <td className="py-3 pr-4 font-mono text-slate-200 whitespace-nowrap">
                        {c.srcIp}:{c.srcPort} → {c.dstIp}:{c.dstPort}
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-400">{c.protocol}</td>
                      <td className="py-3 pr-4 font-mono text-blue-400">{c.zonePath}</td>
                      <td className="py-3 pr-4">
                        <div className="text-white font-medium">{c.app}</div>
                        <div className="text-slate-500 font-mono">{c.user}</div>
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-400">{c.ruleId}</td>
                      <td className="py-3 pr-4 font-mono tabular-nums text-right text-slate-300">{c.bytesMb.toFixed(1)} MB</td>
                      <td className={`py-3 font-mono text-right ${c.state === 'THROTTLED' ? 'text-amber-400' : 'text-emerald-400'}`}>
                        {c.state}
                      </td>
                    </tr>
                  ))}
                  {filteredConnections.length === 0 && (
                    <tr>
                      <td colSpan={7} className="py-6 text-center text-slate-500">
                        No matching active conntrack entries.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {monitorTab === 'traffic' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0D1322] border border-slate-800 rounded-lg p-5">
              <div>
                <h2 className="text-sm font-semibold text-white">Executive Traffic & Threat Summary Report</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Appliance {state.appliance.hostname} · Revision #{state.appliance.activeRevisionNumber} · Generated {new Date().toLocaleString()}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={exportTrafficCsv}
                  disabled={!monitorData}
                  className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-white rounded-md inline-flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export 24h CSV</span>
                </button>
                <button
                  onClick={() => window.print()}
                  className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white rounded-md inline-flex items-center gap-1.5"
                >
                  <Printer className="w-3.5 h-3.5" />
                  <span>Print Security Report</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Application Bandwidth Share</h3>
                <div className="space-y-3">
                  {(monitorData?.topApplications || []).map((app) => (
                    <div key={app.name} className="space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-slate-200 font-medium">{app.name} <span className="text-slate-500">· {app.category}</span></span>
                        <span className="font-mono tabular-nums text-blue-400">{app.mbps} Mbps ({app.sharePct}%)</span>
                      </div>
                      <div className="h-2 bg-[#070B14] rounded-full overflow-hidden">
                        <div className="h-full bg-blue-600 rounded-full" style={{ width: `${Math.min(100, app.sharePct)}%` }} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Top Talkers by Endpoint & Zone</h3>
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-4 font-medium">User / Host</th>
                      <th className="py-2 pr-4 font-medium">IP Address</th>
                      <th className="py-2 pr-4 font-medium">Zone</th>
                      <th className="py-2 font-medium text-right">Volume</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(monitorData?.topUsers || []).map((u) => (
                      <tr key={u.user + u.ip}>
                        <td className="py-2.5 pr-4 text-slate-200 font-medium">{u.user}</td>
                        <td className="py-2.5 pr-4 font-mono text-slate-400">{u.ip}</td>
                        <td className="py-2.5 pr-4 font-mono text-blue-400">{u.zone}</td>
                        <td className="py-2.5 text-right font-mono tabular-nums text-white">{u.totalGb} GB</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {monitorTab === 'events' && (
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Security & Intrusion Events (Suricata / DPI / DNS RPZ)</h2>
                <p className="text-xs text-slate-400 mt-0.5">Searchable threat log stream with severity filters and CSV export</p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={eventSearch}
                  onChange={(e) => setEventSearch(e.target.value)}
                  placeholder="Filter signature or IP..."
                  className="px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white w-48"
                />
                <div className="flex gap-1 p-1 bg-[#070B14] border border-slate-800 rounded-md">
                  {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as const).map((sev) => (
                    <button
                      key={sev}
                      onClick={() => setSeverityFilter(sev)}
                      className={`px-2 py-1 text-[11px] font-mono rounded ${
                        severityFilter === sev ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {sev}
                    </button>
                  ))}
                </div>
                <button
                  onClick={exportCsv}
                  className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-white rounded-md flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export CSV</span>
                </button>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2.5 pr-4 font-medium">Severity</th>
                    <th className="py-2.5 pr-4 font-medium">Engine</th>
                    <th className="py-2.5 pr-4 font-medium">Signature / Description</th>
                    <th className="py-2.5 pr-4 font-medium">Flow</th>
                    <th className="py-2.5 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredEvents.map((e) => (
                    <tr key={e.id}>
                      <td className={`py-3 pr-4 font-mono font-semibold ${e.severity === 'CRITICAL' ? 'text-red-400' : e.severity === 'HIGH' ? 'text-amber-400' : 'text-slate-300'}`}>
                        {e.severity}
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-400">{e.engine}</td>
                      <td className="py-3 pr-4 text-slate-200">{e.signature}</td>
                      <td className="py-3 pr-4 font-mono text-slate-400">{e.srcIp} → {e.dstIp}:{e.dstPort} ({e.zonePath})</td>
                      <td className="py-3 text-right font-mono text-emerald-400">{e.actionTaken}</td>
                    </tr>
                  ))}
                  {filteredEvents.length === 0 && (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-500">
                        No security events matching current filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {monitorTab === 'audit' && (
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
              <h2 className="text-sm font-semibold text-white">Administrative & Control-Plane Audit Log</h2>
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex gap-1 p-1 bg-[#070B14] border border-slate-800 rounded-md">
                  {(['ALL', 'SUCCESS', 'DENIED', 'ROLLED_BACK'] as const).map((out) => (
                    <button
                      key={out}
                      onClick={() => setOutcomeFilter(out)}
                      className={`px-2 py-1 text-[11px] font-mono rounded ${
                        outcomeFilter === out ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {out}
                    </button>
                  ))}
                </div>
                <input
                  type="text"
                  value={logFilter}
                  onChange={(e) => setLogFilter(e.target.value)}
                  placeholder="Filter actor, action, details..."
                  className="px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white w-56"
                />
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Timestamp</th>
                    <th className="py-2 pr-4 font-medium">Actor / Role</th>
                    <th className="py-2 pr-4 font-medium">Category / Action</th>
                    <th className="py-2 pr-4 font-medium">Outcome</th>
                    <th className="py-2 font-medium">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredAudit.slice(0, 30).map((a) => (
                    <tr key={a.id}>
                      <td className="py-2.5 pr-4 font-mono text-slate-500 whitespace-nowrap">{new Date(a.timestamp).toLocaleTimeString()}</td>
                      <td className="py-2.5 pr-4 text-slate-200">{a.actor} · <span className="text-slate-500">{a.role}</span></td>
                      <td className="py-2.5 pr-4 font-mono text-blue-400">{a.category} / {a.action}</td>
                      <td className={`py-2.5 pr-4 font-mono ${a.outcome === 'DENIED' ? 'text-red-400' : a.outcome === 'ROLLED_BACK' ? 'text-amber-400' : 'text-emerald-400'}`}>{a.outcome}</td>
                      <td className="py-2.5 text-slate-300">{a.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    );
  }

  const webPolicy = state.webFilterPolicies[0];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D1322] border border-slate-800 rounded-lg">
          {[
            { id: 'ips', label: 'Suricata IPS / IDS' },
            { id: 'web_dns', label: 'Web & DNS RPZ Protection' },
            { id: 'app_control', label: `L7 App Control (${state.appControlRules.length})` },
            { id: 'tls_av', label: 'TLS Inspection & ClamAV' },
            { id: 'simulator', label: 'Policy Simulator & Rules' },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setProtectTab(tab.id as ProtectTab)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                protectTab === tab.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <span className="text-xs font-mono text-slate-400">
          IPS: {state.ips.mode} · TLS: {state.tlsInspection.enabled ? 'DECRYPT' : 'METADATA'} · ClamAV {state.antivirus.signatureVersion}
        </span>
      </div>

      {feedback && (
        <div className={`px-4 py-2.5 rounded-md border text-xs ${feedback.type === 'ok' ? 'bg-blue-950/30 border-blue-800/50 text-blue-200' : 'bg-red-950/30 border-red-800/50 text-red-300'}`}>
          {feedback.msg}
        </div>
      )}

      {/* 1. SURICATA IPS / IDS */}
      {protectTab === 'ips' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-blue-400" />
              <h3 className="text-sm font-semibold text-white">Suricata Engine Control</h3>
            </div>

            <div className="space-y-2">
              <div className="text-xs text-slate-400">Packet Inspection Mode</div>
              <div className="flex gap-1 p-1 bg-[#070B14] border border-slate-800 rounded-md">
                <button
                  disabled={busy}
                  onClick={() => runMutation(() => api.setIpsMode('IDS'), 'Switched Suricata to Passive IDS (AF_PACKET)')}
                  className={`flex-1 py-1.5 text-xs font-medium rounded ${state.ips.mode === 'IDS' ? 'bg-amber-600 text-white' : 'text-slate-400'}`}
                >
                  IDS (Passive)
                </button>
                <button
                  disabled={busy}
                  onClick={() => runMutation(() => api.setIpsMode('INLINE_IPS'), 'Switched Suricata to Inline IPS (NFQUEUE)')}
                  className={`flex-1 py-1.5 text-xs font-medium rounded ${state.ips.mode === 'INLINE_IPS' ? 'bg-blue-600 text-white' : 'text-slate-400'}`}
                >
                  Inline IPS (NFQUEUE)
                </button>
              </div>
            </div>

            <div className="flex items-center justify-between py-2.5 border-y border-slate-800 text-xs">
              <span className="text-slate-300">Auto-Drop Matched Exploits</span>
              <button
                disabled={busy}
                onClick={() =>
                  runMutation(
                    () => api.setIpsMode(state.ips.mode, !state.ips.autoBlockEnabled),
                    `Suricata auto-block ${!state.ips.autoBlockEnabled ? 'enabled' : 'disabled'}`,
                  )
                }
                className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                  state.ips.autoBlockEnabled ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300' : 'bg-[#070B14] border-slate-700 text-slate-500'
                }`}
              >
                {state.ips.autoBlockEnabled ? 'ENABLED' : 'ALERT ONLY'}
              </button>
            </div>

            <div className="text-xs text-slate-400 space-y-1.5">
              <div>Source: <span className="text-slate-200">{state.ips.rulesetSource}</span></div>
              <div>Active Signatures: <span className="font-mono tabular-nums text-white">{state.ips.totalSignatures.toLocaleString()}</span></div>
              <div>Last Sync: <span className="font-mono text-slate-300">{new Date(state.ips.lastUpdated).toLocaleString()}</span></div>
            </div>

            <button
              disabled={busy}
              onClick={() => runMutation(() => api.syncIpsSignatures(), 'Verified Suricata Emerging Threats & SecureGate signature feed.')}
              className="w-full py-2 bg-slate-800 hover:bg-slate-700 text-white text-xs font-medium rounded-md inline-flex items-center justify-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Verify & Sync Signatures</span>
            </button>

            <form onSubmit={handleCreateIpsPolicy} className="pt-3 border-t border-slate-800 space-y-2.5">
              <div className="text-xs font-semibold text-white">Create IPS Policy Profile</div>
              <input
                type="text"
                required
                value={ipsPolicyName}
                onChange={(e) => setIpsPolicyName(e.target.value)}
                placeholder="Policy Name (e.g. Zero-Trust Server)"
                className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white"
              />
              <div className="grid grid-cols-2 gap-2">
                <select value={ipsSeverity} onChange={(e) => setIpsSeverity(e.target.value as typeof ipsSeverity)} className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                </select>
                <select value={ipsAction} onChange={(e) => setIpsAction(e.target.value as typeof ipsAction)} className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                  <option value="DROP">DROP</option>
                  <option value="ALERT">ALERT</option>
                </select>
              </div>
              <button type="submit" disabled={busy} className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md">
                Add IPS Policy
              </button>
            </form>
          </div>

          <div className="lg:col-span-2 bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Active IPS Policy Profiles</h3>
              <span className="text-xs font-mono text-slate-400">Compiled into /var/lib/suricata/rules/securegate-custom.rules</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2.5 pr-4 font-medium">Policy Name</th>
                    <th className="py-2.5 pr-4 font-medium">Severity Threshold</th>
                    <th className="py-2.5 pr-4 font-medium">Enforcement Action</th>
                    <th className="py-2.5 font-medium text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {state.ips.policies.map((p) => (
                    <tr key={p.id} className={!p.enabled ? 'opacity-50' : ''}>
                      <td className="py-3 pr-4 font-medium text-white">{p.name}</td>
                      <td className="py-3 pr-4">
                        <select
                          disabled={busy}
                          value={p.severityThreshold}
                          onChange={(e) =>
                            runMutation(
                              () => api.updateIpsPolicy(p.id, { severityThreshold: e.target.value as 'CRITICAL' | 'HIGH' | 'MEDIUM' }),
                              `Updated severity threshold for ${p.name}`,
                            )
                          }
                          className="px-2 py-1 bg-[#070B14] border border-slate-700 rounded font-mono text-xs text-slate-200"
                        >
                          <option value="CRITICAL">CRITICAL</option>
                          <option value="HIGH">HIGH</option>
                          <option value="MEDIUM">MEDIUM</option>
                        </select>
                      </td>
                      <td className="py-3 pr-4">
                        <select
                          disabled={busy}
                          value={p.action}
                          onChange={(e) =>
                            runMutation(
                              () => api.updateIpsPolicy(p.id, { action: e.target.value as 'DROP' | 'ALERT' }),
                              `Updated action for ${p.name}`,
                            )
                          }
                          className="px-2 py-1 bg-[#070B14] border border-slate-700 rounded font-mono text-xs text-blue-400"
                        >
                          <option value="DROP">DROP</option>
                          <option value="ALERT">ALERT</option>
                        </select>
                      </td>
                      <td className="py-3 text-right">
                        <button
                          disabled={busy}
                          onClick={() =>
                            runMutation(
                              () => api.updateIpsPolicy(p.id, { enabled: !p.enabled }),
                              `${p.enabled ? 'Disabled' : 'Enabled'} IPS policy "${p.name}"`,
                            )
                          }
                          className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                            p.enabled ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300' : 'bg-[#070B14] border-slate-700 text-slate-500'
                          }`}
                        >
                          {p.enabled ? 'ENABLED' : 'DISABLED'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 2. WEB & DNS RPZ PROTECTION */}
      {protectTab === 'web_dns' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">Web Category & Domain Filtering</h3>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  disabled={busy}
                  onClick={() =>
                    runMutation(
                      () => api.updateWebCategoryDb(),
                      'Synchronized URL Category & Reputation Database feed.',
                    )
                  }
                  className="px-2.5 py-1 rounded border border-slate-700 bg-[#070B14] hover:border-blue-500 font-mono text-[11px] text-blue-300 inline-flex items-center gap-1"
                >
                  <RefreshCw className="w-3 h-3" />
                  <span>Update Category DB</span>
                </button>
                <button
                  disabled={busy}
                  onClick={() =>
                    runMutation(
                      () => api.updateWebFilterSettings({ safeBrowsing: !webPolicy?.safeBrowsing }),
                      `Safe Browsing ${!webPolicy?.safeBrowsing ? 'enabled' : 'disabled'}`,
                    )
                  }
                  className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                    webPolicy?.safeBrowsing ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300' : 'bg-[#070B14] border-slate-700 text-slate-500'
                  }`}
                >
                  Safe Browsing: {webPolicy?.safeBrowsing ? 'ON' : 'OFF'}
                </button>
                <select
                  disabled={busy}
                  value={webPolicy?.inspectionScope || 'DNS_DOMAIN'}
                  onChange={(e) =>
                    runMutation(
                      () => api.updateWebFilterSettings({ inspectionScope: e.target.value as 'DNS_DOMAIN' | 'FULL_URL_PATH' }),
                      `Updated Web Filter inspection scope`,
                    )
                  }
                  className="px-2 py-1 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-slate-200"
                >
                  <option value="DNS_DOMAIN">DNS / SNI Only</option>
                  <option value="FULL_URL_PATH">Full URL Path (Requires TLS CA)</option>
                </select>
              </div>
            </div>

            <div className="space-y-2">
              <div className="text-xs text-slate-400">Blocked Web Categories (click to toggle)</div>
              <div className="flex flex-wrap gap-1.5">
                {WEB_CATEGORY_CATALOG.map((cat) => {
                  const active = webPolicy?.blockedCategories.includes(cat);
                  return (
                    <button
                      key={cat}
                      disabled={busy}
                      onClick={() =>
                        runMutation(
                          () => api.updateWebFilterSettings({ toggleCategory: cat }),
                          `${active ? 'Unblocked' : 'Blocked'} category "${cat}"`,
                        )
                      }
                      className={`px-2.5 py-1 rounded text-xs border transition-colors ${
                        active
                          ? 'bg-red-950/40 border-red-800/70 text-red-300'
                          : 'bg-[#070B14] border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {cat}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-300">Custom Deny Domains (Unbound NXDOMAIN + Suricata SNI)</div>
              <form onSubmit={handleAddDeny} className="flex gap-2">
                <input
                  type="text"
                  required
                  value={denyDomain}
                  onChange={(e) => setDenyDomain(e.target.value)}
                  placeholder="Block domain (e.g. phishing-host.example)"
                  className="flex-1 px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white"
                />
                <button type="submit" disabled={busy} className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded">
                  Deny
                </button>
              </form>
              <div className="divide-y divide-slate-800/60 text-xs">
                {(webPolicy?.denyList || []).map((dom) => (
                  <div key={dom} className="py-1.5 flex items-center justify-between">
                    <span className="font-mono text-red-400">{dom}</span>
                    <button
                      disabled={busy}
                      onClick={() => runMutation(() => api.removeWebDenyDomain(dom), `Removed ${dom} from deny list`)}
                      className="text-slate-500 hover:text-white text-[11px]"
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-300">Explicit Allowlist Overrides</div>
              <form onSubmit={handleAddAllow} className="flex gap-2">
                <input
                  type="text"
                  required
                  value={allowDomain}
                  onChange={(e) => setAllowDomain(e.target.value)}
                  placeholder="Permit domain (e.g. trusted-partner.com)"
                  className="flex-1 px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white"
                />
                <button type="submit" disabled={busy} className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-white text-xs font-medium rounded">
                  Allow
                </button>
              </form>
              <div className="divide-y divide-slate-800/60 text-xs">
                {(webPolicy?.allowList || []).map((dom) => (
                  <div key={dom} className="py-1.5 flex items-center justify-between">
                    <span className="font-mono text-emerald-400">{dom}</span>
                    <button
                      disabled={busy}
                      onClick={() => runMutation(() => api.removeWebAllowDomain(dom), `Removed ${dom} from allowlist`)}
                      className="text-slate-500 hover:text-white text-[11px]"
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-white">Unbound DNS RPZ Threat Blocklists</h3>
                <p className="text-xs text-slate-400 mt-0.5">Response Policy Zones compiled directly into /etc/unbound/unbound.conf</p>
              </div>
              <span className="text-xs font-mono tabular-nums text-blue-400">
                {state.dns.blocklists.filter((b) => b.enabled).reduce((acc, b) => acc + b.entries, 0).toLocaleString()} indicators
              </span>
            </div>

            <div className="divide-y divide-slate-800/70">
              {state.dns.blocklists.map((feed) => (
                <div key={feed.id} className="py-3 flex items-center justify-between gap-3 text-xs">
                  <div>
                    <div className="font-medium text-white">{feed.name}</div>
                    <div className="text-slate-400 font-mono mt-0.5">
                      Category: {feed.category} · {feed.entries.toLocaleString()} domains
                    </div>
                  </div>
                  <button
                    disabled={busy}
                    onClick={() =>
                      runMutation(
                        () => api.toggleDnsBlocklist(feed.id),
                        `${feed.enabled ? 'Disabled' : 'Enabled'} RPZ feed "${feed.name}"`,
                      )
                    }
                    className={`px-2.5 py-1 rounded border font-mono text-[11px] shrink-0 ${
                      feed.enabled ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300' : 'bg-[#070B14] border-slate-700 text-slate-500'
                    }`}
                  >
                    {feed.enabled ? 'ACTIVE' : 'DISABLED'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 3. L7 APPLICATION CONTROL */}
      {protectTab === 'app_control' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <form onSubmit={handleCreateAppRule} className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3 h-fit">
            <h3 className="text-sm font-semibold text-white">Add L7 Application Rule</h3>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Application Name</label>
              <input type="text" required value={newAppName} onChange={(e) => setNewAppName(e.target.value)} placeholder="e.g. Zoom Video, Steam, Dropbox" className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Category</label>
              <input type="text" required value={newAppCategory} onChange={(e) => setNewAppCategory(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Classification</label>
                <select value={newAppConfidence} onChange={(e) => setNewAppConfidence(e.target.value as typeof newAppConfidence)} className="w-full px-2 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                  <option value="L7_SIGNATURE">L7 Signature</option>
                  <option value="SNI_METADATA">SNI Metadata</option>
                  <option value="PORT_HEURISTIC">Port Heuristic</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Action</label>
                <select value={newAppAction} onChange={(e) => setNewAppAction(e.target.value as typeof newAppAction)} className="w-full px-2 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                  <option value="ALLOW">ALLOW</option>
                  <option value="THROTTLE">THROTTLE</option>
                  <option value="BLOCK">BLOCK</option>
                </select>
              </div>
            </div>
            {newAppAction === 'THROTTLE' && (
              <div>
                <label className="block text-xs text-slate-400 mb-1">Throttle Ceiling (Mbps)</label>
                <input type="number" min={1} max={10000} value={newAppLimit} onChange={(e) => setNewAppLimit(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              </div>
            )}
            <button type="submit" disabled={busy} className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md">
              Add Application Policy
            </button>
          </form>

          <div className="lg:col-span-2 bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">L7 Application Control Policies (Suricata DPI / TLS SNI / tc HTB)</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2.5 pr-4 font-medium">Application</th>
                    <th className="py-2.5 pr-4 font-medium">Detection Method</th>
                    <th className="py-2.5 pr-4 font-medium">Action</th>
                    <th className="py-2.5 pr-4 font-medium">Bandwidth Cap</th>
                    <th className="py-2.5 font-medium text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {state.appControlRules.map((app) => (
                    <tr key={app.id} className={!app.enabled ? 'opacity-50' : ''}>
                      <td className="py-3 pr-4">
                        <div className="font-medium text-white">{app.application}</div>
                        <div className="text-slate-500">{app.category}</div>
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-400">{app.identificationConfidence}</td>
                      <td className="py-3 pr-4">
                        <select
                          value={app.action}
                          disabled={busy}
                          onChange={(e) =>
                            runMutation(
                              () => api.updateAppAction(app.id, { action: e.target.value as 'ALLOW' | 'BLOCK' | 'THROTTLE' }),
                              `Updated ${app.application} action to ${e.target.value}`,
                            )
                          }
                          className="px-2.5 py-1 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-slate-200"
                        >
                          <option value="ALLOW">ALLOW</option>
                          <option value="THROTTLE">THROTTLE</option>
                          <option value="BLOCK">BLOCK</option>
                        </select>
                      </td>
                      <td className="py-3 pr-4 font-mono tabular-nums text-slate-300">
                        {app.action === 'THROTTLE' ? (
                          <select
                            disabled={busy}
                            value={app.bandwidthLimitMbps ?? 15}
                            onChange={(e) =>
                              runMutation(
                                () => api.updateAppAction(app.id, { bandwidthLimitMbps: Number(e.target.value) }),
                                `Set ${app.application} cap to ${e.target.value} Mbps`,
                              )
                            }
                            className="px-2 py-1 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-amber-300"
                          >
                            {[5, 10, 15, 25, 50, 100].map((m) => (
                              <option key={m} value={m}>{m} Mbps</option>
                            ))}
                          </select>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="py-3 text-right">
                        <button
                          disabled={busy}
                          onClick={() =>
                            runMutation(
                              () => api.updateAppAction(app.id, { enabled: !app.enabled }),
                              `${app.enabled ? 'Disabled' : 'Enabled'} ${app.application}`,
                            )
                          }
                          className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                            app.enabled ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300' : 'bg-[#070B14] border-slate-700 text-slate-500'
                          }`}
                        >
                          {app.enabled ? 'ENABLED' : 'DISABLED'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pt-4 border-t border-slate-800 space-y-2.5">
              <div className="text-xs font-semibold text-white">Live DPI Signature &amp; Metadata Classifier Probe</div>
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-xs">
                <input
                  type="text"
                  value={dpiSni}
                  onChange={(e) => setDpiSni(e.target.value)}
                  placeholder="TLS SNI (optional)"
                  className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded font-mono text-white"
                />
                <input
                  type="text"
                  value={dpiHex}
                  onChange={(e) => setDpiHex(e.target.value)}
                  placeholder="Payload Hex (e.g. 13426974546f7272656e74)"
                  className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded font-mono text-white"
                />
                <input
                  type="number"
                  value={dpiPort}
                  onChange={(e) => setDpiPort(e.target.value)}
                  placeholder="Dst Port"
                  className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded font-mono text-white"
                />
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    try {
                      const res = await api.inspectAppFlow({
                        protocol: 'TCP',
                        dstPort: Number(dpiPort || 443),
                        tlsSni: dpiSni.trim() || undefined,
                        payloadHex: dpiHex.trim() || undefined,
                      });
                      setDpiResult(res.classification);
                    } catch (err) {
                      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'DPI inspect failed' });
                    }
                  }}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-white rounded font-medium"
                >
                  Inspect Flow
                </button>
              </div>
              {dpiResult && (
                <div className="p-3 bg-[#070B14] border border-slate-800 rounded text-xs space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-white">
                      {dpiResult.application} <span className="text-slate-400">({dpiResult.category})</span>
                    </span>
                    <span className={`font-mono ${dpiResult.confidence === 'UNCLASSIFIED' ? 'text-amber-400' : 'text-blue-400'}`}>
                      {dpiResult.confidence} · Policy: {dpiResult.policyAction}
                    </span>
                  </div>
                  <div className="text-slate-400">{dpiResult.classificationReason}</div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* 4. TLS INSPECTION & CLAMAV ANTIVIRUS */}
      {protectTab === 'tls_av' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-white">SSL / TLS Deep Inspection</h3>
                <p className="text-xs text-slate-400 mt-0.5">CA: <span className="font-mono text-slate-300">{state.tlsInspection.caName}</span></p>
              </div>
              <button
                onClick={() =>
                  runMutation(
                    () => api.updateTlsInspection({ enabled: !state.tlsInspection.enabled }),
                    `TLS Deep Inspection ${!state.tlsInspection.enabled ? 'enabled' : 'set to metadata only'}`,
                  )
                }
                disabled={busy}
                className={`px-3 py-1.5 text-xs font-medium rounded ${
                  state.tlsInspection.enabled ? 'bg-amber-600 text-white' : 'bg-slate-800 text-slate-200'
                }`}
              >
                {state.tlsInspection.enabled ? 'TLS Decrypt: ENABLED' : 'Metadata Only'}
              </button>
            </div>

            <div className="p-3 bg-amber-950/25 border border-amber-800/40 rounded-md flex items-start gap-2.5 text-xs text-amber-200 leading-relaxed">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
              <span>{state.tlsInspection.pinningBypassNote}</span>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 bg-[#070B14] border border-slate-800 rounded">
                <div className="text-slate-400 mb-1.5">Minimum TLS Version</div>
                <select
                  disabled={busy}
                  value={state.tlsInspection.minTlsVersion}
                  onChange={(e) =>
                    runMutation(
                      () => api.updateTlsInspection({ minTlsVersion: e.target.value as 'TLS1.2' | 'TLS1.3' }),
                      `Set minimum TLS version to ${e.target.value}`,
                    )
                  }
                  className="w-full px-2.5 py-1 bg-[#0D1322] border border-slate-700 rounded font-mono text-white"
                >
                  <option value="TLS1.2">TLS 1.2+</option>
                  <option value="TLS1.3">TLS 1.3 Only</option>
                </select>
              </div>

              <div className="p-3 bg-[#070B14] border border-slate-800 rounded flex flex-col justify-between">
                <div className="text-slate-400">Untrusted Upstream Certs</div>
                <button
                  disabled={busy}
                  onClick={() =>
                    runMutation(
                      () => api.updateTlsInspection({ failOpenOnUntrusted: !state.tlsInspection.failOpenOnUntrusted }),
                      `Set untrusted TLS handling to ${!state.tlsInspection.failOpenOnUntrusted ? 'Fail-Open' : 'Fail-Closed'}`,
                    )
                  }
                  className={`mt-1.5 px-2.5 py-1 rounded border font-mono text-[11px] text-left ${
                    state.tlsInspection.failOpenOnUntrusted
                      ? 'bg-amber-950/40 border-amber-700 text-amber-300'
                      : 'bg-emerald-950/40 border-emerald-700 text-emerald-300'
                  }`}
                >
                  {state.tlsInspection.failOpenOnUntrusted ? 'FAIL-OPEN' : 'FAIL-CLOSED (DROP)'}
                </button>
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800 space-y-2">
              <div className="text-xs font-medium text-slate-300">Certificate-Pinned & Privacy Bypass Domains</div>
              <form onSubmit={handleAddTlsExclusion} className="flex gap-2">
                <input
                  type="text"
                  required
                  value={tlsExcludedInput}
                  onChange={(e) => setTlsExcludedInput(e.target.value)}
                  placeholder="e.g. *.healthcare.org"
                  className="flex-1 px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white"
                />
                <button type="submit" disabled={busy} className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded">
                  Add Exclusion
                </button>
              </form>
              <div className="divide-y divide-slate-800/60 text-xs">
                {state.tlsInspection.excludedDomains.map((dom) => (
                  <div key={dom} className="py-1.5 flex items-center justify-between">
                    <span className="font-mono text-slate-300">{dom}</span>
                    <button
                      disabled={busy}
                      onClick={() =>
                        runMutation(
                          () => api.updateTlsInspection({ removeExcludedDomain: dom }),
                          `Removed ${dom} from TLS exclusion list`,
                        )
                      }
                      className="text-slate-500 hover:text-white text-[11px]"
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4 h-fit">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-white">ClamAV Malware & Proxy Scanner</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Database: <span className="font-mono text-emerald-400">{state.antivirus.signatureVersion}</span> · Quarantined: <span className="font-mono tabular-nums text-white">{state.antivirus.quarantinedCount}</span>
                </p>
              </div>
              <button
                disabled={busy}
                onClick={() => runMutation(() => api.updateAntivirus({ syncSignatures: true }), 'Synchronized ClamAV signature database.')}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-white text-xs font-medium rounded inline-flex items-center gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Update Virus DB</span>
              </button>
            </div>

            <div className="divide-y divide-slate-800/70 text-xs">
              <div className="py-3 flex items-center justify-between">
                <div>
                  <div className="font-medium text-white">Scan HTTP / HTTPS File Downloads</div>
                  <div className="text-slate-400">ICAP proxy stream inspection for executables, PDFs, and archives</div>
                </div>
                <button
                  disabled={busy}
                  onClick={() =>
                    runMutation(
                      () => api.updateAntivirus({ scanHttpDownloads: !state.antivirus.scanHttpDownloads }),
                      `HTTP download scanning ${!state.antivirus.scanHttpDownloads ? 'enabled' : 'disabled'}`,
                    )
                  }
                  className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                    state.antivirus.scanHttpDownloads ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300' : 'bg-[#070B14] border-slate-700 text-slate-500'
                  }`}
                >
                  {state.antivirus.scanHttpDownloads ? 'ENABLED' : 'DISABLED'}
                </button>
              </div>

              <div className="py-3 flex items-center justify-between">
                <div>
                  <div className="font-medium text-white">Scan SMTP Email Attachments</div>
                  <div className="text-slate-400">Inspect inbound/outbound mail relay payloads via clamd socket</div>
                </div>
                <button
                  disabled={busy}
                  onClick={() =>
                    runMutation(
                      () => api.updateAntivirus({ scanSmtpAttachments: !state.antivirus.scanSmtpAttachments }),
                      `SMTP attachment scanning ${!state.antivirus.scanSmtpAttachments ? 'enabled' : 'disabled'}`,
                    )
                  }
                  className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                    state.antivirus.scanSmtpAttachments ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300' : 'bg-[#070B14] border-slate-700 text-slate-500'
                  }`}
                >
                  {state.antivirus.scanSmtpAttachments ? 'ENABLED' : 'DISABLED'}
                </button>
              </div>

              <div className="py-3 flex items-center justify-between">
                <div>
                  <div className="font-medium text-white">Maximum Stream Scan Size</div>
                  <div className="text-slate-400">Files exceeding threshold bypass ClamAV to prevent latency spikes</div>
                </div>
                <select
                  disabled={busy}
                  value={state.antivirus.maxScanSizeMb}
                  onChange={(e) =>
                    runMutation(
                      () => api.updateAntivirus({ maxScanSizeMb: Number(e.target.value) }),
                      `Updated ClamAV MaxScanSize to ${e.target.value} MB`,
                    )
                  }
                  className="px-2.5 py-1 bg-[#070B14] border border-slate-700 rounded font-mono text-xs text-white"
                >
                  {[25, 50, 100, 250].map((mb) => (
                    <option key={mb} value={mb}>{mb} MB</option>
                  ))}
                </select>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-800 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono text-slate-400">
                  Last Sync: {new Date(state.antivirus.lastSignatureUpdate).toLocaleString()}
                </span>
                <span className={`font-mono ${avHealth?.operational ? 'text-emerald-400' : 'text-amber-400'}`}>
                  {avHealth?.operational ? 'CLAMD + ICAP OPERATIONAL' : 'CLAMD SOCKET OFFLINE'}
                </span>
              </div>
              {avHealth && (
                <div className="text-[11px] text-slate-400 font-mono">
                  {avHealth.detail} ({avHealth.socketPath})
                </div>
              )}
              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const st = await api.getAntivirusStatus();
                      setAvHealth(st.health);
                      const res = await api.scanAntivirusSample('eicar');
                      setFeedback({
                        type: res.scanResult.executed ? 'ok' : 'err',
                        msg: res.scanResult.detail,
                      });
                    } catch (err) {
                      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'ClamAV check failed' });
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="px-3 py-1.5 bg-[#070B14] border border-slate-700 hover:border-blue-500 rounded text-xs text-slate-200"
                >
                  Verify Live clamd INSTREAM Scan
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 5. POLICY SIMULATOR & COMPILED SECURITY RULES */}
      {protectTab === 'simulator' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Security Services Policy Simulator</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Evaluate a domain, L7 application, category, or download size across DNS RPZ, Web Filter, App Control, TLS Inspection, IPS, and ClamAV
              </p>
            </div>

            <form onSubmit={handleEvaluatePolicy} className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Destination Domain / SNI</label>
                <input type="text" value={simDomain} onChange={(e) => setSimDomain(e.target.value)} placeholder="e.g. login.bank.com" className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded font-mono text-white" />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">L7 Application</label>
                <input type="text" value={simApp} onChange={(e) => setSimApp(e.target.value)} placeholder="e.g. BitTorrent, YouTube" className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-white" />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Web Category (Optional)</label>
                <select value={simCategory} onChange={(e) => setSimCategory(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-white">
                  <option value="">None / Unclassified</option>
                  {WEB_CATEGORY_CATALOG.map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Payload Size (MB)</label>
                <input type="number" min={0} max={1000} value={simFileMb} onChange={(e) => setSimFileMb(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded font-mono text-white" />
              </div>
              <div className="sm:col-span-2 pt-1">
                <button type="submit" disabled={busy} className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md">
                  Evaluate Security Pipeline
                </button>
              </div>
            </form>

            {simResult && (
              <div className="pt-3 border-t border-slate-800 space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300">{simResult.summary}</span>
                  <span className={`font-mono font-semibold ${simResult.verdict === 'BLOCK' ? 'text-red-400' : simResult.verdict === 'THROTTLE' ? 'text-amber-400' : 'text-emerald-400'}`}>
                    VERDICT: {simResult.verdict}
                  </span>
                </div>
                <div className="divide-y divide-slate-800/70">
                  {simResult.stages.map((st) => (
                    <div key={st.engine} className="py-2 flex items-start justify-between gap-3 text-xs">
                      <div>
                        <div className="font-mono text-blue-400">{st.engine}</div>
                        <div className="text-slate-300 mt-0.5">{st.detail}</div>
                      </div>
                      <span className={`font-mono shrink-0 ${st.outcome === 'BLOCK' ? 'text-red-400' : st.outcome === 'THROTTLE' || st.outcome === 'ALERT' ? 'text-amber-400' : 'text-emerald-400'}`}>
                        {st.outcome}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">Compiled Security Daemon Rules</h3>
              <div className="flex gap-1 p-1 bg-[#070B14] border border-slate-800 rounded-md">
                {[
                  { key: 'suricataCustomRules', label: 'Suricata Rules' },
                  { key: 'clamavConf', label: 'clamd.conf' },
                  { key: 'tlsInspectionConf', label: 'tls-inspection.conf' },
                ].map((opt) => (
                  <button
                    key={opt.key}
                    onClick={() => setSecConfigPreviewKey(opt.key as typeof secConfigPreviewKey)}
                    className={`px-2.5 py-1 text-[11px] font-mono rounded ${
                      secConfigPreviewKey === opt.key ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
            <pre className="p-3.5 bg-[#070B14] border border-slate-800 rounded-md text-xs font-mono text-slate-200 max-h-96 overflow-auto leading-relaxed">
              {secConfigs?.[secConfigPreviewKey] || 'Loading compiled security rules...'}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

