import React, { useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Check,
  Download,
  FileCode2,
  HardDriveDownload,
  Play,
  RefreshCw,
  RotateCcw,
  SearchCode,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  Users,
  X,
} from 'lucide-react';
import {
  api,
  type AiProviderProbeResult,
  type ArtifactFile,
  type ReleaseReadinessReport,
  type RuleExplanationReport,
  type SignedReleaseManifest,
  type SystemOverviewResponse,
  type ThreatTriageReport,
} from '../api/client';
import type { AdminRole, AiProviderPreference, FirmwareUpdateRecord } from '../../engine/types';

interface AiDiagnosticsSystemViewProps {
  mode: 'ai' | 'diagnostics' | 'system';
  overview: SystemOverviewResponse;
  onStateUpdated: () => Promise<void>;
}

const SAMPLE_PROMPTS = [
  'Block all traffic from 192.168.10.25',
  'Block domain malicious-c2.example',
  'Throttle YouTube to 10 Mbps',
  'Exclude *.bank.com from TLS inspection',
  'Create VLAN 30 on eth1',
  'Switch IPS engine to IDS passive mode',
];

const ROLES: AdminRole[] = [
  'Super Administrator',
  'Administrator',
  'Network Administrator',
  'Security Administrator',
  'Read-only Auditor',
];

const AI_PROVIDERS: Array<{ id: AiProviderPreference; label: string }> = [
  { id: 'AUTO', label: 'Auto Cascade (NIM -> OpenAI-Compat -> Gemini 4 -> Local)' },
  { id: 'NVIDIA_NIM', label: 'NVIDIA NIM Primary' },
  { id: 'OPENAI_COMPAT', label: 'OpenAI-Compatible / Self-Hosted vLLM & Ollama' },
  { id: 'GEMINI', label: 'Google Gemini API (gemini-4-hydrogen)' },
  { id: 'DETERMINISTIC', label: 'Deterministic Safe Policy Engine (Offline)' },
];

export function AiDiagnosticsSystemView({ mode, overview, onStateUpdated }: AiDiagnosticsSystemViewProps) {
  const { state, aiProviders } = overview;

  // AI state
  const [aiTab, setAiTab] = useState<'synthesis' | 'triage' | 'explainer'>('synthesis');
  const [prompt, setPrompt] = useState('');
  const [aiBusy, setAiBusy] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiModelInput, setAiModelInput] = useState(state.aiSettings?.customModel || '');
  const [triageReport, setTriageReport] = useState<ThreatTriageReport | null>(null);
  const [selectedRuleId, setSelectedRuleId] = useState(state.firewallRules[0]?.id || '');
  const [ruleExplanation, setRuleExplanation] = useState<RuleExplanationReport | null>(null);
  const [providerProbe, setProviderProbe] = useState<AiProviderProbeResult | null>(null);

  // Diagnostics state
  const [diagTool, setDiagTool] = useState('route');
  const [diagTarget, setDiagTarget] = useState('10.40.0.15');
  const [diagOutput, setDiagOutput] = useState('');
  const [diagBusy, setDiagBusy] = useState(false);

  // System Workbench tabs
  const [sysSection, setSysSection] = useState<'ha' | 'users' | 'backup' | 'updates' | 'configs' | 'release'>('ha');
  const [sysNotice, setSysNotice] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);
  const [sysBusy, setSysBusy] = useState(false);
  const [releaseInfo, setReleaseInfo] = useState<{
    readiness: ReleaseReadinessReport;
    manifest: SignedReleaseManifest;
  } | null>(null);

  // HA state
  const [haMode, setHaMode] = useState<'STANDALONE' | 'ACTIVE_PASSIVE'>(state.ha.mode);
  const [haVrid, setHaVrid] = useState(String(state.ha.virtualRouterId));
  const [haPeerIp, setHaPeerIp] = useState(state.ha.peerIp);
  const [haIface, setHaIface] = useState(state.ha.heartbeatInterface);
  const [haConfigSync, setHaConfigSync] = useState(state.ha.configSyncEnabled);
  const [haSessionSync, setHaSessionSync] = useState(state.ha.sessionSyncSupported);

  // RBAC Users
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newRole, setNewRole] = useState<AdminRole>('Security Administrator');
  const [passwordDrafts, setPasswordDrafts] = useState<Record<string, string>>({});
  const [rbacMatrix, setRbacMatrix] = useState<Array<{ role: AdminRole; scope: string; permissions: string[] }>>([]);

  // Backup / Restore
  const [backupPass, setBackupPass] = useState('');
  const [restorePass, setRestorePass] = useState('');
  const [restoreBundle, setRestoreBundle] = useState('');

  // Firmware Updates
  const [updatesInfo, setUpdatesInfo] = useState<{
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
  } | null>(null);

  // Configs & Artifacts
  const [configSubTab, setConfigSubTab] = useState<'configs' | 'artifacts'>('configs');
  const [serviceConfigs, setServiceConfigs] = useState<Record<string, string> | null>(null);
  const [selectedConfigKey, setSelectedConfigKey] = useState('nftablesConf');
  const [artifacts, setArtifacts] = useState<ArtifactFile[]>([]);
  const [selectedArtifactId, setSelectedArtifactId] = useState('arch');

  useEffect(() => {
    setHaMode(state.ha.mode);
    setHaVrid(String(state.ha.virtualRouterId));
    setHaPeerIp(state.ha.peerIp);
    setHaIface(state.ha.heartbeatInterface);
    setHaConfigSync(state.ha.configSyncEnabled);
    setHaSessionSync(state.ha.sessionSyncSupported);
  }, [state.ha]);

  useEffect(() => {
    if (mode === 'system') {
      api.getServiceConfigs().then((res) => setServiceConfigs(res)).catch(() => {});
      api.getRbacMatrix().then((res) => setRbacMatrix(res.matrix)).catch(() => {});
      api.getFirmwareUpdates().then((res) => setUpdatesInfo(res)).catch(() => {});
      api.getReleaseReadiness().then((res) => setReleaseInfo(res)).catch(() => {});
      if (artifacts.length === 0) {
        api.getArtifacts().then((res) => setArtifacts(res.files)).catch(() => {});
      }
    }
  }, [mode, artifacts.length, state.appliance.activeRevisionNumber]);

  const runSysAction = async (fn: () => Promise<unknown>, okMsg: string) => {
    setSysBusy(true);
    setSysNotice(null);
    try {
      await fn();
      await onStateUpdated();
      setSysNotice({ type: 'ok', msg: okMsg });
    } catch (err) {
      setSysNotice({ type: 'err', msg: err instanceof Error ? err.message : 'Operation failed' });
    } finally {
      setSysBusy(false);
    }
  };

  const handlePropose = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prompt.trim()) return;
    setAiBusy(true);
    setAiError(null);
    try {
      await api.proposeAiChange(prompt.trim());
      setPrompt('');
      await onStateUpdated();
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Proposal failed');
    } finally {
      setAiBusy(false);
    }
  };

  const handleProviderChange = async (provider: AiProviderPreference) => {
    setAiBusy(true);
    setAiError(null);
    try {
      await api.updateAiProvider(provider, aiModelInput || undefined);
      await onStateUpdated();
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Unable to switch AI provider');
    } finally {
      setAiBusy(false);
    }
  };

  const handleApprove = async (id: string) => {
    setAiBusy(true);
    setAiError(null);
    try {
      await api.approveAiProposal(id);
      await onStateUpdated();
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Approval denied');
    } finally {
      setAiBusy(false);
    }
  };

  const handleRollbackProposal = async (id: string) => {
    setAiBusy(true);
    setAiError(null);
    try {
      await api.rollbackAiProposal(id);
      await onStateUpdated();
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Proposal rollback failed');
    } finally {
      setAiBusy(false);
    }
  };

  const handleReject = async (id: string) => {
    setAiBusy(true);
    try {
      await api.rejectAiProposal(id);
      await onStateUpdated();
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Reject failed');
    } finally {
      setAiBusy(false);
    }
  };

  const handleRunTriage = async () => {
    setAiBusy(true);
    setAiError(null);
    try {
      const res = await api.runAiTriage();
      setTriageReport(res.triage);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Threat triage failed');
    } finally {
      setAiBusy(false);
    }
  };

  const handleDraftRemediation = async (recommendedPrompt: string) => {
    setAiBusy(true);
    setAiError(null);
    try {
      await api.proposeAiChange(recommendedPrompt);
      await onStateUpdated();
      setAiTab('synthesis');
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Remediation draft failed');
    } finally {
      setAiBusy(false);
    }
  };

  const handleExplainRule = async () => {
    if (!selectedRuleId) return;
    setAiBusy(true);
    setAiError(null);
    try {
      const res = await api.explainFirewallRule(selectedRuleId);
      setRuleExplanation(res.explanation);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Rule explanation failed');
    } finally {
      setAiBusy(false);
    }
  };

  const handleProbeProvider = async () => {
    setAiBusy(true);
    setAiError(null);
    try {
      const res = await api.probeAiProvider();
      setProviderProbe(res.probe);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Provider probe failed');
    } finally {
      setAiBusy(false);
    }
  };

  const handleRunDiag = async (e: React.FormEvent) => {
    e.preventDefault();
    setDiagBusy(true);
    try {
      const res = await api.runDiagnostic(diagTool, diagTarget);
      setDiagOutput(res.output);
    } catch (err) {
      setDiagOutput(err instanceof Error ? err.message : 'Diagnostic failed');
    } finally {
      setDiagBusy(false);
    }
  };

  const handleSaveHa = async (e: React.FormEvent) => {
    e.preventDefault();
    await runSysAction(
      () =>
        api.updateHaConfig({
          mode: haMode,
          virtualRouterId: Number(haVrid),
          peerIp: haPeerIp,
          heartbeatInterface: haIface,
          configSyncEnabled: haConfigSync,
          sessionSyncSupported: haSessionSync,
        }),
      'Saved Keepalived VRRP High Availability configuration.',
    );
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    await runSysAction(
      async () => {
        await api.createUser({
          username: newUsername,
          email: newEmail,
          role: newRole,
          password: newUserPassword,
          mfaEnabled: true,
        });
        setNewUsername('');
        setNewEmail('');
        setNewUserPassword('');
      },
      `Provisioned ${newRole} account with independent scrypt credentials.`,
    );
  };

  const handleDownloadBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    setSysBusy(true);
    setSysNotice(null);
    try {
      const bundle = await api.exportBackup(backupPass);
      const blob = new Blob([atob(bundle.payloadBase64)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = bundle.filename;
      a.click();
      URL.revokeObjectURL(url);
      setBackupPass('');
      await onStateUpdated();
      setSysNotice({ type: 'ok', msg: `Encrypted AES-256-GCM backup exported (${bundle.filename})` });
    } catch (err) {
      setSysNotice({ type: 'err', msg: err instanceof Error ? err.message : 'Backup export failed' });
    } finally {
      setSysBusy(false);
    }
  };

  const handleRestoreUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setRestoreBundle(String(reader.result || ''));
    reader.readAsText(file);
  };

  const handleRestoreSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await runSysAction(
      async () => {
        await api.restoreBackup(restoreBundle, restorePass);
        setRestorePass('');
        setRestoreBundle('');
      },
      'Encrypted backup decrypted, schema-validated, and restored cleanly.',
    );
  };

  if (mode === 'ai') {
    return (
      <div className="space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D1322] border border-slate-800 rounded-lg w-fit">
            {[
              { id: 'synthesis', label: `Policy Synthesis & Queue (${state.aiProposals.length})` },
              { id: 'triage', label: 'Threat Triage & Correlation' },
              { id: 'explainer', label: 'Rule Explainer & Provider Probe' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setAiTab(tab.id as typeof aiTab)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  aiTab === tab.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <span className="text-xs font-mono text-amber-400">Guardrail Validation + Explicit Human Approval Mandatory</span>
        </div>

        {aiError && (
          <div className="p-3 bg-red-950/30 border border-red-800/50 rounded text-xs text-red-300">{aiError}</div>
        )}

        {aiTab === 'synthesis' && (
          <>
            <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <Bot className="w-5 h-5 text-blue-400" />
                  <div>
                    <h2 className="text-sm font-semibold text-white">AI Firewall Administrator</h2>
                    <p className="text-xs text-slate-400">
                      NVIDIA NIM: {aiProviders.nvidiaNimConfigured ? 'Configured' : 'Unset'} · OpenAI-Compat: {aiProviders.openaiCompatConfigured ? 'Configured' : 'Unset'} · Gemini ({aiProviders.geminiModel}): {aiProviders.geminiConfigured ? 'Configured' : 'Unset'}
                    </p>
                  </div>
                </div>
                <span className="text-xs font-mono text-slate-400">Active Route: {aiProviders.preferredProvider}</span>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 p-3.5 bg-[#070B14] border border-slate-800 rounded-md">
                <div className="lg:col-span-2">
                  <label className="block text-[11px] text-slate-400 mb-1">Active LLM Provider Adapter</label>
                  <select
                    value={aiProviders.preferredProvider}
                    disabled={aiBusy}
                    onChange={(e) => handleProviderChange(e.target.value as AiProviderPreference)}
                    className="w-full px-3 py-1.5 bg-[#0D1322] border border-slate-700 rounded text-xs text-white"
                  >
                    {AI_PROVIDERS.map((p) => (
                      <option key={p.id} value={p.id}>{p.label}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Model Override (Optional)</label>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={aiModelInput}
                      onChange={(e) => setAiModelInput(e.target.value)}
                      placeholder={aiProviders.nvidiaNimModel}
                      className="flex-1 min-w-0 px-2.5 py-1.5 bg-[#0D1322] border border-slate-700 rounded text-xs font-mono text-white"
                    />
                    <button
                      type="button"
                      disabled={aiBusy}
                      onClick={() => handleProviderChange(aiProviders.preferredProvider)}
                      className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs text-white rounded whitespace-nowrap shrink-0"
                    >
                      Apply
                    </button>
                  </div>
                </div>
              </div>

              <form onSubmit={handlePropose} className="flex flex-col sm:flex-row gap-2.5">
                <input
                  type="text"
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                  placeholder='e.g. "Block all traffic from 192.168.10.25" or "Throttle YouTube to 10 Mbps"'
                  className="flex-1 px-3.5 py-2.5 bg-[#070B14] border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
                />
                <button
                  type="submit"
                  disabled={aiBusy || !prompt.trim()}
                  className="px-4 py-2.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-medium rounded-md whitespace-nowrap shrink-0"
                >
                  {aiBusy ? 'Analyzing...' : 'Generate Dry-Run Proposal'}
                </button>
              </form>

              <div className="flex flex-wrap gap-2">
                {SAMPLE_PROMPTS.map((sample) => (
                  <button
                    key={sample}
                    type="button"
                    onClick={() => setPrompt(sample)}
                    className="px-2.5 py-1 bg-[#070B14] hover:bg-slate-800 border border-slate-800 rounded text-xs text-slate-300 transition-colors"
                  >
                    {sample}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-3">
              {state.aiProposals.length === 0 ? (
                <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-8 text-center text-xs text-slate-500">
                  No AI configuration proposals yet. Submit a natural language request above to inspect its dry-run nftables diff and risk classification.
                </div>
              ) : (
                state.aiProposals.map((p) => (
                  <div key={p.id} className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div>
                        <div className="text-sm font-semibold text-white">{p.intentSummary}</div>
                        <div className="text-xs text-slate-400 mt-0.5">
                          Prompt: &ldquo;{p.promptText}&rdquo; · Engine: {p.provider}
                        </div>
                      </div>
                      <div className="flex items-center gap-3 text-xs font-mono">
                        <span className={p.riskLevel === 'HIGH' || p.riskLevel === 'CRITICAL' ? 'text-red-400' : p.riskLevel === 'MEDIUM' ? 'text-amber-400' : 'text-emerald-400'}>
                          RISK: {p.riskLevel}
                        </span>
                        <span className="text-slate-300">{p.status}</span>
                      </div>
                    </div>

                    <p className="text-xs text-slate-300 leading-relaxed">{p.explanation}</p>

                    <pre className="p-3 bg-[#070B14] border border-slate-800 rounded text-xs font-mono text-blue-300 overflow-x-auto">
                      {p.nftablesDiff}
                    </pre>

                    {p.status === 'PENDING_APPROVAL' && (
                      <div className="flex items-center justify-end gap-2 pt-2">
                        <button
                          onClick={() => handleReject(p.id)}
                          disabled={aiBusy}
                          className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap"
                        >
                          <X className="w-3.5 h-3.5" />
                          <span>Reject</span>
                        </button>
                        <button
                          onClick={() => handleApprove(p.id)}
                          disabled={aiBusy}
                          className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap"
                        >
                          <Check className="w-3.5 h-3.5" />
                          <span>Approve & Commit</span>
                        </button>
                      </div>
                    )}

                    {p.status === 'APPROVED_APPLIED' && p.appliedRevisionId && (
                      <div className="flex items-center justify-between pt-2 border-t border-slate-800/80 text-xs">
                        <span className="font-mono text-slate-400">
                          Applied under {p.appliedRevisionId} by {p.approvedBy}
                        </span>
                        <button
                          onClick={() => handleRollbackProposal(p.id)}
                          disabled={aiBusy}
                          className="px-3 py-1.5 bg-[#070B14] border border-slate-700 hover:border-amber-500/60 text-amber-300 rounded flex items-center gap-1.5 whitespace-nowrap"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                          <span>Rollback AI Change</span>
                        </button>
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </>
        )}

        {aiTab === 'triage' && (
          <div className="space-y-4">
            <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <ShieldAlert className="w-5 h-5 text-amber-400" />
                <div>
                  <h2 className="text-sm font-semibold text-white">AI Threat Triage & Attacker Correlation</h2>
                  <p className="text-xs text-slate-400">
                    Correlates Suricata IPS/IDS events, Unbound RPZ hits, WAN zone exposure, and Multi-WAN link telemetry.
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={aiBusy}
                onClick={handleRunTriage}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-medium rounded-md whitespace-nowrap shrink-0"
              >
                {aiBusy ? 'Correlating Events...' : 'Run AI Threat Triage'}
              </button>
            </div>

            {!triageReport ? (
              <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-8 text-center text-xs text-slate-500">
                Click &ldquo;Run AI Threat Triage&rdquo; above to correlate recent intrusion events and generate one-click remediation drafts.
              </div>
            ) : (
              <>
                <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-sm font-semibold text-white">Posture Assessment · {triageReport.provider}</div>
                    <span className={`font-mono text-xs ${triageReport.overallRisk === 'CRITICAL' || triageReport.overallRisk === 'HIGH' ? 'text-red-400' : 'text-amber-400'}`}>
                      OVERALL RISK: {triageReport.overallRisk}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{triageReport.summary}</p>
                </div>

                <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
                  <h3 className="text-sm font-semibold text-white">Correlated Repeat Source IPs</h3>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-800 text-slate-400">
                        <tr>
                          <th className="py-2 pr-4 font-medium">Source IP</th>
                          <th className="py-2 pr-4 font-medium">Events</th>
                          <th className="py-2 pr-4 font-medium">Highest Severity</th>
                          <th className="py-2 pr-4 font-medium">Engines</th>
                          <th className="py-2 font-medium text-right">Remediation</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70">
                        {triageReport.correlatedAttackers.map((att) => (
                          <tr key={att.srcIp}>
                            <td className="py-2.5 pr-4 font-mono text-white">{att.srcIp}</td>
                            <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-300">{att.eventCount}</td>
                            <td className={`py-2.5 pr-4 font-mono ${att.highestSeverity === 'CRITICAL' || att.highestSeverity === 'HIGH' ? 'text-red-400' : 'text-amber-400'}`}>
                              {att.highestSeverity}
                            </td>
                            <td className="py-2.5 pr-4 text-slate-400">{att.engines.join(', ')}</td>
                            <td className="py-2.5 text-right">
                              <button
                                type="button"
                                disabled={aiBusy}
                                onClick={() => handleDraftRemediation(att.recommendedPrompt)}
                                className="px-2.5 py-1 bg-[#070B14] border border-slate-700 hover:border-blue-500 text-blue-300 rounded text-[11px] whitespace-nowrap"
                              >
                                Draft Block Proposal
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="space-y-2.5">
                  {triageReport.findings.map((f) => (
                    <div key={f.id} className="bg-[#0D1322] border border-slate-800 rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2 text-xs">
                          <span className={`font-mono ${f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'text-red-400' : f.severity === 'MEDIUM' ? 'text-amber-400' : 'text-slate-400'}`}>
                            [{f.severity}]
                          </span>
                          <span className="font-semibold text-white">{f.title}</span>
                          <span className="text-slate-500 font-mono">{f.category}</span>
                        </div>
                        <div className="text-xs text-slate-400">{f.evidence}</div>
                        <div className="text-xs text-emerald-300">{f.recommendedAction}</div>
                      </div>
                      {f.recommendedPrompt && (
                        <button
                          type="button"
                          disabled={aiBusy}
                          onClick={() => handleDraftRemediation(f.recommendedPrompt!)}
                          className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded whitespace-nowrap shrink-0"
                        >
                          Draft Remediation
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        )}

        {aiTab === 'explainer' && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <SearchCode className="w-4 h-4 text-blue-400" />
                <span>AI Firewall Rule Explainer & Shadowing Check</span>
              </div>
              <div className="flex gap-2">
                <select
                  value={selectedRuleId}
                  onChange={(e) => setSelectedRuleId(e.target.value)}
                  className="flex-1 min-w-0 px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white"
                >
                  {state.firewallRules.map((r) => (
                    <option key={r.id} value={r.id}>
                      #{r.priority} · {r.name} ({r.srcZone} -&gt; {r.dstZone})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={aiBusy || !selectedRuleId}
                  onClick={handleExplainRule}
                  className="px-3.5 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-medium rounded whitespace-nowrap shrink-0"
                >
                  Analyze Policy
                </button>
              </div>

              {ruleExplanation ? (
                <div className="space-y-3 pt-2 border-t border-slate-800 text-xs">
                  <div className="font-mono text-slate-400">Analyzer: {ruleExplanation.provider}</div>
                  <p className="text-slate-200 leading-relaxed">{ruleExplanation.summary}</p>
                  <div className="space-y-1">
                    <div className="font-medium text-slate-300">Security Inspection Notes:</div>
                    {ruleExplanation.securityNotes.map((note, idx) => (
                      <div key={idx} className="text-slate-400 font-mono text-[11px]">• {note}</div>
                    ))}
                  </div>
                  <div className="p-2.5 bg-[#070B14] border border-slate-800 rounded text-amber-300 font-mono text-[11px]">
                    Shadowing Check: {ruleExplanation.shadowingRisk}
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-500 pt-2">
                  Select any active firewall policy above to inspect rule precedence, attached security profiles, and wildcard shadowing conflicts.
                </div>
              )}
            </div>

            <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Activity className="w-4 h-4 text-emerald-400" />
                  <span>Provider Adapter Diagnostics & Health Probe</span>
                </div>
                <button
                  type="button"
                  disabled={aiBusy}
                  onClick={handleProbeProvider}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-white text-xs font-medium rounded whitespace-nowrap"
                >
                  Probe Active Route
                </button>
              </div>

              <div className="space-y-2 text-xs">
                <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                  <span className="text-slate-400">Preferred Routing Policy</span>
                  <span className="font-mono text-blue-300">{aiProviders.preferredProvider}</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                  <span className="text-slate-400">NVIDIA NIM ({aiProviders.nvidiaNimModel})</span>
                  <span className={`font-mono ${aiProviders.nvidiaNimConfigured ? 'text-emerald-400' : 'text-slate-500'}`}>
                    {aiProviders.nvidiaNimConfigured ? 'SECRET CONFIGURED' : 'UNSET'}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                  <span className="text-slate-400">OpenAI-Compatible / vLLM / Ollama</span>
                  <span className={`font-mono ${aiProviders.openaiCompatConfigured ? 'text-emerald-400' : 'text-slate-500'}`}>
                    {aiProviders.openaiCompatConfigured ? aiProviders.openaiCompatModel : 'UNSET'}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                  <span className="text-slate-400">Google Gemini SDK ({aiProviders.geminiModel})</span>
                  <span className={`font-mono ${aiProviders.geminiConfigured ? 'text-emerald-400' : 'text-slate-500'}`}>
                    {aiProviders.geminiConfigured ? 'SECRET CONFIGURED' : 'UNSET'}
                  </span>
                </div>
                <div className="flex justify-between py-1.5">
                  <span className="text-slate-400">Deterministic Safe Parser (Offline)</span>
                  <span className="font-mono text-emerald-400">READY</span>
                </div>
              </div>

              {providerProbe && (
                <div className="p-3 bg-[#070B14] border border-slate-800 rounded space-y-1.5 text-xs">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-blue-300">{providerProbe.activeRoute}</span>
                    <span className="tabular-nums text-slate-400">{providerProbe.latencyMs} ms</span>
                  </div>
                  <div className={providerProbe.liveExternalModelReachable ? 'text-emerald-400' : 'text-amber-300'}>
                    {providerProbe.message}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    );
  }

  if (mode === 'diagnostics') {
    return (
      <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Terminal className="w-4 h-4 text-blue-400" />
          <span>Allowlisted Network & Conntrack Diagnostics</span>
        </div>
        <form onSubmit={handleRunDiag} className="flex flex-col sm:flex-row gap-3">
          <select
            value={diagTool}
            onChange={(e) => setDiagTool(e.target.value)}
            className="px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white"
          >
            <option value="route">Route Lookup</option>
            <option value="dns">Unbound DNS Lookup</option>
            <option value="conntrack">Active Conntrack Table</option>
            <option value="ping">ICMP Ping</option>
            <option value="traceroute">Traceroute</option>
          </select>
          <input
            type="text"
            value={diagTarget}
            onChange={(e) => setDiagTarget(e.target.value)}
            disabled={diagTool === 'conntrack'}
            placeholder="Target IP, CIDR, or hostname"
            className="flex-1 px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white disabled:opacity-40"
          />
          <button
            type="submit"
            disabled={diagBusy}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Execute</span>
          </button>
        </form>
        <pre className="p-4 bg-[#070B14] border border-slate-800 rounded text-xs font-mono text-emerald-300 min-h-40 overflow-x-auto">
          {diagOutput || 'Select a diagnostic tool and target above to query the control plane.'}
        </pre>
      </div>
    );
  }

  const activeArtifact = artifacts.find((a) => a.id === selectedArtifactId) ?? artifacts[0];
  const CONFIG_TABS = [
    { key: 'nftablesConf', label: '/etc/nftables.conf' },
    { key: 'iproute2Sh', label: 'iproute2 & tc Script' },
    { key: 'frrConf', label: '/etc/frr/frr.conf' },
    { key: 'keaDhcp4Conf', label: '/etc/kea/kea-dhcp4.conf' },
    { key: 'unboundConf', label: '/etc/unbound/unbound.conf' },
    { key: 'suricataYaml', label: '/etc/suricata/suricata.yaml' },
    { key: 'suricataDefaults', label: '/etc/default/suricata' },
    { key: 'suricataCustomRules', label: 'securegate-custom.rules' },
    { key: 'clamavConf', label: '/etc/clamav/clamd.conf' },
    { key: 'cicapConf', label: '/etc/c-icap/c-icap.conf' },
    { key: 'squidClamavConf', label: '/etc/c-icap/squidclamav.conf' },
    { key: 'tlsInspectionConf', label: 'tls-inspection.conf' },
    { key: 'squidTlsAppConf', label: '/etc/squid/conf.d/securegate-tls-app.conf' },
    { key: 'interfacesCfg', label: '/etc/network/interfaces.d/securegate-ifaces.conf' },
    { key: 'swanctlConf', label: '/etc/swanctl/swanctl.conf' },
    { key: 'openVpnConf', label: 'openvpn-server.conf' },
    { key: 'wireguardConf', label: '/etc/wireguard/wg0.conf' },
    { key: 'keepalivedConf', label: '/etc/keepalived/keepalived.conf' },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D1322] border border-slate-800 rounded-lg w-fit">
        {[
          { id: 'ha', label: `High Availability (${state.ha.state})` },
          { id: 'users', label: `RBAC & Admins (${state.users.length})` },
          { id: 'backup', label: 'Backup & Rollback' },
          { id: 'updates', label: 'Firmware Updates' },
          { id: 'configs', label: 'Daemon Configs & ISO' },
          { id: 'release', label: 'Release Readiness (1.0 GA)' },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => setSysSection(tab.id as typeof sysSection)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              sysSection === tab.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {sysNotice && (
        <div className={`px-4 py-2.5 rounded-md border text-xs ${sysNotice.type === 'ok' ? 'bg-blue-950/30 border-blue-800/50 text-blue-200' : 'bg-red-950/30 border-red-800/50 text-red-300'}`}>
          {sysNotice.msg}
        </div>
      )}

      {sysSection === 'ha' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <form onSubmit={handleSaveHa} className="lg:col-span-2 bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Server className="w-4 h-4 text-blue-400" />
                <span>Keepalived VRRP High Availability Cluster</span>
              </div>
              <span className="font-mono text-xs text-emerald-400">{state.ha.mode} · {state.ha.state}</span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Cluster Mode</label>
                <select
                  value={haMode}
                  onChange={(e) => setHaMode(e.target.value as 'STANDALONE' | 'ACTIVE_PASSIVE')}
                  className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-white"
                >
                  <option value="ACTIVE_PASSIVE">Active-Passive (VRRP Failover)</option>
                  <option value="STANDALONE">Standalone (Single Appliance)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Virtual Router ID (1–255)</label>
                <input
                  type="number"
                  min={1}
                  max={255}
                  value={haVrid}
                  onChange={(e) => setHaVrid(e.target.value)}
                  className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded font-mono tabular-nums text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Peer Heartbeat IPv4</label>
                <input
                  type="text"
                  value={haPeerIp}
                  onChange={(e) => setHaPeerIp(e.target.value)}
                  className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Heartbeat Interface</label>
                <select
                  value={haIface}
                  onChange={(e) => setHaIface(e.target.value)}
                  className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded font-mono text-white"
                >
                  {state.interfaces.map((i) => (
                    <option key={i.id} value={i.linuxName}>
                      {i.linuxName} ({i.displayName})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="flex flex-wrap gap-6 text-xs text-slate-300">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={haConfigSync}
                  onChange={(e) => setHaConfigSync(e.target.checked)}
                  className="rounded border-slate-700 bg-[#070B14]"
                />
                <span>Replicate securegate-configd revisions to peer</span>
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={haSessionSync}
                  onChange={(e) => setHaSessionSync(e.target.checked)}
                  className="rounded border-slate-700 bg-[#070B14]"
                />
                <span>Enable conntrackd stateful session sync</span>
              </label>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={sysBusy}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md whitespace-nowrap"
              >
                Apply HA Configuration
              </button>
            </div>
          </form>

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Cluster Telemetry & Operations</h3>
            <div className="space-y-2 text-xs">
              <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                <span className="text-slate-400">Engine</span>
                <span className="font-mono text-slate-200">{state.ha.engine}</span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                <span className="text-slate-400">Active Role</span>
                <span className={`font-mono ${state.ha.state === 'MASTER' ? 'text-emerald-400' : state.ha.state === 'BACKUP' ? 'text-amber-400' : 'text-slate-400'}`}>
                  {state.ha.state}
                </span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                <span className="text-slate-400">Last Peer Sync</span>
                <span className="font-mono tabular-nums text-slate-300">
                  {new Date(state.ha.lastSyncAt).toLocaleTimeString()}
                </span>
              </div>
            </div>
            <div className="space-y-2 pt-2">
              <button
                type="button"
                disabled={sysBusy}
                onClick={() => runSysAction(() => api.triggerHaSync(), `Synchronized revision #${state.appliance.activeRevisionNumber} to HA peer.`)}
                className="w-full py-2 bg-[#070B14] border border-slate-700 hover:border-slate-500 text-slate-200 text-xs font-medium rounded flex items-center justify-center gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Sync Config Snapshot to Peer</span>
              </button>
              <button
                type="button"
                disabled={sysBusy || state.ha.mode !== 'ACTIVE_PASSIVE'}
                onClick={() => runSysAction(() => api.triggerHaFailover(), 'Triggered manual Keepalived VRRP role transition.')}
                className="w-full py-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-amber-300 text-xs font-medium rounded"
              >
                Trigger Manual VRRP Failover
              </button>
            </div>
          </div>
        </div>
      )}

      {sysSection === 'users' && (
        <div className="space-y-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Users className="w-4 h-4 text-blue-400" />
              <span>Administrators & Role Assignments</span>
            </div>
            <form onSubmit={handleCreateUser} className="grid grid-cols-1 sm:grid-cols-5 gap-2">
              <input type="text" required value={newUsername} onChange={(e) => setNewUsername(e.target.value)} placeholder="username" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
              <input type="email" required value={newEmail} onChange={(e) => setNewEmail(e.target.value)} placeholder="email" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
              <input type="password" required minLength={10} value={newUserPassword} onChange={(e) => setNewUserPassword(e.target.value)} placeholder="password (min 10 chars)" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
              <select value={newRole} onChange={(e) => setNewRole(e.target.value as AdminRole)} className="px-2 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
              <button type="submit" disabled={sysBusy} className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs rounded whitespace-nowrap">Add Administrator</button>
            </form>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Account</th>
                    <th className="py-2 pr-4 font-medium">RBAC Role</th>
                    <th className="py-2 pr-4 font-medium">Credentials</th>
                    <th className="py-2 pr-4 font-medium">Status</th>
                    <th className="py-2 pr-4 font-medium">MFA</th>
                    <th className="py-2 font-medium text-right">Remove</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {state.users.map((u) => (
                    <tr key={u.id} className={!u.isActive ? 'opacity-50' : ''}>
                      <td className="py-3 pr-4">
                        <div className="font-medium text-white">{u.username} <span className="text-slate-500">({u.displayName})</span></div>
                        <div className="text-slate-500">{u.email}</div>
                      </td>
                      <td className="py-3 pr-4">
                        <select
                          aria-label={`Role for ${u.username}`}
                          value={u.role}
                          disabled={sysBusy}
                          onChange={(e) => runSysAction(() => api.updateUser(u.id, { role: e.target.value as AdminRole }), `Assigned ${u.username} role ${e.target.value}`)}
                          className="px-2 py-1 bg-[#070B14] border border-slate-700 rounded text-xs text-blue-300"
                        >
                          {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                        </select>
                      </td>
                      <td className="py-3 pr-4">
                        <div className="flex items-center gap-1.5">
                          <span className={`font-mono text-[11px] ${u.passwordConfigured ? 'text-emerald-400' : 'text-amber-400'}`}>
                            {u.passwordConfigured ? 'HASH SET' : 'UNSET'}
                          </span>
                          <input
                            type="password"
                            minLength={10}
                            value={passwordDrafts[u.id] || ''}
                            onChange={(e) => setPasswordDrafts((prev) => ({ ...prev, [u.id]: e.target.value }))}
                            placeholder="new pass (10+)"
                            className="w-28 px-2 py-1 bg-[#070B14] border border-slate-700 rounded text-[11px] text-white"
                          />
                          <button
                            type="button"
                            disabled={sysBusy || (passwordDrafts[u.id] || '').length < 10}
                            onClick={() =>
                              runSysAction(async () => {
                                await api.setUserPassword(u.id, passwordDrafts[u.id]);
                                setPasswordDrafts((prev) => ({ ...prev, [u.id]: '' }));
                              }, `Updated independent password hash for ${u.username}`)
                            }
                            className="px-2 py-1 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-white text-[11px] rounded whitespace-nowrap"
                          >
                            Set
                          </button>
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <button
                          disabled={sysBusy}
                          onClick={() => runSysAction(() => api.updateUser(u.id, { isActive: !u.isActive }), `${u.isActive ? 'Suspended' : 'Activated'} account ${u.username}`)}
                          className={`font-mono ${u.isActive ? 'text-emerald-400' : 'text-red-400'}`}
                        >
                          {u.isActive ? 'ACTIVE' : 'SUSPENDED'}
                        </button>
                      </td>
                      <td className="py-3 pr-4">
                        <button
                          disabled={sysBusy}
                          onClick={() => runSysAction(() => api.toggleUserMfa(u.id), `Updated MFA policy for ${u.username}`)}
                          className="px-2 py-0.5 bg-[#070B14] border border-slate-700 rounded font-mono text-slate-300 hover:border-slate-500"
                        >
                          MFA: {u.mfaEnabled ? 'ON' : 'OFF'}
                        </button>
                      </td>
                      <td className="py-3 text-right">
                        <button
                          disabled={sysBusy}
                          onClick={() => runSysAction(() => api.deleteUser(u.id), `Deleted administrator ${u.username}`)}
                          aria-label={`Delete ${u.username}`}
                          className="p-1.5 text-slate-500 hover:text-red-400"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Role-Based Access Control (RBAC) Permission Matrix</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Role</th>
                    <th className="py-2 pr-4 font-medium">Operational Scope</th>
                    <th className="py-2 font-medium">Enforced API Scopes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {rbacMatrix.map((row) => (
                    <tr key={row.role}>
                      <td className="py-2.5 pr-4 font-medium text-white whitespace-nowrap">{row.role}</td>
                      <td className="py-2.5 pr-4 text-slate-400">{row.scope}</td>
                      <td className="py-2.5 font-mono text-[11px] text-blue-300">{row.permissions.join(' · ')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {sysSection === 'backup' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Encrypted Configuration Archive (.sgbak)</h3>
            <form onSubmit={handleDownloadBackup} className="space-y-2">
              <label className="block text-xs font-medium text-slate-300">Export AES-256-GCM Encrypted Backup</label>
              <div className="flex gap-2">
                <input type="password" required minLength={8} value={backupPass} onChange={(e) => setBackupPass(e.target.value)} placeholder="Encryption passphrase (min 8 chars)" className="flex-1 px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
                <button type="submit" disabled={sysBusy} className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap">
                  <Download className="w-3.5 h-3.5" />
                  <span>Export .sgbak</span>
                </button>
              </div>
            </form>

            <form onSubmit={handleRestoreSubmit} className="pt-4 border-t border-slate-800 space-y-2">
              <label className="block text-xs font-medium text-slate-300">Restore Encrypted .sgbak Archive</label>
              <div className="flex flex-col sm:flex-row gap-2">
                <input type="file" accept=".sgbak,.json" onChange={handleRestoreUpload} className="text-xs text-slate-400 file:mr-2 file:py-1 file:px-2.5 file:rounded file:border-0 file:bg-slate-800 file:text-slate-200" />
                <input type="password" required value={restorePass} onChange={(e) => setRestorePass(e.target.value)} placeholder="Backup passphrase" className="flex-1 px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
                <button type="submit" disabled={sysBusy || !restoreBundle} className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-white text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap">
                  <Upload className="w-3.5 h-3.5" />
                  <span>Restore</span>
                </button>
              </div>
            </form>
          </div>

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Atomic Snapshot Revisions & Rollback</h3>
            <div className="max-h-72 overflow-y-auto divide-y divide-slate-800/70 text-xs">
              {state.revisions.slice(0, 10).map((rev) => (
                <div key={rev.id} className="py-2.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-mono text-white truncate">
                      #{rev.revisionNumber} · {rev.actor} <span className="text-slate-500">({rev.sha256Digest.slice(0, 10)})</span>
                    </div>
                    <div className="text-slate-400 truncate">{rev.summary}</div>
                  </div>
                  <button
                    disabled={sysBusy || rev.revisionNumber === state.appliance.activeRevisionNumber}
                    onClick={() => runSysAction(() => api.rollbackRevision(rev.id), `Rolled back appliance configuration to revision #${rev.revisionNumber}`)}
                    className="px-2.5 py-1 bg-[#070B14] border border-slate-700 hover:border-amber-500/60 disabled:opacity-40 rounded text-[11px] text-amber-300 whitespace-nowrap shrink-0"
                  >
                    {rev.revisionNumber === state.appliance.activeRevisionNumber ? 'Active' : 'Rollback'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {sysSection === 'updates' && (
        <div className="space-y-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <HardDriveDownload className="w-5 h-5 text-blue-400" />
              <div>
                <div className="text-sm font-semibold text-white">
                  Active Release: {updatesInfo?.currentVersion || state.appliance.osVersion}
                </div>
                <div className="text-xs font-mono text-slate-400">
                  Kernel Target: {updatesInfo?.kernelTarget || state.appliance.kernelTarget}
                </div>
              </div>
            </div>
            <span className="text-xs font-mono text-emerald-400">SHA-256 + Signature Verification Enforced</span>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {(updatesInfo?.catalog || []).map((pkg) => {
              const alreadyActive = state.appliance.osVersion === pkg.version;
              return (
                <div key={pkg.id} className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="text-sm font-semibold text-white">{pkg.version}</div>
                      <div className="text-xs font-mono tabular-nums text-slate-400 mt-0.5">
                        {pkg.channel} · {pkg.releaseDate} · {pkg.packageSizeMb} MB
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-blue-400 shrink-0">Signed</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{pkg.summary}</p>
                  <div className="text-[11px] font-mono text-slate-400">
                    Packages: {pkg.components.join(', ')}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 truncate">
                    SHA-256: {pkg.sha256}
                  </div>
                  <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-800/80">
                    <button
                      disabled={sysBusy || alreadyActive}
                      onClick={() =>
                        runSysAction(
                          () => api.applyFirmwareUpdate({ packageId: pkg.id }),
                          `Verified signature and applied update to ${pkg.version}`,
                        )
                      }
                      className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white text-xs font-medium rounded flex items-center gap-1.5 whitespace-nowrap"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>{alreadyActive ? 'Installed' : 'Verify Signature & Install'}</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          {(updatesInfo?.history?.length ?? 0) > 0 && (
            <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-2">
              <h3 className="text-sm font-semibold text-white">Firmware Installation History</h3>
              <div className="divide-y divide-slate-800/70 text-xs">
                {updatesInfo!.history.map((h) => (
                  <div key={h.id} className="py-2 flex items-center justify-between font-mono">
                    <span className="text-slate-200">{h.version}</span>
                    <span className="text-slate-400">{h.installedBy} · {new Date(h.installedAt).toLocaleString()}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {sysSection === 'configs' && (
        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-blue-400" />
              <div>
                <h3 className="text-sm font-semibold text-white">Compiled Daemon Configs & Debian OS Build Artifacts</h3>
                <p className="text-xs text-slate-400">Live configuration output generated by securegate-configd alongside Debian 12 ISO builder scripts</p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={sysBusy}
                onClick={async () => {
                  setSysBusy(true);
                  setSysNotice(null);
                  try {
                    const res = await api.applyOsConfigs();
                    await onStateUpdated();
                    setSysNotice({
                      type: res.syncStatus.success ? 'ok' : 'err',
                      msg: res.syncStatus.message,
                    });
                  } catch (err) {
                    setSysNotice({ type: 'err', msg: err instanceof Error ? err.message : 'OS daemon apply failed' });
                  } finally {
                    setSysBusy(false);
                  }
                }}
                className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-medium rounded-md inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Sync &amp; Apply All OS Daemons</span>
              </button>
              <div className="flex items-center gap-1 p-1 bg-[#070B14] border border-slate-800 rounded-md">
                <button onClick={() => setConfigSubTab('configs')} className={`px-3 py-1 text-xs rounded whitespace-nowrap ${configSubTab === 'configs' ? 'bg-blue-600 text-white' : 'text-slate-400'}`}>
                  Compiled Daemon Configs
                </button>
                <button onClick={() => setConfigSubTab('artifacts')} className={`px-3 py-1 text-xs rounded whitespace-nowrap ${configSubTab === 'artifacts' ? 'bg-blue-600 text-white' : 'text-slate-400'}`}>
                  OS &amp; ISO Build Scripts
                </button>
              </div>
            </div>
          </div>

          {overview.applianceSync && (
            <div className="px-3.5 py-2.5 bg-[#070B14] border border-slate-800 rounded-md flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className={overview.applianceSync.success ? 'text-emerald-400' : 'text-red-400'}>
                  MODE: {overview.applianceSync.mode}
                </span>
                <span className="text-slate-600">·</span>
                <span className="text-slate-300">Rev #{overview.applianceSync.revisionNumber}</span>
                <span className="text-slate-600">·</span>
                <span className="text-slate-400">{overview.applianceSync.appliedTargets.length} applied</span>
                {(overview.applianceSync.failedTargets?.length ?? 0) > 0 && (
                  <>
                    <span className="text-slate-600">·</span>
                    <span className="text-red-400">
                      Failed: {overview.applianceSync.failedTargets?.join(', ')}
                    </span>
                  </>
                )}
                {overview.applianceSync.rolledBack && (
                  <>
                    <span className="text-slate-600">·</span>
                    <span className="text-amber-400">ROLLED BACK</span>
                  </>
                )}
              </div>
              <div className="text-slate-400 truncate max-w-xl">{overview.applianceSync.message}</div>
            </div>
          )}

          {configSubTab === 'configs' ? (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-1.5">
                {CONFIG_TABS.map((ct) => (
                  <button
                    key={ct.key}
                    onClick={() => setSelectedConfigKey(ct.key)}
                    className={`px-3 py-1.5 text-xs font-mono rounded-md whitespace-nowrap ${
                      selectedConfigKey === ct.key ? 'bg-blue-600 text-white' : 'bg-[#070B14] border border-slate-800 text-slate-300'
                    }`}
                  >
                    {ct.label}
                  </button>
                ))}
              </div>
              <pre className="p-4 bg-[#070B14] border border-slate-800 rounded-md text-xs font-mono text-slate-200 max-h-96 overflow-auto leading-relaxed">
                {serviceConfigs?.[selectedConfigKey] || 'Compiling daemon configuration...'}
              </pre>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {artifacts.map((art) => (
                    <button
                      key={art.id}
                      onClick={() => setSelectedArtifactId(art.id)}
                      className={`px-3 py-1.5 text-xs rounded-md whitespace-nowrap ${
                        activeArtifact?.id === art.id ? 'bg-blue-600 text-white' : 'bg-[#070B14] border border-slate-800 text-slate-300'
                      }`}
                    >
                      {art.title}
                    </button>
                  ))}
                </div>
                {activeArtifact && (
                  <button
                    onClick={() => {
                      const blob = new Blob([activeArtifact.content], { type: 'text/plain;charset=utf-8' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = activeArtifact.path.split('/').pop() || 'artifact.txt';
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs text-white rounded flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download</span>
                  </button>
                )}
              </div>
              {activeArtifact && (
                <pre className="p-4 bg-[#070B14] border border-slate-800 rounded-md text-xs font-mono text-slate-200 max-h-96 overflow-auto leading-relaxed">
                  {activeArtifact.content}
                </pre>
              )}
            </div>
          )}
        </div>
      )}

      {sysSection === 'release' && (
        <div className="space-y-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5 text-sm font-semibold text-white">
                <ShieldCheck className="w-4 h-4 text-blue-400" />
                <span>ITN SecureGate OS 1.0 GA — Release Gate &amp; Hardening Audit</span>
              </div>
              {releaseInfo ? (
                <div className="flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums text-slate-400">
                  <span
                    className={
                      releaseInfo.readiness.overallStatus === 'READY_FOR_RELEASE'
                        ? 'text-emerald-400'
                        : releaseInfo.readiness.overallStatus === 'WARNINGS_PRESENT'
                          ? 'text-amber-400'
                          : 'text-red-400'
                    }
                  >
                    STATUS: {releaseInfo.readiness.overallStatus.replace(/_/g, ' ')}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>PASS: {releaseInfo.readiness.summary.passCount}</span>
                  <span aria-hidden="true">·</span>
                  <span>WARN: {releaseInfo.readiness.summary.warnCount}</span>
                  <span aria-hidden="true">·</span>
                  <span>FAIL: {releaseInfo.readiness.summary.failCount}</span>
                </div>
              ) : (
                <div className="text-xs text-slate-400">Running release readiness checks...</div>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={sysBusy}
                onClick={async () => {
                  setSysBusy(true);
                  setSysNotice(null);
                  try {
                    const res = await api.applyOsConfigs();
                    await onStateUpdated();
                    setSysNotice({
                      type: res.syncStatus.success ? 'ok' : 'err',
                      msg: res.syncStatus.message,
                    });
                  } catch (err) {
                    setSysNotice({ type: 'err', msg: err instanceof Error ? err.message : 'OS daemon apply failed' });
                  } finally {
                    setSysBusy(false);
                  }
                }}
                className="px-3.5 py-2 bg-[#070B14] border border-slate-700 hover:border-blue-500 text-slate-200 text-xs font-medium rounded-md flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <Server className="w-3.5 h-3.5 text-blue-400" />
                <span>Apply OS Bundle</span>
              </button>
              <button
                type="button"
                disabled={sysBusy}
                onClick={() =>
                  runSysAction(async () => {
                    const res = await api.getReleaseReadiness();
                    setReleaseInfo(res);
                  }, 'Re-evaluated live Release Readiness & security gates.')
                }
                className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-white text-xs font-medium rounded-md flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Re-Run Release Checks</span>
              </button>
              {releaseInfo && (
                <button
                  type="button"
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(releaseInfo.manifest, null, 2)], {
                      type: 'application/json;charset=utf-8',
                    });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = 'itn-securegate-1.0-release-manifest.json';
                    a.click();
                    URL.revokeObjectURL(url);
                  }}
                  className="px-3.5 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export Signed Manifest</span>
                </button>
              )}
            </div>
          </div>

          {releaseInfo && (
            <>
              <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-4 font-medium">Category</th>
                        <th className="py-2 pr-4 font-medium">Verification Gate</th>
                        <th className="py-2 pr-4 font-medium">Result</th>
                        <th className="py-2 font-medium">Live Evidence</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {releaseInfo.readiness.checks.map((chk) => (
                        <tr key={chk.id}>
                          <td className="py-3 pr-4 text-slate-400 whitespace-nowrap">{chk.category}</td>
                          <td className="py-3 pr-4 font-medium text-white">{chk.title}</td>
                          <td className="py-3 pr-4 font-mono whitespace-nowrap">
                            <span
                              className={
                                chk.status === 'PASS'
                                  ? 'text-emerald-400'
                                  : chk.status === 'WARN'
                                    ? 'text-amber-400'
                                    : 'text-red-400'
                              }
                            >
                              {chk.status}
                            </span>
                          </td>
                          <td className="py-3 text-slate-300">
                            <div>{chk.evidence}</div>
                            {chk.remediation && (
                              <div className="text-amber-300 text-[11px] mt-0.5">Action: {chk.remediation}</div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Signed Release Manifest &amp; Cryptographic Bill of Materials</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                    <span className="text-slate-400">Distribution &amp; ISO</span>
                    <span className="font-mono text-slate-200">{releaseInfo.manifest.distributionBase} · {releaseInfo.manifest.isoTarget}</span>
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-slate-800/80">
                    <span className="text-slate-400">Active Policy Revision</span>
                    <span className="font-mono tabular-nums text-blue-300">Rev #{releaseInfo.manifest.activeRevisionNumber}</span>
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-slate-800/80 gap-4">
                    <span className="text-slate-400 shrink-0">nftables SHA-256</span>
                    <span className="font-mono text-slate-300 truncate">{releaseInfo.manifest.nftablesSha256}</span>
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-slate-800/80 gap-4">
                    <span className="text-slate-400 shrink-0">Manifest Signature</span>
                    <span className="font-mono text-emerald-400 truncate">{releaseInfo.manifest.signature}</span>
                  </div>
                </div>
                <div className="overflow-x-auto pt-2">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-4 font-medium">Artifact Path</th>
                        <th className="py-2 pr-4 font-medium text-right">Size</th>
                        <th className="py-2 font-medium">SHA-256 Digest</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 font-mono">
                      {releaseInfo.manifest.artifacts.map((art) => (
                        <tr key={art.path}>
                          <td className="py-2 pr-4 text-slate-200">{art.path}</td>
                          <td className="py-2 pr-4 text-right tabular-nums text-slate-400">{art.bytes} B</td>
                          <td className="py-2 text-slate-400 truncate max-w-md">{art.sha256}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
