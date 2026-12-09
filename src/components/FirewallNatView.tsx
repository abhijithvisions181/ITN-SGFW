import React, { useEffect, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Code,
  Edit3,
  Play,
  Plus,
  Power,
  RotateCcw,
  Shield,
  Trash2,
} from 'lucide-react';
import { api } from '../api/client';
import type { FirewallRule, SecureGateState } from '../../engine/types';

interface FirewallNatViewProps {
  state: SecureGateState;
  onStateUpdated: () => Promise<void>;
}

export function FirewallNatView({ state, onStateUpdated }: FirewallNatViewProps) {
  const [subTab, setSubTab] = useState<'firewall' | 'nat' | 'qos' | 'trace' | 'nftables' | 'revisions'>('firewall');
  const [search, setSearch] = useState('');
  const [showRuleForm, setShowRuleForm] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [showAddNat, setShowAddNat] = useState(false);
  const [nftPreview, setNftPreview] = useState('');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);

  // Firewall rule form state
  const [fwName, setFwName] = useState('');
  const [srcZone, setSrcZone] = useState('LAN');
  const [dstZone, setDstZone] = useState('WAN');
  const [srcNet, setSrcNet] = useState('192.168.1.0/24');
  const [dstNet, setDstNet] = useState('Any');
  const [service, setService] = useState('HTTPS');
  const [action, setAction] = useState<'ACCEPT' | 'DROP' | 'REJECT'>('ACCEPT');
  const [ipsPolicy, setIpsPolicy] = useState('Balanced Security');
  const [webPolicy, setWebPolicy] = useState('None');

  // NAT rule form state
  const [natName, setNatName] = useState('');
  const [natType, setNatType] = useState<'MASQUERADE' | 'PORT_FORWARD' | 'SNAT' | 'DNAT' | 'ONE_TO_ONE'>('PORT_FORWARD');
  const [origDst, setOrigDst] = useState('203.0.113.10/32');
  const [origService, setOrigService] = useState('TCP/8443');
  const [transDst, setTransDst] = useState('172.16.10.20');
  const [transPort, setTransPort] = useState('443');
  const [natLoopback, setNatLoopback] = useState(false);

  // QoS form
  const [qosName, setQosName] = useState('');
  const [qosMatch, setQosMatch] = useState('192.168.1.0/24');
  const [qosGuar, setQosGuar] = useState('25');
  const [qosCeil, setQosCeil] = useState('100');

  // Packet Trace state
  const [trSrcZone, setTrSrcZone] = useState('LAN');
  const [trDstZone, setTrDstZone] = useState('WAN');
  const [trSrcIp, setTrSrcIp] = useState('192.168.1.45');
  const [trDstIp, setTrDstIp] = useState('8.8.8.8');
  const [trProto, setTrProto] = useState('TCP');
  const [trPort, setTrPort] = useState('443');
  const [traceResult, setTraceResult] = useState<{
    firewallDecision: { verdict: string; matchedRuleName?: string; matchedPriority?: number; inspectedBy: string[]; evaluatedRulesCount: number };
    routingDecision: { matchedCidr: string; gateway: string; egressInterface: string; metric: number };
    stages: Array<{ stage: string; detail: string; status: 'PASS' | 'DROP' | 'TRANSLATED' | 'INFO' }>;
  } | null>(null);

  useEffect(() => {
    if (subTab === 'nftables') {
      api.getNftablesPreview().then((res) => setNftPreview(res.nftables)).catch(() => {});
    }
  }, [subTab, state.appliance.activeRevisionNumber]);

  const openCreateForm = () => {
    setEditingRuleId(null);
    setFwName('');
    setSrcZone('LAN');
    setDstZone('WAN');
    setSrcNet('192.168.1.0/24');
    setDstNet('Any');
    setService('HTTPS');
    setAction('ACCEPT');
    setIpsPolicy('Balanced Security');
    setWebPolicy('None');
    setShowRuleForm(true);
  };

  const openEditForm = (rule: FirewallRule) => {
    setEditingRuleId(rule.id);
    setFwName(rule.name);
    setSrcZone(rule.srcZone);
    setDstZone(rule.dstZone);
    setSrcNet(rule.srcNetwork);
    setDstNet(rule.dstNetwork);
    setService(rule.service);
    setAction(rule.action);
    setIpsPolicy(rule.ipsPolicy);
    setWebPolicy(rule.webPolicy);
    setShowRuleForm(true);
  };

  const handleSaveFwRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const payload = {
        name: fwName,
        srcZone,
        dstZone,
        srcNetwork: srcNet,
        dstNetwork: dstNet,
        service,
        action,
        ipsPolicy,
        webPolicy,
        logTraffic: true,
      };
      if (editingRuleId) {
        await api.updateFirewallRule(editingRuleId, payload);
      } else {
        await api.createFirewallRule(payload);
      }
      setFwName('');
      setEditingRuleId(null);
      setShowRuleForm(false);
      await onStateUpdated();
      setFeedback({ type: 'ok', msg: editingRuleId ? 'Firewall rule updated and nftables reloaded.' : 'Firewall rule validated, compiled to nftables, and committed.' });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Failed to save rule' });
    } finally {
      setBusy(false);
    }
  };

  const handleMoveRule = async (id: string, direction: 'up' | 'down') => {
    setBusy(true);
    setFeedback(null);
    try {
      await api.moveFirewallRule(id, direction);
      await onStateUpdated();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Reorder failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleToggleRule = async (id: string) => {
    setBusy(true);
    setFeedback(null);
    try {
      await api.toggleFirewallRule(id);
      await onStateUpdated();
      setFeedback({ type: 'ok', msg: 'Rule state updated and nftables reloaded.' });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Operation denied' });
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteRule = async (id: string) => {
    setBusy(true);
    setFeedback(null);
    try {
      await api.deleteFirewallRule(id);
      await onStateUpdated();
      setFeedback({ type: 'ok', msg: 'Rule deleted and snapshot saved.' });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Delete failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleCreateNat = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      await api.createNatRule({
        name: natName,
        natType,
        origSrc: 'Any',
        origDst,
        origService,
        translatedDst: transDst,
        translatedPort: transPort,
        outboundInterface: 'eth0',
        natLoopback,
      });
      setNatName('');
      setShowAddNat(false);
      await onStateUpdated();
      setFeedback({ type: 'ok', msg: 'NAT rule committed to securegate_nat table.' });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'NAT creation failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleCreateQos = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      await api.createQosPolicy({
        name: qosName,
        interfaceName: 'eth0',
        matchTarget: qosMatch,
        guaranteedMbps: Number(qosGuar),
        ceilingMbps: Number(qosCeil),
        priorityClass: 2,
      });
      setQosName('');
      await onStateUpdated();
      setFeedback({ type: 'ok', msg: 'QoS HTB traffic shaping class committed.' });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'QoS creation failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (revisionId: string) => {
    setBusy(true);
    setFeedback(null);
    try {
      await api.rollbackRevision(revisionId);
      await onStateUpdated();
      setFeedback({ type: 'ok', msg: `Rolled back firewall state to ${revisionId}.` });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Rollback failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleRunTrace = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.tracePacket({
        srcZone: trSrcZone,
        dstZone: trDstZone,
        srcIp: trSrcIp,
        dstIp: trDstIp,
        protocol: trProto,
        dstPort: Number(trPort),
      });
      setTraceResult(res.trace);
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Packet trace failed' });
    } finally {
      setBusy(false);
    }
  };

  const sortedFw = [...state.firewallRules].sort((a, b) => a.priority - b.priority);
  const filteredFw = sortedFw.filter((r) =>
    `${r.name} ${r.srcZone} ${r.dstZone} ${r.srcNetwork} ${r.dstNetwork} ${r.service}`
      .toLowerCase()
      .includes(search.toLowerCase()),
  );

  return (
    <div className="space-y-5">
      {/* Sub-navigation tabs */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D1322] border border-slate-800 rounded-lg">
          {[
            { id: 'firewall', label: `Firewall Rules (${state.firewallRules.length})` },
            { id: 'nat', label: `NAT Rules (${state.natRules.length})` },
            { id: 'qos', label: `QoS Shaping (${state.qosPolicies.length})` },
            { id: 'trace', label: 'Packet Trace Evaluator' },
            { id: 'nftables', label: 'Compiled nftables.conf' },
            { id: 'revisions', label: `Snapshots (${state.revisions.length})` },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setSubTab(t.id as typeof subTab)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                subTab === t.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {subTab === 'firewall' && (
          <div className="flex items-center gap-3">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter rules, zones, CIDRs..."
              className="px-3 py-1.5 bg-[#0D1322] border border-slate-800 rounded-md text-xs text-slate-200 focus:outline-none focus:border-blue-500 w-56"
            />
            <button
              onClick={openCreateForm}
              className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Firewall Rule</span>
            </button>
          </div>
        )}

        {subTab === 'nat' && (
          <button
            onClick={() => setShowAddNat((v) => !v)}
            className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add NAT Rule</span>
          </button>
        )}
      </div>

      {feedback && (
        <div
          className={`px-4 py-2.5 rounded-md border text-xs ${
            feedback.type === 'ok'
              ? 'bg-emerald-950/30 border-emerald-800/50 text-emerald-300'
              : 'bg-red-950/30 border-red-800/50 text-red-300'
          }`}
        >
          {feedback.msg}
        </div>
      )}

      {subTab === 'firewall' && showRuleForm && (
        <form onSubmit={handleSaveFwRule} className="bg-[#0D1322] border border-blue-900/50 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">
              {editingRuleId ? 'Edit Firewall Rule' : 'New Stateful Firewall Rule'}
            </h3>
            <button type="button" onClick={() => setShowRuleForm(false)} className="text-xs text-slate-400 hover:text-white">
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Rule Name</label>
              <input
                type="text"
                required
                value={fwName}
                onChange={(e) => setFwName(e.target.value)}
                placeholder="e.g. Allow Engineering SSH to DMZ"
                className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Source Zone</label>
              <select value={srcZone} onChange={(e) => setSrcZone(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                {state.zones.map((z) => <option key={z.id} value={z.name}>{z.name}</option>)}
                <option value="Any">Any</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Destination Zone</label>
              <select value={dstZone} onChange={(e) => setDstZone(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                {state.zones.map((z) => <option key={z.id} value={z.name}>{z.name}</option>)}
                <option value="Any">Any</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Source CIDR / Object</label>
              <input list="net-objects-list" type="text" required value={srcNet} onChange={(e) => setSrcNet(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Destination CIDR / Object</label>
              <input list="net-objects-list" type="text" required value={dstNet} onChange={(e) => setDstNet(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Service / Port</label>
              <input list="svc-objects-list" type="text" required value={service} onChange={(e) => setService(e.target.value)} placeholder="HTTPS, SSH, TCP/8080, Any" className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Action & IPS</label>
              <div className="flex gap-2">
                <select value={action} onChange={(e) => setAction(e.target.value as typeof action)} className="w-1/2 px-2 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                  <option value="ACCEPT">ACCEPT</option>
                  <option value="DROP">DROP</option>
                  <option value="REJECT">REJECT</option>
                </select>
                <select value={ipsPolicy} onChange={(e) => setIpsPolicy(e.target.value)} className="w-1/2 px-2 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                  <option value="Balanced Security">Balanced IPS</option>
                  <option value="Strict DMZ Protection">Strict IPS</option>
                  <option value="None">No IPS</option>
                </select>
              </div>
            </div>
          </div>
          <datalist id="net-objects-list">
            <option value="Any" />
            {state.networkObjects.map((o) => <option key={o.id} value={o.name}>{o.value}</option>)}
          </datalist>
          <datalist id="svc-objects-list">
            <option value="Any" />
            {state.serviceObjects.map((s) => <option key={s.id} value={s.name}>{s.dstPortRange}</option>)}
          </datalist>
          <div className="flex justify-end">
            <button type="submit" disabled={busy} className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md">
              {busy ? 'Validating & Compiling...' : editingRuleId ? 'Save Changes & Reload nftables' : 'Validate & Apply Rule'}
            </button>
          </div>
        </form>
      )}

      {subTab === 'firewall' && (
        <div className="bg-[#0D1322] border border-slate-800 rounded-lg overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400 bg-[#0A0F1C]">
              <tr>
                <th className="py-3 px-4 font-medium">Priority</th>
                <th className="py-3 px-4 font-medium">Rule Name</th>
                <th className="py-3 px-4 font-medium">Source → Destination</th>
                <th className="py-3 px-4 font-medium">Service & Security</th>
                <th className="py-3 px-4 font-medium">Action</th>
                <th className="py-3 px-4 font-medium text-right">Hits</th>
                <th className="py-3 px-4 font-medium text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredFw.map((r, idx) => (
                <tr key={r.id} className={`hover:bg-slate-900/40 transition-colors ${!r.enabled ? 'opacity-50' : ''}`}>
                  <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                    <div className="flex items-center gap-1.5">
                      <span>{r.priority}</span>
                      <button disabled={busy || idx === 0} onClick={() => handleMoveRule(r.id, 'up')} title="Move Priority Up" className="p-0.5 text-slate-500 hover:text-white disabled:opacity-25">
                        <ArrowUp className="w-3 h-3" />
                      </button>
                      <button disabled={busy || idx === filteredFw.length - 1} onClick={() => handleMoveRule(r.id, 'down')} title="Move Priority Down" className="p-0.5 text-slate-500 hover:text-white disabled:opacity-25">
                        <ArrowDown className="w-3 h-3" />
                      </button>
                    </div>
                  </td>
                  <td className="py-3 px-4">
                    <div className="font-medium text-white">{r.name}</div>
                    <div className="text-[11px] text-slate-500">{r.schedule} · {r.logTraffic ? 'Logging ON' : 'No Log'}</div>
                  </td>
                  <td className="py-3 px-4 font-mono">
                    <div className="text-slate-200">{r.srcZone} ({r.srcNetwork})</div>
                    <div className="text-slate-500">→ {r.dstZone} ({r.dstNetwork})</div>
                  </td>
                  <td className="py-3 px-4">
                    <div className="font-mono text-slate-200">{r.service}</div>
                    <div className="text-[11px] text-slate-500">IPS: {r.ipsPolicy} · Web: {r.webPolicy}</div>
                  </td>
                  <td className="py-3 px-4 font-mono font-semibold">
                    <span className={r.action === 'ACCEPT' ? 'text-emerald-400' : r.action === 'DROP' ? 'text-red-400' : 'text-amber-400'}>
                      {r.action}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                    {r.hitCount.toLocaleString()}
                  </td>
                  <td className="py-3 px-4 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button onClick={() => openEditForm(r)} title="Edit Rule" className="p-1.5 rounded border border-slate-700 hover:border-blue-500 text-slate-300">
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button onClick={() => handleToggleRule(r.id)} title={r.enabled ? 'Disable Rule' : 'Enable Rule'} className="p-1.5 rounded border border-slate-700 hover:border-slate-500 text-slate-300">
                        <Power className="w-3.5 h-3.5" />
                      </button>
                      <button onClick={() => handleDeleteRule(r.id)} title="Delete Rule" className="p-1.5 rounded border border-slate-700 hover:border-red-500/60 text-slate-400 hover:text-red-400">
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {subTab === 'nat' && (
        <div className="space-y-4">
          {showAddNat && (
            <form onSubmit={handleCreateNat} className="bg-[#0D1322] border border-blue-900/50 rounded-lg p-5 space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">NAT Rule Name</label>
                  <input type="text" required value={natName} onChange={(e) => setNatName(e.target.value)} placeholder="e.g. DMZ API Forward" className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">NAT Mode</label>
                  <select value={natType} onChange={(e) => setNatType(e.target.value as typeof natType)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                    <option value="PORT_FORWARD">Port Forward (DNAT)</option>
                    <option value="MASQUERADE">Masquerade (SNAT)</option>
                    <option value="SNAT">Static SNAT</option>
                    <option value="DNAT">1:1 DNAT</option>
                    <option value="ONE_TO_ONE">One-to-One NAT</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Original Dst & Service</label>
                  <div className="flex gap-2">
                    <input type="text" value={origDst} onChange={(e) => setOrigDst(e.target.value)} className="w-1/2 px-2 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                    <input type="text" value={origService} onChange={(e) => setOrigService(e.target.value)} className="w-1/2 px-2 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                  </div>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Translated Target IP</label>
                  <input type="text" value={transDst} onChange={(e) => setTransDst(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Translated Port</label>
                  <input type="text" value={transPort} onChange={(e) => setTransPort(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                </div>
                <div className="flex items-end pb-1.5">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                    <input type="checkbox" checked={natLoopback} onChange={(e) => setNatLoopback(e.target.checked)} className="rounded bg-[#070B14] border-slate-700" />
                    <span>Enable NAT Loopback (Hairpin)</span>
                  </label>
                </div>
              </div>
              <div className="flex justify-end">
                <button type="submit" disabled={busy} className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md">
                  Commit NAT Rule
                </button>
              </div>
            </form>
          )}

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400 bg-[#0A0F1C]">
                <tr>
                  <th className="py-3 px-4 font-medium">Priority</th>
                  <th className="py-3 px-4 font-medium">Name</th>
                  <th className="py-3 px-4 font-medium">Type</th>
                  <th className="py-3 px-4 font-medium">Original Match</th>
                  <th className="py-3 px-4 font-medium">Translation</th>
                  <th className="py-3 px-4 font-medium text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {state.natRules.map((n) => (
                  <tr key={n.id} className={!n.enabled ? 'opacity-50' : ''}>
                    <td className="py-3 px-4 font-mono text-slate-400">{n.priority}</td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-white">{n.name}</div>
                      {n.natLoopback && <div className="text-[11px] text-slate-500">Loopback reflection ON</div>}
                    </td>
                    <td className="py-3 px-4 font-mono text-blue-400">{n.natType}</td>
                    <td className="py-3 px-4 font-mono text-slate-300">{n.origSrc} → {n.origDst} ({n.origService})</td>
                    <td className="py-3 px-4 font-mono text-emerald-400">
                      {n.natType === 'MASQUERADE' ? `Masq via ${n.outboundInterface}` : `${n.translatedDst}${n.translatedPort ? ':' + n.translatedPort : ''}`}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button onClick={() => api.toggleNatRule(n.id).then(onStateUpdated)} className="p-1.5 rounded border border-slate-700 hover:border-slate-500 text-slate-300">
                          <Power className="w-3.5 h-3.5" />
                        </button>
                        <button onClick={() => api.deleteNatRule(n.id).then(onStateUpdated)} className="p-1.5 rounded border border-slate-700 hover:border-red-500/60 text-slate-400 hover:text-red-400">
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'qos' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <form onSubmit={handleCreateQos} className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Add tc HTB Traffic Shaper</h3>
            <input type="text" required value={qosName} onChange={(e) => setQosName(e.target.value)} placeholder="Policy Name" className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
            <input type="text" required value={qosMatch} onChange={(e) => setQosMatch(e.target.value)} placeholder="Target Subnet or App" className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            <div className="grid grid-cols-2 gap-2">
              <input type="number" required value={qosGuar} onChange={(e) => setQosGuar(e.target.value)} placeholder="Guaranteed Mbps" className="px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              <input type="number" required value={qosCeil} onChange={(e) => setQosCeil(e.target.value)} placeholder="Ceiling Mbps" className="px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            </div>
            <button type="submit" disabled={busy} className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md">
              Apply QoS Policy
            </button>
          </form>

          <div className="lg:col-span-2 bg-[#0D1322] border border-slate-800 rounded-lg overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400 bg-[#0A0F1C]">
                <tr>
                  <th className="py-3 px-4 font-medium">Policy</th>
                  <th className="py-3 px-4 font-medium">Interface</th>
                  <th className="py-3 px-4 font-medium">Target</th>
                  <th className="py-3 px-4 font-medium text-right">Guaranteed</th>
                  <th className="py-3 px-4 font-medium text-right">Ceiling</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {state.qosPolicies.map((q) => (
                  <tr key={q.id}>
                    <td className="py-3 px-4 font-medium text-white">{q.name}</td>
                    <td className="py-3 px-4 font-mono text-slate-300">{q.interfaceName}</td>
                    <td className="py-3 px-4 font-mono text-slate-400">{q.matchTarget}</td>
                    <td className="py-3 px-4 text-right font-mono text-emerald-400">{q.guaranteedMbps} Mbps</td>
                    <td className="py-3 px-4 text-right font-mono text-blue-400">{q.ceilingMbps} Mbps</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'trace' && (
        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-5">
          <div>
            <h3 className="text-sm font-semibold text-white">Stateful Packet Path & Policy Trace Evaluator</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Evaluates a simulated packet across Prerouting DNAT, Longest-Prefix Routing, Zone/Object Firewall Rules, and Postrouting SNAT.
            </p>
          </div>

          <form onSubmit={handleRunTrace} className="grid grid-cols-2 sm:grid-cols-6 gap-3 items-end">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Src Zone</label>
              <select value={trSrcZone} onChange={(e) => setTrSrcZone(e.target.value)} className="w-full px-2.5 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                {state.zones.map((z) => <option key={z.id} value={z.name}>{z.name}</option>)}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Dst Zone</label>
              <select value={trDstZone} onChange={(e) => setTrDstZone(e.target.value)} className="w-full px-2.5 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                {state.zones.map((z) => <option key={z.id} value={z.name}>{z.name}</option>)}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Source IPv4</label>
              <input type="text" required value={trSrcIp} onChange={(e) => setTrSrcIp(e.target.value)} className="w-full px-2.5 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Destination IPv4</label>
              <input type="text" required value={trDstIp} onChange={(e) => setTrDstIp(e.target.value)} className="w-full px-2.5 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Proto / Port</label>
              <div className="flex gap-1.5">
                <select value={trProto} onChange={(e) => setTrProto(e.target.value)} className="w-1/2 px-2 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="ICMP">ICMP</option>
                </select>
                <input type="number" value={trPort} onChange={(e) => setTrPort(e.target.value)} className="w-1/2 px-2 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              </div>
            </div>
            <button type="submit" disabled={busy} className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md flex items-center justify-center gap-1.5">
              <Play className="w-3.5 h-3.5" />
              <span>Trace Packet</span>
            </button>
          </form>

          {traceResult && (
            <div className="space-y-3 pt-2 border-t border-slate-800">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">
                  Evaluated {traceResult.firewallDecision.evaluatedRulesCount} rules · Egress {traceResult.routingDecision.egressInterface}
                </span>
                <span className={`font-mono font-semibold ${traceResult.firewallDecision.verdict === 'ACCEPT' ? 'text-emerald-400' : 'text-red-400'}`}>
                  FINAL VERDICT: {traceResult.firewallDecision.verdict}
                </span>
              </div>
              <div className="divide-y divide-slate-800/70 bg-[#070B14] border border-slate-800 rounded-md">
                {traceResult.stages.map((st) => (
                  <div key={st.stage} className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                    <div>
                      <div className="font-medium text-white">{st.stage}</div>
                      <div className="font-mono text-slate-400 mt-0.5">{st.detail}</div>
                    </div>
                    <span
                      className={`font-mono font-semibold shrink-0 ${
                        st.status === 'PASS' ? 'text-emerald-400' : st.status === 'DROP' ? 'text-red-400' : st.status === 'TRANSLATED' ? 'text-amber-400' : 'text-blue-400'
                      }`}
                    >
                      {st.status}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {subTab === 'nftables' && (
        <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2 text-xs text-slate-300">
              <Code className="w-4 h-4 text-blue-400" />
              <span>Live Deterministic Compilation Output (/etc/nftables.conf)</span>
            </div>
            <span className="text-xs font-mono text-slate-500">Revision #{state.appliance.activeRevisionNumber}</span>
          </div>
          <pre className="p-4 bg-[#070B14] border border-slate-800 rounded-md text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">
            {nftPreview || 'Loading compiled ruleset...'}
          </pre>
        </div>
      )}

      {subTab === 'revisions' && (
        <div className="bg-[#0D1322] border border-slate-800 rounded-lg divide-y divide-slate-800/70">
          {state.revisions.map((rev) => (
            <div key={rev.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
              <div>
                <div className="flex items-center gap-2 font-medium text-white">
                  <Shield className="w-3.5 h-3.5 text-blue-400" />
                  <span className="font-mono">Revision #{rev.revisionNumber}</span>
                  <span className="text-slate-500">·</span>
                  <span>{rev.summary}</span>
                </div>
                <div className="text-slate-500 font-mono mt-1">
                  Actor: {rev.actor} · SHA-256: {rev.sha256Digest.slice(0, 16)}... · {new Date(rev.createdAt).toLocaleString()}
                </div>
              </div>
              <button
                onClick={() => handleRollback(rev.id)}
                disabled={busy}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Rollback to Rev #{rev.revisionNumber}</span>
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
