import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, Download, Edit3, FileCode2, Globe, Lock, Network, Plus, Power, RefreshCw, Route, Trash2, X } from 'lucide-react';
import { api, type ApplianceSyncStatus } from '../api/client';
import type { SecureGateState } from '../../engine/types';

interface NetworkVpnViewProps {
  mode: 'network' | 'vpn';
  state: SecureGateState;
  applianceSync?: ApplianceSyncStatus;
  onStateUpdated: () => Promise<void>;
}

function deriveDhcpDefaults(cidr: string): { subnetCidr: string; rangeStart: string; rangeEnd: string; gateway: string } | null {
  const match = cidr.trim().match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!match) return null;
  const [, a, b, c, d, prefixStr] = match;
  const octets = [Number(a), Number(b), Number(c), Number(d)];
  const prefix = Number(prefixStr);
  if (octets.some((o) => o < 0 || o > 255) || prefix < 8 || prefix > 30) return null;
  const hostIp = `${a}.${b}.${c}.${d}`;
  if (prefix === 24) {
    return {
      subnetCidr: `${a}.${b}.${c}.0/24`,
      rangeStart: `${a}.${b}.${c}.50`,
      rangeEnd: `${a}.${b}.${c}.200`,
      gateway: hostIp,
    };
  }
  const ipNum = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = (~0 << (32 - prefix)) >>> 0;
  const netNum = (ipNum & mask) >>> 0;
  const bcastNum = (netNum | (~mask >>> 0)) >>> 0;
  const toStr = (n: number) => `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
  const startNum = Math.min(netNum + 20, bcastNum - 2);
  const endNum = Math.max(startNum, bcastNum - 10);
  return {
    subnetCidr: `${toStr(netNum)}/${prefix}`,
    rangeStart: toStr(startNum),
    rangeEnd: toStr(endNum),
    gateway: hostIp,
  };
}

export function NetworkVpnView({ mode, state, applianceSync, onStateUpdated }: NetworkVpnViewProps) {
  const [netTab, setNetTab] = useState<'interfaces' | 'routing' | 'dhcp_dns' | 'objects'>('interfaces');
  const [vpnTab, setVpnTab] = useState<'ipsec' | 'remote' | 'configs'>('ipsec');
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);

  // VLAN / Bond / Bridge creation
  const [ifMode, setIfMode] = useState<'VLAN' | 'BRIDGE' | 'BOND'>('VLAN');
  const [vlanParent, setVlanParent] = useState(
    () => state.interfaces.find((i) => i.nicType === 'ETHERNET' || i.nicType === 'SFP_PLUS')?.linuxName || 'eth0',
  );
  const [vlanZoneId, setVlanZoneId] = useState('z-lan');
  const [vlanId, setVlanId] = useState('30');
  const [bondName, setBondName] = useState('bond0');
  const [vlanCidr, setVlanCidr] = useState('10.30.0.1/24');
  const [vlanName, setVlanName] = useState('IoT Isolated VLAN');

  // Inline interface IP / MTU editor
  const [editingIfaceId, setEditingIfaceId] = useState<string | null>(null);
  const [editIfaceCidr, setEditIfaceCidr] = useState('');
  const [editIfaceMtu, setEditIfaceMtu] = useState('1500');

  // DHCP Scope creation
  const [dhcpName, setDhcpName] = useState('');
  const [dhcpIface, setDhcpIface] = useState(
    () =>
      state.interfaces.find((i) => i.nicType === 'VLAN' && i.ipv4Cidr)?.linuxName ||
      state.interfaces.find((i) => i.zoneId === 'z-lan' && i.ipv4Cidr)?.linuxName ||
      state.interfaces.find((i) => i.zoneId === 'z-lan')?.linuxName ||
      state.interfaces[0]?.linuxName ||
      '',
  );
  const [dhcpSubnet, setDhcpSubnet] = useState('10.30.0.0/24');
  const [dhcpStart, setDhcpStart] = useState('10.30.0.50');
  const [dhcpEnd, setDhcpEnd] = useState('10.30.0.200');
  const [dhcpGw, setDhcpGw] = useState('10.30.0.1');

  // Static route creation
  const [routeDst, setRouteDst] = useState('10.50.0.0/16');
  const [routeGw, setRouteGw] = useState('192.168.1.254');
  const [routeIface, setRouteIface] = useState(
    () => state.interfaces.find((i) => i.zoneId === 'z-wan' && i.adminUp)?.linuxName || state.interfaces[0]?.linuxName || '',
  );

  // Network & Service Objects
  const [objName, setObjName] = useState('');
  const [objType, setObjType] = useState<'SUBNET' | 'HOST' | 'FQDN'>('SUBNET');
  const [objValue, setObjValue] = useState('');
  const [svcName, setSvcName] = useState('');
  const [svcProto, setSvcProto] = useState<'TCP' | 'UDP' | 'TCP_UDP'>('TCP');
  const [svcPort, setSvcPort] = useState('');

  // Internal DNS Record
  const [dnsHost, setDnsHost] = useState('');
  const [dnsIp, setDnsIp] = useState('');

  // IPsec tunnel creation
  const [vpnName, setVpnName] = useState('');
  const [remoteGw, setRemoteGw] = useState('198.51.100.88');
  const [localSub, setLocalSub] = useState('192.168.1.0/24');
  const [remoteSub, setRemoteSub] = useState('10.60.0.0/16');
  const [ikeVersion, setIkeVersion] = useState<'IKEv2' | 'IKEv1'>('IKEv2');
  const [authMethod, setAuthMethod] = useState<'PSK' | 'CERT'>('PSK');

  // Remote VPN (OpenVPN / WireGuard)
  const [ovpnPort, setOvpnPort] = useState(String(state.openVpn.port));
  const [ovpnPool, setOvpnPool] = useState(state.openVpn.tunnelNetwork);
  const [vpnProfileUser, setVpnProfileUser] = useState('');
  const [vpnProfileIp, setVpnProfileIp] = useState('10.8.0.12');
  const [vpnProfileMfa, setVpnProfileMfa] = useState(true);
  const [vpnConfigKey, setVpnConfigKey] = useState<'swanctlConf' | 'openVpnConf' | 'wireguardConf'>('swanctlConf');
  const [vpnConfigs, setVpnConfigs] = useState<{ swanctlConf: string; openVpnConf: string; wireguardConf: string } | null>(null);

  useEffect(() => {
    const parentCandidates = state.interfaces.filter(
      (i) => i.nicType === 'ETHERNET' || i.nicType === 'SFP_PLUS' || i.nicType === 'BOND',
    );
    if (parentCandidates.length > 0 && !parentCandidates.some((i) => i.linuxName === vlanParent)) {
      setVlanParent(parentCandidates[0].linuxName);
    }
    if (state.interfaces.length > 0 && !state.interfaces.some((i) => i.linuxName === dhcpIface)) {
      const preferred =
        state.interfaces.find((i) => i.nicType === 'VLAN' && i.ipv4Cidr) ||
        state.interfaces.find((i) => i.zoneId === 'z-lan' && i.ipv4Cidr) ||
        state.interfaces[0];
      setDhcpIface(preferred.linuxName);
      if (preferred.ipv4Cidr) {
        const defs = deriveDhcpDefaults(preferred.ipv4Cidr);
        if (defs) {
          setDhcpSubnet(defs.subnetCidr);
          setDhcpStart(defs.rangeStart);
          setDhcpEnd(defs.rangeEnd);
          setDhcpGw(defs.gateway);
        }
      }
    }
    if (state.interfaces.length > 0 && !state.interfaces.some((i) => i.linuxName === routeIface)) {
      setRouteIface(
        state.interfaces.find((i) => i.zoneId === 'z-wan' && i.adminUp)?.linuxName || state.interfaces[0].linuxName,
      );
    }
  }, [state.interfaces, vlanParent, dhcpIface, routeIface]);

  useEffect(() => {
    if (mode === 'vpn' && vpnTab === 'configs') {
      api
        .getServiceConfigs()
        .then((res) =>
          setVpnConfigs({
            swanctlConf: res.swanctlConf,
            openVpnConf: res.openVpnConf,
            wireguardConf: res.wireguardConf,
          }),
        )
        .catch(() => {});
    }
  }, [mode, vpnTab, state.appliance.activeRevisionNumber]);

  const runAction = async (fn: () => Promise<unknown>, okMsg: string) => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = (await fn()) as { applianceSync?: ApplianceSyncStatus } | void;
      await onStateUpdated();
      const sync = res && typeof res === 'object' ? res.applianceSync : undefined;
      if (sync && (!sync.success || sync.rolledBack)) {
        setFeedback({ type: 'err', msg: `Saved to control plane, but Linux OS sync failed: ${sync.message}` });
      } else if (sync && sync.warnings.length > 0) {
        setFeedback({ type: 'ok', msg: `${okMsg} (OS notice: ${sync.warnings[0]})` });
      } else {
        setFeedback({ type: 'ok', msg: okMsg });
      }
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Operation failed' });
    } finally {
      setBusy(false);
    }
  };

  const handleAddVlan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (ifMode === 'VLAN') {
      await runAction(
        () => api.createVlan({ parentInterface: vlanParent, vlanId: Number(vlanId), displayName: vlanName, ipv4Cidr: vlanCidr, zoneId: vlanZoneId }),
        `Created 802.1Q interface ${vlanParent}.${vlanId}`,
      );
    } else {
      await runAction(
        () => api.createBondBridge({ linuxName: bondName, nicType: ifMode, displayName: vlanName, ipv4Cidr: vlanCidr, zoneId: vlanZoneId }),
        `Created ${ifMode} interface ${bondName}`,
      );
    }
  };

  const handleAddDhcpScope = async (e: React.FormEvent) => {
    e.preventDefault();
    await runAction(
      async () => {
        const res = await api.createDhcpScope({
          name: dhcpName,
          interfaceName: dhcpIface,
          subnetCidr: dhcpSubnet,
          rangeStart: dhcpStart,
          rangeEnd: dhcpEnd,
          gateway: dhcpGw,
        });
        setDhcpName('');
        return res;
      },
      `Added Kea DHCPv4 scope on ${dhcpIface}.`,
    );
  };

  const handleAddRoute = async (e: React.FormEvent) => {
    e.preventDefault();
    await runAction(
      () => api.createRoute({ destinationCidr: routeDst, gateway: routeGw, interfaceName: routeIface, metric: 25 }),
      `Committed static route ${routeDst} via ${routeGw}`,
    );
  };

  const handleAddNetObject = async (e: React.FormEvent) => {
    e.preventDefault();
    await runAction(
      async () => {
        await api.createNetworkObject({ name: objName, type: objType, value: objValue });
        setObjName('');
        setObjValue('');
      },
      'Network object added to control plane.',
    );
  };

  const handleAddSvcObject = async (e: React.FormEvent) => {
    e.preventDefault();
    await runAction(
      async () => {
        await api.createServiceObject({ name: svcName, protocol: svcProto, dstPortRange: svcPort });
        setSvcName('');
        setSvcPort('');
      },
      'Service object added to control plane.',
    );
  };

  const handleAddDnsRecord = async (e: React.FormEvent) => {
    e.preventDefault();
    await runAction(
      async () => {
        await api.updateDns({ newRecord: { hostname: dnsHost, recordType: 'A', value: dnsIp } });
        setDnsHost('');
        setDnsIp('');
      },
      'Internal Unbound DNS record committed.',
    );
  };

  const handleAddIpsec = async (e: React.FormEvent) => {
    e.preventDefault();
    await runAction(
      async () => {
        await api.createIpsecTunnel({
          name: vpnName,
          remoteGateway: remoteGw,
          localSubnets: localSub,
          remoteSubnets: remoteSub,
          ikeVersion,
          authMethod,
        });
        setVpnName('');
      },
      'strongSwan IPsec tunnel profile committed.',
    );
  };

  const handleAddVpnProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    await runAction(
      async () => {
        await api.createVpnProfile({
          username: vpnProfileUser,
          assignedIp: vpnProfileIp,
          mfaRequired: vpnProfileMfa,
        });
        setVpnProfileUser('');
      },
      'Remote VPN user profile provisioned.',
    );
  };

  const handleExportClientProfile = async (id: string, format: 'ovpn' | 'wireguard') => {
    setBusy(true);
    setFeedback(null);
    try {
      const bundle = await api.exportVpnProfile(id, format);
      const blob = new Blob([bundle.content], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = bundle.filename;
      a.click();
      URL.revokeObjectURL(url);
      setFeedback({ type: 'ok', msg: `Exported client bundle ${bundle.filename}` });
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Export failed' });
    } finally {
      setBusy(false);
    }
  };

  if (mode === 'vpn') {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D1322] border border-slate-800 rounded-lg w-fit">
          {[
            { id: 'ipsec', label: `Site-to-Site IPsec (${state.ipsecTunnels.length})` },
            { id: 'remote', label: `SSL VPN & WireGuard (${state.openVpn.profiles.length})` },
            { id: 'configs', label: 'Compiled VPN Configs' },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setVpnTab(t.id as typeof vpnTab)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                vpnTab === t.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {feedback && (
          <div className={`px-4 py-2.5 rounded-md border text-xs ${feedback.type === 'ok' ? 'bg-blue-950/30 border-blue-800/50 text-blue-200' : 'bg-red-950/30 border-red-800/50 text-red-300'}`}>
            {feedback.msg}
          </div>
        )}

        {vpnTab === 'ipsec' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <form onSubmit={handleAddIpsec} className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Lock className="w-4 h-4 text-blue-400" />
                <span>Add strongSwan IPsec Tunnel</span>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Tunnel Name</label>
                <input type="text" required value={vpnName} onChange={(e) => setVpnName(e.target.value)} placeholder="Branch-Mumbai" className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">IKE Version</label>
                  <select value={ikeVersion} onChange={(e) => setIkeVersion(e.target.value as 'IKEv2' | 'IKEv1')} className="w-full px-2.5 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                    <option value="IKEv2">IKEv2</option>
                    <option value="IKEv1">IKEv1</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Authentication</label>
                  <select value={authMethod} onChange={(e) => setAuthMethod(e.target.value as 'PSK' | 'CERT')} className="w-full px-2.5 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                    <option value="PSK">Pre-Shared Key</option>
                    <option value="CERT">X.509 Certificate</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Remote Peer Gateway</label>
                <input type="text" required value={remoteGw} onChange={(e) => setRemoteGw(e.target.value)} className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Local Subnets</label>
                  <input type="text" required value={localSub} onChange={(e) => setLocalSub(e.target.value)} className="w-full px-2.5 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Remote Subnets</label>
                  <input type="text" required value={remoteSub} onChange={(e) => setRemoteSub(e.target.value)} className="w-full px-2.5 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                </div>
              </div>
              <button type="submit" disabled={busy} className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md whitespace-nowrap">
                Provision IPsec Tunnel
              </button>
            </form>

            <div className="lg:col-span-2 bg-[#0D1322] border border-slate-800 rounded-lg p-5">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-white">Site-to-Site IPsec Tunnels (strongSwan swanctl)</h3>
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  {state.ipsecTunnels.filter((t) => t.status === 'CONNECTED').length} / {state.ipsecTunnels.length} Connected
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-4 font-medium">Tunnel</th>
                      <th className="py-2 pr-4 font-medium">IKE · Auth</th>
                      <th className="py-2 pr-4 font-medium">Peer & Subnets</th>
                      <th className="py-2 pr-4 font-medium">State</th>
                      <th className="py-2 font-medium text-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {state.ipsecTunnels.map((t) => (
                      <tr key={t.id} className={!t.enabled ? 'opacity-50' : ''}>
                        <td className="py-3 pr-4">
                          <div className="font-medium text-white">{t.name}</div>
                          <div className="font-mono tabular-nums text-[11px] text-slate-500">DPD: {t.dpdAction}</div>
                        </td>
                        <td className="py-3 pr-4 font-mono text-slate-300">{t.ikeVersion} · {t.authMethod}</td>
                        <td className="py-3 pr-4 font-mono tabular-nums text-slate-400">
                          <div>{t.remoteGateway}</div>
                          <div className="text-[11px] text-slate-500">{t.localSubnets} ↔ {t.remoteSubnets}</div>
                        </td>
                        <td className="py-3 pr-4 font-mono">
                          <span className={t.status === 'CONNECTED' ? 'text-emerald-400' : t.status === 'NEGOTIATING' ? 'text-amber-400' : 'text-slate-500'}>
                            {t.status}
                          </span>
                        </td>
                        <td className="py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              disabled={busy}
                              onClick={() =>
                                runAction(
                                  () => api.updateIpsecTunnel(t.id, { status: 'CONNECTED', enabled: true }),
                                  `Initiated IKE SA handshake for ${t.name}`,
                                )
                              }
                              title="Establish / Re-key Tunnel"
                              className="px-2 py-1 bg-[#070B14] border border-slate-700 hover:border-slate-500 rounded text-[11px] text-slate-200 inline-flex items-center gap-1"
                            >
                              <RefreshCw className="w-3 h-3" />
                              <span>Connect</span>
                            </button>
                            <button
                              disabled={busy}
                              onClick={() =>
                                runAction(
                                  () => api.updateIpsecTunnel(t.id, { enabled: !t.enabled }),
                                  `${t.enabled ? 'Disabled' : 'Enabled'} IPsec tunnel ${t.name}`,
                                )
                              }
                              className="px-2 py-1 bg-[#070B14] border border-slate-700 hover:border-slate-500 rounded text-[11px] text-slate-300"
                            >
                              {t.enabled ? 'Disable' : 'Enable'}
                            </button>
                            <button
                              disabled={busy}
                              onClick={() =>
                                runAction(() => api.deleteIpsecTunnel(t.id), `Deleted IPsec tunnel ${t.name}`)
                              }
                              aria-label={`Delete ${t.name}`}
                              className="p-1.5 text-slate-500 hover:text-red-400"
                            >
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
          </div>
        )}

        {vpnTab === 'remote' && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="space-y-4">
              <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">SSL VPN & WireGuard Listener</h3>
                  <button
                    disabled={busy}
                    onClick={() =>
                      runAction(
                        () => api.updateOpenVpnSettings({ enabled: !state.openVpn.enabled }),
                        `OpenVPN daemon ${!state.openVpn.enabled ? 'enabled' : 'disabled'}`,
                      )
                    }
                    className={`px-2.5 py-1 rounded border font-mono text-xs ${
                      state.openVpn.enabled ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300' : 'bg-[#070B14] border-slate-700 text-slate-400'
                    }`}
                  >
                    {state.openVpn.enabled ? 'ENABLED' : 'DISABLED'}
                  </button>
                </div>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div>
                    <label className="block text-slate-400 mb-1">Protocol</label>
                    <select
                      value={state.openVpn.protocol}
                      disabled={busy}
                      onChange={(e) =>
                        runAction(
                          () => api.updateOpenVpnSettings({ protocol: e.target.value as 'UDP' | 'TCP' }),
                          `Switched OpenVPN transport to ${e.target.value}`,
                        )
                      }
                      className="w-full px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-white font-mono"
                    >
                      <option value="UDP">UDP</option>
                      <option value="TCP">TCP</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-400 mb-1">Port</label>
                    <input
                      type="number"
                      value={ovpnPort}
                      onChange={(e) => setOvpnPort(e.target.value)}
                      className="w-full px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-white font-mono tabular-nums"
                    />
                  </div>
                </div>
                <div className="text-xs">
                  <label className="block text-slate-400 mb-1">Tunnel Subnet Pool</label>
                  <input
                    type="text"
                    value={ovpnPool}
                    onChange={(e) => setOvpnPool(e.target.value)}
                    className="w-full px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-white font-mono"
                  />
                </div>
                <div className="flex items-center justify-between gap-2 pt-1">
                  <button
                    disabled={busy}
                    onClick={() =>
                      runAction(
                        () => api.updateOpenVpnSettings({ wireguardPreviewReady: !state.openVpn.wireguardPreviewReady }),
                        `WireGuard peer provisioning ${!state.openVpn.wireguardPreviewReady ? 'enabled' : 'staged'}`,
                      )
                    }
                    className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 hover:border-slate-500 rounded text-xs font-mono text-blue-300 whitespace-nowrap"
                  >
                    WireGuard: {state.openVpn.wireguardPreviewReady ? 'READY' : 'STAGED'}
                  </button>
                  <button
                    disabled={busy}
                    onClick={() =>
                      runAction(
                        () => api.updateOpenVpnSettings({ port: Number(ovpnPort), tunnelNetwork: ovpnPool }),
                        'Applied OpenVPN listener port & pool CIDR.',
                      )
                    }
                    className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded whitespace-nowrap"
                  >
                    Save Server
                  </button>
                </div>
              </div>

              <form onSubmit={handleAddVpnProfile} className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">Provision Client Profile</h3>
                <input
                  type="text"
                  required
                  value={vpnProfileUser}
                  onChange={(e) => setVpnProfileUser(e.target.value)}
                  placeholder="Username (e.g. devops.oncall)"
                  className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs text-white"
                />
                <input
                  type="text"
                  required
                  value={vpnProfileIp}
                  onChange={(e) => setVpnProfileIp(e.target.value)}
                  placeholder="Static Tunnel IP (10.8.0.12)"
                  className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white"
                />
                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={vpnProfileMfa}
                    onChange={(e) => setVpnProfileMfa(e.target.checked)}
                    className="rounded border-slate-700 bg-[#070B14]"
                  />
                  <span>Require MFA / TOTP challenge on connect</span>
                </label>
                <button type="submit" disabled={busy} className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md">
                  Issue VPN Client Profile
                </button>
              </form>
            </div>

            <div className="lg:col-span-2 bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Remote Access Client Profiles</h3>
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  {state.openVpn.protocol}/{state.openVpn.port} · Pool {state.openVpn.tunnelNetwork}
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-4 font-medium">Client User</th>
                      <th className="py-2 pr-4 font-medium">Assigned IP</th>
                      <th className="py-2 pr-4 font-medium">MFA</th>
                      <th className="py-2 pr-4 font-medium">State</th>
                      <th className="py-2 font-medium text-right">Exports & Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {state.openVpn.profiles.map((p) => (
                      <tr key={p.id}>
                        <td className="py-3 pr-4 font-medium text-white">{p.username}</td>
                        <td className="py-3 pr-4 font-mono tabular-nums text-slate-300">{p.assignedIp}</td>
                        <td className="py-3 pr-4">
                          <button
                            disabled={busy}
                            onClick={() =>
                              runAction(
                                () => api.updateVpnProfile(p.id, { mfaRequired: !p.mfaRequired }),
                                `Updated MFA policy for ${p.username}`,
                              )
                            }
                            className="px-2 py-0.5 bg-[#070B14] border border-slate-700 rounded font-mono text-[11px] text-slate-300"
                          >
                            {p.mfaRequired ? 'REQUIRED' : 'OPTIONAL'}
                          </button>
                        </td>
                        <td className="py-3 pr-4">
                          <button
                            disabled={busy}
                            onClick={() =>
                              runAction(
                                () => api.updateVpnProfile(p.id, { status: p.status === 'ACTIVE' ? 'OFFLINE' : 'ACTIVE' }),
                                `Set ${p.username} ${p.status === 'ACTIVE' ? 'OFFLINE' : 'ACTIVE'}`,
                              )
                            }
                            className={`font-mono text-xs ${p.status === 'ACTIVE' ? 'text-emerald-400' : 'text-slate-500'}`}
                          >
                            {p.status}
                          </button>
                        </td>
                        <td className="py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              disabled={busy}
                              onClick={() => handleExportClientProfile(p.id, 'ovpn')}
                              className="px-2 py-1 bg-[#070B14] border border-slate-700 hover:border-slate-500 rounded text-[11px] text-blue-300 inline-flex items-center gap-1"
                            >
                              <Download className="w-3 h-3" />
                              <span>.ovpn</span>
                            </button>
                            <button
                              disabled={busy}
                              onClick={() => handleExportClientProfile(p.id, 'wireguard')}
                              className="px-2 py-1 bg-[#070B14] border border-slate-700 hover:border-slate-500 rounded text-[11px] text-slate-200 inline-flex items-center gap-1"
                            >
                              <Download className="w-3 h-3" />
                              <span>wg0.conf</span>
                            </button>
                            <button
                              disabled={busy}
                              onClick={() => runAction(() => api.deleteVpnProfile(p.id), `Revoked profile ${p.username}`)}
                              aria-label={`Revoke ${p.username}`}
                              className="p-1.5 text-slate-500 hover:text-red-400"
                            >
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
          </div>
        )}

        {vpnTab === 'configs' && (
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <FileCode2 className="w-4 h-4 text-blue-400" />
                <span>Compiled VPN Daemon Configurations</span>
              </div>
              <div className="flex items-center gap-1 p-1 bg-[#070B14] border border-slate-800 rounded-md">
                {[
                  { id: 'swanctlConf', label: 'swanctl.conf' },
                  { id: 'openVpnConf', label: 'openvpn-server.conf' },
                  { id: 'wireguardConf', label: 'wg0.conf' },
                ].map((c) => (
                  <button
                    key={c.id}
                    onClick={() => setVpnConfigKey(c.id as typeof vpnConfigKey)}
                    className={`px-3 py-1 text-xs font-mono rounded whitespace-nowrap ${
                      vpnConfigKey === c.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
            </div>
            <pre className="p-4 bg-[#070B14] border border-slate-800 rounded-md text-xs font-mono text-slate-200 max-h-96 overflow-auto leading-relaxed">
              {vpnConfigs?.[vpnConfigKey] || 'Compiling VPN configuration...'}
            </pre>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D1322] border border-slate-800 rounded-lg w-fit">
        {[
          { id: 'interfaces', label: `Interfaces & Zones (${state.interfaces.length})` },
          { id: 'objects', label: `Network & Service Objects (${state.networkObjects.length + state.serviceObjects.length})` },
          { id: 'routing', label: 'Routing & Multi-WAN' },
          { id: 'dhcp_dns', label: 'Kea DHCP & Unbound DNS' },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setNetTab(t.id as typeof netTab)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              netTab === t.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {feedback && (
        <div className={`px-4 py-2.5 rounded-md border text-xs ${feedback.type === 'ok' ? 'bg-blue-950/30 border-blue-800/50 text-blue-200' : 'bg-red-950/30 border-red-800/50 text-red-300'}`}>
          {feedback.msg}
        </div>
      )}

      {applianceSync && (!applianceSync.success || applianceSync.rolledBack || applianceSync.warnings.length > 0) && (
        <div
          className={`px-4 py-2.5 rounded-md border text-xs flex items-start gap-2.5 ${
            !applianceSync.success || applianceSync.rolledBack
              ? 'bg-red-950/35 border-red-800/60 text-red-200'
              : 'bg-amber-950/30 border-amber-800/50 text-amber-200'
          }`}
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="space-y-1 min-w-0 flex-1">
            <div className="font-medium break-words">
              {!applianceSync.success || applianceSync.rolledBack
                ? `OS Apply Failed${applianceSync.rolledBack ? ' (Rolled Back)' : ''}: ${applianceSync.message}`
                : `OS Sync Notice: ${applianceSync.message}`}
            </div>
            {applianceSync.warnings.length > 0 && (
              <div className="text-[11px] opacity-90 max-h-32 overflow-y-auto break-words">{applianceSync.warnings.join(' · ')}</div>
            )}
          </div>
        </div>
      )}

      {netTab === 'interfaces' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
            <form onSubmit={handleAddVlan} className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Network className="w-4 h-4 text-blue-400" />
                <span>Create Virtual / LACP Interface</span>
              </div>
              <div className="flex gap-1 p-1 bg-[#070B14] border border-slate-800 rounded">
                {(['VLAN', 'BRIDGE', 'BOND'] as const).map((m) => (
                  <button key={m} type="button" onClick={() => setIfMode(m)} className={`flex-1 py-1 text-[11px] rounded ${ifMode === m ? 'bg-blue-600 text-white' : 'text-slate-400'}`}>
                    {m}
                  </button>
                ))}
              </div>
              {ifMode === 'VLAN' ? (
                <div className="space-y-2">
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">Parent Physical NIC</label>
                    <select
                      value={vlanParent}
                      onChange={(e) => setVlanParent(e.target.value)}
                      className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white"
                    >
                      {state.interfaces
                        .filter((i) => i.nicType === 'ETHERNET' || i.nicType === 'SFP_PLUS' || i.nicType === 'BOND')
                        .map((i) => (
                          <option key={i.id} value={i.linuxName}>
                            {i.linuxName} ({i.driver})
                          </option>
                        ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs text-slate-400 mb-1">VLAN ID ({vlanParent})</label>
                    <input type="number" min={2} max={4094} required value={vlanId} onChange={(e) => setVlanId(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                  </div>
                </div>
              ) : (
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Linux Interface Name</label>
                  <input type="text" required value={bondName} onChange={(e) => setBondName(e.target.value)} placeholder={ifMode === 'BOND' ? 'bond0' : 'br0'} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                </div>
              )}
              <div>
                <label className="block text-xs text-slate-400 mb-1">Security Zone</label>
                <select
                  value={vlanZoneId}
                  onChange={(e) => setVlanZoneId(e.target.value)}
                  className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white"
                >
                  {state.zones.map((z) => (
                    <option key={z.id} value={z.id}>{z.name}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Display Name</label>
                <input type="text" required value={vlanName} onChange={(e) => setVlanName(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">IPv4 CIDR</label>
                <input type="text" required value={vlanCidr} onChange={(e) => setVlanCidr(e.target.value)} className="w-full px-3 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              </div>
              <button type="submit" disabled={busy} className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md flex items-center justify-center gap-1.5">
                <Plus className="w-3.5 h-3.5" />
                <span>Add {ifMode} Interface</span>
              </button>
            </form>

            <div className="lg:col-span-3 bg-[#0D1322] border border-slate-800 rounded-lg overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 bg-[#0A0F1C]">
                <div>
                  <h3 className="text-sm font-semibold text-white">Physical &amp; Logical Network Interfaces</h3>
                  <p className="text-[11px] text-slate-400">Detected from Linux /sys/class/net PCI bus &amp; 802.1Q / LACP configuration</p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    setFeedback(null);
                    try {
                      const res = await api.rescanHardwareNics();
                      await onStateUpdated();
                      if (res.applianceSync && (!res.applianceSync.success || res.applianceSync.rolledBack)) {
                        setFeedback({ type: 'err', msg: `${res.message} OS sync issue: ${res.applianceSync.message}` });
                      } else {
                        setFeedback({ type: 'ok', msg: res.message });
                      }
                    } catch (err) {
                      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Hardware rescan failed' });
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="px-3 py-1.5 bg-[#070B14] border border-slate-700 hover:border-blue-500 text-slate-200 text-xs font-medium rounded-md inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <RefreshCw className="w-3.5 h-3.5 text-blue-400" />
                  <span>Rescan Hardware NICs</span>
                </button>
              </div>
              <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400 bg-[#0A0F1C]">
                  <tr>
                    <th className="py-3 px-4 font-medium">Interface</th>
                    <th className="py-3 px-4 font-medium">Zone</th>
                    <th className="py-3 px-4 font-medium">Driver & MAC</th>
                    <th className="py-3 px-4 font-medium">IPv4 / Gateway</th>
                    <th className="py-3 px-4 font-medium text-right">Admin State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {state.interfaces.map((iface) => {
                    const isEditing = editingIfaceId === iface.id;
                    return (
                      <tr key={iface.id} className={!iface.adminUp ? 'opacity-50' : ''}>
                        <td className="py-3 px-4">
                          <div className="font-mono font-semibold text-white">{iface.linuxName}</div>
                          <div className="text-slate-500">{iface.displayName}</div>
                        </td>
                        <td className="py-3 px-4">
                          <select
                            value={iface.zoneId}
                            disabled={busy}
                            onChange={(e) => runAction(() => api.updateInterface(iface.id, { zoneId: e.target.value }), `Assigned ${iface.linuxName} to new zone`)}
                            className="px-2 py-1 bg-[#070B14] border border-slate-700 rounded text-xs text-blue-400"
                          >
                            {state.zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}
                          </select>
                        </td>
                        <td className="py-3 px-4">
                          <div className="text-slate-300">{iface.driver}</div>
                          <div className="font-mono text-slate-500">{iface.macAddress}</div>
                        </td>
                        <td className="py-3 px-4 font-mono">
                          {isEditing ? (
                            <div className="flex flex-wrap items-center gap-1.5">
                              <input
                                type="text"
                                value={editIfaceCidr}
                                onChange={(e) => setEditIfaceCidr(e.target.value)}
                                placeholder="e.g. 192.168.1.1/24"
                                className="w-36 px-2 py-1 bg-[#070B14] border border-blue-500 rounded text-xs text-white"
                              />
                              <input
                                type="number"
                                min={576}
                                max={9000}
                                value={editIfaceMtu}
                                onChange={(e) => setEditIfaceMtu(e.target.value)}
                                className="w-20 px-2 py-1 bg-[#070B14] border border-slate-700 rounded text-xs text-white"
                              />
                              <button
                                type="button"
                                disabled={busy}
                                onClick={async () => {
                                  const raw = editIfaceCidr.trim();
                                  const normalized = raw && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw) ? `${raw}/24` : raw;
                                  await runAction(
                                    () => api.updateInterface(iface.id, { ipv4Cidr: normalized, mtu: Number(editIfaceMtu) || 1500 }),
                                    `Updated IPv4/MTU on ${iface.linuxName}${normalized !== raw ? ` (${normalized})` : ''}`,
                                  );
                                  setEditingIfaceId(null);
                                }}
                                aria-label={`Save ${iface.linuxName}`}
                                className="p-1 bg-blue-600 hover:bg-blue-500 text-white rounded"
                              >
                                <Check className="w-3.5 h-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setEditingIfaceId(null)}
                                aria-label={`Cancel editing ${iface.linuxName}`}
                                className="p-1 bg-[#070B14] border border-slate-700 text-slate-400 hover:text-white rounded"
                              >
                                <X className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          ) : (
                            <>
                              <div className={iface.ipv4Cidr ? 'text-slate-200' : 'text-slate-500'}>
                                {iface.ipv4Cidr || 'Unassigned'}
                                {iface.gatewayV4 ? <span className="text-slate-400"> (gw {iface.gatewayV4})</span> : null}
                              </div>
                              <div className="text-slate-500 flex items-center gap-1.5">
                                <span className={iface.linkUp ? 'text-emerald-400' : 'text-slate-500'}>
                                  {iface.linkUp ? 'LINK UP' : 'NO CARRIER'}
                                </span>
                                <span>·</span>
                                <span>{iface.linkSpeedMbps > 0 ? `${iface.linkSpeedMbps}M` : '0M'} · MTU {iface.mtu}</span>
                              </div>
                            </>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => {
                                setEditingIfaceId(iface.id);
                                setEditIfaceCidr(iface.ipv4Cidr || '');
                                setEditIfaceMtu(String(iface.mtu || 1500));
                              }}
                              title="Configure IPv4 CIDR & MTU"
                              aria-label={`Edit IP on ${iface.linuxName}`}
                              className="p-1.5 bg-[#070B14] border border-slate-700 hover:border-blue-500 rounded text-slate-300 hover:text-white"
                            >
                              <Edit3 className="w-3.5 h-3.5" />
                            </button>
                            <button
                              disabled={busy}
                              onClick={() => runAction(() => api.updateInterface(iface.id, { adminUp: !iface.adminUp }), `${iface.linuxName} set ${!iface.adminUp ? 'UP' : 'DOWN'}`)}
                              className="px-2.5 py-1 bg-[#070B14] border border-slate-700 hover:border-slate-500 rounded font-mono text-xs inline-flex items-center gap-1"
                            >
                              <Power className="w-3 h-3" />
                              <span className={iface.adminUp ? 'text-emerald-400' : 'text-red-400'}>{iface.adminUp ? 'UP' : 'DOWN'}</span>
                            </button>
                            {iface.nicType !== 'ETHERNET' && iface.nicType !== 'SFP_PLUS' && (
                              <button
                                disabled={busy}
                                onClick={() => runAction(() => api.deleteInterface(iface.id), `Deleted virtual interface ${iface.linuxName}`)}
                                aria-label={`Delete interface ${iface.linuxName}`}
                                className="p-1.5 text-slate-500 hover:text-red-400"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              </div>
            </div>
          </div>

          {/* Security Zones & Local Device Access Controls */}
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white">Security Zones & Local Device Access Policy</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Controls nftables input chain rules for Web Admin HTTPS, SSH CLI, and ICMP Diagnostics per zone
                </p>
              </div>
              <span className="text-xs font-mono text-slate-500">{state.zones.length} Security Zones</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2.5 pr-4 font-medium">Zone</th>
                    <th className="py-2.5 pr-4 font-medium">Type & Description</th>
                    <th className="py-2.5 pr-4 font-medium">HTTPS Admin ({state.appliance.managementPort})</th>
                    <th className="py-2.5 pr-4 font-medium">SSH CLI (22)</th>
                    <th className="py-2.5 font-medium">ICMP Ping</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {state.zones.map((z) => {
                    const wanExposure = z.type === 'WAN' && (z.allowDeviceManagement || z.allowSsh);
                    return (
                      <tr key={z.id}>
                        <td className="py-3 pr-4">
                          <div className="font-mono font-semibold text-white">{z.name}</div>
                          {wanExposure && (
                            <div className="text-[11px] text-amber-400 mt-0.5">WAN exposure warning</div>
                          )}
                        </td>
                        <td className="py-3 pr-4">
                          <div className="font-mono text-blue-400">{z.type}</div>
                          <div className="text-slate-400">{z.description}</div>
                        </td>
                        <td className="py-3 pr-4">
                          <button
                            disabled={busy}
                            onClick={() =>
                              runAction(
                                () => api.updateZone(z.id, { allowDeviceManagement: !z.allowDeviceManagement }),
                                `Updated HTTPS Admin access for ${z.name} zone`,
                              )
                            }
                            className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                              z.allowDeviceManagement
                                ? 'bg-blue-950/40 border-blue-700 text-blue-300'
                                : 'bg-[#070B14] border-slate-700 text-slate-500'
                            }`}
                          >
                            {z.allowDeviceManagement ? 'ALLOWED' : 'BLOCKED'}
                          </button>
                        </td>
                        <td className="py-3 pr-4">
                          <button
                            disabled={busy}
                            onClick={() =>
                              runAction(
                                () => api.updateZone(z.id, { allowSsh: !z.allowSsh }),
                                `Updated SSH CLI access for ${z.name} zone`,
                              )
                            }
                            className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                              z.allowSsh
                                ? 'bg-blue-950/40 border-blue-700 text-blue-300'
                                : 'bg-[#070B14] border-slate-700 text-slate-500'
                            }`}
                          >
                            {z.allowSsh ? 'ALLOWED' : 'BLOCKED'}
                          </button>
                        </td>
                        <td className="py-3">
                          <button
                            disabled={busy}
                            onClick={() =>
                              runAction(
                                () => api.updateZone(z.id, { allowPing: !z.allowPing }),
                                `Updated ICMP Ping access for ${z.name} zone`,
                              )
                            }
                            className={`px-2.5 py-1 rounded border font-mono text-[11px] ${
                              z.allowPing
                                ? 'bg-emerald-950/40 border-emerald-700 text-emerald-300'
                                : 'bg-[#070B14] border-slate-700 text-slate-500'
                            }`}
                          >
                            {z.allowPing ? 'ALLOWED' : 'BLOCKED'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {netTab === 'objects' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Network & Host Objects</h3>
            <form onSubmit={handleAddNetObject} className="grid grid-cols-1 sm:grid-cols-4 gap-2">
              <input type="text" required value={objName} onChange={(e) => setObjName(e.target.value)} placeholder="Name" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
              <select value={objType} onChange={(e) => setObjType(e.target.value as typeof objType)} className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                <option value="SUBNET">SUBNET</option>
                <option value="HOST">HOST</option>
                <option value="FQDN">FQDN</option>
              </select>
              <input type="text" required value={objValue} onChange={(e) => setObjValue(e.target.value)} placeholder="10.90.0.0/24" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              <button type="submit" disabled={busy} className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded">Add</button>
            </form>
            <div className="divide-y divide-slate-800/70 text-xs">
              {state.networkObjects.map((o) => (
                <div key={o.id} className="py-2.5 flex items-center justify-between">
                  <div>
                    <span className="font-mono font-semibold text-white">{o.name}</span>
                    <span className="text-slate-500 ml-2">{o.type}</span>
                    <div className="text-slate-400 font-mono">{o.value}</div>
                  </div>
                  <button
                    disabled={busy}
                    onClick={() => runAction(() => api.deleteNetworkObject(o.id), `Deleted object ${o.name}`)}
                    className="p-1.5 text-slate-500 hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Service & Port Objects</h3>
            <form onSubmit={handleAddSvcObject} className="grid grid-cols-1 sm:grid-cols-4 gap-2">
              <input type="text" required value={svcName} onChange={(e) => setSvcName(e.target.value)} placeholder="Service Name" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
              <select value={svcProto} onChange={(e) => setSvcProto(e.target.value as typeof svcProto)} className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white">
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="TCP_UDP">TCP/UDP</option>
              </select>
              <input type="text" required value={svcPort} onChange={(e) => setSvcPort(e.target.value)} placeholder="8443 or 8000:8100" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              <button type="submit" disabled={busy} className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded">Add</button>
            </form>
            <div className="divide-y divide-slate-800/70 text-xs">
              {state.serviceObjects.map((s) => (
                <div key={s.id} className="py-2.5 flex items-center justify-between">
                  <div>
                    <span className="font-mono font-semibold text-white">{s.name}</span>
                    <div className="text-slate-400">{s.description || 'Custom port definition'}</div>
                  </div>
                  <span className="font-mono text-blue-400">{s.protocol} / {s.dstPortRange}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {netTab === 'routing' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <form onSubmit={handleAddRoute} className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Route className="w-4 h-4 text-blue-400" />
              <span>Add Static Route (iproute2 / FRR)</span>
            </div>
            <input type="text" required value={routeDst} onChange={(e) => setRouteDst(e.target.value)} placeholder="Destination CIDR" className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            <input type="text" required value={routeGw} onChange={(e) => setRouteGw(e.target.value)} placeholder="Next Hop Gateway" className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
            <select
              value={routeIface}
              onChange={(e) => setRouteIface(e.target.value)}
              className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white"
            >
              {state.interfaces.map((i) => (
                <option key={i.id} value={i.linuxName}>
                  {i.linuxName} ({i.ipv4Cidr || 'Unassigned'})
                </option>
              ))}
            </select>
            <button type="submit" disabled={busy} className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded-md">
              Commit Route
            </button>
          </form>

          <div className="lg:col-span-2 bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-5">
            <div>
              <h3 className="text-sm font-semibold text-white mb-3">Static & Policy Routes (FRRouting)</h3>
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Destination</th>
                    <th className="py-2 pr-4 font-medium">Gateway</th>
                    <th className="py-2 pr-4 font-medium">Interface</th>
                    <th className="py-2 pr-4 font-medium text-right">Metric</th>
                    <th className="py-2 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {state.staticRoutes.map((rt) => (
                    <tr key={rt.id} className={!rt.enabled ? 'opacity-50' : ''}>
                      <td className="py-2.5 pr-4 font-mono tabular-nums text-white">{rt.destinationCidr}</td>
                      <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-300">{rt.gateway}</td>
                      <td className="py-2.5 pr-4 font-mono text-slate-400">{rt.interfaceName}</td>
                      <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-300">{rt.metric}</td>
                      <td className="py-2.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            disabled={busy}
                            onClick={() => runAction(() => api.toggleRoute(rt.id), `Toggled route ${rt.destinationCidr}`)}
                            className="px-2 py-0.5 bg-[#070B14] border border-slate-700 rounded text-[11px] font-mono text-slate-300"
                          >
                            {rt.enabled ? 'ENABLED' : 'DISABLED'}
                          </button>
                          <button
                            disabled={busy}
                            onClick={() => runAction(() => api.deleteRoute(rt.id), `Deleted route ${rt.destinationCidr}`)}
                            aria-label={`Delete route ${rt.destinationCidr}`}
                            className="p-1 text-slate-500 hover:text-red-400"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pt-4 border-t border-slate-800">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                <h3 className="text-sm font-semibold text-white">Multi-WAN Load Balancing &amp; Failover Controls</h3>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    runAction(async () => {
                      const res = await api.probeMultiWan();
                      setFeedback({
                        type: 'ok',
                        msg: res.liveExecuted
                          ? `Completed live ICMP probe across ${res.probes.length} gateways.`
                          : 'Container sandbox: probe requires bare-metal Debian host; existing gateway states preserved.',
                      });
                    }, 'Multi-WAN gateway probe finished')
                  }
                  className="px-3 py-1.5 bg-[#070B14] border border-slate-700 hover:border-blue-500 text-xs text-slate-200 rounded inline-flex items-center gap-1.5"
                >
                  <RefreshCw className="w-3 h-3 text-blue-400" />
                  <span>Probe Gateways (ICMP)</span>
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {state.wanGateways.map((gw) => (
                  <div key={gw.id} className="p-3.5 bg-[#070B14] border border-slate-800 rounded-md text-xs space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="font-medium text-white">{gw.name}</span>
                      <span className={`font-mono tabular-nums ${gw.healthState === 'ONLINE' ? 'text-emerald-400' : 'text-red-400'}`}>
                        {gw.healthState} ({gw.latencyMs}ms)
                      </span>
                    </div>
                    <div className="font-mono tabular-nums text-slate-400">
                      {gw.interfaceName} · GW {gw.gatewayIp} · Probe {gw.probeTarget}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <button
                        disabled={busy}
                        onClick={() => runAction(() => api.updateMultiWan(gw.id, { role: gw.role === 'ACTIVE' ? 'BACKUP' : 'ACTIVE' }), `Switched ${gw.name} role`)}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded font-mono whitespace-nowrap"
                      >
                        Role: {gw.role}
                      </button>
                      <select
                        aria-label={`Weight for ${gw.name}`}
                        value={gw.weight}
                        disabled={busy}
                        onChange={(e) => runAction(() => api.updateMultiWan(gw.id, { weight: Number(e.target.value) }), `Updated ${gw.name} load weight`)}
                        className="px-2 py-1 bg-slate-800 border border-slate-700 text-slate-200 rounded font-mono tabular-nums"
                      >
                        {[1, 2, 3, 4, 5, 6, 8, 10].map((w) => (
                          <option key={w} value={w}>Weight {w}</option>
                        ))}
                      </select>
                      <button
                        disabled={busy}
                        onClick={() => runAction(() => api.updateMultiWan(gw.id, { healthState: gw.healthState === 'ONLINE' ? 'OFFLINE' : 'ONLINE' }), `Toggled ${gw.name} probe state`)}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded whitespace-nowrap"
                      >
                        Toggle Probe
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {netTab === 'dhcp_dns' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Kea DHCPv4 Server Scopes</h3>
            <form onSubmit={handleAddDhcpScope} className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              <input type="text" required value={dhcpName} onChange={(e) => setDhcpName(e.target.value)} placeholder="Scope Name" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs text-white" />
              <select
                required
                value={dhcpIface}
                onChange={(e) => {
                  const chosen = e.target.value;
                  setDhcpIface(chosen);
                  const matched = state.interfaces.find((i) => i.linuxName === chosen);
                  if (matched?.ipv4Cidr) {
                    const defs = deriveDhcpDefaults(matched.ipv4Cidr);
                    if (defs) {
                      setDhcpSubnet(defs.subnetCidr);
                      setDhcpStart(defs.rangeStart);
                      setDhcpEnd(defs.rangeEnd);
                      setDhcpGw(defs.gateway);
                    }
                  }
                }}
                aria-label="DHCP Interface"
                className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white"
              >
                {state.interfaces.map((i) => (
                  <option key={i.id} value={i.linuxName}>
                    {i.linuxName} ({i.ipv4Cidr || 'No IP'})
                  </option>
                ))}
              </select>
              <input type="text" required value={dhcpSubnet} onChange={(e) => setDhcpSubnet(e.target.value)} placeholder="Subnet CIDR" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              <input type="text" required value={dhcpStart} onChange={(e) => setDhcpStart(e.target.value)} placeholder="Range Start" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              <input type="text" required value={dhcpEnd} onChange={(e) => setDhcpEnd(e.target.value)} placeholder="Range End" className="px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              <div className="flex gap-1.5">
                <input type="text" required value={dhcpGw} onChange={(e) => setDhcpGw(e.target.value)} placeholder="Gateway" className="w-full px-2 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
                <button type="submit" disabled={busy} className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs rounded shrink-0">Add</button>
              </div>
            </form>
            <p className="text-[11px] text-slate-400">
              Note: Scopes on a VLAN interface (e.g. <span className="font-mono text-slate-300">enp7s0.30</span>) serve 802.1Q tagged frames for that VLAN ID only. For untagged switch/client ports, assign an IPv4 CIDR to the physical NIC under Interfaces &amp; Zones and bind the DHCP scope directly to that NIC.
            </p>
            <div className="space-y-3">
              {state.dhcpScopes.map((d) => (
                <div key={d.id} className={`p-3.5 bg-[#070B14] border border-slate-800 rounded-md text-xs ${!d.enabled ? 'opacity-55' : ''}`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-white">{d.name} ({d.interfaceName})</span>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-emerald-400">{d.activeLeases} leases</span>
                      <button
                        disabled={busy}
                        onClick={() => runAction(() => api.toggleDhcpScope(d.id), `${d.enabled ? 'Disabled' : 'Enabled'} DHCP scope ${d.name}`)}
                        className="px-2 py-0.5 bg-slate-800 hover:bg-slate-700 rounded font-mono text-[11px] text-slate-200"
                      >
                        {d.enabled ? 'ENABLED' : 'DISABLED'}
                      </button>
                      <button
                        disabled={busy}
                        onClick={() => runAction(() => api.deleteDhcpScope(d.id), `Deleted DHCP scope ${d.name}`)}
                        aria-label={`Delete scope ${d.name}`}
                        className="p-1 text-slate-500 hover:text-red-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                  <div className="font-mono text-slate-400 mt-1">
                    Pool: {d.rangeStart} – {d.rangeEnd} · GW {d.gateway} · DNS {d.dnsServers}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-[#0D1322] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Globe className="w-4 h-4 text-blue-400" />
                <span>Unbound Recursive DNS & Internal Zones</span>
              </div>
              <button
                disabled={busy}
                onClick={() => runAction(() => api.updateDns({ dnsOverTls: !state.dns.dnsOverTls }), `DNS-over-TLS ${!state.dns.dnsOverTls ? 'enabled' : 'disabled'}`)}
                className="px-2.5 py-1 bg-[#070B14] border border-slate-700 rounded font-mono text-xs text-emerald-400"
              >
                DoT: {state.dns.dnsOverTls ? 'ENABLED' : 'OFF'}
              </button>
            </div>

            <form onSubmit={handleAddDnsRecord} className="flex gap-2">
              <input type="text" required value={dnsHost} onChange={(e) => setDnsHost(e.target.value)} placeholder="app.intertechneeds.local" className="flex-1 px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              <input type="text" required value={dnsIp} onChange={(e) => setDnsIp(e.target.value)} placeholder="192.168.1.50" className="w-36 px-2.5 py-1.5 bg-[#070B14] border border-slate-700 rounded text-xs font-mono text-white" />
              <button type="submit" disabled={busy} className="px-3 py-1.5 bg-blue-600 hover:bg-blue-500 text-white text-xs rounded">Add A</button>
            </form>

            <div className="space-y-1.5 text-xs">
              {state.dns.internalRecords.map((r) => (
                <div key={r.id} className="flex items-center justify-between p-2 bg-[#070B14] border border-slate-800 rounded font-mono">
                  <span className="text-slate-200">{r.hostname}</span>
                  <span className="text-blue-400">{r.recordType} → {r.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
