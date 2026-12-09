import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bell,
  Bot,
  Flame,
  LayoutDashboard,
  Lock,
  LogOut,
  Network,
  ServerCog,
  Shield,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { api, setAuthToken, type AuthStatusResponse, type AuthUser, type SystemOverviewResponse } from './api/client';
import { AuthPortal } from './components/AuthPortal';
import { ControlCenterView } from './components/ControlCenterView';
import { FirewallNatView } from './components/FirewallNatView';
import { NetworkVpnView } from './components/NetworkVpnView';
import { SecurityMonitorView } from './components/SecurityMonitorView';
import { AiDiagnosticsSystemView } from './components/AiDiagnosticsSystemView';

type NavSectionId =
  | 'dashboard'
  | 'monitor'
  | 'protect'
  | 'firewall'
  | 'network'
  | 'vpn'
  | 'diagnostics'
  | 'ai'
  | 'system';

const NAV_GROUPS: Array<{
  heading: string;
  items: Array<{ id: NavSectionId; label: string; icon: React.ComponentType<{ className?: string }> }>;
}> = [
  {
    heading: 'Control Center',
    items: [
      { id: 'dashboard', label: 'Control Center', icon: LayoutDashboard },
      { id: 'monitor', label: 'Monitor & Logs', icon: Activity },
    ],
  },
  {
    heading: 'Protect & Rules',
    items: [
      { id: 'firewall', label: 'Firewall, NAT & QoS', icon: Flame },
      { id: 'protect', label: 'IPS, Web, App & TLS', icon: ShieldCheck },
    ],
  },
  {
    heading: 'Configure',
    items: [
      { id: 'network', label: 'Network & Routing', icon: Network },
      { id: 'vpn', label: 'IPsec & SSL VPN', icon: Lock },
    ],
  },
  {
    heading: 'Administration',
    items: [
      { id: 'ai', label: 'AI Firewall Assistant', icon: Bot },
      { id: 'diagnostics', label: 'Diagnostics', icon: Terminal },
      { id: 'system', label: 'System & OS Builder', icon: ServerCog },
    ],
  },
];

export default function App() {
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [overview, setOverview] = useState<SystemOverviewResponse | null>(null);
  const [activeTab, setActiveTab] = useState<NavSectionId>('dashboard');
  const [bootError, setBootError] = useState<string | null>(null);
  const [notificationsOpen, setNotificationsOpen] = useState(false);

  useEffect(() => {
    api
      .getAuthStatus()
      .then(setAuthStatus)
      .catch((err) => setBootError(err instanceof Error ? err.message : 'Unable to reach management daemon'));
  }, []);

  const refreshOverview = useCallback(async () => {
    const data = await api.getOverview();
    setOverview(data);
  }, []);

  useEffect(() => {
    if (user) {
      refreshOverview().catch(() => {});
    }
  }, [user, refreshOverview]);

  const handleLogout = async () => {
    await api.logout().catch(() => {});
    setAuthToken(null);
    setUser(null);
    setOverview(null);
    const latestStatus = await api.getAuthStatus().catch(() => authStatus);
    if (latestStatus) setAuthStatus(latestStatus);
  };

  if (bootError) {
    return (
      <div className="min-h-screen bg-[#070B14] flex items-center justify-center p-6 text-sm text-red-400">
        {bootError}
      </div>
    );
  }

  if (!authStatus) {
    return (
      <div className="min-h-screen bg-[#070B14] flex items-center justify-center text-xs text-slate-400">
        Connecting to ITN SecureGate OS control plane...
      </div>
    );
  }

  if (!user) {
    return <AuthPortal authStatus={authStatus} onAuthenticated={setUser} />;
  }

  const activeItemTitle =
    NAV_GROUPS.flatMap((g) => g.items).find((i) => i.id === activeTab)?.label || 'Control Center';

  return (
    <div className="min-h-screen bg-[#070B14] text-slate-100 flex">
      {/* Left Navigation Rail (Sophos SFOS-inspired structured enterprise sidebar) */}
      <aside className="w-64 shrink-0 bg-[#0A101E] border-r border-slate-800/90 flex flex-col justify-between">
        <div>
          <div className="px-5 py-4 border-b border-slate-800/80 flex items-center gap-3">
            <div className="w-8 h-8 rounded-md bg-blue-600/20 border border-blue-500/40 flex items-center justify-center text-blue-400 shrink-0">
              <Shield className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-white truncate">ITN SecureGate OS</div>
              <div className="text-[11px] text-slate-500 truncate">INTERTECHNEEDS NGFW</div>
            </div>
          </div>

          <nav className="p-3 space-y-5">
            {NAV_GROUPS.map((group) => (
              <div key={group.heading}>
                <div className="px-3 mb-1.5 text-[11px] font-medium text-slate-500">
                  {group.heading}
                </div>
                <div className="space-y-0.5">
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const active = activeTab === item.id;
                    return (
                      <button
                        key={item.id}
                        onClick={() => setActiveTab(item.id)}
                        className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                          active
                            ? 'bg-blue-600 text-white'
                            : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50'
                        }`}
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        <span className="truncate">{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>
        </div>

        <div className="p-4 border-t border-slate-800/80 text-xs space-y-2">
          <div className="text-slate-300 font-medium truncate">{user.username}</div>
          <div className="text-slate-500 truncate">{user.role}</div>
          <button
            onClick={handleLogout}
            className="w-full mt-2 py-1.5 px-3 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded text-slate-300 flex items-center justify-center gap-1.5 transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Main Content Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 px-6 border-b border-slate-800/90 bg-[#0A101E] flex items-center justify-between gap-8">
          <div className="flex items-center gap-2 text-xs text-slate-400 min-w-0">
            <span className="text-slate-500 whitespace-nowrap">ITN SecureGate OS</span>
            <span aria-hidden="true">/</span>
            <span className="text-white font-semibold truncate">{activeItemTitle}</span>
          </div>

          <div className="relative flex items-center gap-3 shrink-0 text-xs">
            {overview && (
              <span className="font-mono text-slate-400 hidden sm:inline">
                {overview.state.appliance.hostname} · Rev #{overview.state.appliance.activeRevisionNumber}
              </span>
            )}
            {overview && (() => {
              const pendingProposals = overview.state.aiProposals.filter((p) => p.status === 'PENDING_APPROVAL');
              const highEvents = overview.state.securityEvents.filter((e) => e.severity === 'CRITICAL' || e.severity === 'HIGH');
              const alertCount = pendingProposals.length + highEvents.length;
              return (
                <>
                  <button
                    onClick={() => setNotificationsOpen((prev) => !prev)}
                    aria-label="Open Notification Center"
                    className="px-2.5 py-1.5 bg-[#070B14] hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-md inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
                  >
                    <Bell className="w-3.5 h-3.5 text-slate-300" />
                    <span className="font-mono tabular-nums text-[11px]">{alertCount}</span>
                  </button>

                  {notificationsOpen && (
                    <div className="absolute right-0 top-11 w-96 max-w-[90vw] bg-[#0D1322] border border-slate-700 rounded-lg shadow-2xl z-50 overflow-hidden">
                      <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                        <span className="text-xs font-semibold text-white">Appliance Notification Center</span>
                        <button
                          onClick={() => setNotificationsOpen(false)}
                          className="text-slate-400 hover:text-white"
                          aria-label="Close notifications"
                        >
                          <X className="w-3.5 h-3.5" />
                        </button>
                      </div>
                      <div className="max-h-96 overflow-y-auto divide-y divide-slate-800/80 text-xs">
                        {pendingProposals.map((p) => (
                          <button
                            key={p.id}
                            onClick={() => {
                              setActiveTab('ai');
                              setNotificationsOpen(false);
                            }}
                            className="w-full text-left px-4 py-3 hover:bg-slate-800/50 transition-colors"
                          >
                            <div className="font-medium text-amber-400">AI Change Pending Approval · {p.riskLevel}</div>
                            <div className="text-slate-200 truncate mt-0.5">{p.intentSummary}</div>
                          </button>
                        ))}
                        {highEvents.slice(0, 4).map((evt) => (
                          <button
                            key={evt.id}
                            onClick={() => {
                              setActiveTab('monitor');
                              setNotificationsOpen(false);
                            }}
                            className="w-full text-left px-4 py-3 hover:bg-slate-800/50 transition-colors"
                          >
                            <div className={evt.severity === 'CRITICAL' ? 'font-medium text-red-400' : 'font-medium text-amber-400'}>
                              {evt.severity} · {evt.engine} ({evt.actionTaken})
                            </div>
                            <div className="text-slate-200 truncate mt-0.5">{evt.signature}</div>
                            <div className="text-slate-500 font-mono mt-0.5">{evt.srcIp} → {evt.dstIp}:{evt.dstPort}</div>
                          </button>
                        ))}
                        {overview.state.revisions.slice(0, 3).map((rev) => (
                          <button
                            key={rev.id}
                            onClick={() => {
                              setActiveTab('firewall');
                              setNotificationsOpen(false);
                            }}
                            className="w-full text-left px-4 py-3 hover:bg-slate-800/50 transition-colors"
                          >
                            <div className="font-mono text-blue-400">Config Revision #{rev.revisionNumber} · {rev.actor}</div>
                            <div className="text-slate-300 truncate mt-0.5">{rev.summary}</div>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              );
            })()}
            <button
              onClick={() => setActiveTab('ai')}
              className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-500 text-white font-medium rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              AI Assistant
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto">
          {!overview ? (
            <div className="text-xs text-slate-400">Loading appliance control plane state...</div>
          ) : activeTab === 'dashboard' ? (
            <ControlCenterView overview={overview} onNavigate={(id) => setActiveTab(id as NavSectionId)} />
          ) : activeTab === 'firewall' ? (
            <FirewallNatView state={overview.state} onStateUpdated={refreshOverview} />
          ) : activeTab === 'network' ? (
            <NetworkVpnView mode="network" state={overview.state} onStateUpdated={refreshOverview} />
          ) : activeTab === 'vpn' ? (
            <NetworkVpnView mode="vpn" state={overview.state} onStateUpdated={refreshOverview} />
          ) : activeTab === 'protect' ? (
            <SecurityMonitorView mode="protect" state={overview.state} onStateUpdated={refreshOverview} />
          ) : activeTab === 'monitor' ? (
            <SecurityMonitorView mode="monitor" state={overview.state} onStateUpdated={refreshOverview} />
          ) : activeTab === 'ai' ? (
            <AiDiagnosticsSystemView mode="ai" overview={overview} onStateUpdated={refreshOverview} />
          ) : activeTab === 'diagnostics' ? (
            <AiDiagnosticsSystemView mode="diagnostics" overview={overview} onStateUpdated={refreshOverview} />
          ) : (
            <AiDiagnosticsSystemView mode="system" overview={overview} onStateUpdated={refreshOverview} />
          )}
        </main>
      </div>
    </div>
  );
}
