import React, { useState } from 'react';
import { Lock, Shield, KeyRound, AlertCircle } from 'lucide-react';
import { api, setAuthToken, type AuthStatusResponse, type AuthUser } from '../api/client';
import type { AdminRole } from '../../engine/types';

interface AuthPortalProps {
  authStatus: AuthStatusResponse;
  onAuthenticated: (user: AuthUser) => void;
}

const ROLES: AdminRole[] = [
  'Super Administrator',
  'Administrator',
  'Network Administrator',
  'Security Administrator',
  'Read-only Auditor',
];

export function AuthPortal({ authStatus, onAuthenticated }: AuthPortalProps) {
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [username, setUsername] = useState('superadmin');
  const [selectedRole, setSelectedRole] = useState<AdminRole>('Super Administrator');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.setupAdmin(password, confirmPassword);
      setAuthToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Setup failed');
    } finally {
      setLoading(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.login(username, password, selectedRole);
      setAuthToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#070B14] flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-[#0D1322] border border-slate-800 rounded-lg p-8">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-lg bg-blue-600/15 border border-blue-500/30 flex items-center justify-center text-blue-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white tracking-tight">ITN SecureGate OS</h1>
            <p className="text-xs text-slate-400">INTERTECHNEEDS · Next-Generation Firewall</p>
          </div>
        </div>

        {authStatus.requiresSetup ? (
          <form onSubmit={handleSetup} className="space-y-4">
            <div className="p-3.5 bg-blue-950/30 border border-blue-800/40 rounded-md text-xs text-blue-200 leading-relaxed">
              First-run appliance claim: ITN SecureGate OS never ships with default passwords. Create the primary Super Administrator passphrase to unlock the management plane.
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Super Administrator Passphrase</label>
              <input
                type="password"
                required
                minLength={10}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 10 characters"
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Confirm Passphrase</label>
              <input
                type="password"
                required
                minLength={10}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter passphrase"
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
              />
            </div>

            {error && (
              <div className="flex items-start gap-2 p-3 bg-red-950/40 border border-red-800/50 rounded-md text-xs text-red-300">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-medium rounded-md transition-colors flex items-center justify-center gap-2"
            >
              <KeyRound className="w-4 h-4" />
              <span>{loading ? 'Provisioning...' : 'Claim Appliance & Sign In'}</span>
            </button>
          </form>
        ) : (
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Administrator Username</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">RBAC Session Role</label>
              <select
                value={selectedRole}
                onChange={(e) => setSelectedRole(e.target.value as AdminRole)}
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
              >
                {ROLES.map((r) => (
                  <option key={r} value={r}>{r}</option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Passphrase</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter administrator passphrase"
                className="w-full px-3 py-2 bg-[#070B14] border border-slate-700 rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
              />
            </div>

            {error && (
              <div className="flex items-start gap-2 p-3 bg-red-950/40 border border-red-800/50 rounded-md text-xs text-red-300">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-medium rounded-md transition-colors flex items-center justify-center gap-2"
            >
              <Lock className="w-4 h-4" />
              <span>{loading ? 'Verifying...' : 'Sign In to Management Console'}</span>
            </button>
          </form>
        )}

        <div className="mt-6 pt-5 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-500">
          <span>Management Port 4444</span>
          <span>WAN Inbound Fail-Closed</span>
        </div>
      </div>
    </div>
  );
}
