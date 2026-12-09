// ITN SecureGate OS — Independent Per-User Authentication, scrypt Hashing, Transport Guard & RBAC
// Enforces server-side credential verification, authoritative role lookup, and HTTPS bearer protection.

import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { AdminRole, UserAccount } from '../../engine/types.ts';
import { configStore } from '../configd/store.ts';

const SESSION_SIGNING_KEY = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

export type Permission =
  | 'READ_ALL'
  | 'WRITE_FIREWALL'
  | 'WRITE_NETWORK'
  | 'WRITE_SECURITY'
  | 'WRITE_VPN'
  | 'WRITE_SYSTEM'
  | 'APPROVE_AI'
  | 'MANAGE_USERS';

const ROLE_PERMISSIONS: Record<AdminRole, Permission[]> = {
  'Super Administrator': ['READ_ALL', 'WRITE_FIREWALL', 'WRITE_NETWORK', 'WRITE_SECURITY', 'WRITE_VPN', 'WRITE_SYSTEM', 'APPROVE_AI', 'MANAGE_USERS'],
  Administrator: ['READ_ALL', 'WRITE_FIREWALL', 'WRITE_NETWORK', 'WRITE_SECURITY', 'WRITE_VPN', 'WRITE_SYSTEM', 'APPROVE_AI'],
  'Network Administrator': ['READ_ALL', 'WRITE_FIREWALL', 'WRITE_NETWORK', 'WRITE_VPN'],
  'Security Administrator': ['READ_ALL', 'WRITE_FIREWALL', 'WRITE_SECURITY', 'APPROVE_AI'],
  'Read-only Auditor': ['READ_ALL'],
};

export interface AuthSession {
  username: string;
  displayName: string;
  role: AdminRole;
  exp: number;
}

export interface AuthenticatedRequest extends Request {
  session?: AuthSession;
}

const revokedTokens = new Set<string>();
const failedLoginTracker = new Map<string, { count: number; lockedUntil: number }>();

export function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPasswordScrypt(password: string, storedHash: string): boolean {
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export function issueBearerToken(session: Omit<AuthSession, 'exp'>): string {
  const payload: AuthSession = {
    ...session,
    exp: Date.now() + SESSION_TTL_MS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SIGNING_KEY).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyBearerToken(token: string): AuthSession | null {
  if (!token || revokedTokens.has(token)) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SIGNING_KEY).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as AuthSession;
    if (!parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function revokeBearerToken(token: string): void {
  revokedTokens.add(token);
}

export function checkLoginRateLimit(key: string): { allowed: boolean; retryAfterSec?: number } {
  const entry = failedLoginTracker.get(key);
  if (!entry) return { allowed: true };
  if (entry.lockedUntil > Date.now()) {
    return { allowed: false, retryAfterSec: Math.ceil((entry.lockedUntil - Date.now()) / 1000) };
  }
  return { allowed: true };
}

export function recordFailedLogin(key: string): void {
  const entry = failedLoginTracker.get(key) ?? { count: 0, lockedUntil: 0 };
  entry.count += 1;
  if (entry.count >= 5) {
    entry.lockedUntil = Date.now() + 60_000;
    entry.count = 0;
  }
  failedLoginTracker.set(key, entry);
}

export function clearFailedLogins(key: string): void {
  failedLoginTracker.delete(key);
}

export function isSetupRequired(): boolean {
  const envPass = process.env.SECUREGATE_ADMIN_PASSCODE?.trim();
  if (envPass) return false;
  return !configStore.hasClaimedAdminPassword();
}

export function verifyAdminPasscode(candidate: string): boolean {
  const envPass = process.env.SECUREGATE_ADMIN_PASSCODE?.trim();
  if (envPass) {
    const a = Buffer.from(candidate, 'utf8');
    const b = Buffer.from(envPass, 'utf8');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  const claimedHash = configStore.getAdminCredentialHash();
  if (!claimedHash) return false;
  return verifyPasswordScrypt(candidate, claimedHash);
}

export function verifyUserCredentials(
  username: string,
  candidatePassword: string,
): { ok: true; user: UserAccount } | { ok: false; reason: string } {
  const cleanUsername = username.trim().toLowerCase();
  if (!cleanUsername || !candidatePassword) {
    return { ok: false, reason: 'Username and password are required.' };
  }

  const state = configStore.getState();
  const matchedUser = state.users.find((u) => u.username.toLowerCase() === cleanUsername);
  if (!matchedUser) {
    return { ok: false, reason: 'Invalid username or password.' };
  }
  if (!matchedUser.isActive) {
    return { ok: false, reason: 'Administrator account is disabled.' };
  }

  // Primary superadmin may authenticate via env bootstrap secret or claimed scrypt hash
  if (matchedUser.username === 'superadmin') {
    const envPass = process.env.SECUREGATE_ADMIN_PASSCODE?.trim();
    if (envPass) {
      const a = Buffer.from(candidatePassword, 'utf8');
      const b = Buffer.from(envPass, 'utf8');
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        return { ok: true, user: matchedUser };
      }
      return { ok: false, reason: 'Invalid username or password.' };
    }
  }

  const userHash = configStore.getUserCredentialHash(matchedUser.username);
  if (!userHash) {
    return {
      ok: false,
      reason: 'No password has been provisioned for this account. A Super Administrator must set an independent password.',
    };
  }
  if (!verifyPasswordScrypt(candidatePassword, userHash)) {
    return { ok: false, reason: 'Invalid username or password.' };
  }
  return { ok: true, user: matchedUser };
}

export function isRequestOverTls(req: Request): boolean {
  const socketEncrypted = Boolean((req.socket as { encrypted?: boolean } | undefined)?.encrypted);
  const fwdProto = req.headers['x-forwarded-proto']?.toString().split(',')[0]?.trim().toLowerCase();
  return req.secure || socketEncrypted || fwdProto === 'https';
}

export function requireSecureTransport(httpsActive: boolean) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const enforceStrictTls = httpsActive || process.env.SECUREGATE_REQUIRE_HTTPS === '1';
    if (!enforceStrictTls) {
      next();
      return;
    }

    const remoteAddr = req.ip || req.socket.remoteAddress || '';
    const isLoopback =
      remoteAddr === '127.0.0.1' ||
      remoteAddr === '::1' ||
      remoteAddr === '::ffff:127.0.0.1';

    if (isRequestOverTls(req) || isLoopback) {
      next();
      return;
    }

    const hasBearer = Boolean(req.headers.authorization?.startsWith('Bearer '));
    const isAuthMutation = req.path === '/auth/login' || req.path === '/auth/setup';
    if (hasBearer || isAuthMutation || req.method !== 'GET') {
      res.status(426).json({
        error: 'HTTPS required: Bearer tokens and credentials cannot be transmitted over unencrypted HTTP. Connect via https://<host>:4444.',
      });
      return;
    }
    next();
  };
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Provide Bearer token.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const session = verifyBearerToken(token);
  if (!session) {
    res.status(401).json({ error: 'Invalid or expired session token.' });
    return;
  }
  // Authoritatively verify user is still active & role matches server state
  const liveUser = configStore.getState().users.find((u) => u.username === session.username);
  if (!liveUser || !liveUser.isActive) {
    res.status(401).json({ error: 'User account is disabled or removed.' });
    return;
  }
  req.session = {
    ...session,
    role: liveUser.role,
  };
  next();
}

export function requirePermission(perm: Permission) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.session) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const granted = ROLE_PERMISSIONS[req.session.role] ?? [];
    if (!granted.includes(perm)) {
      configStore.recordAuditOnly({
        actor: req.session.username,
        role: req.session.role,
        sourceIp: req.ip || 'unknown',
        category: 'RBAC',
        action: 'ACCESS_DENIED',
        target: req.originalUrl,
        outcome: 'DENIED',
        details: `Role ${req.session.role} lacks permission ${perm}`,
      });
      res.status(403).json({ error: `Permission denied: ${req.session.role} cannot perform ${perm}.` });
      return;
    }
    next();
  };
}
