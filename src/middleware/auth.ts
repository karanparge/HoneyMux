import type { Request, Response, NextFunction } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { eq } from 'drizzle-orm';
import { adminAuth } from '../lib/firebase-admin.ts';
import { db } from '../db/index.ts';
import { allowedOperators, users } from '../db/schema.ts';

export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface AppUser {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: UserRole;
}

export interface AuthRequest extends Request {
  user?: DecodedIdToken;
  appUser?: AppUser;
}

const OWNER_ADMIN_EMAIL = (
  process.env['INITIAL_ADMIN_EMAIL'] || 'pargekaran22@gmail.com'
)
  .trim()
  .toLowerCase();

export function getOwnerAdminEmail(): string {
  return OWNER_ADMIN_EMAIL;
}

async function resolveAuthorizedRole(email: string, emailVerified: boolean): Promise<UserRole | null> {
  if (!email || !emailVerified) return null;

  // Owner admin always has admin access and cannot lock themselves out.
  if (email === OWNER_ADMIN_EMAIL) {
    await db
      .insert(allowedOperators)
      .values({
        email,
        role: 'admin',
        addedByEmail: 'system_owner',
        note: 'Primary SOC owner',
      })
      .onConflictDoUpdate({
        target: allowedOperators.email,
        set: { role: 'admin' },
      });
    return 'admin';
  }

  // Strict default-deny allowlist check: only explicitly approved emails may enter.
  const rows = await db
    .select()
    .from(allowedOperators)
    .where(eq(allowedOperators.email, email))
    .limit(1);

  if (rows.length === 0) return null;
  const r = rows[0].role;
  return r === 'admin' || r === 'analyst' ? r : 'viewer';
}

async function syncAuthorizedUser(
  decoded: DecodedIdToken,
  role: UserRole,
): Promise<AppUser> {
  const uid = decoded.uid;
  const email = (decoded.email || '').trim().toLowerCase();
  const displayName = (decoded.name || email.split('@')[0] || 'Operator').slice(0, 80);

  try {
    const inserted = await db
      .insert(users)
      .values({
        uid,
        email,
        displayName,
        role,
        lastSeenAt: new Date(),
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: { email, displayName, role, lastSeenAt: new Date() },
      })
      .returning();

    const row = inserted[0];
    return {
      id: row.id,
      uid: row.uid,
      email: row.email,
      displayName: row.displayName,
      role: (row.role === 'admin' || row.role === 'analyst' ? row.role : 'viewer') as UserRole,
    };
  } catch (error) {
    console.error('Database user sync failed:', error);
    throw new Error('Authentication profile sync failed.', { cause: error });
  }
}

export const requireAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Unauthorized: Missing bearer token' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Unauthorized: Empty token' });
    return;
  }

  let decoded: DecodedIdToken;
  try {
    decoded = await adminAuth.verifyIdToken(token);
  } catch (error) {
    console.error('Auth verification error:', error);
    res.status(401).json({ error: 'Unauthorized: Invalid or expired token' });
    return;
  }

  const email = (decoded.email || '').trim().toLowerCase();
  const emailVerified = Boolean(decoded.email_verified);

  try {
    const role = await resolveAuthorizedRole(email, emailVerified);
    if (!role) {
      res.status(403).json({
        error: 'Access denied. This SOC console is restricted to authorized operators only.',
        code: 'OPERATOR_NOT_ALLOWED',
      });
      return;
    }
    req.user = decoded;
    req.appUser = await syncAuthorizedUser(decoded, role);
    next();
  } catch (error) {
    console.error('Allowlist authorization error:', error);
    res.status(500).json({ error: 'Authorization check failed.' });
  }
};

export function requireRole(...allowedRoles: UserRole[]) {
  return (req: AuthRequest, res: Response, next: NextFunction): void => {
    if (!req.appUser) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    if (!allowedRoles.includes(req.appUser.role)) {
      res.status(403).json({
        error: `Forbidden: Requires ${allowedRoles.join(' or ')} role (current: ${req.appUser.role})`,
      });
      return;
    }
    next();
  };
}
