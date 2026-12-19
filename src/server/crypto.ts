import crypto from 'node:crypto';

let ephemeralFallbackSalt: string | null = null;

function getPseudonymSalt(): string {
  const configured = process.env['LAB_PSEUDONYM_SALT']?.trim();
  if (configured && configured.length >= 16) {
    return configured;
  }
  // Never derive from process.pid; generate a stable in-memory secret once per process if env is unset.
  if (!ephemeralFallbackSalt) {
    ephemeralFallbackSalt = crypto.randomBytes(32).toString('hex');
  }
  return ephemeralFallbackSalt;
}

export function isPseudonymSaltPersistent(): boolean {
  const configured = process.env['LAB_PSEUDONYM_SALT']?.trim();
  return Boolean(configured && configured.length >= 16);
}

export function pseudonymizeIp(ipAddress: string): string {
  const clean = (ipAddress || '127.0.0.1').split(',')[0].trim().slice(0, 64);
  const hmac = crypto.createHmac('sha256', getPseudonymSalt());
  hmac.update(clean);
  return `src_${hmac.digest('hex').slice(0, 12)}`;
}

export function generateIntegrationKey(): {
  plaintextKey: string;
  keyHash: string;
  keyPrefix: string;
} {
  const raw = crypto.randomBytes(24).toString('hex');
  const plaintextKey = `aegis_${raw}`;
  const keyHash = hashIntegrationKey(plaintextKey);
  const keyPrefix = `aegis_••••${raw.slice(-6)}`;
  return { plaintextKey, keyHash, keyPrefix };
}

export function hashIntegrationKey(key: string): string {
  return crypto.createHash('sha256').update(key.trim()).digest('hex');
}

export function verifyHashedKey(candidateKey: string, storedHash: string): boolean {
  if (!candidateKey || !storedHash) return false;
  const candidateHash = hashIntegrationKey(candidateKey);
  const a = Buffer.from(candidateHash, 'hex');
  const b = Buffer.from(storedHash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function sha256Canonical(payload: unknown): string {
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}
