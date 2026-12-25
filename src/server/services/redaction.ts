import type { BaitAssetType } from '../../types/v2.ts';

export const ALLOWED_BAIT_TYPES: readonly BaitAssetType[] = [
  'fake_config',
  'fake_database',
  'fake_admin_portal',
  'fake_credentials',
  'fake_cloud_resource',
  'fake_document',
] as const;

const SENSITIVE_KEY_PATTERN =
  /^(password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|authorization|auth|cookie|set-cookie|session_secret|private_key|credit_card|card_number|cvv|cvc|ssn|x-aegis-key|integration_key)$/i;

const SECRET_VALUE_PATTERNS: [RegExp, string][] = [
  [/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]'],
  [/aegis_[A-Za-z0-9_\-]{12,}/g, 'aegis_[REDACTED]'],
  [/AIza[0-9A-Za-z_\-]{20,}/g, 'AIza[REDACTED]'],
  [/sk-[A-Za-z0-9_\-]{16,}/g, 'sk-[REDACTED]'],
  [/(password|passwd|pwd|secret|token|api_key)=([^&\s;"']+)/gi, '$1=[REDACTED]'],
  [/(password|passwd|pwd|secret|token|api_key)\s*[:=]\s*["']?[^"'\s,;]+/gi, '$1: [REDACTED]'],
  [/\b(?:\d[ -]*?){13,16}\b/g, '[REDACTED_CARD]'],
  [/\b\d{3}-\d{2}-\d{4}\b/g, '[REDACTED_SSN]'],
  [/eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+/g, '[REDACTED_JWT]'],
];

const BLOCKED_EXTENSIONS =
  /\.(exe|dll|bat|cmd|sh|bash|zsh|ps1|msi|scr|com|jar|war|py|rb|pl|cgi|so|dylib)$/i;

export function redactText(input: string, maxLength = 420): string {
  if (!input) return '';
  let out = String(input);
  for (const [pattern, replacement] of SECRET_VALUE_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  // Strip control characters except tab/newline
  out = out.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  if (out.length > maxLength) {
    return `${out.slice(0, maxLength)}…`;
  }
  return out;
}

export function redactObject(
  input: Record<string, unknown> | null | undefined,
  depth = 0,
): Record<string, unknown> {
  if (!input || typeof input !== 'object' || depth > 4) return {};
  const result: Record<string, unknown> = {};
  for (const [key, rawValue] of Object.entries(input)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      result[key] = '[REDACTED]';
      continue;
    }
    if (typeof rawValue === 'string') {
      result[key] = redactText(rawValue, 320);
    } else if (Array.isArray(rawValue)) {
      result[key] = rawValue.slice(0, 25).map((item) => {
        if (typeof item === 'string') return redactText(item, 180);
        if (item && typeof item === 'object') {
          return redactObject(item as Record<string, unknown>, depth + 1);
        }
        return item;
      });
    } else if (rawValue && typeof rawValue === 'object') {
      result[key] = redactObject(rawValue as Record<string, unknown>, depth + 1);
    } else {
      result[key] = rawValue;
    }
  }
  return result;
}

export function isValidBaitType(value: string): value is BaitAssetType {
  return (ALLOWED_BAIT_TYPES as readonly string[]).includes(value);
}

export function validateBaitPath(rawPath: string): {
  valid: boolean;
  normalized: string;
  error?: string;
} {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    return { valid: false, normalized: '', error: 'Resource path is required.' };
  }
  if (!trimmed.startsWith('/')) {
    return { valid: false, normalized: '', error: 'Resource path must start with "/".' };
  }
  if (trimmed.includes('..') || trimmed.includes('\\') || trimmed.includes('\0')) {
    return {
      valid: false,
      normalized: '',
      error: 'Path traversal sequences and backslashes are not allowed.',
    };
  }
  if (trimmed.includes('?') || trimmed.includes('#')) {
    return {
      valid: false,
      normalized: '',
      error: 'Query strings and fragments are not allowed in bait paths.',
    };
  }
  if (trimmed.length > 96) {
    return { valid: false, normalized: '', error: 'Resource path must be 96 characters or fewer.' };
  }
  if (!/^\/[a-zA-Z0-9._\-/]+$/.test(trimmed)) {
    return {
      valid: false,
      normalized: '',
      error: 'Use only letters, numbers, dots, hyphens, underscores, and slashes.',
    };
  }
  if (trimmed.includes('//')) {
    return { valid: false, normalized: '', error: 'Consecutive slashes are not allowed.' };
  }
  if (BLOCKED_EXTENSIONS.test(trimmed)) {
    return {
      valid: false,
      normalized: '',
      error: 'Executable or server-script file extensions are blocked for safety.',
    };
  }
  return { valid: true, normalized: trimmed };
}

export function slugifyBait(raw: string): string {
  const base = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return base || 'bait-asset';
}

export function sanitizeTemplateFields(
  fields: Record<string, unknown> | undefined,
): Record<string, string> {
  if (!fields || typeof fields !== 'object') return {};
  const clean: Record<string, string> = {};
  let count = 0;
  for (const [k, v] of Object.entries(fields)) {
    if (count >= 16) break;
    const key = k.trim().replace(/[^a-zA-Z0-9_.\- ]/g, '').slice(0, 48);
    if (!key) continue;
    clean[key] = redactText(String(v ?? ''), 240);
    count += 1;
  }
  return clean;
}
