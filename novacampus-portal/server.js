import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import fs from 'node:fs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 4000);
const HONEYMUX_URL = (process.env.HONEYMUX_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
const AEGIS_KEY = (process.env.AEGIS_KEY || '').trim();
const BAIT_SYNC_INTERVAL_MS = Math.max(15, Number(process.env.BAIT_SYNC_INTERVAL_SEC || 60)) * 1000;

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '512kb' }));
app.use(express.urlencoded({ extended: false }));

// Basic safe security headers
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  next();
});

// Load catalog & portal seed data safely from public/data.js JSON companion
const dataJsonPath = path.join(__dirname, 'public', 'catalog.json');
let catalogData = { courses: [], schools: [], research: [], events: [], resources: [] };
try {
  catalogData = JSON.parse(fs.readFileSync(dataJsonPath, 'utf8'));
} catch {
  // Loaded when available
}

// In-memory demo sessions (non-sensitive, synthetic portal state)
const activeSessions = new Map();
const admissionsSubmissions = [];

// Synced active baits from HoneyMux 2.0 Digital Bait Studio
let syncedBaits = [];
let lastBaitSyncAt = null;

// Demo portal accounts (synthetic only — never real credentials)
const DEMO_USERS = {
  'demo.student@novacampus.edu': {
    passwordHash: crypto.createHash('sha256').update('NovaCampus2026!').digest('hex'),
    name: 'Maya Lin',
    role: 'Student',
    id: 'NC-2026-4812',
    program: 'B.S. Computer Science & Applied Math',
    term: 'Spring 2026',
    advisor: 'Dr. Elena Vance',
    gpa: '3.84',
    creditsCompleted: 78,
    creditsEnrolled: 16,
    tuitionBalance: '$0.00',
    libraryHolds: 0,
    checkedOutBooks: [
      { title: 'Designing Data-Intensive Applications', author: 'Martin Kleppmann', due: 'May 14, 2026' },
      { title: 'Computer Networks: A Systems Approach', author: 'Peterson & Davie', due: 'May 22, 2026' },
    ],
    enrolledCourses: ['CS-301', 'CS-342', 'MATH-240', 'ARCH-204'],
    assignments: [
      { course: 'CS-301', title: 'Lab 5: Raft Leader Election', due: 'Apr 28, 2026', status: 'In Progress' },
      { course: 'CS-342', title: 'Threat Model Review Memo', due: 'May 2, 2026', status: 'Not Started' },
      { course: 'MATH-240', title: 'Problem Set 7: Markov Chains', due: 'May 5, 2026', status: 'Submitted' },
      { course: 'ARCH-204', title: 'Courtyard Acoustics Field Report', due: 'May 9, 2026', status: 'In Progress' },
    ],
    announcements: [
      { date: 'Apr 22', title: 'Fall 2026 course registration opens May 11 at 8:00 AM' },
      { date: 'Apr 19', title: 'Main Library Atrium extends midnight hours during finals week' },
      { date: 'Apr 14', title: 'Undergraduate Research Symposium abstracts due April 30' },
    ],
  },
  'e.vance@novacampus.edu': {
    passwordHash: crypto.createHash('sha256').update('Faculty2026!').digest('hex'),
    name: 'Dr. Elena Vance',
    role: 'Faculty',
    id: 'NC-FAC-0924',
    program: 'Dept. of Computer Science',
    term: 'Spring 2026',
    advisor: 'Department Chair Office',
    gpa: '—',
    creditsCompleted: 0,
    creditsEnrolled: 12,
    tuitionBalance: '—',
    libraryHolds: 0,
    checkedOutBooks: [
      { title: 'Foundations of Modern Cryptography', author: 'Jonathan Katz', due: 'Jun 1, 2026' },
    ],
    enrolledCourses: ['CS-342', 'CS-415'],
    assignments: [
      { course: 'CS-342', title: 'Grade Midterm Design Reviews (42 submissions)', due: 'Apr 29, 2026', status: 'In Progress' },
      { course: 'CS-415', title: 'Approve Thesis Proposal Abstracts', due: 'May 4, 2026', status: 'In Progress' },
    ],
    announcements: [
      { date: 'Apr 21', title: 'Annual NSF grant reconciliation checklist ready in Research Office' },
      { date: 'Apr 16', title: 'Faculty Senate spring briefing slides published' },
    ],
  },
};

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function redactText(text) {
  return String(text ?? '')
    .replace(/password\s*[=:]\s*[^\s&]+/gi, 'password=[REDACTED]')
    .replace(/bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]')
    .slice(0, 320);
}

// Fire-and-forget telemetry forwarding to HoneyMux 2.0
async function reportToHoneyMux(req, event) {
  if (!AEGIS_KEY) return;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);
  try {
    await fetch(`${HONEYMUX_URL}/api/ingest/site`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Aegis-Key': AEGIS_KEY,
      },
      body: JSON.stringify({
        path: String(event.path || req.path || '/').slice(0, 180),
        method: String(event.method || req.method || 'GET').slice(0, 12),
        payload: event.payload ? redactText(event.payload) : undefined,
        source_ip: getClientIp(req),
        auth_outcome: event.auth_outcome || 'none',
        command_family: event.command_family,
        event_type: event.event_type,
      }),
      signal: controller.signal,
    });
  } catch {
    // Non-blocking: website stays online even if HoneyMux is temporarily stopped
  } finally {
    clearTimeout(timeout);
  }
}

// Pull active digital baits from HoneyMux 2.0 Digital Bait Studio
async function syncActiveBaits() {
  if (!AEGIS_KEY) return;
  try {
    const resp = await fetch(`${HONEYMUX_URL}/api/baits/active`, {
      headers: { 'X-Aegis-Key': AEGIS_KEY },
    });
    if (!resp.ok) return;
    const json = await resp.json();
    if (Array.isArray(json.baits)) {
      syncedBaits = json.baits;
      lastBaitSyncAt = new Date().toISOString();
      console.log(`[HoneyMux] Synced ${syncedBaits.length} active bait asset(s).`);
    }
  } catch {
    // Keep last synced snapshot if unreachable
  }
}

function detectSuspiciousQuery(q) {
  const s = String(q || '');
  const sqli = /('|"|;|--|\bunion\b|\bselect\b|\bor\s+1\s*=\s*1|\bdrop\b|\bsleep\s*\()/i.test(s);
  const xss = /(<\s*script|onerror\s*=|onload\s*=|javascript:|alert\s*\()/i.test(s);
  const traversal = /(\.\.\/|\.\.\\|\/etc\/passwd)/i.test(s);
  if (sqli) return { suspicious: true, type: 'sqli_attempt' };
  if (xss) return { suspicious: true, type: 'xss_attempt' };
  if (traversal) return { suspicious: true, type: 'path_traversal' };
  return { suspicious: false, type: 'catalog_search' };
}

function renderSyntheticBaitResponse(res, bait) {
  const fields = bait.fields || {};
  if (bait.response_format === 'json') {
    res.status(200).json({
      notice: bait.synthetic_notice || 'Synthetic research decoy asset',
      asset: bait.name,
      tracking_id: bait.tracking_token,
      ...fields,
    });
    return;
  }
  if (bait.response_format === 'html_mock') {
    const rows = Object.entries(fields)
      .map(
        ([k, v]) =>
          `<tr><td style="padding:8px 12px;border-bottom:1px solid #e2e8f0;color:#475569;font-family:monospace">${escapeHtml(k)}</td><td style="padding:8px 12px;border-bottom:1px solid #e2e8f0;color:#0f172a;font-family:monospace">${escapeHtml(v)}</td></tr>`,
      )
      .join('');
    res
      .status(200)
      .type('html')
      .send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(bait.name)} · NovaCampus Internal</title></head><body style="font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:48px 24px"><div style="max-width:640px;margin:0 auto;background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:32px"><h1 style="margin:0 0 8px;font-size:20px">${escapeHtml(bait.name)}</h1><p style="margin:0 0 20px;font-size:13px;color:#64748b">${escapeHtml(bait.synthetic_notice || 'Synthetic administrative decoy console')}</p><table style="width:100%;border-collapse:collapse;font-size:13px">${rows}</table></div></body></html>`);
    return;
  }
  const lines = [
    `# ${bait.synthetic_notice || 'SYNTHETIC DECOY CONFIG — NOT REAL CREDENTIALS'}`,
    `# ASSET_ID=${bait.tracking_token}`,
    ...Object.entries(fields).map(([k, v]) => `${k}=${v}`),
  ];
  res.status(200).type('text/plain').send(lines.join('\n'));
}

// Middleware: match dynamic HoneyMux Digital Bait Studio routes first
app.use((req, res, next) => {
  const reqPath = req.path.replace(/\/+$/, '') || '/';
  const matchedBait = syncedBaits.find(
    (b) => (String(b.resource_path || '').replace(/\/+$/, '') || '/') === reqPath,
  );
  if (matchedBait) {
    void reportToHoneyMux(req, {
      path: reqPath,
      method: req.method,
      payload: `GET ${reqPath} (bait ${matchedBait.tracking_token})`,
      event_type: 'bait_asset_interaction',
    });
    renderSyntheticBaitResponse(res, matchedBait);
    return;
  }
  next();
});

// Built-in safe canary routes (active by default for HoneyMux testing)
const BUILTIN_CANARIES = {
  '/.env': {
    name: 'Legacy Environment Config',
    tracking_token: 'NC-CANARY-ENV',
    response_format: 'text',
    synthetic_notice: 'SYNTHETIC HONEYMUX CANARY — FICTIONAL VALUES ONLY',
    fields: {
      APP_ENV: 'staging-decoy',
      DB_HOST: 'db-decoy.internal.invalid',
      DB_USER: 'canary_reader',
      DB_PASS: 'FAKE_CANARY_TOKEN_DO_NOT_USE',
      AWS_ACCESS_KEY_ID: 'AKIAEXAMPLECANARY000',
    },
  },
  '/admin': {
    name: 'NovaCampus Legacy Admin Console',
    tracking_token: 'NC-CANARY-ADMIN',
    response_format: 'html_mock',
    synthetic_notice: 'Restricted administrative console (synthetic decoy route)',
    fields: {
      status: 'locked',
      region: 'campus-dmz-01',
      auth_mode: 'sso-required',
    },
  },
  '/wp-admin': {
    name: 'Legacy CMS Login',
    tracking_token: 'NC-CANARY-WP',
    response_format: 'html_mock',
    synthetic_notice: 'Legacy CMS portal (synthetic decoy route)',
    fields: { cms: 'archived-wordpress', access: 'denied' },
  },
  '/backups/db.sql': {
    name: 'Synthetic SQL Snapshot Manifest',
    tracking_token: 'NC-CANARY-SQL',
    response_format: 'json',
    synthetic_notice: 'Synthetic database backup manifest (zero real records)',
    fields: { archive: 'novacampus_demo_2025.sql.gz', rows: 0, classification: 'decoy' },
  },
  '/api/v1/users': {
    name: 'Directory API Canary',
    tracking_token: 'NC-CANARY-USERS',
    response_format: 'json',
    synthetic_notice: 'Synthetic directory endpoint (zero real user PII)',
    fields: { count: 0, records: [], notice: 'authorized-audit-only' },
  },
};

app.use((req, res, next) => {
  const reqPath = req.path.replace(/\/+$/, '') || '/';
  const canary = BUILTIN_CANARIES[reqPath];
  if (canary) {
    void reportToHoneyMux(req, {
      path: reqPath,
      method: req.method,
      payload: `Probe on ${reqPath} (${canary.tracking_token})`,
      event_type: 'secrets_canary_access',
    });
    renderSyntheticBaitResponse(res, canary);
    return;
  }
  next();
});

// --------------------------- Real Portal APIs ---------------------------

app.get('/api/status', (_req, res) => {
  res.json({
    ok: true,
    service: 'NovaCampus University Portal',
    honeymux_configured: Boolean(AEGIS_KEY),
    synced_bait_count: syncedBaits.length,
    last_bait_sync_at: lastBaitSyncAt,
  });
});

app.get('/api/catalog', (_req, res) => {
  res.json(catalogData);
});

app.get('/api/catalog/search', (req, res) => {
  const q = String(req.query.q || '').trim().slice(0, 160);
  const school = String(req.query.school || 'all').trim();
  const level = String(req.query.level || 'all').trim();

  const check = detectSuspiciousQuery(q);
  void reportToHoneyMux(req, {
    path: '/catalog/search',
    method: 'GET',
    payload: q ? `q=${q}` : 'catalog browse',
    event_type: check.suspicious ? check.type : 'catalog_search',
  });

  const ql = q.toLowerCase();
  const matches = (catalogData.courses || []).filter((c) => {
    if (school !== 'all' && c.school !== school) return false;
    if (level !== 'all' && c.level !== level) return false;
    if (!ql) return true;
    return (
      c.code.toLowerCase().includes(ql) ||
      c.title.toLowerCase().includes(ql) ||
      c.instructor.toLowerCase().includes(ql) ||
      c.department.toLowerCase().includes(ql) ||
      c.summary.toLowerCase().includes(ql)
    );
  });

  res.json({
    query: q,
    total: matches.length,
    courses: matches,
  });
});

app.post('/api/portal/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase().slice(0, 120);
  const password = String(req.body?.password || '');

  if (!email || !password) {
    res.status(400).json({ error: 'Please enter both your university email and password.' });
    return;
  }

  const user = DEMO_USERS[email];
  const candidateHash = crypto.createHash('sha256').update(password).digest('hex');
  const valid = Boolean(user && user.passwordHash === candidateHash);

  // Never send raw passwords to HoneyMux — only outcome + redacted identifier
  void reportToHoneyMux(req, {
    path: '/portal/login',
    method: 'POST',
    payload: valid ? `Portal sign-in success for ${email}` : `Failed credential attempt for ${email}`,
    auth_outcome: valid ? 'success' : 'failed',
    event_type: valid ? 'portal_login_success' : 'auth_failed',
  });

  if (!valid) {
    res.status(401).json({
      error: 'Unrecognized email or password. Demo accounts are listed below the form.',
    });
    return;
  }

  const token = crypto.randomBytes(24).toString('hex');
  activeSessions.set(token, email);
  const { passwordHash: _omit, ...profile } = user;
  res.json({ token, profile });
});

app.post('/api/portal/logout', (req, res) => {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  if (token) activeSessions.delete(token);
  res.json({ ok: true });
});

app.post('/api/admissions/inquire', (req, res) => {
  const fullName = String(req.body?.fullName || '').trim().slice(0, 100);
  const email = String(req.body?.email || '').trim().slice(0, 120);
  const program = String(req.body?.program || '').trim().slice(0, 100);
  const visitType = String(req.body?.visitType || 'In-person tour').trim().slice(0, 60);
  const note = String(req.body?.note || '').trim().slice(0, 400);

  if (!fullName || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.status(400).json({ error: 'Please provide your full name and a valid email address.' });
    return;
  }

  const refId = `ADM-${Math.floor(100000 + Math.random() * 900000)}`;
  admissionsSubmissions.push({ refId, fullName, email, program, visitType, note, createdAt: new Date().toISOString() });

  void reportToHoneyMux(req, {
    path: '/admissions/inquire',
    method: 'POST',
    payload: `Inquiry ${refId} for ${program || 'General Admissions'}`,
    event_type: 'admissions_inquiry',
  });

  res.status(201).json({
    ok: true,
    reference_id: refId,
    message: `Thank you, ${fullName}. Our admissions office received your ${visitType.toLowerCase()} request (${refId}).`,
  });
});

// Static assets
app.use(express.static(path.join(__dirname, 'public')));

// Catch suspicious path traversal or scanner probes cleanly
app.get('*', (req, res) => {
  if (/(\.\.|etc\/passwd|phpmyadmin|git\/config|xmlrpc\.php)/i.test(req.originalUrl)) {
    void reportToHoneyMux(req, {
      path: req.path,
      method: req.method,
      payload: `Suspicious probe on ${req.path}`,
      event_type: 'path_traversal',
    });
    res.status(404).type('text/plain').send('Not Found');
    return;
  }
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`NovaCampus University running on http://localhost:${PORT}`);
  if (AEGIS_KEY) {
    console.log(`[HoneyMux] Connected to ${HONEYMUX_URL}`);
    void syncActiveBaits();
    setInterval(() => void syncActiveBaits(), BAIT_SYNC_INTERVAL_MS);
  } else {
    console.log('[HoneyMux] AEGIS_KEY not set — running standalone (copy .env.example to .env to connect).');
  }
});
