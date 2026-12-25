import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { Router } from 'express';
import { ingestEventAndEvaluate } from '../services/pipelineService.ts';

export const novacampusPreviewRouter = Router();

const publicDir = path.resolve(process.cwd(), 'novacampus-portal', 'public');
const catalogJsonPath = path.join(publicDir, 'catalog.json');

interface CourseRecord {
  code: string;
  title: string;
  school: string;
  department: string;
  level: string;
  credits: number;
  instructor: string;
  schedule: string;
  seats: string;
  summary: string;
  prerequisites: string;
  syllabus: string[];
}

interface CatalogPayload {
  schools: unknown[];
  courses: CourseRecord[];
  research: unknown[];
  events: unknown[];
  resources: unknown[];
}

function loadCatalog(): CatalogPayload {
  try {
    return JSON.parse(fs.readFileSync(catalogJsonPath, 'utf8')) as CatalogPayload;
  } catch {
    return { schools: [], courses: [], research: [], events: [], resources: [] };
  }
}

const DEMO_USERS: Record<string, Record<string, unknown> & { passwordHash: string }> = {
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

function detectSuspiciousQuery(q: string): { suspicious: boolean; type: string } {
  if (/('|"|;|--|\bunion\b|\bselect\b|\bor\s+1\s*=\s*1|\bdrop\b|\bsleep\s*\()/i.test(q)) {
    return { suspicious: true, type: 'sqli_attempt' };
  }
  if (/(<\s*script|onerror\s*=|onload\s*=|javascript:|alert\s*\()/i.test(q)) {
    return { suspicious: true, type: 'xss_attempt' };
  }
  if (/(\.\.\/|\.\.\\|\/etc\/passwd)/i.test(q)) {
    return { suspicious: true, type: 'path_traversal' };
  }
  return { suspicious: false, type: 'catalog_search' };
}

function getSourceIp(req: express.Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket.remoteAddress || '127.0.0.1';
}

novacampusPreviewRouter.get('/api/status', (_req, res) => {
  res.json({
    ok: true,
    service: 'NovaCampus University Portal (Live Preview)',
    honeymux_configured: true,
    mode: 'embedded_preview',
  });
});

novacampusPreviewRouter.get('/api/catalog', (_req, res) => {
  res.json(loadCatalog());
});

novacampusPreviewRouter.get('/api/catalog/search', (req, res) => {
  const q = String(req.query.q || '').trim().slice(0, 160);
  const school = String(req.query.school || 'all').trim();
  const level = String(req.query.level || 'all').trim();
  const check = detectSuspiciousQuery(q);

  if (check.suspicious) {
    void ingestEventAndEvaluate({
      websiteId: 'novacampus_preview',
      websiteName: 'NovaCampus University',
      sourceLabel: 'aegis_middleware',
      sourceIp: getSourceIp(req),
      path: '/catalog/search',
      method: 'GET',
      payload: `q=${q.slice(0, 200)}`,
      eventType: check.type,
      targetService: 'http_api',
      decoyId: 'vuln_web_api',
    }).catch(() => {});
  }

  const catalog = loadCatalog();
  const ql = q.toLowerCase();
  const matches = catalog.courses.filter((c) => {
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

  res.json({ query: q, total: matches.length, courses: matches });
});

novacampusPreviewRouter.post('/api/portal/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase().slice(0, 120);
  const password = String(req.body?.password || '');

  if (!email || !password) {
    res.status(400).json({ error: 'Please enter both your university email and password.' });
    return;
  }

  const user = DEMO_USERS[email];
  const candidateHash = crypto.createHash('sha256').update(password).digest('hex');
  const valid = Boolean(user && user.passwordHash === candidateHash);

  void ingestEventAndEvaluate({
    websiteId: 'novacampus_preview',
    websiteName: 'NovaCampus University',
    sourceLabel: 'aegis_middleware',
    sourceIp: getSourceIp(req),
    path: '/portal/login',
    method: 'POST',
    payload: valid ? `Portal sign-in success for ${email}` : `Failed credential attempt for ${email}`,
    authOutcome: valid ? 'success' : 'failed',
    eventType: valid ? 'portal_login_success' : 'auth_failed',
    targetService: 'http_api',
    decoyId: 'opencanary_low',
  }).catch(() => {});

  if (!valid) {
    res.status(401).json({
      error: 'Unrecognized email or password. Demo accounts are listed below the form.',
    });
    return;
  }

  const token = crypto.randomBytes(24).toString('hex');
  const { passwordHash: _omit, ...profile } = user;
  res.json({ token, profile });
});

novacampusPreviewRouter.post('/api/portal/logout', (_req, res) => {
  res.json({ ok: true });
});

novacampusPreviewRouter.post('/api/admissions/inquire', (req, res) => {
  const fullName = String(req.body?.fullName || '').trim().slice(0, 100);
  const email = String(req.body?.email || '').trim().slice(0, 120);
  const visitType = String(req.body?.visitType || 'In-person tour').trim().slice(0, 60);

  if (!fullName || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.status(400).json({ error: 'Please provide your full name and a valid email address.' });
    return;
  }

  const refId = `ADM-${Math.floor(100000 + Math.random() * 900000)}`;
  res.status(201).json({
    ok: true,
    reference_id: refId,
    message: `Thank you, ${fullName}. Our admissions office received your ${visitType.toLowerCase()} request (${refId}).`,
  });
});

// Serve static NovaCampus frontend files (ensures trailing slash redirects cleanly)
novacampusPreviewRouter.get('/', (req, res, next) => {
  if (!req.originalUrl.endsWith('/')) {
    res.redirect(301, `${req.baseUrl}/`);
    return;
  }
  next();
});
novacampusPreviewRouter.use(express.static(publicDir));
novacampusPreviewRouter.get('*', (_req, res) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});
