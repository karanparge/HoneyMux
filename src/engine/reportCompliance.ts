import type { ReportComplianceItem } from '../types/deception.ts';

export const REPORT_COMPLIANCE_MATRIX: ReportComplianceItem[] = [
  {
    section: '§4.1 & §4.2 — Event Collection & Normalization',
    requirement: 'Collect sensor logs, persistent HMAC pseudonymize source IPs, strict UTC validation, quarantine corrupt JSONL.',
    status: 'implemented',
    module: 'src/engine/eventCollector.ts · src/server/crypto.ts · python_lab/src/event_collector.py',
    note: 'Live collector normalizes OpenCanary, Cowrie, Web API webhooks, and live /trap/* canary hits using LAB_PSEUDONYM_SALT.',
  },
  {
    section: '§4.3 & §2.3 — Feature Engineering & Transitions',
    requirement: 'Sliding window rates, unique services, auth failure ratio, path diversity, exploit hits, command families, stage transitions, depth.',
    status: 'implemented',
    module: 'src/engine/featureExtractor.ts · python_lab/src/feature_extractor.py',
    note: 'All 12 numerical ML features plus dominant stage transitions and missing-data indicators computed per session.',
  },
  {
    section: '§4.4 & §3.3 — ML Behaviour Profiling & CSV Training',
    requirement: 'Compare rule baseline against trained ML models (GBDT, Logistic Regression) + K-Means anomaly detection + real CSV training.',
    status: 'implemented',
    module: 'src/engine/mlModel.ts · src/engine/csvTrainer.ts · python_lab/src/train_model.py',
    note: 'Supports reproducible benchmark training AND live CSV dataset upload with disjoint family_id leakage checks.',
  },
  {
    section: '§4.5 & §2.4 — Versioned Context & Consistency Engine',
    requirement: 'Zone, criticality, alert severity, CPU/RAM limits, banner coherence, OS realism, canary integrity, egress drift.',
    status: 'implemented',
    module: 'src/engine/contextRegistry.ts · src/engine/consistencyEngine.ts · python_lab/src/context_registry.py',
    note: 'Auto-versioned PostgreSQL snapshots paired with automated Decoy Consistency audits and SAFE_FALLBACK_CONTEXT.',
  },
  {
    section: '§4.6 & §4.7 — Intelligent Weighted Selection S(h|b,c)',
    requirement: 'Weighted scoring with allowlist, real health probes, CPU caps, egress isolation, and Scope Gate 5.6 filters.',
    status: 'implemented',
    module: 'src/engine/selectionPolicy.ts · src/server/services/healthProber.ts · python_lab/src/selection_policy.py',
    note: 'Interactive counterfactual sliders in Policy Studio plus live HTTP/TCP health probe latency tracking.',
  },
  {
    section: '§4.8 & §9.2 — RBAC Auth & Governance',
    requirement: 'Role-controlled access to policy mutations, telemetry, and audit history; hashed webhook keys; rate limiting.',
    status: 'implemented',
    module: 'src/middleware/auth.ts · src/middleware/rateLimit.ts · src/db/schema.ts',
    note: 'Firebase Auth JWT verification with Admin/Analyst/Viewer roles persisted in PostgreSQL.',
  },
  {
    section: '§4.9 & §5.3 — Explainable Transactional Audit Ledger',
    requirement: 'Reason codes, candidates, rejection reasons, policy version, and SHA-256 hash chaining.',
    status: 'implemented',
    module: 'src/engine/auditLogger.ts · src/server/services/auditService.ts · python_lab/src/audit_logger.py',
    note: 'O(1) sequential PostgreSQL hash-chain append with ordered integrity verifier and non-destructive tamper self-test.',
  },
  {
    section: '§6.2–§6.6 — Baselines, Ablations & Leakage Control',
    requirement: 'Compare B1–B4 vs P with Precision/Recall/F1, Confusion Matrix, 95% CIs, and zero split leakage.',
    status: 'implemented',
    module: 'src/engine/evaluator.ts · python_lab/src/evaluate.py',
    note: 'Complete offline and web-based evaluation suites synced strictly to shipped modules.',
  },
  {
    section: '§4.1.B — Offline Docker Decoy Lab',
    requirement: 'Runnable Cowrie, OpenCanary, and Vulnerable Web API containers inside an isolated Docker bridge.',
    status: 'implemented',
    module: 'python_lab/docker-compose.yml · python_lab/decoys/vuln_api/Dockerfile · python_lab/decoys/vuln_api/app.py',
    note: 'Every script and Dockerfile referenced in docker-compose.yml is now shipped and verified in the export bundle.',
  },
];
