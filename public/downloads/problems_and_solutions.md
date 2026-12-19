# Cyber Deception Platform — Problems & Solutions

## 1. Backend, Persistence & Security Gaps

| Problem | Solution |
|---|---|
| **No real database:** `docker-compose.yml` and `db/schema.sql` define PostgreSQL, but `server.ts` (1,591 lines in one file) completely ignores `DATABASE_URL`. It rewrites a 625 KB `data/lab_state.json` synchronously on every request via `fs.writeFileSync`—which loses data on restarts/scaling and blocks the event loop. | Connect real PostgreSQL (Cloud SQL) using parameterized SQL / Drizzle ORM with JSONB support, and split `server.ts` into modular `routes/`, `services/`, `db/`, and `middleware/` layers. |
| **No authentication or RBAC:** Every API route (`/api/policy`, `/api/websites`, `/api/lab/reset`, `/api/context`) is completely public. Section 4.8 & 9.2 of your report require role-controlled access to logs and policy controls. | Add Firebase Authentication with server-side JWT verification and Admin / Analyst / Viewer role-based access control on all protected API routes. |
| **Weak crypto & hardcoded secrets:** Default website integration keys (`aegis_live_98f21a4c`, etc.) are hardcoded in source, and the IP pseudonymization HMAC salt falls back to `process.pid`—meaning attacker pseudonyms break every time the server restarts. | Generate random keys via `crypto.randomBytes(24)`, store only SHA-256 hashes with key rotation/revocation, and use a persistent `LAB_PSEUDONYM_SALT` env secret. |
| **Fake health probes & missing orchestration:** `/api/context/health-probe` only updates a timestamp instead of actually checking endpoints, and there's no real live decoy/canary router to capture genuine HTTP/API probes inside the deployed app. | Run real HTTP/TCP health checks with timeout/latency tracking (auto-excluding failed decoys via `GATE_HEALTH_FAIL`) and add live sandboxed trap routes (`/trap/wp-admin`, `/trap/.env`, `/trap/api/v1/users`, `/trap/admin/login`). |
| **No rate limiting or input hardening** on `/api/ingest/site` and probe endpoints. | Add sliding-window rate limiting (HTTP 429), strict JSON schema/URL/enum validation, payload size limits, and security headers. |

## 2. Report & Academic Alignment Gaps

| Problem | Solution |
|---|---|
| **Missing "Decoy Consistency" engine:** Your cover title highlights *Decoy Consistency*, yet there is no automated engine checking banner/header consistency, OS/service fingerprint drift, credential-canary integrity, or realistic response coherence across decoys. | Build an automated Decoy Consistency Engine auditing HTTP header/banner coherence, OS/service fingerprint realism, canary-token integrity, egress-policy drift, and context freshness. |
| **Unfinished `python_lab/` claims:** Your compliance matrix references `context_registry.py` and `evaluate.py`, but neither file exists in `python_lab/src/`. Also, `data/lab_state.json`, `logs/audit_decisions.jsonl`, and `__pycache__/` are committed to Git. | Add the missing `context_registry.py`, `evaluate.py`, and `vuln_api` Dockerfile/app, sync the compliance matrix strictly to real files, and add runtime/bytecode files to `.gitignore`. |
| **Synthetic-only ML inside the web app:** The GBDT/LogReg trainer only uses generated Gaussian distributions (no real CSV upload/training for CIC-IDS2018 / UNSW-NB15 / custom logs in the UI). | Add in-app CSV dataset upload & training supporting CIC-IDS2018/UNSW-NB15 schemas with strict disjoint `family_id` leakage checks, confusion matrix, macro-F1, and DB model versioning. |
| **Title mismatch in your report:** Page 1 says *"Towards Self-Auditing Cyber Deception: Behavioral Intelligence, Decoy Consistency and Adaptive Honeypot Management"*, while Pages 2, 4, and 5 use *"Context-Aware Adaptive Cyber Deception Using Attacker Behaviour Profiling And Intelligent Honeypot Selection"*. Worth aligning before Stage II. | Standardize one single authoritative dissertation title across the cover page, certificates, abstract, README, and app metadata before Stage II. |

## 3. UI & Visual Experience

| Problem | Solution |
|---|---|
| Right now it looks like a flat, light-mode admin template (`bg-slate-50`, basic SVG polylines, dense white tables). For a cyber deception dissertation defense, it needs a commanding, dark tactical SOC Command Center aesthetic with crisp data density, interactive attack-to-decoy flow visualization, real-time telemetry replay, confusion-matrix/ablation visuals, and interactive policy simulation. | Redesign into a high-contrast dark tactical SOC Command Center with a live Attack-to-Decoy Topology Map, Kill-Chain Timeline, Explainable Decision Inspector, Consistency Auditor, ML Heatmap, B1–B4/ablation charts, and interactive policy sliders. |

---

## Proposed Redesign (Deployment-Ready)
1. **Persistent, Secured Backend:** Real cloud persistence (**PostgreSQL (Cloud SQL) + Firebase Auth** with Admin/Analyst/Viewer roles), modularized `server.ts` into clean routes/services, hashed random keys, persistent HMAC pseudonymization, rate limiting, and live decoy trap routes (`/trap/wp-admin`, `/trap/.env`, `/trap/api/v1/users`, etc.) capturing real requests straight into the adaptive pipeline.
2. **True Self-Auditing + Decoy Consistency Engine:** Automated consistency checks (header/banner fingerprint coherence, canary-token integrity, egress-policy drift, stale-context detection) alongside live endpoint health checks and the SHA-256 tamper-evident ledger.
3. **Upgraded ML & Evaluation Lab:** Real CSV dataset upload & training right in the browser (plus the reproducible benchmark generator), strict disjoint `family_id` leakage checks, live `S(h|b,c)` weight sandboxing, B1–B4 baseline & 3-way ablation charts, and a complete `python_lab/` export bundle (including the missing `context_registry.py`, `evaluate.py`, and real `vuln_api` decoy Dockerfile).
4. **Overhauled Command-Center UI:** High-contrast dark SOC interface with a live Attack-to-Decoy Topology Map, Kill-Chain Timeline, Explainable Decision Inspector, Consistency Auditor, ML Lab, Policy Studio, Evaluation Suite, and Monitored Sites hub.
