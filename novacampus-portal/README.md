# NovaCampus University — Standalone Website & HoneyMux 2.0 Target

NovaCampus is a realistic, full-featured university website and student portal built for authorized local testing and demonstrations with **HoneyMux 2.0**.

## Features
- **Public University Website**: Hero quadrangle, academic schools, research institutes, upcoming events, campus life, and admissions overview.
- **Interactive Course Catalog & Search**: Filterable 18-course catalog with syllabus drawers and live search (`/api/catalog/search`) that safely reports suspicious query patterns to HoneyMux.
- **Student & Faculty Portal**: Realistic SSO-style login (`/portal/login`) with demo accounts that unlocks a live enrolled-courses dashboard, assignments, and library records.
- **Admissions Inquiry Form**: Validated campus visit and program inquiry form (`/api/admissions/inquire`).
- **Digital Bait Studio Sync**: Automatically fetches active synthetic baits from HoneyMux (`GET /api/baits/active`) and serves them safely at their configured paths.

## Quick Local Setup

1. **Install dependencies**
   ```bash
   npm install
   ```

2. **Configure environment**
   ```bash
   cp .env.example .env
   ```
   Open `.env` and paste your HoneyMux integration key (`AEGIS_KEY`) generated in **HoneyMux → Websites & RBAC → Add Website**.

3. **Run NovaCampus**
   ```bash
   npm start
   ```
   Visit `http://localhost:4000`.

## Demo Portal Accounts
- **Student**: `demo.student@novacampus.edu` / `NovaCampus2026!`
- **Faculty**: `e.vance@novacampus.edu` / `Faculty2026!`

## Safety & Privacy
- Passwords entered on the login page are **never** transmitted to HoneyMux — only the outcome (`failed` or `success`) and metadata are logged.
- Search inputs are strictly escaped on both server and client; no SQL or script payloads are ever executed.
- All synced digital baits contain synthetic placeholder records only.
