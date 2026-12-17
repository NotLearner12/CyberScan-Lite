# CyberScan Lite

**Analyze a file before opening it.**

CyberScan Lite helps users assess unfamiliar files before opening them. It combines lightweight local checks with hash-reputation data and explains the evidence behind each result.

## Overview

CyberScan Lite is a web application for file-safety assessment. Its backend combines local checks with reputation data from four external providers, then presents a cautious verdict and the evidence behind it.

The repository is ready for local development and portfolio review. Hosted deployment, durable storage, and production sign-in still require configuration and end-to-end verification. CyberScan Lite never executes uploaded files or detonates them in a sandbox, and its results cannot guarantee that a file is safe.

## Key Features

- Single-file Quick Scan with a 100 MiB upload limit
- MD5, SHA-1, and SHA-256 calculation for uploaded files
- SHA-256-only reputation checks without uploading a file
- Lightweight, explainable local static analysis
- Cache-first hash reputation aggregation
- VirusTotal, MalwareBazaar, Hybrid Analysis, and CIRCL Hashlookup integrations
- CIRCL KnownMalicious context handling
- Normalized provider evidence matrix and explainable verdicts
- One active Quick Scan request at a time within the browser session
- Scan History with a seven-day visible window
- Downloadable PDF reports available for 60 days
- Dashboard scan-distribution and provider-usage summaries
- Manual dashboard, history, and downloads refresh behavior
- Centralized user-facing security terminology
- Backend and frontend automated tests
- Optional GitHub, Google, and LinkedIn sign-in with private scan ownership
- Local SQLite/filesystem storage for development, with Postgres and S3-compatible storage for hosted use

## What CyberScan Lite Is / Is Not

CyberScan Lite brings file fingerprints, lightweight static indicators, and known reputation evidence together to help users make a more informed decision before opening a file.

It is **not**:

- An antivirus or endpoint-protection replacement
- A guarantee that a file is safe or malicious
- A dynamic-analysis or malware-detonation sandbox
- A system that executes uploaded content
- A full forensic or enterprise threat-intelligence platform

`not_found`, provider outages, and zero detections are inconclusive; none of them proves that a file is safe.

## Architecture

```text
Frontend:  React + Vite
              |
              v
Backend:   FastAPI + Python
           |       |        |
           v       v        v
        SQLite or Postgres  Provider APIs  Local files or private S3 storage
        history and cache   hash lookups   PDF reports

Providers: VirusTotal | MalwareBazaar | Hybrid Analysis | CIRCL Hashlookup
```

File-upload flow:

```text
User uploads one file
  -> backend validates and performs a bounded read
  -> MD5, SHA-1, and SHA-256 are calculated
  -> local static checks run
  -> cached or live hash reputation is collected
  -> verdict and evidence are produced
  -> scan is stored for history and reporting
```

SHA-256 hash flow:

```text
User enters one SHA-256 value
  -> backend validates and normalizes the hash
  -> cached or live reputation providers are queried
  -> verdict and provider evidence are produced
  -> result is stored for history and reporting
```

Hash-only checks do not run local file analysis because no file content is available.

## Tech Stack

- **Frontend:** React 19, Vite, JavaScript, CSS
- **Backend:** FastAPI, Python, Pydantic, Uvicorn
- **HTTP integration:** Requests
- **Database:** SQLite locally; PostgreSQL when `DATABASE_URL` is configured
- **PDF reports:** ReportLab
- **Testing:** Pytest and Node's built-in test runner
- **Code quality:** ESLint and Vite production builds

## Reputation Providers

CyberScan Lite maps provider responses into a consistent evidence format. Files are hashed locally, and providers receive hash lookups rather than uploaded or detonated files.

| Provider | Current role |
| --- | --- |
| VirusTotal | Multi-engine reputation and detection evidence |
| MalwareBazaar | Known-malware repository matching |
| Hybrid Analysis | Lookup of prior sandbox/report intelligence by hash; no file upload |
| CIRCL Hashlookup | Known-file context and KnownMalicious evidence |

Providers may report a match, no match, an outage, rate limiting, an authentication error, or a disabled state. A failed lookup or missing reputation data never becomes a clean verdict.

## Quick Scan Modes

### File Upload

- Accepts one supported file at a time
- Enforces a 100 MiB maximum using a bounded `max_size + 1` read
- Rejects empty files, shortcut files, and extensions outside the current allowlist
- Calculates MD5, SHA-1, and SHA-256 fingerprints
- Runs local static analysis and hash reputation checks

Local analysis checks for extension and signature mismatches, deceptive double extensions, suspicious filenames and commands, Windows executable indicators, Office macro structures, runnable archive contents, and contextual byte entropy. Each finding includes a severity and explanation. These checks provide indicators, not certainty that malware is present.

### SHA-256 Hash Reputation

- Accepts exactly one 64-character SHA-256 value
- Performs provider reputation checks only
- Does not upload a file
- Does not perform local file analysis
- Stores the result so it can appear in history and reports

The backend also exposes a general hash-reputation route for valid MD5, SHA-1, or SHA-256 values, while the Quick Scan interface intentionally accepts SHA-256 only.

## Dashboard

The Dashboard provides:

- A scan-distribution summary based on stored verdicts
- A provider-usage readiness panel
- Today-only API-call and cache-hit counts
- Provider configuration and last-activity context

Dashboard data loads initially and refreshes only when the user presses Refresh. It does not poll providers or call external provider APIs directly.

## History and Reports

- Local development uses SQLite and local report files. Hosted mode can use managed Postgres and a private S3-compatible bucket.
- Each new scan belongs to the account that created it; history, dashboard counts, and report downloads require that account's session.
- Pre-login legacy scans have no owner and are not shown to newly signed-in users. They are not automatically assigned by matching email or filename.
- Scan History shows records within the configured seven-day retention window.
- The Downloads area lists report-eligible scans within the configured 60-day window.
- PDF reports are generated through the backend and clearly distinguish file scans from hash-only checks.
- Hash-only reports explicitly state that local file analysis was not performed.

Generated databases and PDF reports are local runtime artifacts and are excluded from Git.

## Provider Usage / API Tracking

The backend records sanitized events for provider lookups and cache activity. The Dashboard summarizes provider readiness, API calls, cache hits, configuration, and recent activity. When exact quota data is unavailable, it says so.

Provider usage is internal operational metadata. The Dashboard never receives API keys, raw provider responses, or environment-file contents.

## Local Setup

Prerequisites:

- Python 3.10 or newer
- Node.js and npm
- Git

Clone the repository and enter the project root:

```powershell
git clone https://github.com/NotLearner12/CyberScan-Lite.git
cd CyberScan-Lite
```

Create the backend environment:

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item ..\.env.example .env
```

Configure the copied `backend/.env` locally. Never commit that file.

Install the frontend dependencies in a separate terminal:

```powershell
cd frontend
npm install
```

## Learning Materials

The [`learning/`](learning/README.md) directory contains tiered FastAPI and backend practice material kept alongside the project for reconstruction-based learning.

## Hosted Deployment

The intended hosted layout is a Vercel frontend, a Render FastAPI web service, managed PostgreSQL for application records, and a private S3-compatible bucket for generated reports. Deployment is not complete until the backend, storage, OAuth, and browser-session flows have been configured and tested.

Current Vercel smoke-test deployment:

- Frontend: <https://cyberscan-lite.vercel.app>
- FastAPI backend: <https://cyberscan-lite-api.vercel.app>

The Vercel backend currently validates the API entry point, health endpoint, and interactive documentation. It uses ephemeral `/tmp` storage and is not yet suitable for durable scans, reports, OAuth, or 100 MiB file uploads.

For the backend service in this monorepo, use these Render settings:

| Setting | Value |
| --- | --- |
| Service type | Web Service |
| Root Directory | `backend` |
| Runtime | Python |
| Build Command | `pip install -r requirements.txt` |
| Start Command | `uvicorn main:app --host 0.0.0.0 --port $PORT` |

Create and configure durable storage before relying on hosted history or reports. The backend supports `DATABASE_URL` for PostgreSQL and `REPORT_STORAGE_BACKEND=s3` for private S3-compatible report storage. Do not use local SQLite or local report files as production persistence on an ephemeral service filesystem. Review the hosting and storage plan before creating paid resources.

Set production secrets in the hosting provider's environment settings—not in Git or the frontend. After the Render service has a URL, configure `BACKEND_PUBLIC_URL`, `FRONTEND_ORIGIN`, and the exact `CORS_ORIGINS`; register OAuth callback URLs in the corresponding provider applications using `https://<render-service>/auth/callback/<provider>`. Set secure HTTPS cookie options and verify sign-in on the real domains. Then set `VITE_API_BASE_URL` in Vercel to the Render HTTPS URL and redeploy the frontend.

Before connecting users, verify `/health`, OAuth login and logout, cross-origin session cookies, per-user scan/history/report isolation, hash-only behavior, provider failure statuses, and the 100 MiB upload boundary. A Render Web Service has a public URL, so protected application routes must enforce authentication and ownership even when the frontend is public.

## Environment Variables

The root `.env.example` documents provider, sign-in, and durable storage configuration without containing private credentials:

- `VIRUSTOTAL_API_KEY`
- `MALWAREBAZAAR_AUTH_KEY`
- `HYBRID_ANALYSIS_API_KEY`
- `HYBRID_ANALYSIS_BASE_URL`
- `CIRCL_HASHLOOKUP_BASE_URL`
- `DATABASE_URL`
- `REPORT_STORAGE_BACKEND`
- `REPORTS_S3_BUCKET`, `REPORTS_S3_REGION`, and optional S3 endpoint/credentials/prefix

CIRCL Hashlookup is a public lookup service and does not require an API key. Missing keyed-provider credentials are reported as disabled or not configured rather than causing the application to expose or invent configuration values.

For local sign-in, set a long, random `AUTH_SESSION_SECRET` and configure at least one provider's client ID and secret in the backend environment. Register the corresponding OAuth callback URL, for example `http://localhost:8000/auth/callback/github` (or `/google` or `/linkedin`). Set `FRONTEND_ORIGIN`, `BACKEND_PUBLIC_URL`, and `CORS_ORIGINS` to the actual origins. No provider credentials belong in the Vite frontend or Git.

The frontend reads `VITE_API_BASE_URL` at build time. In local development it defaults to `http://localhost:8000`; a hosted frontend needs the deployed backend URL.

The authentication routes and ownership checks are part of the codebase, but production sign-in is not ready until OAuth applications, HTTPS cookie settings, CORS, and per-user access have been tested on the deployed domains. A public frontend must not be connected to scan, history, or report endpoints until those checks pass.

For production, HTTPS and `AUTH_COOKIE_SECURE=true` are required. A Vercel frontend and an API on an unrelated domain may have cross-site cookie restrictions; use same-site custom domains (for example, app and API subdomains of one domain) before relying on browser sessions. `AUTH_COOKIE_SAMESITE=none` requires Secure cookies and is not a substitute for testing third-party-cookie behavior. A Vercel Function alone is not a suitable drop-in host for the current 100 MiB scan flow.

For durable hosted data, set `DATABASE_URL` to managed Postgres and `REPORT_STORAGE_BACKEND=s3` with a private S3-compatible bucket. For AWS S3, set its region and credentials (or use the host's role credentials) and leave the endpoint URL empty; for an S3-compatible service, set its endpoint URL and access credentials. Keep the bucket private: report downloads stream through FastAPI only after the scan owner is checked. The backend creates its tables at startup.

To migrate an existing local database, stop the backend, back up the SQLite file, set the destination `DATABASE_URL` in the backend runtime environment, then run from `backend/`:

```powershell
python scripts/migrate_sqlite_to_postgres.py --source ..\database\cyberscan.db
```

The migration command refuses a non-empty Postgres destination and copies records, cache, account identities, and sessions while preserving IDs. Existing PDFs are generated from scan records; after object storage is enabled, the next report download stores the generated PDF in the private bucket.

Report listings stop showing records after the configured 60-day window, but the application does not delete old S3 objects. Configure a bucket lifecycle rule if stored PDFs must be removed automatically after that window.

## Running the App

Start the backend from `backend/` with the virtual environment activated:

```powershell
uvicorn main:app --reload
```

Start the frontend from `frontend/` in another terminal:

```powershell
npm run dev
```

Local addresses:

- Frontend: <http://localhost:5173>
- Backend: <http://127.0.0.1:8000>
- Interactive API documentation: <http://127.0.0.1:8000/docs>

## Running Tests

Backend:

```powershell
cd backend
.\venv\Scripts\Activate.ps1
pytest
python -m compileall .
```

Frontend:

```powershell
cd frontend
npm test
npm run lint
npm run build
```

## Security Notes

- Keep provider API keys on the backend.
- Never commit `.env`, SQLite database files, generated reports, virtual environments, dependency folders, caches, or build output.
- Treat hash reputation as evidence, not proof.
- `not_found` does not mean safe.
- An unavailable or disabled provider does not mean safe.
- Zero detections do not guarantee that a file is clean.
- Do not open a suspicious file solely because CyberScan Lite produced a low-risk or inconclusive result.

## Limitations

- Files are not executed or dynamically detonated.
- No result guarantees that a file is safe.
- Provider outages, authentication problems, and rate limits can reduce available evidence.
- Hash-only mode cannot inspect file contents or perform local static analysis.
- Local static analysis is intentionally lightweight and heuristic.
- Local SQLite and report files are intended for development; hosted durability depends on configuring managed Postgres and a private object store.
- Social sign-in and user-scoped scan storage are implemented locally, but the live backend is not enabled until provider credentials, a persistent host, and browser-cookie configuration are verified.
- Provider-usage summaries are shared operational aggregates; they are not a per-user billing or admin activity audit.
- Different social providers are not automatically linked by matching email addresses. Each provider identity starts a separate account unless explicit account linking is added later.

## Future Improvements

Potential future work—not current functionality—includes:

- Per-user quotas, admin activity tracking, and explicit account linking
- Cloud deployment and production environment configuration
- Admin-grade provider usage and quota controls
- Deeper investigation-oriented threat-intelligence views
- CI/CD automation
- Docker-based development and deployment

## Project Status

CyberScan Lite is a working portfolio project with file and SHA-256 Quick Scan modes, four hash-reputation providers, explainable local analysis, account-scoped history and reports, dashboard statistics, provider-usage tracking, and automated tests. The code supports hosted PostgreSQL and object storage, but those services must be provisioned and configured separately.

It remains a local/demo-oriented application and should be treated as a safety-analysis aid rather than a production security control.
