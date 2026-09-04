# CyberScan Lite

Analyze files before opening them using local static checks, hash reputation providers, explainable verdicts, history, reports, and a dashboard.

## Overview

CyberScan Lite is a hosted-style file-safety analysis web application. It combines first-party backend checks with external reputation providers to produce an explainable verdict and a structured evidence summary.

The current repository is designed for local development and portfolio demonstration. CyberScan Lite does not execute uploaded files, does not detonate samples in a sandbox, and does not guarantee that a file is safe.

Screenshots coming soon.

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

## What CyberScan Lite Is / Is Not

CyberScan Lite is a decision-support tool for examining file identity, lightweight static indicators, and known reputation evidence before opening a file.

It is **not**:

- An antivirus or endpoint-protection replacement
- A guarantee that a file is safe or malicious
- A dynamic-analysis or malware-detonation sandbox
- A system that executes uploaded content
- A full forensic or enterprise threat-intelligence platform

A provider result of `not_found`, an unavailable provider, or zero detections must not be interpreted as proof of safety.

## Architecture

```text
Frontend:  React + Vite
              |
              v
Backend:   FastAPI + Python
           |       |        |
           v       v        v
        SQLite   Provider   ReportLab
        history  hash APIs  PDF reports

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
- **Database:** SQLite
- **PDF reports:** ReportLab
- **Testing:** Pytest and Node's built-in test runner
- **Code quality:** ESLint and Vite production builds

## Reputation Providers

CyberScan Lite normalizes provider responses into a shared evidence contract. Uploaded files are hashed locally; provider integrations perform hash lookups rather than uploading or detonating the file.

| Provider | Current role |
| --- | --- |
| VirusTotal | Multi-engine reputation and detection evidence |
| MalwareBazaar | Known-malware repository matching |
| Hybrid Analysis | Lookup of prior sandbox/report intelligence by hash; no file upload |
| CIRCL Hashlookup | Known-file context and KnownMalicious evidence |

Providers can return states such as found, not found, unavailable, rate limited, authentication error, or disabled. Operational failure and absence of a reputation match are never converted into a clean verdict.

## Quick Scan Modes

### File Upload

- Accepts one supported file at a time
- Enforces a 100 MiB maximum using a bounded `max_size + 1` read
- Rejects empty files, shortcut files, and extensions outside the current allowlist
- Calculates MD5, SHA-1, and SHA-256 fingerprints
- Runs local static analysis and hash reputation checks

Local analysis includes lightweight checks for extension/signature mismatches, deceptive double extensions, suspicious filenames and commands, Windows executable indicators, Office macro structures, runnable archive contents, and contextual byte entropy. Findings include severity and explanations; they are indicators, not malware-detection certainty.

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

- SQLite stores file-scan and hash-reputation records.
- Scan History shows records within the configured seven-day retention window.
- The Downloads area lists report-eligible scans within the configured 60-day window.
- PDF reports are generated through the backend and clearly distinguish file scans from hash-only checks.
- Hash-only reports explicitly state that local file analysis was not performed.

Generated databases and PDF reports are local runtime artifacts and are excluded from Git.

## Provider Usage / API Tracking

The backend records sanitized provider-usage events for completed API and cache activity. The Dashboard reports provider readiness, API calls, cache hits, configuration state, last activity, and truthful quota wording when exact quota information is unavailable.

Provider usage is internal operational metadata. The Dashboard never receives API keys, raw provider responses, or environment-file contents.

## Local Setup

Prerequisites:

- Python 3.10 or newer
- Node.js and npm
- Git

Clone the repository and enter the project root:

```powershell
git clone https://github.com/anaysharma508-lang/CyberScan-Lite.git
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

## Environment Variables

The root `.env.example` documents the supported provider configuration without containing private credentials:

- `VIRUSTOTAL_API_KEY`
- `MALWAREBAZAAR_AUTH_KEY`
- `HYBRID_ANALYSIS_API_KEY`
- `HYBRID_ANALYSIS_BASE_URL`
- `CIRCL_HASHLOOKUP_BASE_URL`

CIRCL Hashlookup is a public lookup service and does not require an API key. Missing keyed-provider credentials are reported as disabled or not configured rather than causing the application to expose or invent configuration values.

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
- SQLite and locally generated reports are appropriate for local/demo use, not full production scaling.
- The current application has no authentication or user-scoped data isolation.
- The frontend currently targets the local backend address and requires deployment configuration for hosted use.

## Future Improvements

Potential future work—not current functionality—includes:

- Authentication, user quotas, and user-scoped history/downloads
- Cloud deployment and production environment configuration
- Admin-grade provider usage and quota controls
- Deeper investigation-oriented threat-intelligence views
- Production-grade database and object storage
- CI/CD automation
- Docker-based development and deployment

## Project Status

CyberScan Lite is a functional V1 portfolio checkpoint with Quick Scan file and SHA-256 modes, four hash-reputation providers, explainable local analysis and verdicts, history, PDF reports, dashboard statistics, provider-usage tracking, and automated tests.

It remains a local/demo-oriented application and should be treated as a safety-analysis aid rather than a production security control.
