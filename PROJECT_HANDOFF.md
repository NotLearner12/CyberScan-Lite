# CyberScan Lite — Project Handoff

**Prepared:** 2026-09-04
**Repository:** `anaysharma508-lang/CyberScan-Lite`
**Current branch at handoff:** `main`

This document is the source-of-truth onboarding guide for the next developer and their AI assistant. It is based on an inspection of the checked-out code, tests, configuration template, and Git history—not on feature names alone.

> **Important baseline limitation:** the original architecture/design document referenced for this handoff is not present in the repository or reachable Git history. The “Original Architecture” sections below are therefore a cautious reconstruction from the current README, project structure, and early design intent visible in the code. Do not treat that reconstruction as a substitute for an original design document if one is later provided.

## 1. Project overview

CyberScan Lite is a local/demo-stage file-safety analysis web application. It helps a user assess an unknown file, or a supplied SHA-256 hash, before opening the file. It combines local static indicators with reputation evidence from external providers and returns an explainable, intentionally cautious verdict.

It solves the practical problem of having scattered, hard-to-interpret security signals: a file extension, a cryptographic hash, lightweight file-content indicators, and third-party reputation data are assembled into one scan record, dashboard entry, and optional PDF report.

### Intended users

- Individual users who want a second opinion before opening a file.
- Demonstration/portfolio reviewers evaluating a full-stack FastAPI + React project.
- Future authenticated users and administrators, although authentication and user isolation are **not implemented** today.

### Core product goals

- Never execute or detonate uploaded files.
- Hash files locally and query providers by hash; Hybrid Analysis must remain hash-only.
- Explain evidence instead of presenting a false binary “safe/unsafe” answer.
- Do not convert `not_found`, provider failure, disabled configuration, or zero detections into a clean verdict.
- Keep a short-lived local history and generate reports from stored scans.

### Major working workflows

1. **Quick File Scan:** upload one allowed file (maximum 100 MiB); the backend reads at most 100 MiB + 1 byte, hashes it, performs local static checks, checks providers/cached intelligence, creates a verdict, and stores a scan record.
2. **Quick SHA-256 Hash Check:** submit exactly one SHA-256 value; the backend does provider/cached reputation only, explicitly does not perform local analysis, produces a verdict, and persists the result as a hash-reputation scan.
3. **General Hash Reputation API:** `GET /hash-reputation/{hash_value}` accepts MD5, SHA-1, or SHA-256. It performs reputation-only lookup but does **not** currently persist a scan record.
4. **Review:** dashboard distribution, provider-health/usage card, seven-day history view, and 60-day report library are backed by SQLite.
5. **Report:** a report request generates and serves a PDF from a stored scan record.

CyberScan Lite is not an antivirus, endpoint-protection system, forensic tool, dynamic sandbox, or guarantee of safety.

## 2. Original architecture (reconstructed baseline)

The unavailable original design appears to have intended a deliberately lightweight full-stack architecture:

```text
React/Vite browser UI
        |
        | HTTP / JSON and multipart file upload
        v
FastAPI application
  |          |             |
  v          v             v
SQLite     hash/local     reputation providers
history    analysis       + verdict logic
  |
  v
PDF reports
```

The intended responsibilities were:

- **Frontend:** single-page user interface for scans, results, history, reports, and dashboard state.
- **FastAPI backend:** HTTP routes, validation, upload orchestration, configuration, and response shaping.
- **Services:** hashing, static analysis, external-provider normalization, final verdict calculation, persistence, and reporting.
- **SQLite:** local scan history and reputation cache.
- **External services:** hash reputation providers only, with no direct upload to Hybrid Analysis.
- **Environment configuration:** provider credentials and URLs remain outside version control.

This baseline remains recognizable in the current code, but the implementation has grown substantially: it now has four providers, provider-usage events, health checks, timed scan metadata, retention filters, cache compatibility rules, richer local analysis, and a redesigned dashboard.

## 3. Current architecture (verified implementation)

### Technology stack

| Layer | Implemented technology |
| --- | --- |
| Frontend | React 19, Vite 8, plain JavaScript, CSS |
| Backend | Python, FastAPI 0.139, Pydantic 2, Uvicorn |
| HTTP clients | `requests` (synchronous) |
| Persistence | SQLite through Python `sqlite3` |
| Reports | ReportLab PDF generation |
| Backend tests | pytest |
| Frontend tests | Node built-in test runner |
| Frontend quality checks | ESLint and Vite production build |
| AI/ML | None. There is no model, classifier, LLM, or AI service integration. |
| Authentication | None. There are no users, sessions, roles, OAuth flows, or authorization checks. |

### Runtime topology and data flow

```text
Browser (React SPA)
  ├─ POST /scan (multipart, one file)
  │    └─ scan_service
  │        ├─ validate name/type, bounded read, close UploadFile
  │        ├─ hash_service → MD5 / SHA-1 / SHA-256
  │        ├─ local_analysis → static findings + explainable score
  │        ├─ threat_intelligence_service
  │        │    ├─ SQLite threat-intel cache, or
  │        │    ├─ VirusTotal, MalwareBazaar, Hybrid Analysis, CIRCL
  │        ├─ verdict_service → final category/reasoning/recommendation
  │        ├─ provider_usage_service → sanitized event rows
  │        └─ database_service → scan row
  │
  ├─ POST /quick-scan/hash-reputation (one SHA-256)
  │    └─ same provider/verdict path, no local file analysis, then persist
  │
  └─ GET dashboard/history/reports/health endpoints
       └─ SQLite or PDF-report generation
```

### Backend entry point and API

[`backend/main.py`](backend/main.py) creates the FastAPI app, configures CORS from settings, calls `init_database()` during module load, and exposes these routes:

| Method | Route | Verified behavior |
| --- | --- | --- |
| GET | `/` | Development metadata, limits, CORS list, docs link. |
| GET | `/health` | API/database health payload. |
| GET | `/scan` | Human-facing instruction that actual scanning requires POST. |
| POST | `/scan` | Single multipart field named `file`; returns `ScanResponse`. |
| GET | `/hash-reputation/{hash_value}` | MD5/SHA-1/SHA-256 reputation-only lookup. Invalid input returns HTTP 400. |
| POST | `/quick-scan/hash-reputation` | Strict JSON `{ "sha256": "…" }`; hash-only Quick Scan workflow. |
| GET | `/history` | Recent scan records within configured history retention. |
| GET | `/stats` | All-time aggregate verdict counters. |
| GET | `/provider-usage` | Sanitized daily provider operation/usage summary. |
| GET | `/reports` | Scan records eligible under report retention. |
| GET | `/reports/{scan_id}` | Generate and download the report PDF, or return 404/410. |

`ScanResponse` and the strict Quick Scan hash request live in [`backend/schemas/scan_schema.py`](backend/schemas/scan_schema.py). The scan response is intentionally permissive because several nested models inherit `FlexibleSchema` with `extra="allow"`; the hash request instead forbids extra fields.

### Backend services and responsibilities

| File | Responsibility |
| --- | --- |
| [`backend/core/config.py`](backend/core/config.py) | Environment-derived limits, paths, retention, cache duration, older provider settings, and CORS settings. |
| [`backend/core/terminology.py`](backend/core/terminology.py) | Safe presentation labels for verdict/provider statuses; preserves the distinction between no evidence and clean. |
| [`backend/services/scan_service.py`](backend/services/scan_service.py) | Main file-upload orchestration and allowlist. The effective default limit is 100 MiB / 104,857,600 bytes, read as `max_size + 1`. |
| [`backend/services/hash_service.py`](backend/services/hash_service.py) | MD5, SHA-1, and SHA-256 calculations. |
| [`backend/services/hash_reputation_service.py`](backend/services/hash_reputation_service.py) | General hash validation and Quick Scan SHA-256 validation/persistence. |
| [`backend/services/local_analysis.py`](backend/services/local_analysis.py) | Static content/name/archive/document/script/PE indicators, entropy, score breakdown, and findings. |
| [`backend/services/threat_intelligence_service.py`](backend/services/threat_intelligence_service.py) | Provider call order, normalized aggregation, cache reads/writes, and cache-compatibility checks. |
| [`backend/services/virustotal_service.py`](backend/services/virustotal_service.py) | VirusTotal file-hash lookup and engine result normalization. |
| [`backend/services/malwarebazaar_service.py`](backend/services/malwarebazaar_service.py) | MalwareBazaar hash lookup; a match is normalized as malicious evidence. |
| [`backend/services/hybrid_analysis_service.py`](backend/services/hybrid_analysis_service.py) | Hybrid Analysis `search/hash` lookup only. It does not upload a file. |
| [`backend/services/circl_hashlookup_service.py`](backend/services/circl_hashlookup_service.py) | CIRCL hash lookup using available SHA-256, SHA-1, then MD5; recognizes `KnownMalicious` context. |
| [`backend/services/verdict_service.py`](backend/services/verdict_service.py) | Evidence-weighted `Dangerous`, `Suspicious`, `No Known Threats Detected`, and `Inconclusive` decisions. |
| [`backend/services/database_service.py`](backend/services/database_service.py) | SQLite setup, additive migration, scan/cache/provider-event storage, hydration, retention, and statistics. |
| [`backend/services/provider_usage_service.py`](backend/services/provider_usage_service.py) | Sanitized provider events and dashboard health/usage summary. |
| [`backend/services/health_service.py`](backend/services/health_service.py) | Lightweight API and SQLite health result. |
| [`backend/services/report_service.py`](backend/services/report_service.py) | ReportLab PDF creation from a hydrated stored scan. |

### Database design

The database path is derived from `Settings.project_root` and defaults to `database/cyberscan.db` at repository root. It is a local runtime artifact and should remain ignored by Git.

| Table | Purpose |
| --- | --- |
| `scans` | File and Quick Scan hash records: identity, size/type, local risk, verdict fields, JSON payloads, timing, execution status, scan type, and scan timestamp. |
| `threat_intel_cache` | Cached aggregated provider payload keyed by the lookup hash (the legacy column name is `sha256` even when a different supported hash is used). |
| `provider_usage_events` | Sanitized provider/cache/internal activity: provider, time, status, source, optional scan/hash reference, quota placeholders, and non-secret message. |

`init_database()` creates tables and adds missing `scans` columns non-destructively. There is no migration framework or migration-version table. `hydrate_scan_row()` supplies compatibility aliases and fallback payloads for older rows.

### Reputation-provider contract

Provider result objects are normalized around keys such as `provider_key`, `provider_name`, `status`, `assessment`, `classification`, `found`, `stats`, `details`, `flagged_engines`, counts, `source`, and `checked_at`. The aggregate also contains `provider_results`, a provider map, counts, and summary fields.

Semantics that must be preserved:

- **MalwareBazaar `found`** is strong malicious evidence.
- **VirusTotal** detection count/ratio informs dangerous versus suspicious escalation; zero detections is not a safety guarantee.
- **Hybrid Analysis** is a hash-only prior-report lookup. A malicious/suspicious report contributes evidence; no file upload is permitted.
- **CIRCL `found`** normally means known-file context only. It becomes malicious evidence only when normalized `KnownMalicious` context exists.
- Provider `disabled`, `unavailable`, `rate_limited`, authentication failures, errors, and `not_found` are not clean.
- Cache is used only for a complete four-provider set with cacheable statuses. Disabled configuration compatibility is checked for Hybrid and CIRCL.

### Local analysis

`analyze_file()` is lightweight and heuristic—not malware proof. It currently covers:

- file extension and magic/signature compatibility;
- suspicious double extensions and filename patterns;
- browser MIME mismatch context;
- executable/script/archive extension context;
- Windows PE signatures and selected PE indicators;
- PDF indicators;
- macro/document structure checks for ZIP-based Office files;
- ZIP/JAR/APK archive content, runnable entries, encryption, nested archives, and suspicious compression;
- script commands, Base64-like content, long lines, and symbol density;
- sampled byte entropy; and
- severity-tagged findings plus risk-score breakdown.

Allowed upload extensions are enforced in `scan_service.py`; not every allowed archive type receives deep parsing. For example, ZIP-based formats have richer inspection than RAR or 7z.

### Frontend implementation

The frontend is a React single-page application without React Router. [`frontend/src/main.jsx`](frontend/src/main.jsx) mounts [`frontend/src/App.jsx`](frontend/src/App.jsx), which uses in-memory component state to select a dashboard/section. A browser refresh resets navigation state and there are no deep-linkable routes.

| Area | Main files | Verified behavior |
| --- | --- | --- |
| App shell/navigation | `components/shell/AppShell.jsx`, `Sidebar.jsx`, `sidebarNavigation.js`, `Header.jsx` | Sidebar offers Dashboard, Quick Scan, Scan History, Downloads, and About. |
| Dashboard | `DashboardStats.jsx`, `SystemHealthCard.jsx`, `ProviderUsageCard.jsx` | Fetches `/stats`, `/health`, and `/provider-usage`; manual refresh changes the refresh key. |
| Quick Scan | `UploadBox.jsx`, `utils/sha256Validation.js`, `utils/sectionCache.js` | File or strict SHA-256 mode; a module-level in-browser lock prevents two concurrent requests in that tab/session. |
| History/downloads | `HistoryTable.jsx`, `DownloadsTable.jsx` | Fetches `/history` and `/reports`; report link opens `/reports/{id}`. |
| Presentation semantics | `utils/scanTerminology.js` | Frontend wording/tone mappings for verdicts/providers/provider operations. |
| Styling | `App.css`, `index.css` | Custom dashboard styling, currently black/red themed. |

The UI uses hard-coded `http://127.0.0.1:8000` URLs in several components. That is correct for local development but not deployment-ready.

## 4. Original architecture versus current implementation

| Baseline intention | Current state | Meaning for future work |
| --- | --- | --- |
| Small FastAPI + React scan application | Implemented and expanded into a service-oriented backend with a componentized SPA. | Preserve the separation: routes should stay thin and services should own business logic. |
| Local hashes + reputation lookup | Implemented with MD5/SHA-1/SHA-256 file hashing and four providers. | Do not turn provider lookup into arbitrary URL/IP/domain lookup without an explicit product decision. |
| Local history/reports | Implemented with SQLite, retention filtering, and ReportLab. | This is local/demo persistence, not multi-user production storage. |
| Explainable verdict | Implemented with many provider/local rules and presentation terminology. | Do not simplify it into “not found = clean.” |
| Static analysis later/minimal | Implemented beyond the baseline with PE, PDF, Office, archive, script, and entropy heuristics. | Remove stale UI copy that calls this future work; do not overstate detection certainty. |
| Provider usage/dashboard | Implemented after the baseline with sanitized event tracking and health matrix. | It tracks CyberScan activity, not authoritative vendor quota consumption. |
| Authentication/user data isolation | Not implemented. | This is the largest architectural gap before any multi-user hosted deployment. |
| Deployment | Not implemented. | Frontend endpoint configuration, CORS, persistence, file storage, and secrets must be redesigned for hosting. |

Architectural decisions that must not accidentally be reverted:

1. Hybrid Analysis is **hash lookup only**; never upload files to it.
2. One Quick Scan file per request; do not introduce batch upload as an incidental UI/backend change.
3. Enforce bounded reads at `max_file_size_bytes + 1`, returning HTTP 413 when over the limit.
4. Preserve cautious provider/verdict semantics.
5. Keep credentials server-side and untracked.
6. Hash-only checks must explicitly state that local analysis was not performed.

## 5. Implementation progress

| Component | Status | What actually works |
| --- | --- | --- |
| FastAPI application/routes | **Completed** | Routes listed above are implemented and covered by backend tests. |
| File upload Quick Scan | **Completed** | One file, allowlist, shortcut rejection, empty-file rejection, 100 MiB default limit, bounded read, file close, result persistence. |
| File hashing | **Completed** | MD5, SHA-1, SHA-256 generated for uploads. |
| SHA-256 Quick Scan hash mode | **Completed** | Strict one-hash input, no local analysis, provider check, persisted result. |
| General MD5/SHA-1/SHA-256 API lookup | **Completed with limitation** | Validation and lookup work; unlike the Quick Scan SHA-256 route, it is not persisted. |
| Local static analysis | **Completed (heuristic)** | Broad lightweight coverage described above; not an AV engine or full parser/sandbox. |
| VirusTotal provider | **Completed** | Hash lookup and engine normalization; live credentials/connectivity were not re-verified during this handoff. |
| MalwareBazaar provider | **Completed** | Hash lookup and known-malware normalization; live credentials/connectivity need verification in the target environment. |
| Hybrid Analysis provider | **Completed** | Hash-only report lookup with disabled/auth/rate-limit/unavailable handling. |
| CIRCL Hashlookup provider | **Completed** | SHA-256/SHA-1/MD5 fallback and `KnownMalicious` parsing. |
| Aggregation/cache | **Completed with limitations** | Four-provider aggregate and TTL cache work; calls are sequential/synchronous and cache schema retains legacy names. |
| Verdict engine | **Completed** | Local/provider evidence is combined with cautious conditions and explainable text. |
| SQLite history/cache/usage | **Completed for local demo** | Schema initialization, additive migration, retention filters, hydration, stats, and usage events exist. |
| PDF reports | **Completed for local demo** | Reports are generated on request from stored scans, with a hash-only disclaimer. |
| System health dashboard card | **Completed** | Checks frontend state, backend endpoint, connection, and SQLite query. |
| Provider health matrix | **Completed** | Shows configuration/readiness/recent local events; it does not perform real-time external-provider health probes. |
| Frontend navigation | **Completed with dead code** | Core sidebar sections work; several older `App.jsx` module branches are not reachable from navigation. |
| Authentication/authorization | **Not started** | No login, users, roles, ownership, authorization, or audit attribution. |
| Per-user scan/history/report isolation | **Not started** | All records are global to the local SQLite database. |
| Hosted deployment | **Not started** | No deployed backend, environment-specific frontend API base URL, cloud storage, durable database, or deployment configuration. |
| AI/ML features | **Not started / not required** | None exists. Do not claim AI-powered detection. |
| Extra providers / IP/domain/URL lookup | **Not started by design** | Explicitly out of current product scope. |
| Old “Threat Intelligence”, “File Investigation”, “Reports”, and “System Status” module branches | **Deprecated/unreachable UI code** | Present in `App.jsx` but absent from the sidebar navigation. They contain stale copy and should be intentionally removed or connected in a future focused cleanup. |

## 6. Important technical decisions

### API and state management

- Routes are centralized in `backend/main.py`; there is no FastAPI router package yet.
- Backend work is mostly split into pure-ish services; preserve this rather than putting logic back in routes.
- Frontend uses local React `useState` and a module-level in-memory cache in `sectionCache.js`, not Redux/Context/query libraries.
- A global-in-module Quick Scan lock prevents simultaneous file/hash requests **only in the current browser JavaScript context**. It is not server-side concurrency control and does not coordinate separate browsers/users.
- Dashboard/history/download pages cache fetched results until the user uses the page refresh control; the dashboard does not poll provider APIs directly.

### Security and error handling

- Provider keys are read through environment variables. Do not place them in client code, docs, commits, logs, or PDFs.
- The current provider services return normalized failure states rather than throwing network exceptions into scan output.
- Upload filename path components are stripped via `Path(filename).name`; extension allowlisting and `.lnk`/`.url` blocking are enforced.
- Uploaded content is fully held in memory up to the 100 MiB bound; it is not persisted as an uploaded file by the current flow.
- The backend returns errors through `HTTPException` for invalid input and over-limit files.
- PDF data is passed through report helpers that coerce values into safe display text.

### Persistence and retention

- History visibility defaults to seven days; report eligibility defaults to 60 days.
- Statistics are all-time counts, not limited by history retention.
- Retention currently filters what is returned; it does not establish a scheduled purge for old SQLite rows or generated PDFs.
- Provider cache duration defaults to seven days and uses SQLite. It should be treated as optimization, not a security verdict source by itself.

### Testing and observed validation

During preparation of this handoff, the following passed against the checked-out repository:

```text
Backend:  python -m compileall -q .
Backend:  python -m pytest -q        → 156 passed
Frontend: npm test                   → 13 passed
Frontend: npm run lint               → passed
Frontend: npm run build              → passed
```

The tests are useful regression coverage, especially provider normalization, verdict behavior, local analysis, retention, provider usage, and frontend formatting/lock utilities. They do not prove production security, real provider uptime, or successful authentication against live vendor accounts.

## 7. Known issues and technical debt

Prioritize these observations; they are verified from current code or explicitly marked as needing verification.

### High-impact deployment/security gaps

1. **No authentication or authorization.** Any future hosted instance would expose global history, report IDs, provider activity, and scan metadata to anyone who can call the endpoints. Do not deploy publicly before adding user identity and ownership filtering.
2. **Hard-coded local backend URLs.** Frontend components fetch `http://127.0.0.1:8000/...`; a hosted frontend cannot work until this becomes environment-configured.
3. **Local SQLite and report filesystem.** Both are appropriate for local development but unsuitable as a shared, durable, scalable production data plane. Serverless filesystem behavior and multiple instance concurrency would be problematic.
4. **CORS defaults only permit local Vite origins.** A hosted frontend origin would need explicit configuration.
5. **Synchronous provider calls happen sequentially.** `requests` calls in provider services are invoked in sequence from the scan path, including inside an async route. Slow providers can increase latency and block server worker capacity.
6. **100 MiB uploads are fully read into RAM.** The bound prevents arbitrary size, but a few concurrent uploads can still consume substantial memory. There is no streaming scanner or server-side global concurrency/rate limit.

### Configuration and contract drift

1. `backend/core/config.py` contains older MalwareBazaar names (`MALWAREBAZAAR_API_KEY`/URL), while the live provider service uses `MALWAREBAZAAR_AUTH_KEY` and its own constant. The `.env.example` is aligned with the provider service, not all settings fields.
2. `provider_usage_service._configured_hybrid_analysis()` requires both the key and an explicitly set `HYBRID_ANALYSIS_BASE_URL`, while `hybrid_analysis_service` can use its built-in default base URL with just a key. The dashboard can therefore report Hybrid Analysis as unconfigured when lookup could be enabled.
3. VirusTotal and MalwareBazaar return some missing-key/auth/timeout cases as generic `error`, whereas Hybrid/CIRCL use more specific `disabled`, `auth_error`, and `unavailable` states. The aggregation supports multiple states, but the provider contract is not perfectly uniform.
4. `Settings.max_files` defaults to 5 and `/` reports it, but `POST /scan` accepts one `UploadFile`, while `/scan` metadata says one file. Treat Quick Scan as single-file only and correct this metadata/config drift in a dedicated small fix.
5. `FlexibleSchema(extra="allow")` protects frontend compatibility but weakens backend response-contract enforcement.

### UI/documentation debt

1. `App.jsx` includes unreachable module branches (`threat-intelligence`, `file-investigation`, `reports`, `system-status`) with stale statements such as “VirusTotal is active” and “future static analysis.” The current sidebar exposes only Dashboard, Quick Scan, Scan History, Downloads, and About.
2. `BackendStatus.jsx` is used only by the unreachable `system-status` branch; the dashboard uses `SystemHealthCard.jsx` instead.
3. `frontend/package.json` still names the application `my-react-app`.
4. [`BACKEND_CODE_INDEX.md`](BACKEND_CODE_INDEX.md) is useful, but its counts and package-marker description should be rechecked before treating it as canonical. There are misspelled `_init__.py` files, and `backend/schemas` lacks a normal `__init__.py` in the current tree.
5. The root README claims or describes aspects that are broader than the current UI/API in small places; validate it after any deployment/auth work.

### Data and operational limitations

1. Report listing is scan-record based; PDFs are created when downloaded and old report files are not visibly purged by a scheduled job.
2. General MD5/SHA-1 hash-reputation requests do not create a history/report record. Quick Scan SHA-256 requests do.
3. The cache table’s field names are VirusTotal-era legacy names even though it stores an aggregate payload. This is functional but confusing.
4. Provider usage reflects CyberScan’s recorded API/cache/internal events. It does not obtain authoritative remaining vendor quota, and “Not exposed” is intentional.
5. Live provider connectivity and credentials were not exercised during this handoff. Validate them only in an approved environment without printing keys.

## 8. Remaining work roadmap

### Critical before any public/real-user deployment

1. **Authentication and user isolation**
   - Add an identity provider and verified server-side session/token handling.
   - Add user ownership to scans, reports, provider usage/audit events, and every relevant query.
   - Enforce ownership in `/history`, `/reports`, `/reports/{scan_id}`, and scan result retrieval.
   - Create an admin-only audit view with event type, user ID, timestamp, request/cost metadata, and privacy-safe details.
   - Dependency: choose the hosted architecture/database first; no authentication should be added casually to this local-only schema.
2. **Deployment architecture**
   - Replace hard-coded frontend URLs with a validated environment-specific API base URL.
   - Configure production CORS.
   - Move from local SQLite/report files to a durable database and object storage suitable for the chosen host.
   - Configure secrets only in the deployment environment, never the repository.
   - Verify provider connectivity and report downloads after deployment.
3. **Hosted upload safety**
   - Retain the 100 MiB application bound, then confirm the reverse proxy/platform supports it.
   - Add server-side rate/concurrency controls and consider streaming/temp-object storage rather than holding the full file in one process memory buffer.

### High priority after the platform decision

1. Normalize provider statuses through one shared contract and reconcile configuration handling with `.env.example`.
2. Fix the one-file metadata inconsistency (`max_files` setting/home response versus endpoint reality).
3. Remove or deliberately implement unreachable frontend modules and stale copy.
4. Add API contract tests for every endpoint and end-to-end browser tests for file scan, hash scan, history, and report download.
5. Add structured logging/observability with secret redaction and operational error identifiers.
6. Introduce a real migration strategy before adding user/account tables.

### Medium priority improvements

1. Make provider calls concurrent without breaking cache behavior, rate-limit handling, or the normalized response contract.
2. Make frontend API base URL configurable and centralize it in one client module.
3. Add lifecycle cleanup for expired reports/cache/history according to an explicit retention policy.
4. Improve archive-format coverage or accurately disclose which allowed formats only receive generic checks.
5. Rename `my-react-app`, clean duplicate/misspelled package marker files, and reconcile README/code index details.
6. Decide whether general MD5/SHA-1 hash lookups should have auditable persistence or remain stateless by design.

### Nice-to-have, only after the above

- CI/CD with test/build checks.
- Docker-based development environment.
- Accessibility and responsive UI audit.
- Provider quota integrations where vendor APIs expose stable, permitted quota data.
- Deeper static analysis, only if it remains explainable and bounded.

### Explicitly out of current scope unless product requirements change

- IP/domain/URL reputation lookup.
- “Advanced Threat Intelligence” expansion.
- Arbitrary new providers.
- Batch/multi-file upload.
- Claims of AI/ML malware detection without a real, validated model.

## 9. Development setup

### Prerequisites

- Python 3.10 or newer.
- Node.js and npm.
- Git.

### Backend setup

From the repository root:

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item ..\.env.example .env
uvicorn main:app --reload
```

The FastAPI service defaults to `http://127.0.0.1:8000`; interactive docs are at `http://127.0.0.1:8000/docs`.

### Frontend setup

In another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Vite defaults to `http://localhost:5173`.

### Environment variables

Copy `.env.example` into the location expected by the backend’s dotenv loading for local use. Do not commit `.env`. Never paste real values into issues, logs, reports, or AI prompts.

| Variable | Purpose |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | Enables VirusTotal hash lookup. |
| `MALWAREBAZAAR_AUTH_KEY` | Enables MalwareBazaar hash lookup. |
| `HYBRID_ANALYSIS_API_KEY` | Enables Hybrid Analysis hash-only report lookup. |
| `HYBRID_ANALYSIS_BASE_URL` | Optional/expected configured base URL for Hybrid Analysis; see configuration-drift note above. |
| `CIRCL_HASHLOOKUP_BASE_URL` | Enables CIRCL Hashlookup; CIRCL does not require an API key. |
| `CORS_ORIGINS` | Comma-separated allowed frontend origins. |
| `MAX_FILE_SIZE_MB` | Default is 100. The effective default is 104,857,600 bytes. |
| `MAX_TOTAL_UPLOAD_SIZE_MB` | Present in settings metadata; not a separate multi-file enforcement mechanism. |
| `HISTORY_RETENTION_DAYS` | Default is 7. |
| `REPORT_RETENTION_DAYS` | Default is 60. |
| `THREAT_INTEL_CACHE_DAYS` | Default is 7. |
| `PROVIDER_TIMEOUT_SECONDS` | Present in settings; provider modules currently use their own fixed timeout values. |
| `DATABASE_FOLDER_NAME`, `DATABASE_FILE_NAME` | Local SQLite location controls. |
| `REPORTS_FOLDER_NAME` | Generated PDF folder control. |

### Verification commands

```powershell
# Backend, from backend/
.\venv\Scripts\python.exe -m compileall -q .
.\venv\Scripts\python.exe -m pytest -q

# Frontend, from frontend/
npm test
npm run lint
npm run build
```

For a local smoke check, start both services, open the frontend, verify the System Health card reports API/database availability, then submit either a harmless small file or a valid SHA-256. Do not use malicious samples outside an approved safe test process.

### Deployment considerations

Do not treat “works locally” as deployment-ready. Vercel/static hosting can serve the Vite frontend, but the FastAPI backend, SQLite database, report storage, 100 MiB uploads, provider keys, CORS, and durable user-scoped data need a compatible backend platform and storage plan. Authentication/user isolation should precede public release.

## 10. Repository navigation guide

```text
CyberScan-Lite/
├── README.md                    # Public project overview/setup; validate against code
├── PROJECT_HANDOFF.md           # This handoff
├── BACKEND_CODE_INDEX.md        # Backend file map; helpful but not canonical
├── .env.example                 # Variable names only, no secrets
├── backend/
│   ├── main.py                  # FastAPI entry and all current routes
│   ├── core/                    # Settings and presentation terminology
│   ├── schemas/                 # Pydantic request/response models
│   ├── services/                # Scan pipeline, providers, cache, verdict, DB, reports
│   ├── tests/                   # pytest coverage by backend feature
│   └── requirements.txt         # Pinned Python packages
├── frontend/
│   ├── src/App.jsx              # SPA module selection and page composition
│   ├── src/components/          # Scan, dashboard, history, downloads, shell UI
│   ├── src/utils/               # Validation, in-memory cache/lock, terminology, health mapping
│   ├── src/App.css              # Primary UI styling
│   ├── tests/                   # Node tests for frontend utilities
│   └── package.json             # npm scripts/dependencies
└── learning/green_tier/         # Separate small learning/reconstruction exercise; not app runtime
```

Suggested reading order for a teammate:

1. This handoff and `README.md`.
2. `backend/main.py` and `backend/schemas/scan_schema.py`.
3. `scan_service.py` → `threat_intelligence_service.py` → `verdict_service.py`.
4. `database_service.py` and `report_service.py`.
5. Provider service tests before changing a provider contract.
6. `frontend/src/App.jsx`, `UploadBox.jsx`, `DashboardStats.jsx`, and `scanTerminology.js`.

## 11. Important constraints and invariants

Future developers and AI assistants must preserve these rules unless a product owner explicitly changes them:

1. **One file per Quick Scan.** Do not add batch/multi-file behavior by implication.
2. **100 MiB default bound.** Read at most `max_file_size_bytes + 1`; reject excess with HTTP 413.
3. **No file execution.** Uploaded bytes are inspected locally; do not create a detonation feature accidentally.
4. **Hybrid Analysis remains hash-only.** Never upload an actual file there.
5. **No credentials in Git or frontend.** Only refer to variable names; do not print values.
6. **Provider uncertainty is not safety.** `not_found`, disabled, unavailable, rate-limited, error, auth failure, and zero detections are not proof of a clean file.
7. **CIRCL normal match is context, not a verdict.** Only explicit normalized `KnownMalicious` context should contribute malicious evidence.
8. **MalwareBazaar match is strong malicious evidence.** Do not downgrade it to a generic context hit.
9. **Hash-only means no local analysis.** The API/UI/report must say that plainly.
10. **Provider result contract is shared.** Update aggregation, verdict behavior, UI mappings, reports, tests, and cache compatibility together when changing a provider payload.
11. **No IP/domain/URL lookup, Advanced Threat Intelligence, extra providers, or auth additions in a narrow maintenance task unless the task explicitly authorizes them.**
12. **History/report ownership is not solved.** Before multi-user hosting, implement user scoping end-to-end instead of merely hiding rows in the frontend.
13. **Treat the `learning/` directory as educational material.** It should not be imported into the production backend.

## 12. Recommended next development session

### First task: make the codebase deployment/auth-ready through a written architecture decision, not a rushed implementation

**Desired outcome:** choose and document the production topology for identity, backend hosting, database, report/file storage, and API URL configuration. The implementation should not begin until this decision is made because it determines migrations, ownership schema, CORS, upload behavior, and deployment environments.

**Inspect first:**

- `backend/main.py`
- `backend/core/config.py`
- `backend/services/database_service.py`
- `backend/services/scan_service.py`
- `backend/services/report_service.py`
- `frontend/src/App.jsx`
- every hard-coded URL in `frontend/src/`
- `.env.example`
- provider service tests and `backend/tests/test_scan_service.py`

**Dependencies:** selected hosting platform, selected authentication provider, selected managed database/object storage, and an owner decision about whether production supports 100 MiB uploads synchronously.

**Potential pitfalls:**

- Adding login only in the frontend is not security; backend routes and database queries must enforce ownership.
- Moving to serverless without replacing SQLite/reports directory will lose or split state.
- Relaxing upload bounds or adding concurrency can exhaust memory.
- Changing provider contract/status words in one layer will cause report/UI/verdict disagreement.
- Do not expose provider keys in client build variables.

**Verification criteria:**

1. An architecture decision document identifies the production backend host, database, object storage, auth flow, data-retention policy, and frontend API URL mechanism.
2. It includes a migration plan from the local `scans` schema to user-owned rows without data leakage.
3. It maps every current protected future endpoint to an authorization rule.
4. It defines end-to-end deployment tests: anonymous browsing allowed, scanning requires sign-in, users see only their own history/reports, admins receive only permitted audit data, and provider secrets never enter browser responses.
5. Existing backend/frontend tests still pass before and after any preparatory refactor.

---

## Context for the Next AI Assistant

CyberScan Lite is a local/demo-stage file-safety analysis web application. It is a React 19/Vite SPA plus a FastAPI/Pydantic backend, SQLite persistence, `requests` provider clients, and ReportLab PDF reports. It does not execute uploaded files and must not claim to be an antivirus or safety guarantee.

Current implemented flows:

- `POST /scan`: one allowed file, default maximum 100 MiB / 104,857,600 bytes, bounded `max_size + 1` read, MD5/SHA-1/SHA-256, local static analysis, cached/live provider checks, verdict, SQLite history record.
- `POST /quick-scan/hash-reputation`: exactly one SHA-256, provider/cached reputation only, no local file analysis, persisted as a hash-reputation scan.
- `GET /hash-reputation/{hash_value}`: MD5/SHA-1/SHA-256 reputation only; it is not currently persisted.
- Dashboard calls `/health`, `/stats`, `/provider-usage`; history uses `/history`; downloads use `/reports` and `/reports/{id}`.

Provider architecture:

- VirusTotal, MalwareBazaar, Hybrid Analysis, and CIRCL Hashlookup are integrated through `backend/services/*_service.py` and aggregated by `threat_intelligence_service.py`.
- All are hash lookups. **Hybrid Analysis must never receive file uploads.**
- MalwareBazaar found = strong malicious evidence. VirusTotal multi-engine detections inform suspicious/dangerous. Hybrid malicious/suspicious reports are evidence. CIRCL found is normally known-file context only; explicit `KnownMalicious` context is malicious evidence.
- Never treat provider `not_found`, disabled, unavailable, auth/rate-limit/error state, or zero detections as clean/safe.
- `verdict_service.py`, `core/terminology.py`, `frontend/src/utils/scanTerminology.js`, reports, provider tests, and cache behavior are coupled; change them together when changing a provider contract.

Main files to inspect before editing:

1. `backend/main.py`
2. `backend/services/scan_service.py`
3. `backend/services/threat_intelligence_service.py`
4. `backend/services/verdict_service.py`
5. `backend/services/database_service.py`
6. `backend/services/report_service.py`
7. `backend/tests/` for the affected service
8. `frontend/src/App.jsx`, `components/UploadBox.jsx`, `components/DashboardStats.jsx`, and `utils/scanTerminology.js`

Important current constraints:

- Single-file Quick Scan only; preserve the 100 MiB bounded read and HTTP 413 behavior.
- Do not add IP/domain/URL lookup, Advanced Threat Intelligence, providers, batch scanning, or file detonation without explicit authorization.
- Do not print, commit, or expose `.env` values. Existing provider variable names are `VIRUSTOTAL_API_KEY`, `MALWAREBAZAAR_AUTH_KEY`, `HYBRID_ANALYSIS_API_KEY`, `HYBRID_ANALYSIS_BASE_URL`, and `CIRCL_HASHLOOKUP_BASE_URL`.
- Hash-only results must clearly say local analysis was not performed.
- `learning/green_tier` is an educational mini-app, not production code.

Known important gaps:

- There is no authentication, authorization, user ownership, or admin audit trail. All current local SQLite history/report data is global.
- Frontend API URLs are hard-coded to `http://127.0.0.1:8000`; CORS is local-only by default.
- SQLite and generated PDF filesystem storage are local/demo only. Do not publicly host this unchanged.
- Provider calls are synchronous and sequential; uploads up to 100 MiB are held in memory.
- Configuration/status drift exists: old settings fields do not perfectly match provider service variables, Hybrid dashboard configuration requires an explicit base URL, and some provider failures use generic `error` rather than the more precise normalized statuses.
- `App.jsx` has unreachable stale module branches; the actual sidebar offers Dashboard, Quick Scan, Scan History, Downloads, and About.

Observed validation during this handoff: backend compile check passed and `pytest -q` passed with **156 tests**; frontend `npm test` passed with **13 tests**, ESLint passed, and Vite production build passed.

Immediate next task: do **not** implement auth blindly. First produce a production architecture decision covering the authentication provider, backend host, managed database, report/object storage, CORS/API base URL, upload limits/concurrency, user-ownership schema, retention, and migration path. Then implement authentication/user-scoped history/reports as one coherent backend-first feature with tests. Verify that anonymous users can browse permitted public content but cannot scan or retrieve records; authenticated users can see only their own scans/reports; provider secrets are never sent to the browser.
