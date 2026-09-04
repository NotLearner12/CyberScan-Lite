# CyberScan Lite Backend Code Index

This document is a clickable map of the CyberScan Lite backend.

- On GitHub, click a filename to view its source code.
- In VS Code Markdown Preview, click a filename to open the real source file.
- The code is not copied into this document, so the index will not become a second, outdated version of the backend.

## Quick Start

Read these files first to understand the main application flow:

1. [`backend/main.py`](backend/main.py) — FastAPI application and HTTP routes.
2. [`backend/services/scan_service.py`](backend/services/scan_service.py) — Complete uploaded-file scan workflow.
3. [`backend/services/local_analysis.py`](backend/services/local_analysis.py) — Lightweight static file inspection.
4. [`backend/services/threat_intelligence_service.py`](backend/services/threat_intelligence_service.py) — Provider aggregation and caching.
5. [`backend/services/verdict_service.py`](backend/services/verdict_service.py) — Explainable final decision engine.
6. [`backend/services/database_service.py`](backend/services/database_service.py) — SQLite, history, cache, retention, and usage persistence.
7. [`backend/services/report_service.py`](backend/services/report_service.py) — Downloadable PDF report generation.

## Backend Flow

```text
backend/main.py
├── File scan
│   └── scan_service.py
│       ├── hash_service.py
│       ├── local_analysis.py
│       ├── threat_intelligence_service.py
│       │   ├── virustotal_service.py
│       │   ├── malwarebazaar_service.py
│       │   ├── hybrid_analysis_service.py
│       │   └── circl_hashlookup_service.py
│       ├── verdict_service.py
│       ├── provider_usage_service.py
│       └── database_service.py
├── Hash reputation
│   └── hash_reputation_service.py
├── History, statistics, and usage
│   └── database_service.py
└── PDF downloads
    └── report_service.py
```

## API Entry Point

| File | Responsibility |
| --- | --- |
| [`backend/main.py`](backend/main.py) | Creates FastAPI, configures CORS, initializes the database, and exposes health, scan, hash reputation, history, statistics, provider usage, and report endpoints. |

## Core

| File | Responsibility |
| --- | --- |
| [`backend/core/config.py`](backend/core/config.py) | Central environment-driven configuration for upload limits, retention, paths, cache duration, providers, and CORS. |
| [`backend/core/terminology.py`](backend/core/terminology.py) | Converts internal statuses and assessments into cautious user-facing terminology. |
| [`backend/core/__init__.py`](backend/core/__init__.py) | Correct Python package marker. Currently empty. |
| [`backend/core/_init__.py`](backend/core/_init__.py) | Empty, misspelled package-marker duplicate retained in the current tree. |

## API Schemas

| File | Responsibility |
| --- | --- |
| [`backend/schemas/scan_schema.py`](backend/schemas/scan_schema.py) | Pydantic request and response models for file scans and strict SHA-256 Quick Scan requests. |
| [`backend/schemas/_init__.py`](backend/schemas/_init__.py) | Empty, misspelled package marker. The directory currently has no correctly named `__init__.py`. |

## Scan and Hash Services

| File | Responsibility |
| --- | --- |
| [`backend/services/scan_service.py`](backend/services/scan_service.py) | Validates one upload, enforces the size limit, calculates evidence, builds a verdict, and persists the scan. |
| [`backend/services/hash_service.py`](backend/services/hash_service.py) | Calculates MD5, SHA-1, and SHA-256 fingerprints. |
| [`backend/services/hash_reputation_service.py`](backend/services/hash_reputation_service.py) | Validates manual hashes, runs reputation-only checks, and persists Quick Scan SHA-256 results. |
| [`backend/services/local_analysis.py`](backend/services/local_analysis.py) | Examines file type, signatures, filenames, scripts, PE files, documents, archives, entropy, and other static risk indicators. |

## Reputation Providers

| File | Responsibility |
| --- | --- |
| [`backend/services/virustotal_service.py`](backend/services/virustotal_service.py) | VirusTotal hash lookup and engine-statistics normalization. |
| [`backend/services/malwarebazaar_service.py`](backend/services/malwarebazaar_service.py) | MalwareBazaar hash lookup and known-malware metadata normalization. |
| [`backend/services/hybrid_analysis_service.py`](backend/services/hybrid_analysis_service.py) | Hybrid Analysis hash-only report search. It does not upload files. |
| [`backend/services/circl_hashlookup_service.py`](backend/services/circl_hashlookup_service.py) | CIRCL lookup using available SHA-256, SHA-1, or MD5 values and known-file metadata normalization. |

## Aggregation, Verdict, and Usage

| File | Responsibility |
| --- | --- |
| [`backend/services/threat_intelligence_service.py`](backend/services/threat_intelligence_service.py) | Calls the four providers, merges their normalized results, and manages threat-intelligence caching. |
| [`backend/services/verdict_service.py`](backend/services/verdict_service.py) | Combines local and provider evidence into an explainable verdict, confidence, impact, reasoning, and recommendation. |
| [`backend/services/provider_usage_service.py`](backend/services/provider_usage_service.py) | Records API/cache activity and builds the Provider Usage dashboard response. |

## Persistence and Reports

| File | Responsibility |
| --- | --- |
| [`backend/services/database_service.py`](backend/services/database_service.py) | Owns SQLite initialization, migration, scans, history, statistics, provider events, retention, and cache storage. |
| [`backend/services/report_service.py`](backend/services/report_service.py) | Builds CyberScan PDF reports with verdict, provider, file, hash, and local-analysis evidence. |

## Service Package Markers

| File | Responsibility |
| --- | --- |
| [`backend/services/__init__.py`](backend/services/__init__.py) | Correct Python package marker. Currently empty. |
| [`backend/services/_init__.py`](backend/services/_init__.py) | Empty, misspelled package-marker duplicate retained in the current tree. |

## Tests

Each test filename opens the tests protecting that part of the backend.

| Test file | Coverage |
| --- | --- |
| [`backend/tests/test_scan_service.py`](backend/tests/test_scan_service.py) | Upload validation, 100 MiB limit, supported extensions, orchestration, and scan execution status. |
| [`backend/tests/test_local_analysis.py`](backend/tests/test_local_analysis.py) | Executables, scripts, documents, macros, archives, filenames, entropy, and findings. |
| [`backend/tests/test_virustotal_service.py`](backend/tests/test_virustotal_service.py) | VirusTotal success, clean, detections, missing key, rate limit, timeout, errors, and invalid JSON. |
| [`backend/tests/test_malwarebazaar_service.py`](backend/tests/test_malwarebazaar_service.py) | MalwareBazaar found/not-found, metadata, authentication, limits, and malformed responses. |
| [`backend/tests/test_hybrid_analysis_service.py`](backend/tests/test_hybrid_analysis_service.py) | Hybrid Analysis disabled, auth, rate limit, unavailable, not-found, reports, and malformed responses. |
| [`backend/tests/test_circl_hashlookup_service.py`](backend/tests/test_circl_hashlookup_service.py) | CIRCL configuration, hash fallback, known-file/malicious context, not-found, and errors. |
| [`backend/tests/test_threat_intelligence_service.py`](backend/tests/test_threat_intelligence_service.py) | Four-provider aggregation, cache compatibility, provider merging, and hash routing. |
| [`backend/tests/test_verdict_service.py`](backend/tests/test_verdict_service.py) | Final verdicts, provider evidence, detection labels, confidence, and safety semantics. |
| [`backend/tests/test_hash_reputation_service.py`](backend/tests/test_hash_reputation_service.py) | MD5/SHA-1/SHA-256 validation, strict Quick Scan SHA-256, persistence, and hash reports. |
| [`backend/tests/test_hash_reputation_endpoint.py`](backend/tests/test_hash_reputation_endpoint.py) | Hash endpoint request handling and schema validation. |
| [`backend/tests/test_database_timing.py`](backend/tests/test_database_timing.py) | Scan timestamps, duration, legacy values, and database migration. |
| [`backend/tests/test_retention_policy.py`](backend/tests/test_retention_policy.py) | Seven-day history, 60-day reports, all-time statistics, and expired reports. |
| [`backend/tests/test_provider_usage.py`](backend/tests/test_provider_usage.py) | API/cache counters, provider states, quotas, status mappings, and secret safety. |
| [`backend/tests/test_terminology.py`](backend/tests/test_terminology.py) | Canonical verdict, provider, assessment, agreement, and scan-status wording. |
| [`backend/tests/__init__.py`](backend/tests/__init__.py) | Empty test-package marker. |

## Backend Support Files

| File | Responsibility |
| --- | --- |
| [`backend/requirements.txt`](backend/requirements.txt) | Exact Python package dependencies and versions. |
| [`backend/pytest.ini`](backend/pytest.ini) | pytest path and test-directory configuration. |

## Complete Count

- 17 active application modules
- 14 test modules
- 6 empty package-marker files
- 2 backend support files
- 37 Python files total
