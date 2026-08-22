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
