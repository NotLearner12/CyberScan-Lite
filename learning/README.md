# CyberScan-Lite learning workspace

This folder is for practice only. The application backend does not import it.
Use harmless text and invented scan results in exercises. No provider keys or
real reputation requests are needed.

## Start here

1. Open `practice/01_python_types.py` while reading the Python Types Intro.
2. Read a task, write your solution, and run the file.
3. Find the same concept in the real backend, then explain it in your own words.
4. Close the reference and rebuild your small example.
5. Record what you can do in `PROGRESS.md`.

You can consult documentation. The goal is understanding and making changes,
not reproducing entire files from memory.

## Folder map

| Location | Purpose |
| --- | --- |
| `practice/` | Your own exercises and experiments; start here |
| `green_tier/` | Existing small reference API; read it after attempting exercises |
| `yellow_tier/` | Uploads, validation errors, and test exercises |
| `orange_tier/` | Database and service composition exercises |
| `red_tier/` | Reading notes for advanced modules |

## Running your practice

Run these PowerShell commands from the CyberScan-Lite project root, with the
backend's existing Python environment available:

```powershell
.\backend\venv\Scripts\python.exe learning\practice\01_python_types.py
.\backend\venv\Scripts\python.exe learning\practice\02_pydantic_models.py
```

After writing your practice API in `practice/main.py`, run:

```powershell
.\backend\venv\Scripts\python.exe -m uvicorn learning.practice.main:app --reload --port 8001
```

Open http://127.0.0.1:8001/docs. The starter intentionally does not define `app`
yet: creating it is your exercise.

To run the already implemented reference API instead:

```powershell
.\backend\venv\Scripts\python.exe -m uvicorn learning.green_tier.main:app --reload --port 8001
```

Run only one practice server on port 8001 at a time. Stop it with Ctrl+C.

## Rules for practice

- Put experiments here; the actual app remains in `backend/` and `frontend/`.
- Do not import `backend/main.py` for these exercises: its startup code initializes
  the application database. Recreate small functions independently instead.
- Later database exercises should use `sqlite3.connect(":memory:")` first.
- Use fake provider dictionaries rather than credentials or live API calls.
- Keep examples small: one concept and a few input cases at a time.

## Documentation

- Python types: https://fastapi.tiangolo.com/python-types/
- Request bodies: https://fastapi.tiangolo.com/tutorial/body/
- Response models: https://fastapi.tiangolo.com/tutorial/response-model/
- File uploads: https://fastapi.tiangolo.com/tutorial/request-files/
- Testing: https://fastapi.tiangolo.com/tutorial/testing/
