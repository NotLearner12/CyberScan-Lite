# Green-tier reconstruction exercise

This is a deliberately small version of the CyberScan-Lite backend. It covers:

- FastAPI app creation and `GET` path operations
- Pydantic request and response models
- Environment-based configuration
- A service function separated from the route
- MD5, SHA-1, and SHA-256 calculation
- A simple health endpoint

## Run it

From the repository root:

```powershell
uvicorn learning.green_tier.main:app --reload
```

Open <http://127.0.0.1:8000/docs>.

Try `POST /hash` with:

```json
{
  "text": "hello cyberscan"
}
```

## Reconstructive exercise

1. Read the files once.
2. Close them and recreate the app from memory.
3. Test `/`, `/health`, `/scan`, and `/hash` in `/docs`.
4. Add a `GET /hash/{text}` route as your own variation.
5. Rebuild the same app without the comments and docstrings.

