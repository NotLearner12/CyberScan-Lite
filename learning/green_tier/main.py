"""Green-tier FastAPI app for reconstructive learning.

Run from the repository root with:

    uvicorn learning.green_tier.main:app --reload
"""

from fastapi import FastAPI

from .config import APP_NAME, APP_VERSION, ENVIRONMENT, MAX_FILE_SIZE_MB
from .hash_service import calculate_hashes
from .health_service import get_system_health
from .schemas import HashRequest, HashResponse, HealthResponse


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
)


@app.get("/")
def home() -> dict[str, object]:
    """Basic API information."""

    return {
        "message": "CyberScan green-tier API is running",
        "api_version": APP_VERSION,
        "environment": ENVIRONMENT,
        "max_file_size_mb": MAX_FILE_SIZE_MB,
        "api_docs": "/docs",
    }


@app.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    """Return API health without using a database yet."""

    return get_system_health()


@app.get("/scan")
def scan_information() -> dict[str, str]:
    """Explain that real file upload belongs to the next learning tier."""

    return {
        "message": "The green-tier exercise hashes text; file upload comes next.",
        "next_step": "Rebuild POST /scan with UploadFile after this exercise.",
    }


@app.post("/hash", response_model=HashResponse)
def hash_text(request: HashRequest) -> HashResponse:
    """Hash a validated text request and return a typed response."""

    raw_bytes = request.text.encode("utf-8")
    return HashResponse(
        message="Hash calculation completed.",
        input_length=len(raw_bytes),
        hashes=calculate_hashes(raw_bytes),
    )

