from fastapi import (
    Depends,
    FastAPI,
    File,
    HTTPException,
    UploadFile,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from starlette.middleware.sessions import SessionMiddleware
import secrets

from core.config import settings
from routes.auth import router as auth_router
from schemas.scan_schema import (
    QuickScanHashReputationRequest,
    ScanResponse,
)
from services.database_service import (
    get_dashboard_stats,
    get_report_scans,
    get_recent_scans,
    get_scan_by_id,
    is_within_retention,
    init_database,
)
from services.hash_reputation_service import (
    get_hash_reputation,
    get_quick_scan_sha256_reputation,
)
from services.health_service import get_system_health
from services.auth_service import require_csrf, require_user
from services.provider_usage_service import get_provider_usage_summary
from services.report_service import (
    ReportStorageError,
    StoredReport,
    create_scan_report,
    open_stored_report,
    iter_stored_report,
)
from services.scan_service import scan_uploaded_file


app = FastAPI(
    title="CyberScan Lite API",
    version="0.6.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(
    SessionMiddleware,
    secret_key=settings.auth_session_secret or secrets.token_urlsafe(48),
    session_cookie="cyberscan_oauth_state",
    same_site="lax",
    https_only=settings.auth_cookie_secure,
)

app.include_router(auth_router)


@app.middleware("http")
async def prevent_private_response_caching(request, call_next):
    response = await call_next(request)
    path = request.url.path
    private_paths = (
        "/auth/", "/scan", "/quick-scan/", "/hash-reputation/",
        "/history", "/stats", "/provider-usage", "/reports",
    )
    if path.startswith(private_paths):
        response.headers["Cache-Control"] = "private, no-store"
    return response


init_database()


@app.get("/")
def home():
    return {
        "message": "CyberScan Lite backend is running",
        "api_version": "0.6.0",
        "environment": "development",
        "max_file_size_mb": settings.max_file_size_mb,
        "max_files": settings.max_files,
        "max_total_upload_size_mb": settings.max_total_upload_size_mb,
        "cors_origins": settings.cors_origins,
        "api_docs": "/docs",
    }


@app.get("/health")
def health_check():
    return get_system_health()


@app.get("/scan")
def scan_information():
    """
    Inform users that real file scanning requires POST /scan.
    """

    return {
        "message": (
            "The scan endpoint requires a POST request "
            "containing a file."
        ),
        "instructions": (
            "Use the CyberScan React frontend or FastAPI /docs "
            "to upload and scan a file."
        ),
        "current_limits": {
            "max_file_size_mb": settings.max_file_size_mb,
            "max_files": 1,
            "batch_scan": "not_enabled_yet",
        },
    }


@app.post(
    "/scan",
    response_model=ScanResponse,
)
async def scan_file(
    file: UploadFile = File(...),
    user: dict = Depends(require_csrf),
):
    return await scan_uploaded_file(
        file=file,
        user_id=user["id"],
    )


@app.get("/hash-reputation/{hash_value}")
def hash_reputation_lookup(
    hash_value: str,
    user: dict = Depends(require_user),
):
    """Look up an MD5, SHA-1, or SHA-256 value without file analysis."""

    try:
        return get_hash_reputation(
            hash_value=hash_value,
        )
    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error


@app.post("/quick-scan/hash-reputation")
def quick_scan_hash_reputation_lookup(
    request: QuickScanHashReputationRequest,
    user: dict = Depends(require_csrf),
):
    """Run the SHA-256-only Quick Scan reputation workflow without a file."""

    try:
        return get_quick_scan_sha256_reputation(
            hash_value=request.sha256,
            user_id=user["id"],
        )
    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error


@app.get("/history")
def scan_history(user: dict = Depends(require_user)):
    return {
        "scans": get_recent_scans(
            retention_days=settings.history_retention_days,
            user_id=user["id"],
        ),
    }


@app.get("/stats")
def dashboard_stats(user: dict = Depends(require_user)):
    return get_dashboard_stats(user_id=user["id"])


@app.get("/provider-usage")
def provider_usage(user: dict = Depends(require_user)):
    del user
    return get_provider_usage_summary()


@app.get("/reports")
def report_library(user: dict = Depends(require_user)):
    return {
        "scans": get_report_scans(
            retention_days=settings.report_retention_days,
            user_id=user["id"],
        ),
    }


@app.get("/reports/{scan_id}")
def download_scan_report(
    scan_id: int,
    user: dict = Depends(require_user),
):
    scan = get_scan_by_id(
        scan_id=scan_id,
        user_id=user["id"],
    )

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found.",
        )

    if not is_within_retention(
        timestamp=scan.get("scanned_at"),
        retention_days=settings.report_retention_days,
    ):
        raise HTTPException(
            status_code=410,
            detail="This report is no longer available.",
        )

    try:
        report_artifact = create_scan_report(scan=scan)
        if isinstance(report_artifact, StoredReport):
            stored_report = open_stored_report(report_artifact.key)
            return StreamingResponse(
                iter_stored_report(stored_report),
                media_type="application/pdf",
                headers={
                    "Content-Disposition": (
                        f'attachment; filename="cyberscan-report-{scan_id}.pdf"'
                    )
                },
            )
    except ReportStorageError as error:
        raise HTTPException(
            status_code=503,
            detail="Report storage is temporarily unavailable.",
        ) from error

    return FileResponse(
        path=report_artifact,
        media_type="application/pdf",
        filename=f"cyberscan-report-{scan_id}.pdf",
    )
