from fastapi import (
    FastAPI,
    File,
    HTTPException,
    UploadFile,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from core.config import settings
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
from services.provider_usage_service import get_provider_usage_summary
from services.report_service import create_scan_report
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
):
    return await scan_uploaded_file(
        file=file,
    )


@app.get("/hash-reputation/{hash_value}")
def hash_reputation_lookup(
    hash_value: str,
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
):
    """Run the SHA-256-only Quick Scan reputation workflow without a file."""

    try:
        return get_quick_scan_sha256_reputation(
            hash_value=request.sha256,
        )
    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error


@app.get("/history")
def scan_history():
    return {
        "scans": get_recent_scans(
            retention_days=settings.history_retention_days,
        ),
    }


@app.get("/stats")
def dashboard_stats():
    return get_dashboard_stats()


@app.get("/provider-usage")
def provider_usage():
    return get_provider_usage_summary()


@app.get("/reports")
def report_library():
    return {
        "scans": get_report_scans(
            retention_days=settings.report_retention_days,
        ),
    }


@app.get("/reports/{scan_id}")
def download_scan_report(
    scan_id: int,
):
    scan = get_scan_by_id(
        scan_id=scan_id,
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

    report_path = create_scan_report(
        scan=scan,
    )

    return FileResponse(
        path=report_path,
        media_type="application/pdf",
        filename=f"cyberscan-report-{scan_id}.pdf",
    )
