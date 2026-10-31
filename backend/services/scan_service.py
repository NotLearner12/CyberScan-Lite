from pathlib import Path
from typing import Any

from fastapi import HTTPException, UploadFile

from core.config import settings
from services.database_service import (
    get_current_utc_time,
    save_scan,
)
from services.hash_service import calculate_hashes
from services.local_analysis import analyze_file
from services.provider_usage_service import record_provider_results
from services.threat_intelligence_service import (
    get_threat_intelligence_for_hash,
)
from services.verdict_service import build_final_verdict


ALLOWED_QUICK_SCAN_EXTENSIONS = {
    # Documents
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".rtf",
    ".txt",
    ".csv",

    # Archives
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",

    # Executables / installers / scripts
    ".exe",
    ".msi",
    ".dll",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jar",

    # Developer files
    ".py",
    ".ts",
    ".jsx",
    ".tsx",
    ".html",
    ".css",
    ".json",
    ".xml",
    ".yml",
    ".yaml",
    ".sh",

    # Android
    ".apk",
}


BLOCKED_SHORTCUT_EXTENSIONS = {
    ".lnk",
    ".url",
}


PARTIAL_PROVIDER_STATUSES = {
    "auth_error",
    "error",
    "rate_limited",
    "timeout",
    "unavailable",
}


def get_scan_execution_status(
    threat_intelligence: dict[str, Any],
) -> str:
    """Return execution status without changing the verdict semantics."""

    provider_results = threat_intelligence.get("provider_results", [])
    statuses: list[str] = []

    if isinstance(provider_results, list):
        statuses.extend(
            str(result.get("status") or "")
            .strip()
            .lower()
            for result in provider_results
            if isinstance(result, dict)
        )

    if not statuses:
        statuses.append(
            str(threat_intelligence.get("status") or "")
            .strip()
            .lower()
        )

    if any(status in PARTIAL_PROVIDER_STATUSES for status in statuses):
        return "Partial"

    return "Completed"


def get_safe_filename(
    filename: str,
) -> str:
    """
    Strip directory paths from uploaded filenames.

    Browsers should normally send only the file name, but the backend
    should not trust that blindly.
    """

    return Path(filename).name


def get_file_extension(
    filename: str,
) -> str:
    """
    Return the final lowercase file extension.
    """

    return Path(filename).suffix.lower()


def validate_quick_scan_filename(
    filename: str,
) -> str:
    """
    Validate the uploaded filename before scanning the file.

    Quick Scan only accepts direct files from the supported file list.
    Shortcut files are rejected because they are pointers, not the real
    target file.
    """

    if not filename:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file must have a filename.",
        )

    safe_filename = get_safe_filename(
        filename=filename,
    )

    extension = get_file_extension(
        filename=safe_filename,
    )

    if not extension:
        raise HTTPException(
            status_code=415,
            detail=(
                "Unsupported file type. The uploaded file has no "
                "extension, so CyberScan cannot classify it for Quick Scan."
            ),
        )

    if extension in BLOCKED_SHORTCUT_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail=(
                "Shortcut files are not supported in Quick Scan. "
                "Open the shortcut location and scan the actual target "
                "file instead."
            ),
        )

    if extension not in ALLOWED_QUICK_SCAN_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail=(
                f"Unsupported file type: {extension}. "
                "This file type is not part of the current Quick Scan allowlist."
            ),
        )

    return safe_filename


async def scan_uploaded_file(
    file: UploadFile,
    user_id: int | None = None,
) -> dict[str, Any]:
    """
    Orchestrate one Quick Scan upload.

    This service owns the main scan flow:
    validation, file reading, hashing, local analysis, final verdict,
    database saving, and response construction.

    Threat-intelligence lookup details are delegated to
    threat_intelligence_service.py.
    """

    safe_filename = validate_quick_scan_filename(
        filename=file.filename or "",
    )

    declared_size = getattr(file, "size", None)
    if (
        isinstance(declared_size, int)
        and declared_size > settings.max_file_size_bytes
    ):
        await file.close()
        raise HTTPException(
            status_code=413,
            detail=(
                "File exceeds the "
                f"{settings.max_file_size_mb} MB upload limit."
            ),
        )

    started_at = get_current_utc_time()

    try:
        file_bytes = await file.read(
            settings.max_file_size_bytes + 1,
        )
    finally:
        await file.close()

    file_size = len(file_bytes)

    if file_size == 0:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is empty.",
        )

    if file_size > settings.max_file_size_bytes:
        raise HTTPException(
            status_code=413,
            detail=(
                "File exceeds the "
                f"{settings.max_file_size_mb} MB upload limit."
            ),
        )

    mime_type = file.content_type or "unknown"

    hashes = calculate_hashes(
        file_bytes,
    )

    md5_hash = hashes["md5"]
    sha1_hash = hashes["sha1"]
    sha256_hash = hashes["sha256"]

    local_analysis = analyze_file(
        filename=safe_filename,
        mime_type=mime_type,
        file_size=file_size,
        file_bytes=file_bytes,
    )

    threat_intelligence = get_threat_intelligence_for_hash(
        sha256=sha256_hash,
        sha1=sha1_hash,
        md5=md5_hash,
    )
    record_provider_results(
        threat_intelligence=threat_intelligence,
        scan_type="file_scan",
        sha256=sha256_hash,
    )

    final_verdict = build_final_verdict(
        local_analysis=local_analysis,
        threat_intelligence=threat_intelligence,
    )

    completed_at = get_current_utc_time()
    scan_status = get_scan_execution_status(
        threat_intelligence=threat_intelligence,
    )

    scan_id = save_scan(
        file_name=safe_filename,
        sha256=sha256_hash,
        file_size=file_size,
        mime_type=mime_type,
        extension=local_analysis["extension"],
        detected_type=local_analysis["detected_type"],
        local_risk_score=local_analysis["risk_score"],
        local_risk_bucket=local_analysis["risk_bucket"],
        local_findings=local_analysis["findings"],
        vt_status=threat_intelligence["status"],
        final_verdict=final_verdict["category"],
        final_verdict_details=final_verdict,
        threat_intelligence=threat_intelligence,
        local_analysis_payload=local_analysis,
        started_at=started_at,
        completed_at=completed_at,
        scan_status=scan_status,
        user_id=user_id,
    )

    return {
        "message": "File analysed successfully and scan results were saved.",
        "scan_id": scan_id,
        "file_name": safe_filename,
        "file_size": file_size,
        "mime_type": mime_type,
        "started_at": started_at,
        "completed_at": completed_at,
        "scan_status": scan_status,
        "hashes": {
            "md5": md5_hash,
            "sha1": sha1_hash,
            "sha256": sha256_hash,
        },
        "local_analysis": local_analysis,
        "threat_intelligence": threat_intelligence,
        "final_verdict": final_verdict,
    }
