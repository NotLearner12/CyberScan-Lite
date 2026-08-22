import os
from datetime import datetime, timezone
from typing import Any

import requests
from dotenv import load_dotenv


load_dotenv()


DEFAULT_HYBRID_ANALYSIS_BASE_URL = "https://www.hybrid-analysis.com/api/v2"
HYBRID_ANALYSIS_BASE_URL = (
    os.getenv("HYBRID_ANALYSIS_BASE_URL")
    or DEFAULT_HYBRID_ANALYSIS_BASE_URL
).rstrip("/")
HYBRID_ANALYSIS_API_KEY = os.getenv("HYBRID_ANALYSIS_API_KEY")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_enabled() -> bool:
    """Return whether the optional Hybrid Analysis provider is configured."""

    return bool(HYBRID_ANALYSIS_API_KEY)


def _empty_result(
    *,
    status: str,
    message: str,
    checked_at: str,
) -> dict[str, Any]:
    return {
        "provider_key": "hybrid_analysis",
        "provider_name": "Hybrid Analysis",
        "provider": "hybrid_analysis",
        "status": status,
        "message": message,
        "summary": message,
        "assessment": "unavailable",
        "classification": "not_found" if status == "not_found" else "unknown",
        "found": False if status == "not_found" else None,
        "stats": None,
        "details": {},
        "flagged_engines": [],
        "detection_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "flagged_engine_count": 0,
        "usable_engine_count": 0,
        "unavailable_engine_count": 0,
        "engines_checked": 0,
        "detection_ratio": None,
        "source": "api",
        "checked_at": checked_at,
    }


def _assessment_from_verdicts(
    verdicts: list[str],
) -> str:
    normalized_verdicts = [
        verdict.lower()
        for verdict in verdicts
    ]

    if any("malicious" in verdict for verdict in normalized_verdicts):
        return "malicious"

    if any("suspicious" in verdict for verdict in normalized_verdicts):
        return "suspicious"

    return "inconclusive"


def lookup_file_hash(
    sha256: str,
) -> dict[str, Any]:
    """Look up one hash in Hybrid Analysis without uploading a file."""

    checked_at = _utc_now()

    if not HYBRID_ANALYSIS_API_KEY:
        return _empty_result(
            status="disabled",
            message="Hybrid Analysis API key is missing.",
            checked_at=checked_at,
        )

    try:
        response = requests.get(
            f"{HYBRID_ANALYSIS_BASE_URL}/search/hash",
            params={
                "hash": sha256,
            },
            headers={
                "accept": "application/json",
                "api-key": HYBRID_ANALYSIS_API_KEY,
            },
            timeout=20,
        )
    except requests.exceptions.Timeout:
        return _empty_result(
            status="unavailable",
            message="Hybrid Analysis request timed out.",
            checked_at=checked_at,
        )
    except requests.exceptions.RequestException:
        return _empty_result(
            status="unavailable",
            message="Hybrid Analysis request is unavailable.",
            checked_at=checked_at,
        )

    if response.status_code == 404:
        return _empty_result(
            status="not_found",
            message="Hash not found in Hybrid Analysis.",
            checked_at=checked_at,
        )

    if response.status_code == 429:
        return _empty_result(
            status="rate_limited",
            message="Hybrid Analysis rate limit reached.",
            checked_at=checked_at,
        )

    if response.status_code in {401, 403}:
        return _empty_result(
            status="auth_error",
            message="Hybrid Analysis authentication failed.",
            checked_at=checked_at,
        )

    if response.status_code != 200:
        return _empty_result(
            status="error",
            message=(
                "Hybrid Analysis returned HTTP status "
                f"{response.status_code}."
            ),
            checked_at=checked_at,
        )

    try:
        data = response.json()
    except ValueError:
        return _empty_result(
            status="error",
            message="Hybrid Analysis returned an invalid JSON response.",
            checked_at=checked_at,
        )

    if not isinstance(data, dict):
        return _empty_result(
            status="error",
            message="Hybrid Analysis returned an unexpected response structure.",
            checked_at=checked_at,
        )

    raw_reports = data.get("reports")
    if not isinstance(raw_reports, list):
        return _empty_result(
            status="error",
            message="Hybrid Analysis returned an unexpected response structure.",
            checked_at=checked_at,
        )

    if not raw_reports:
        return _empty_result(
            status="not_found",
            message="Hash not found in Hybrid Analysis.",
            checked_at=checked_at,
        )

    reports = [
        report
        for report in raw_reports
        if isinstance(report, dict)
    ]
    if not reports:
        return _empty_result(
            status="error",
            message="Hybrid Analysis returned reports with an invalid structure.",
            checked_at=checked_at,
        )

    verdicts = [
        str(report["verdict"]).strip()
        for report in reports
        if isinstance(report.get("verdict"), str)
        and report["verdict"].strip()
    ]
    assessment = _assessment_from_verdicts(verdicts)

    malicious_count = 1 if assessment == "malicious" else 0
    suspicious_count = 1 if assessment == "suspicious" else 0
    detection_count = malicious_count + suspicious_count

    flagged_engines: list[dict[str, Any]] = []
    if assessment in {"malicious", "suspicious"}:
        matched_verdict = next(
            verdict
            for verdict in verdicts
            if assessment in verdict.lower()
        )
        flagged_engines.append(
            {
                "provider_key": "hybrid_analysis",
                "provider_name": "Hybrid Analysis",
                "engine_name": "Hybrid Analysis",
                "engine": "Hybrid Analysis",
                "category": assessment,
                "result": matched_verdict,
                "method": "hybrid_analysis_hash_lookup",
            }
        )

    if assessment == "malicious":
        message = "Hybrid Analysis returned a malicious report verdict."
    elif assessment == "suspicious":
        message = "Hybrid Analysis returned a suspicious report verdict."
    else:
        message = "Hash found in Hybrid Analysis without a decisive report verdict."

    report_fields = (
        "id",
        "environment_id",
        "environment_description",
        "state",
        "error_type",
        "error_origin",
        "verdict",
    )

    return {
        "provider_key": "hybrid_analysis",
        "provider_name": "Hybrid Analysis",
        "provider": "hybrid_analysis",
        "status": "found",
        "message": message,
        "summary": message,
        "assessment": assessment,
        "classification": (
            assessment
            if assessment in {"malicious", "suspicious"}
            else "unknown"
        ),
        "found": True,
        "stats": None,
        "details": {
            "sha256": sha256,
            "sha256s": data.get("sha256s"),
            "report_count": len(reports),
            "verdicts": verdicts,
            "reports": [
                {
                    field: report.get(field)
                    for field in report_fields
                }
                for report in reports
            ],
        },
        "flagged_engines": flagged_engines,
        "detection_count": detection_count,
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "flagged_engine_count": len(flagged_engines),
        "usable_engine_count": 0,
        "unavailable_engine_count": 0,
        "engines_checked": 0,
        "detection_ratio": None,
        "source": "api",
        "checked_at": checked_at,
    }


def lookup_hybrid_analysis_hash(
    sha256: str,
) -> dict[str, Any]:
    """Compatibility alias used by the scan orchestration layer."""

    return lookup_file_hash(
        sha256=sha256,
    )
