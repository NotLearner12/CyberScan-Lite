import os
from datetime import datetime, timezone
from typing import Any

import requests
from dotenv import load_dotenv


load_dotenv()


VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/files"

# Keep the established environment variable while preserving the public
# module name used by the existing tests and older service code.
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
VIRUSTOTAL_API_KEY = VT_API_KEY


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _empty_result(
    *,
    status: str,
    message: str,
    checked_at: str,
) -> dict[str, Any]:
    return {
        "provider_key": "virustotal",
        "provider_name": "VirusTotal",
        "provider": "virustotal",
        "status": status,
        "message": message,
        "summary": message,
        "assessment": "unavailable",
        "classification": "unknown",
        "found": False if status == "unknown" else None,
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


def lookup_file_hash(
    sha256: str,
) -> dict[str, Any]:
    """Look up one SHA-256 hash in VirusTotal without uploading the file."""

    checked_at = _utc_now()

    if not VT_API_KEY:
        return _empty_result(
            status="error",
            message="VirusTotal API key is missing.",
            checked_at=checked_at,
        )

    try:
        response = requests.get(
            f"{VIRUSTOTAL_API_URL}/{sha256}",
            headers={
                "accept": "application/json",
                "x-apikey": VT_API_KEY,
            },
            timeout=20,
        )

    except requests.exceptions.Timeout:
        return _empty_result(
            status="error",
            message="VirusTotal request timed out.",
            checked_at=checked_at,
        )

    except requests.exceptions.RequestException as error:
        return _empty_result(
            status="error",
            message=f"VirusTotal request failed: {error}",
            checked_at=checked_at,
        )

    if response.status_code == 404:
        return _empty_result(
            status="unknown",
            message="Hash not found in VirusTotal.",
            checked_at=checked_at,
        )

    if response.status_code == 429:
        return _empty_result(
            status="rate_limited",
            message="VirusTotal rate limit reached.",
            checked_at=checked_at,
        )

    if response.status_code in {401, 403}:
        return _empty_result(
            status="error",
            message="VirusTotal authentication failed.",
            checked_at=checked_at,
        )

    if response.status_code != 200:
        return _empty_result(
            status="error",
            message=f"VirusTotal returned HTTP status {response.status_code}.",
            checked_at=checked_at,
        )

    try:
        data = response.json()

    except ValueError:
        return _empty_result(
            status="error",
            message="VirusTotal returned an invalid JSON response.",
            checked_at=checked_at,
        )

    attributes = data.get("data", {}).get("attributes", {})
    if not isinstance(attributes, dict):
        return _empty_result(
            status="error",
            message="VirusTotal returned an unexpected response structure.",
            checked_at=checked_at,
        )

    raw_stats = attributes.get("last_analysis_stats", {})
    stats = raw_stats if isinstance(raw_stats, dict) else {}

    malicious_count = int(stats.get("malicious", 0) or 0)
    suspicious_count = int(stats.get("suspicious", 0) or 0)
    harmless_count = int(stats.get("harmless", 0) or 0)
    undetected_count = int(stats.get("undetected", 0) or 0)

    usable_engine_count = (
        malicious_count
        + suspicious_count
        + harmless_count
        + undetected_count
    )

    unavailable_engine_count = sum(
        int(value or 0)
        for key, value in stats.items()
        if key not in {
            "malicious",
            "suspicious",
            "harmless",
            "undetected",
        }
    )

    detection_count = malicious_count + suspicious_count
    detection_ratio = f"{detection_count}/{usable_engine_count}"

    flagged_engines: list[dict[str, Any]] = []
    raw_analysis_results = attributes.get("last_analysis_results", {})
    analysis_results = (
        raw_analysis_results
        if isinstance(raw_analysis_results, dict)
        else {}
    )

    for engine_name, engine_data in analysis_results.items():
        if not isinstance(engine_data, dict):
            continue

        category = engine_data.get("category")
        if category not in {"malicious", "suspicious"}:
            continue

        flagged_engines.append(
            {
                "provider_key": "virustotal",
                "provider_name": "VirusTotal",
                "engine_name": engine_name,
                "engine": engine_name,
                "category": category,
                "result": engine_data.get("result"),
                "method": "virustotal_hash_lookup",
                "engine_version": engine_data.get("engine_version"),
                "engine_update": engine_data.get("engine_update"),
            }
        )

    if malicious_count > 0:
        assessment = "malicious"
        classification = "malicious"
    elif suspicious_count > 0:
        assessment = "suspicious"
        classification = "suspicious"
    elif usable_engine_count > 0:
        assessment = "clean"
        classification = "not_detected"
    else:
        assessment = "inconclusive"
        classification = "unknown"

    message = (
        "Hash found in VirusTotal."
        if usable_engine_count > 0
        else "VirusTotal returned no usable engine results."
    )

    return {
        "provider_key": "virustotal",
        "provider_name": "VirusTotal",
        "provider": "virustotal",
        "status": "found",
        "message": message,
        "summary": message,
        "assessment": assessment,
        "classification": classification,
        "found": True,
        "stats": stats,
        "details": {
            "sha256": sha256,
            "last_analysis_stats": stats,
            "last_analysis_date": attributes.get("last_analysis_date"),
            "reputation": attributes.get("reputation"),
            "popular_threat_classification": attributes.get(
                "popular_threat_classification"
            ),
        },
        "flagged_engines": flagged_engines[:20],
        "detection_count": detection_count,
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "flagged_engine_count": len(flagged_engines),
        "usable_engine_count": usable_engine_count,
        "unavailable_engine_count": unavailable_engine_count,
        "engines_checked": usable_engine_count,
        "detection_ratio": detection_ratio,
        "source": "api",
        "checked_at": checked_at,
    }


def lookup_virustotal_hash(
    sha256: str,
) -> dict[str, Any]:
    """Compatibility alias used by the current scan orchestration layer."""

    return lookup_file_hash(
        sha256=sha256,
    )
