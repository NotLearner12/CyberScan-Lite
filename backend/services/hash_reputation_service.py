import re
from typing import Any

from services.database_service import get_current_utc_time, save_scan
from services.provider_usage_service import record_provider_results
from services.threat_intelligence_service import get_threat_intelligence_for_hash
from services.verdict_service import build_final_verdict


HASH_ALGORITHMS_BY_LENGTH = {
    32: "md5",
    40: "sha1",
    64: "sha256",
}

SHA256_PATTERN = re.compile(r"[0-9a-fA-F]{64}")
HEX_PATTERN = re.compile(r"[0-9a-fA-F]+")

PARTIAL_PROVIDER_STATUSES = {
    "auth_error",
    "error",
    "rate_limited",
    "timeout",
    "unavailable",
}


def _contains_multiple_sha256_hashes(value: str) -> bool:
    """Detect multiple complete SHA-256 values without extracting either one."""

    matches = re.findall(
        r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])",
        value,
    )
    return len(matches) > 1


def normalize_quick_scan_sha256(
    hash_value: str,
) -> str:
    """Validate the narrow, single SHA-256 contract used by Quick Scan."""

    if not isinstance(hash_value, str):
        raise ValueError("Enter a SHA-256 hash.")

    normalized_hash = hash_value.strip()

    if not normalized_hash:
        raise ValueError("Enter a SHA-256 hash.")

    if _contains_multiple_sha256_hashes(normalized_hash):
        raise ValueError("Only one SHA-256 hash can be checked at a time.")

    if not HEX_PATTERN.fullmatch(normalized_hash):
        raise ValueError("SHA-256 hashes may contain only 0-9 and A-F characters.")

    hash_length = len(normalized_hash)
    if hash_length == 32:
        raise ValueError("MD5 hashes are not supported here. Enter a SHA-256 hash.")

    if hash_length == 40:
        raise ValueError("SHA-1 hashes are not supported here. Enter a SHA-256 hash.")

    if hash_length == 128:
        raise ValueError("SHA-512 hashes are not supported here. Enter a SHA-256 hash.")

    if not SHA256_PATTERN.fullmatch(normalized_hash):
        raise ValueError(
            "SHA-256 hashes must contain exactly 64 hexadecimal characters."
        )

    return normalized_hash.lower()


def normalize_file_hash(
    hash_value: str,
) -> tuple[str, str]:
    """Validate and identify an MD5, SHA-1, or SHA-256 value."""

    normalized_hash = hash_value.strip().lower()
    algorithm = HASH_ALGORITHMS_BY_LENGTH.get(len(normalized_hash))

    if not algorithm or not re.fullmatch(r"[0-9a-f]+", normalized_hash):
        raise ValueError("Provide a valid MD5, SHA-1, or SHA-256 hash.")

    return normalized_hash, algorithm


def get_hash_reputation(
    hash_value: str,
) -> dict[str, Any]:
    """Run provider reputation checks without file upload or local analysis."""

    normalized_hash, algorithm = normalize_file_hash(
        hash_value,
    )
    started_at = get_current_utc_time()
    threat_intelligence = get_threat_intelligence_for_hash(
        **{
            algorithm: normalized_hash,
        }
    )
    record_provider_results(
        threat_intelligence=threat_intelligence,
        scan_type="hash_reputation",
        sha256=normalized_hash if algorithm == "sha256" else None,
    )

    hash_only_local_context: dict[str, Any] = {
        "analysis_performed": False,
        "risk_score": 0,
        "risk_bucket": "unknown",
        "findings": [],
    }
    final_verdict = build_final_verdict(
        local_analysis=hash_only_local_context,
        threat_intelligence=threat_intelligence,
    )

    provider_results = threat_intelligence.get("provider_results", [])
    if not isinstance(provider_results, list):
        provider_results = []
    provider_statuses = [
        str(provider.get("status") or "").strip().lower()
        for provider in provider_results
        if isinstance(provider, dict)
    ]
    if not provider_statuses:
        provider_statuses = [
            str(threat_intelligence.get("status") or "").strip().lower()
        ]
    scan_status = (
        "Partial"
        if any(status in PARTIAL_PROVIDER_STATUSES for status in provider_statuses)
        else "Completed"
    )
    completed_at = get_current_utc_time()

    message = (
        "Hash reputation lookup completed. Local file analysis was not performed."
    )

    return {
        "message": message,
        "hash": {
            "value": normalized_hash,
            "algorithm": algorithm,
        },
        "scan_type": "hash_reputation",
        "started_at": started_at,
        "completed_at": completed_at,
        "scan_status": scan_status,
        "local_file_analysis_performed": False,
        "threat_intelligence": threat_intelligence,
        "final_verdict": final_verdict,
    }


def get_quick_scan_sha256_reputation(
    hash_value: str,
    user_id: int | None = None,
) -> dict[str, Any]:
    """Run the existing hash-only workflow for one manually supplied SHA-256."""

    normalized_hash = normalize_quick_scan_sha256(
        hash_value,
    )

    result = get_hash_reputation(
        hash_value=normalized_hash,
    )

    return persist_quick_scan_hash_result(result, user_id=user_id)


def persist_quick_scan_hash_result(
    result: dict[str, Any],
    user_id: int | None = None,
) -> dict[str, Any]:
    """Persist a completed Quick Scan hash result using the existing scan store."""

    if not isinstance(result, dict) or result.get("scan_id"):
        return result

    hash_details = result.get("hash")
    threat_intelligence = result.get("threat_intelligence")
    final_verdict = result.get("final_verdict")

    if not isinstance(hash_details, dict):
        return result
    if not isinstance(threat_intelligence, dict):
        return result
    if not isinstance(final_verdict, dict):
        return result

    sha256_hash = str(hash_details.get("value") or "").strip().lower()
    if len(sha256_hash) != 64 or not SHA256_PATTERN.fullmatch(sha256_hash):
        return result

    scan_id = save_scan(
        file_name="SHA-256 Hash Check",
        sha256=sha256_hash,
        file_size=0,
        mime_type="hash-only",
        extension="",
        detected_type="sha256-hash",
        local_risk_score=0,
        local_risk_bucket="Unknown",
        local_findings=[],
        vt_status=str(threat_intelligence.get("status") or "unknown"),
        final_verdict=str(final_verdict.get("category") or "Inconclusive"),
        final_verdict_details=final_verdict,
        threat_intelligence=threat_intelligence,
        local_analysis_payload={
            "analysis_performed": False,
            "mode": "hash_reputation",
            "findings": [],
            "risk_score": 0,
            "risk_bucket": "Unknown",
        },
        started_at=result.get("started_at"),
        completed_at=result.get("completed_at"),
        scan_status=result.get("scan_status") or "Completed",
        scan_type="hash_reputation",
        user_id=user_id,
    )

    persisted_result = dict(result)
    persisted_result["scan_id"] = scan_id
    return persisted_result
