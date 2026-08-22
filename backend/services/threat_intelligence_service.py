from collections import Counter
from datetime import datetime, timezone
from typing import Any

from services.database_service import (
    get_cached_threat_intelligence,
    save_threat_intelligence,
)
from services.circl_hashlookup_service import (
    CIRCL_NORMALIZED_EVIDENCE_VERSION,
    is_enabled as circl_is_enabled,
)
from services.circl_hashlookup_service import (
    lookup_file_hash as lookup_circl_hash,
)
from services.hybrid_analysis_service import (
    is_enabled as hybrid_analysis_is_enabled,
)
from services.hybrid_analysis_service import (
    lookup_file_hash as lookup_hybrid_analysis_hash,
)
from services.malwarebazaar_service import lookup_file_hash as lookup_malwarebazaar_hash
from services.virustotal_service import lookup_file_hash as lookup_virustotal_hash


ACTIVE_PROVIDER_KEYS = {
    "circl",
    "hybrid_analysis",
    "virustotal",
    "malwarebazaar",
}

CACHEABLE_THREAT_INTEL_STATUSES = {
    "disabled",
    "found",
    "not_found",
    "unknown",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_int(
    value: Any,
) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _get_provider_key(
    provider_result: dict[str, Any],
) -> str:
    return str(
        provider_result.get("provider_key")
        or provider_result.get("provider")
        or "unknown"
    ).strip().lower()


def lookup_all_providers(
    sha256: str | None = None,
    sha1: str | None = None,
    md5: str | None = None,
) -> list[dict[str, Any]]:
    """Query only the providers currently implemented by Quick Scan."""

    lookup_hash = sha256 or sha1 or md5
    if not lookup_hash:
        raise ValueError("At least one file hash is required for provider lookup.")

    return [
        lookup_virustotal_hash(
            sha256=lookup_hash,
        ),
        lookup_malwarebazaar_hash(
            sha256=lookup_hash,
        ),
        lookup_hybrid_analysis_hash(
            sha256=lookup_hash,
        ),
        lookup_circl_hash(
            sha256=sha256,
            sha1=sha1,
            md5=md5,
        ),
    ]


def merge_provider_results(
    provider_results: list[dict[str, Any]],
    source: str,
    checked_at: str,
) -> dict[str, Any]:
    """Merge normalized provider results into the public scan response shape."""

    cleaned_results = [
        dict(result)
        for result in provider_results
        if isinstance(result, dict)
    ]

    statuses = [
        str(result.get("status") or "error").strip().lower()
        for result in cleaned_results
    ]
    status_counts = Counter(statuses)

    provider_found_count = status_counts.get("found", 0)
    provider_unknown_count = status_counts.get("unknown", 0)
    provider_not_found_count = status_counts.get("not_found", 0)
    provider_disabled_count = status_counts.get("disabled", 0)
    provider_success_count = (
        provider_found_count
        + provider_unknown_count
        + provider_not_found_count
    )
    provider_error_count = (
        len(cleaned_results)
        - provider_success_count
        - provider_disabled_count
    )

    malicious_count = sum(
        _safe_int(result.get("malicious_count"))
        for result in cleaned_results
    )
    suspicious_count = sum(
        _safe_int(result.get("suspicious_count"))
        for result in cleaned_results
    )
    detection_count = malicious_count + suspicious_count

    usable_engine_count = sum(
        _safe_int(
            result.get("usable_engine_count")
            or result.get("engines_checked")
        )
        for result in cleaned_results
    )
    unavailable_engine_count = sum(
        _safe_int(result.get("unavailable_engine_count"))
        for result in cleaned_results
    )

    flagged_engines: list[dict[str, Any]] = []
    aggregate_stats: dict[str, int] = {}
    has_stats = False

    for result in cleaned_results:
        provider_key = _get_provider_key(result)
        provider_name = str(
            result.get("provider_name")
            or provider_key
        )

        result.setdefault("provider_key", provider_key)
        result.setdefault("provider_name", provider_name)
        result.setdefault("source", source)
        result.setdefault("checked_at", checked_at)

        raw_stats = result.get("stats")
        if isinstance(raw_stats, dict):
            has_stats = True
            for key, value in raw_stats.items():
                aggregate_stats[key] = (
                    aggregate_stats.get(key, 0)
                    + _safe_int(value)
                )

        raw_flagged_engines = result.get("flagged_engines", [])
        if not isinstance(raw_flagged_engines, list):
            continue

        for raw_engine in raw_flagged_engines:
            if not isinstance(raw_engine, dict):
                continue

            engine = dict(raw_engine)
            engine.setdefault("provider_key", provider_key)
            engine.setdefault("provider_name", provider_name)
            engine.setdefault(
                "engine_name",
                engine.get("engine") or provider_name,
            )
            flagged_engines.append(engine)

    assessments = {
        str(result.get("assessment") or "unavailable").strip().lower()
        for result in cleaned_results
    }

    if "malicious" in assessments or malicious_count > 0:
        assessment = "malicious"
    elif "suspicious" in assessments or suspicious_count > 0:
        assessment = "suspicious"
    elif "clean" in assessments:
        assessment = "clean"
    else:
        assessment = "unavailable"

    if provider_found_count > 0:
        status = "found"
    elif provider_unknown_count > 0 or provider_not_found_count > 0:
        status = "unknown"
    elif (
        cleaned_results
        and provider_disabled_count == len(cleaned_results)
    ):
        status = "disabled"
    else:
        status = "error"

    detection_ratio = (
        f"{detection_count}/{usable_engine_count}"
        if usable_engine_count > 0
        else None
    )

    provider_map = {
        _get_provider_key(result): result
        for result in cleaned_results
    }
    providers_checked = list(provider_map)

    if assessment == "malicious":
        message = "One or more reputation providers returned malicious evidence."
    elif assessment == "suspicious":
        message = "One or more reputation providers returned suspicious evidence."
    elif assessment == "clean":
        message = (
            "Available reputation providers returned no malicious or suspicious "
            "detections. This does not guarantee that the file is safe."
        )
    else:
        message = "Reputation providers did not return enough usable evidence."

    merged_result: dict[str, Any] = {
        "status": status,
        "classification": (
            "not_detected"
            if assessment == "clean"
            else assessment
        ),
        "assessment": assessment,
        "message": message,
        "summary": message,
        "source": source,
        "checked_at": checked_at,
        "stats": aggregate_stats if has_stats else None,
        "flagged_engines": flagged_engines,
        "detection_count": detection_count,
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "flagged_engine_count": len(flagged_engines),
        "usable_engine_count": usable_engine_count,
        "unavailable_engine_count": unavailable_engine_count,
        "engines_checked": usable_engine_count,
        "detection_ratio": detection_ratio,
        "provider_results": cleaned_results,
        "providers": provider_map,
        "providers_checked": providers_checked,
        "provider_count": len(cleaned_results),
        "provider_found_count": provider_found_count,
        "provider_unknown_count": provider_unknown_count,
        "provider_not_found_count": provider_not_found_count,
        "provider_disabled_count": provider_disabled_count,
        "provider_error_count": provider_error_count,
        "provider_success_count": provider_success_count,
        "provider_summary": dict(status_counts),
        "enabled_provider_count": len(cleaned_results),
        "enabled_providers": providers_checked,
    }

    # Preserve the direct provider aliases used by the current frontend and
    # verdict engine while exposing provider_results for reports and tests.
    merged_result.update(provider_map)

    return merged_result


def _has_complete_provider_set(
    cached_result: dict[str, Any],
) -> bool:
    provider_results = cached_result.get("provider_results")
    if not isinstance(provider_results, list):
        return False

    cached_provider_keys = {
        _get_provider_key(result)
        for result in provider_results
        if isinstance(result, dict)
    }

    if not ACTIVE_PROVIDER_KEYS.issubset(cached_provider_keys):
        return False

    hybrid_result = next(
        (
            result
            for result in provider_results
            if isinstance(result, dict)
            and _get_provider_key(result) == "hybrid_analysis"
        ),
        None,
    )
    hybrid_status = str(
        (hybrid_result or {}).get("status") or ""
    ).strip().lower()

    hybrid_cache_matches_configuration = (
        hybrid_status != "disabled"
        if hybrid_analysis_is_enabled()
        else hybrid_status == "disabled"
    )

    circl_result = next(
        (
            result
            for result in provider_results
            if isinstance(result, dict)
            and _get_provider_key(result) == "circl"
        ),
        None,
    )
    circl_status = str(
        (circl_result or {}).get("status") or ""
    ).strip().lower()
    circl_cache_matches_configuration = (
        circl_status != "disabled"
        if circl_is_enabled()
        else circl_status == "disabled"
    )

    circl_evidence_is_current = True
    if circl_status == "found":
        circl_details = (
            circl_result.get("details")
            if isinstance(circl_result, dict)
            else None
        )
        circl_evidence_is_current = (
            isinstance(circl_details, dict)
            and circl_details.get("normalized_evidence_version")
            == CIRCL_NORMALIZED_EVIDENCE_VERSION
        )

    return (
        hybrid_cache_matches_configuration
        and circl_cache_matches_configuration
        and circl_evidence_is_current
    )


def _is_cacheable(
    provider_results: list[dict[str, Any]],
) -> bool:
    return bool(provider_results) and all(
        str(result.get("status") or "").strip().lower()
        in CACHEABLE_THREAT_INTEL_STATUSES
        for result in provider_results
    )


def get_threat_intelligence_for_hash(
    sha256: str | None = None,
    sha1: str | None = None,
    md5: str | None = None,
) -> dict[str, Any]:
    cache_hash = sha256 or sha1 or md5
    if not cache_hash:
        raise ValueError("At least one file hash is required for threat intelligence.")

    cached_result = get_cached_threat_intelligence(
        sha256=cache_hash,
    )

    if (
        isinstance(cached_result, dict)
        and _has_complete_provider_set(cached_result)
    ):
        return merge_provider_results(
            provider_results=cached_result["provider_results"],
            source="cache",
            checked_at=str(
                cached_result.get("checked_at")
                or _utc_now()
            ),
        )

    provider_hashes: dict[str, str] = {}
    if sha256:
        provider_hashes["sha256"] = sha256
    if sha1:
        provider_hashes["sha1"] = sha1
    if md5:
        provider_hashes["md5"] = md5

    provider_results = lookup_all_providers(**provider_hashes)
    checked_at = _utc_now()

    merged_result = merge_provider_results(
        provider_results=provider_results,
        source="api",
        checked_at=checked_at,
    )

    if _is_cacheable(provider_results):
        save_threat_intelligence(
            sha256=cache_hash,
            threat_intelligence=merged_result,
        )

    return merged_result


def enrich_threat_intelligence(
    sha256: str | None = None,
    sha1: str | None = None,
    md5: str | None = None,
) -> dict[str, Any]:
    """Compatibility alias for older callers."""

    return get_threat_intelligence_for_hash(
        sha256=sha256,
        sha1=sha1,
        md5=md5,
    )
