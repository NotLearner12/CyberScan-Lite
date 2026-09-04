import os
from datetime import datetime, timedelta, timezone
from typing import Any

from services import circl_hashlookup_service
from services import hybrid_analysis_service
from services import malwarebazaar_service
from services import virustotal_service
from services.database_service import (
    get_current_utc_time,
    get_provider_usage_events,
    record_provider_usage_event,
)


ProviderDefinition = dict[str, Any]

PROVIDER_STATUS_LABELS = {
    "ready": "Ready",
    "healthy": "Healthy",
    "attention": "Attention",
    "rate_limited": "Rate Limited",
    "auth_error": "Authentication Error",
    "not_configured": "Not Configured",
    "unknown": "Unknown",
}


def _configured_hybrid_analysis() -> bool:
    return bool(
        hybrid_analysis_service.HYBRID_ANALYSIS_API_KEY
        and os.getenv("HYBRID_ANALYSIS_BASE_URL")
    )


PROVIDER_DEFINITIONS: tuple[ProviderDefinition, ...] = (
    {
        "key": "virustotal",
        "name": "VirusTotal",
        "description": "Multi-engine reputation evidence",
        "configured": lambda: bool(virustotal_service.VT_API_KEY),
        "quota_source": "not_exposed",
    },
    {
        "key": "malwarebazaar",
        "name": "MalwareBazaar",
        "description": "Known-malware repository lookup",
        "configured": lambda: bool(malwarebazaar_service.MB_API_KEY),
        "quota_source": "not_exposed",
    },
    {
        "key": "hybrid_analysis",
        "name": "Hybrid Analysis",
        "description": "Prior sandbox/report intelligence via hash lookup",
        "configured": _configured_hybrid_analysis,
        "quota_source": "not_exposed",
    },
    {
        "key": "circl",
        "name": "CIRCL Hashlookup",
        "description": "Known-file and malicious-context lookup",
        "configured": lambda: bool(
            circl_hashlookup_service.CIRCL_HASHLOOKUP_BASE_URL
        ),
        "quota_source": "not_exposed",
    },
)

PROVIDER_KEYS = tuple(definition["key"] for definition in PROVIDER_DEFINITIONS)

SUCCESS_STATUSES = {"found", "not_found", "unknown"}
ERROR_STATUSES = {
    "auth_error",
    "rate_limited",
    "timeout",
    "unavailable",
    "error",
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _isoformat(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _utc_day_window(
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    current = now or _utc_now()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)
    start = current.replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0,
    )
    return start, start + timedelta(days=1)


def _provider_definition(
    provider_key: str,
) -> ProviderDefinition | None:
    normalized_key = (
        str(provider_key or "")
        .strip()
        .lower()
        .replace("-", "_")
        .replace(" ", "_")
    )
    return next(
        (
            definition
            for definition in PROVIDER_DEFINITIONS
            if definition["key"] == normalized_key
        ),
        None,
    )


def is_provider_configured(
    provider_key: str,
) -> bool:
    definition = _provider_definition(provider_key)
    if definition is None:
        return False

    configured = definition["configured"]
    return bool(configured()) if callable(configured) else bool(configured)


def _provider_key(provider_result: dict[str, Any]) -> str:
    return str(
        provider_result.get("provider_key")
        or provider_result.get("provider")
        or ""
    ).strip().lower()


def _normalized_event_status(provider_result: dict[str, Any]) -> str:
    raw_status = str(provider_result.get("status") or "error").strip().lower()
    if raw_status != "error":
        return raw_status

    message = str(provider_result.get("message") or "").strip().lower()
    if "authentication" in message or "auth-key" in message or "api key" in message:
        return "auth_error"
    if "timed out" in message or "timeout" in message:
        return "timeout"
    if "unavailable" in message:
        return "unavailable"
    if "rate limit" in message or "rate-limited" in message:
        return "rate_limited"
    return "error"


def _event_source(
    *,
    source: str,
    provider_key: str,
) -> str:
    if source == "cache":
        return "cache"

    if source == "api" and is_provider_configured(provider_key):
        return "api"

    # Disabled/missing-key results are internal state observations, not
    # external provider requests and therefore must not inflate API usage.
    return "internal"


def record_provider_results(
    *,
    threat_intelligence: dict[str, Any],
    scan_type: str,
    sha256: str | None = None,
    scan_id: int | None = None,
) -> int:
    """Record one event per normalized provider result.

    The scan and hash-reputation services call this once after aggregation.
    Cache results are recorded as cache hits; disabled providers are recorded
    internally so they are visible without being counted as API requests.
    """

    if not isinstance(threat_intelligence, dict):
        return 0

    provider_results = threat_intelligence.get("provider_results")
    if not isinstance(provider_results, list):
        return 0

    source = str(threat_intelligence.get("source") or "").strip().lower()
    if source not in {"api", "cache"}:
        return 0

    recorded = 0
    checked_at = str(
        threat_intelligence.get("checked_at")
        or get_current_utc_time()
    )

    for provider_result in provider_results:
        if not isinstance(provider_result, dict):
            continue

        provider_key = _provider_key(provider_result)
        definition = _provider_definition(provider_key)
        provider_name = str(
            provider_result.get("provider_name")
            or (definition or {}).get("name")
            or provider_key
        ).strip()
        if not provider_name:
            continue

        event_source = _event_source(
            source=source,
            provider_key=provider_key,
        )
        status = _normalized_event_status(provider_result)
        quota_source = str(
            (definition or {}).get("quota_source") or "not_exposed"
        )

        record_provider_usage_event(
            provider_name=provider_name,
            scan_id=scan_id,
            scan_type=scan_type,
            sha256=sha256,
            event_time=str(provider_result.get("checked_at") or checked_at),
            source=event_source,
            provider_status=status,
            assessment=(
                str(provider_result.get("assessment")).strip().lower()
                if provider_result.get("assessment") is not None
                else None
            ),
            http_status=None,
            quota_remaining=None,
            quota_limit=None,
            quota_reset_at=None,
            quota_source=quota_source,
            message=str(provider_result.get("message") or "").strip() or None,
        )
        recorded += 1

    return recorded


def _latest_event(
    events: list[dict[str, Any]],
) -> dict[str, Any] | None:
    return events[0] if events else None


def _status_from_latest(
    *,
    configured: bool | None,
    latest_today: dict[str, Any] | None,
) -> str:
    if configured is None:
        return "unknown"
    if not configured:
        return "not_configured"
    if latest_today is None:
        return "ready"

    status = str(
        latest_today.get("provider_status") or "error"
    ).strip().lower()
    if status == "auth_error":
        return "auth_error"
    if status == "rate_limited":
        return "rate_limited"
    if status in {"timeout", "unavailable", "error"}:
        return "attention"
    if status in SUCCESS_STATUSES:
        return "healthy"
    return "attention"


def _status_label(status: str) -> str:
    return PROVIDER_STATUS_LABELS.get(status, "Unknown")


def _configured_label(
    *,
    provider_key: str,
    configured: bool | None,
) -> str:
    if configured is None:
        return "Unknown"
    if provider_key == "circl" and configured:
        return "Public lookup"
    return "Yes" if configured else "No"


def _latest_matching_event(
    events: list[dict[str, Any]],
    statuses: set[str],
) -> dict[str, Any] | None:
    return next(
        (
            event
            for event in events
            if str(event.get("provider_status") or "").strip().lower()
            in statuses
        ),
        None,
    )


def _remaining_label(
    *,
    remaining_quota: Any,
    quota_source: str,
) -> str:
    if remaining_quota is not None and remaining_quota != "":
        return str(remaining_quota)
    if quota_source == "not_tracked":
        return "Not tracked"
    return "Not exposed"


def _quota_fields(
    *,
    definition: ProviderDefinition,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    quota_events = [
        event
        for event in events
        if event.get("quota_remaining") is not None
        or event.get("quota_limit") is not None
        or event.get("quota_reset_at")
    ]
    latest_quota = quota_events[0] if quota_events else {}

    return {
        "remaining_quota": latest_quota.get("quota_remaining"),
        "quota_limit": latest_quota.get("quota_limit"),
        "quota_reset_at": latest_quota.get("quota_reset_at"),
        "quota_source": latest_quota.get("quota_source")
        or definition.get("quota_source")
        or "not_exposed",
    }


def _provider_health_summary(
    providers: list[dict[str, Any]],
) -> dict[str, Any]:
    status_counts = {
        status: sum(
            provider.get("status") == status
            for provider in providers
        )
        for status in PROVIDER_STATUS_LABELS
    }
    operational_providers = sum(
        provider.get("status") in {"ready", "healthy"}
        for provider in providers
    )

    return {
        "total_providers": len(providers),
        "configured_providers": sum(
            provider.get("configured") is True
            for provider in providers
        ),
        "operational_providers": operational_providers,
        "attention_required": len(providers) - operational_providers,
        "api_calls_today": sum(
            int(provider.get("api_calls_today") or 0)
            for provider in providers
        ),
        "cache_hits_today": sum(
            int(provider.get("cache_hits_today") or 0)
            for provider in providers
        ),
        "status_counts": status_counts,
    }


def get_provider_usage_summary(
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return sanitized provider activity and readiness for the current UTC day."""

    current = now or _utc_now()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)
    start, end = _utc_day_window(now=current)
    start_iso = _isoformat(start)
    end_iso = _isoformat(end)
    events_today = get_provider_usage_events(start=start_iso, end=end_iso)
    events_all_time = get_provider_usage_events()

    providers: list[dict[str, Any]] = []
    for definition in PROVIDER_DEFINITIONS:
        provider_name = definition["name"]
        provider_events_today = [
            event
            for event in events_today
            if event.get("provider_name") == provider_name
        ]
        provider_events_all_time = [
            event
            for event in events_all_time
            if event.get("provider_name") == provider_name
        ]
        provider_api_events_today = [
            event
            for event in provider_events_today
            if event.get("source") == "api"
        ]
        provider_api_events_all_time = [
            event
            for event in provider_events_all_time
            if event.get("source") == "api"
        ]
        latest_all_time = _latest_event(provider_events_all_time)
        latest_api_today = _latest_event(provider_api_events_today)
        latest_api_all_time = _latest_event(provider_api_events_all_time)
        api_calls = len(provider_api_events_today)
        cache_hits = sum(
            1
            for event in provider_events_today
            if event.get("source") == "cache"
        )
        latest_success = _latest_matching_event(
            provider_api_events_all_time,
            SUCCESS_STATUSES,
        )
        latest_error = _latest_matching_event(
            provider_api_events_all_time,
            ERROR_STATUSES,
        )
        configured = is_provider_configured(definition["key"])
        quota = _quota_fields(
            definition=definition,
            events=provider_events_all_time,
        )
        status = _status_from_latest(
            configured=configured,
            latest_today=latest_api_today,
        )
        provider_message = (
            "Based on the latest provider API interaction today."
            if provider_api_events_today
            else (
                "Cache activity recorded today; no provider API request was required."
                if cache_hits
                else "No provider API activity recorded today."
            )
        )

        providers.append(
            {
                "provider": provider_name,
                "provider_key": definition["key"],
                "display_name": provider_name,
                "description": definition["description"],
                "configured": configured,
                "configured_label": _configured_label(
                    provider_key=definition["key"],
                    configured=configured,
                ),
                "status": status,
                "status_label": _status_label(status),
                "last_seen_at": (
                    latest_all_time.get("event_time")
                    if latest_all_time
                    else None
                ),
                "last_status": (
                    latest_all_time.get("provider_status")
                    if latest_all_time
                    else None
                ),
                "last_assessment": (
                    latest_all_time.get("assessment")
                    if latest_all_time
                    else None
                ),
                "last_source": (
                    latest_all_time.get("source")
                    if latest_all_time
                    else None
                ),
                "last_api_at": (
                    latest_api_all_time.get("event_time")
                    if latest_api_all_time
                    else None
                ),
                "last_api_status": (
                    latest_api_all_time.get("provider_status")
                    if latest_api_all_time
                    else None
                ),
                "last_success_at": (
                    latest_success.get("event_time")
                    if latest_success
                    else None
                ),
                "last_error_at": (
                    latest_error.get("event_time")
                    if latest_error
                    else None
                ),
                "api_calls_today": api_calls,
                "cache_hits_today": cache_hits,
                "requests_today": api_calls + cache_hits,
                "auth_errors_today": sum(
                    1
                    for event in provider_api_events_today
                    if event.get("provider_status") == "auth_error"
                ),
                "rate_limited_today": sum(
                    1
                    for event in provider_api_events_today
                    if event.get("provider_status") == "rate_limited"
                ),
                "timeouts_today": sum(
                    1
                    for event in provider_api_events_today
                    if event.get("provider_status") == "timeout"
                ),
                "errors_today": sum(
                    1
                    for event in provider_api_events_today
                    if event.get("provider_status")
                    in {"unavailable", "error"}
                ),
                **quota,
                "remaining_label": _remaining_label(
                    remaining_quota=quota["remaining_quota"],
                    quota_source=quota["quota_source"],
                ),
                "message": provider_message,
            }
        )

    return {
        "generated_at": _isoformat(current),
        "window": {
            "label": "today",
            "start": start_iso,
            "end": end_iso,
        },
        "summary": _provider_health_summary(providers),
        "providers": providers,
    }
