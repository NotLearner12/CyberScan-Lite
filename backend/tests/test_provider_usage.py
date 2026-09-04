import json
from datetime import datetime, timezone

import main
from services import database_service
from services import provider_usage_service
from services import circl_hashlookup_service
from services import hybrid_analysis_service
from services import malwarebazaar_service
from services import virustotal_service


PROVIDER_RESULTS = [
    {
        "provider_key": "virustotal",
        "provider_name": "VirusTotal",
        "status": "found",
        "assessment": "clean",
        "message": "Hash found in VirusTotal.",
        "checked_at": "2026-08-20T10:00:00+00:00",
    },
    {
        "provider_key": "malwarebazaar",
        "provider_name": "MalwareBazaar",
        "status": "not_found",
        "assessment": "unavailable",
        "message": "Hash not found in MalwareBazaar.",
        "checked_at": "2026-08-20T10:00:01+00:00",
    },
    {
        "provider_key": "hybrid_analysis",
        "provider_name": "Hybrid Analysis",
        "status": "error",
        "assessment": "unavailable",
        "message": "Hybrid Analysis request timed out.",
        "checked_at": "2026-08-20T10:00:02+00:00",
    },
    {
        "provider_key": "circl",
        "provider_name": "CIRCL Hashlookup",
        "status": "disabled",
        "assessment": "unavailable",
        "message": "CIRCL Hashlookup base URL is missing.",
        "checked_at": "2026-08-20T10:00:03+00:00",
    },
]


def configure_temp_database(tmp_path, monkeypatch):
    monkeypatch.setattr(database_service, "DATABASE_DIRECTORY", tmp_path)
    monkeypatch.setattr(
        database_service,
        "DATABASE_PATH",
        tmp_path / "cyberscan.db",
    )
    database_service.init_database()


def test_configured_detection_keeps_circl_keyless_and_honest(
    monkeypatch,
):
    monkeypatch.setattr(virustotal_service, "VT_API_KEY", None)
    monkeypatch.setattr(malwarebazaar_service, "MB_API_KEY", None)
    monkeypatch.setattr(hybrid_analysis_service, "HYBRID_ANALYSIS_API_KEY", None)
    monkeypatch.setenv("HYBRID_ANALYSIS_BASE_URL", "https://example.test/api")
    monkeypatch.setattr(
        circl_hashlookup_service,
        "CIRCL_HASHLOOKUP_BASE_URL",
        "https://example.test/hashlookup",
    )

    assert provider_usage_service.is_provider_configured("virustotal") is False
    assert provider_usage_service.is_provider_configured("malwarebazaar") is False
    assert provider_usage_service.is_provider_configured("hybrid_analysis") is False
    assert provider_usage_service.is_provider_configured("circl") is True


def test_live_provider_results_are_recorded_as_api_events(tmp_path, monkeypatch):
    configure_temp_database(tmp_path, monkeypatch)
    monkeypatch.setattr(
        provider_usage_service,
        "is_provider_configured",
        lambda provider_key: provider_key != "circl",
    )

    recorded = provider_usage_service.record_provider_results(
        threat_intelligence={
            "source": "api",
            "checked_at": "2026-08-20T10:00:00+00:00",
            "provider_results": PROVIDER_RESULTS,
        },
        scan_type="file_scan",
        sha256="a" * 64,
    )

    events = database_service.get_provider_usage_events(
        start="2026-08-20T00:00:00+00:00",
        end="2026-08-21T00:00:00+00:00",
    )

    assert recorded == 4
    assert sum(event["source"] == "api" for event in events) == 3
    assert sum(event["source"] == "internal" for event in events) == 1
    assert next(
        event for event in events if event["provider_name"] == "Hybrid Analysis"
    )["provider_status"] == "timeout"


def test_cache_events_do_not_increase_api_calls(tmp_path, monkeypatch):
    configure_temp_database(tmp_path, monkeypatch)
    monkeypatch.setattr(
        provider_usage_service,
        "is_provider_configured",
        lambda provider_key: True,
    )

    provider_usage_service.record_provider_results(
        threat_intelligence={
            "source": "cache",
            "checked_at": "2026-08-20T11:00:00+00:00",
            "provider_results": [PROVIDER_RESULTS[0]],
        },
        scan_type="hash_reputation",
        sha256="b" * 64,
    )

    summary = provider_usage_service.get_provider_usage_summary(
        now=datetime(2026, 8, 20, 12, tzinfo=timezone.utc),
    )
    virustotal = next(
        provider
        for provider in summary["providers"]
        if provider["provider"] == "VirusTotal"
    )

    assert virustotal["api_calls_today"] == 0
    assert virustotal["cache_hits_today"] == 1
    assert virustotal["requests_today"] == 1
    assert virustotal["status"] == "ready"
    assert virustotal["last_success_at"] is None
    assert virustotal["last_error_at"] is None


def test_provider_usage_summary_contains_all_providers_and_safe_quota_fields(
    tmp_path,
    monkeypatch,
):
    configure_temp_database(tmp_path, monkeypatch)
    monkeypatch.setattr(
        provider_usage_service,
        "is_provider_configured",
        lambda provider_key: provider_key == "circl",
    )

    summary = provider_usage_service.get_provider_usage_summary(
        now=datetime(2026, 8, 20, 12, tzinfo=timezone.utc),
    )

    assert [provider["provider"] for provider in summary["providers"]] == [
        "VirusTotal",
        "MalwareBazaar",
        "Hybrid Analysis",
        "CIRCL Hashlookup",
    ]
    assert all(
        provider["remaining_quota"] is None
        and provider["quota_limit"] is None
        for provider in summary["providers"]
    )
    assert next(
        provider
        for provider in summary["providers"]
        if provider["provider"] == "CIRCL Hashlookup"
    )["status"] == "ready"
    assert next(
        provider
        for provider in summary["providers"]
        if provider["provider"] == "VirusTotal"
    )["status"] == "not_configured"

    circl = next(
        provider
        for provider in summary["providers"]
        if provider["provider"] == "CIRCL Hashlookup"
    )
    virustotal = next(
        provider
        for provider in summary["providers"]
        if provider["provider"] == "VirusTotal"
    )
    assert circl["status_label"] == "Ready"
    assert circl["provider_key"] == "circl"
    assert circl["configured_label"] == "Public lookup"
    assert circl["description"] == "Known-file and malicious-context lookup"
    assert circl["remaining_label"] == "Not exposed"
    assert virustotal["status_label"] == "Not Configured"
    assert virustotal["configured_label"] == "No"
    assert virustotal["description"] == "Multi-engine reputation evidence"
    assert virustotal["remaining_label"] == "Not exposed"
    assert summary["generated_at"] == "2026-08-20T12:00:00+00:00"
    assert summary["summary"] == {
        "total_providers": 4,
        "configured_providers": 1,
        "operational_providers": 1,
        "attention_required": 3,
        "api_calls_today": 0,
        "cache_hits_today": 0,
        "status_counts": {
            "ready": 1,
            "healthy": 0,
            "attention": 0,
            "rate_limited": 0,
            "auth_error": 0,
            "not_configured": 3,
            "unknown": 0,
        },
    }


def test_provider_usage_keeps_today_counters_and_all_time_activity_separate(
    tmp_path,
    monkeypatch,
):
    configure_temp_database(tmp_path, monkeypatch)
    monkeypatch.setattr(
        provider_usage_service,
        "is_provider_configured",
        lambda provider_key: True,
    )

    provider_usage_service.record_provider_results(
        threat_intelligence={
            "source": "api",
            "provider_results": [
                {
                    "provider_key": "virustotal",
                    "provider_name": "VirusTotal",
                    "status": "found",
                    "assessment": "clean",
                    "message": "Historical provider result.",
                    "checked_at": "2026-08-19T23:59:00+00:00",
                },
            ],
        },
        scan_type="hash_reputation",
    )
    provider_usage_service.record_provider_results(
        threat_intelligence={
            "source": "cache",
            "provider_results": [
                {
                    "provider_key": "virustotal",
                    "provider_name": "VirusTotal",
                    "status": "error",
                    "message": "Recent provider failure.",
                    "checked_at": "2026-08-20T10:00:00+00:00",
                }
            ],
        },
        scan_type="hash_reputation",
    )

    summary = provider_usage_service.get_provider_usage_summary(
        now=datetime(2026, 8, 20, 12, tzinfo=timezone.utc),
    )
    virustotal = next(
        provider
        for provider in summary["providers"]
        if provider["provider"] == "VirusTotal"
    )

    assert virustotal["api_calls_today"] == 0
    assert virustotal["cache_hits_today"] == 1
    assert virustotal["requests_today"] == 1
    assert virustotal["last_seen_at"] == "2026-08-20T10:00:00+00:00"
    assert virustotal["last_status"] == "error"
    assert virustotal["last_source"] == "cache"
    assert virustotal["last_success_at"] == "2026-08-19T23:59:00+00:00"
    assert virustotal["last_error_at"] is None
    assert virustotal["last_api_at"] == "2026-08-19T23:59:00+00:00"
    assert virustotal["last_api_status"] == "found"
    assert virustotal["status"] == "ready"
    assert virustotal["errors_today"] == 0


def test_provider_usage_maps_auth_and_rate_limit_statuses(tmp_path, monkeypatch):
    configure_temp_database(tmp_path, monkeypatch)
    monkeypatch.setattr(
        provider_usage_service,
        "is_provider_configured",
        lambda provider_key: True,
    )

    provider_usage_service.record_provider_results(
        threat_intelligence={
            "source": "api",
            "provider_results": [
                {
                    "provider_key": "virustotal",
                    "provider_name": "VirusTotal",
                    "status": "error",
                    "message": "VirusTotal authentication failed.",
                    "checked_at": "2026-08-20T12:00:00+00:00",
                },
                {
                    "provider_key": "malwarebazaar",
                    "provider_name": "MalwareBazaar",
                    "status": "rate_limited",
                    "message": "MalwareBazaar rate limit reached.",
                    "checked_at": "2026-08-20T12:00:01+00:00",
                },
            ],
        },
        scan_type="hash_reputation",
    )

    summary = provider_usage_service.get_provider_usage_summary(
        now=datetime(2026, 8, 20, 13, tzinfo=timezone.utc),
    )
    by_name = {provider["provider"]: provider for provider in summary["providers"]}

    assert by_name["VirusTotal"]["status"] == "auth_error"
    assert by_name["VirusTotal"]["auth_errors_today"] == 1
    assert by_name["MalwareBazaar"]["status"] == "rate_limited"
    assert by_name["MalwareBazaar"]["rate_limited_today"] == 1


def test_provider_usage_endpoint_does_not_return_secrets(monkeypatch):
    safe_summary = {
        "generated_at": "2026-08-20T12:00:00+00:00",
        "window": {
            "label": "today",
            "start": "2026-08-20T00:00:00+00:00",
            "end": "2026-08-21T00:00:00+00:00",
        },
        "providers": [],
    }
    monkeypatch.setattr(main, "get_provider_usage_summary", lambda: safe_summary)

    response = main.provider_usage()
    serialized = json.dumps(response)

    assert response == safe_summary
    assert "API_KEY" not in serialized
    assert "AUTH_KEY" not in serialized
