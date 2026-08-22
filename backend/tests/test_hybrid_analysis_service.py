from unittest.mock import Mock, patch

import requests

from services import hybrid_analysis_service


def test_missing_api_key_returns_disabled_without_request():
    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            None,
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
        ) as mock_get,
    ):
        result = hybrid_analysis_service.lookup_file_hash(
            sha256="a" * 64,
        )

    assert result["provider_key"] == "hybrid_analysis"
    assert result["provider_name"] == "Hybrid Analysis"
    assert result["status"] == "disabled"
    assert result["assessment"] == "unavailable"
    assert result["found"] is None
    assert result["flagged_engines"] == []
    mock_get.assert_not_called()


def test_hash_not_found_returns_not_found_result():
    fake_response = Mock()
    fake_response.status_code = 404

    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            "fake-key",
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = hybrid_analysis_service.lookup_file_hash(
            sha256="b" * 64,
        )

    assert result["status"] == "not_found"
    assert result["classification"] == "not_found"
    assert result["found"] is False
    assert result["detection_ratio"] is None


def test_authentication_failure_returns_auth_error():
    fake_response = Mock()
    fake_response.status_code = 403

    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            "fake-key",
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = hybrid_analysis_service.lookup_file_hash(
            sha256="c" * 64,
        )

    assert result["status"] == "auth_error"
    assert "authentication failed" in result["message"].lower()


def test_rate_limited_response_returns_rate_limited():
    fake_response = Mock()
    fake_response.status_code = 429

    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            "fake-key",
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = hybrid_analysis_service.lookup_file_hash(
            sha256="d" * 64,
        )

    assert result["status"] == "rate_limited"
    assert result["assessment"] == "unavailable"


def test_timeout_and_network_failure_return_unavailable():
    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            "fake-key",
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
            side_effect=requests.Timeout(),
        ),
    ):
        timeout_result = hybrid_analysis_service.lookup_file_hash(
            sha256="e" * 64,
        )

    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            "fake-key",
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
            side_effect=requests.ConnectionError(),
        ),
    ):
        network_result = hybrid_analysis_service.lookup_file_hash(
            sha256="f" * 64,
        )

    assert timeout_result["status"] == "unavailable"
    assert network_result["status"] == "unavailable"


def test_malicious_report_is_normalized_without_engine_statistics():
    fake_response = Mock()
    fake_response.status_code = 200
    fake_response.json.return_value = {
        "sha256s": [
            "1" * 64,
        ],
        "reports": [
            {
                "id": "report-1",
                "environment_id": 120,
                "environment_description": "Windows 10 64 bit",
                "state": "success",
                "verdict": "malicious",
            },
        ],
    }

    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            "fake-key",
        ),
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_BASE_URL",
            "https://hybrid.example/api/v2",
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
            return_value=fake_response,
        ) as mock_get,
    ):
        result = hybrid_analysis_service.lookup_file_hash(
            sha256="1" * 64,
        )

    assert result["status"] == "found"
    assert result["assessment"] == "malicious"
    assert result["classification"] == "malicious"
    assert result["detection_count"] == 1
    assert result["malicious_count"] == 1
    assert result["suspicious_count"] == 0
    assert result["usable_engine_count"] == 0
    assert result["detection_ratio"] is None
    assert result["details"]["report_count"] == 1
    assert result["flagged_engines"][0]["method"] == "hybrid_analysis_hash_lookup"

    mock_get.assert_called_once_with(
        "https://hybrid.example/api/v2/search/hash",
        params={"hash": "1" * 64},
        headers={
            "accept": "application/json",
            "api-key": "fake-key",
        },
        timeout=20,
    )


def test_empty_reports_returns_not_found_result():
    fake_response = Mock()
    fake_response.status_code = 200
    fake_response.json.return_value = {
        "sha256s": [],
        "reports": [],
    }

    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            "fake-key",
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = hybrid_analysis_service.lookup_file_hash(
            sha256="2" * 64,
        )

    assert result["status"] == "not_found"


def test_invalid_json_returns_controlled_error():
    fake_response = Mock()
    fake_response.status_code = 200
    fake_response.json.side_effect = ValueError()

    with (
        patch.object(
            hybrid_analysis_service,
            "HYBRID_ANALYSIS_API_KEY",
            "fake-key",
        ),
        patch.object(
            hybrid_analysis_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = hybrid_analysis_service.lookup_file_hash(
            sha256="3" * 64,
        )

    assert result["status"] == "error"
    assert "invalid json" in result["message"].lower()
