from unittest.mock import patch

from services import threat_intelligence_service
from services.circl_hashlookup_service import CIRCL_NORMALIZED_EVIDENCE_VERSION


def make_virustotal_clean_result() -> dict:
    return {
        "provider_key": "virustotal",
        "provider_name": "VirusTotal",
        "status": "found",
        "message": "Hash found in VirusTotal.",
        "assessment": "clean",
        "stats": {
            "malicious": 0,
            "suspicious": 0,
            "undetected": 70,
            "harmless": 0,
            "timeout": 0,
        },
        "flagged_engines": [],
        "detection_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "flagged_engine_count": 0,
        "usable_engine_count": 70,
        "unavailable_engine_count": 0,
        "detection_ratio": "0/70",
        "source": "api",
        "checked_at": "2026-08-01T10:00:00+00:00",
    }


def make_virustotal_unknown_result() -> dict:
    return {
        "provider_key": "virustotal",
        "provider_name": "VirusTotal",
        "status": "unknown",
        "message": "Hash not found in VirusTotal.",
        "assessment": "unavailable",
        "stats": None,
        "flagged_engines": [],
        "detection_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "flagged_engine_count": 0,
        "usable_engine_count": 0,
        "unavailable_engine_count": 0,
        "detection_ratio": None,
        "source": "api",
        "checked_at": "2026-08-01T10:00:00+00:00",
    }


def make_malwarebazaar_unknown_result() -> dict:
    return {
        "provider_key": "malwarebazaar",
        "provider_name": "MalwareBazaar",
        "status": "unknown",
        "message": "Hash not found in MalwareBazaar.",
        "assessment": "unavailable",
        "stats": None,
        "flagged_engines": [],
        "detection_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "flagged_engine_count": 0,
        "usable_engine_count": 0,
        "unavailable_engine_count": 0,
        "detection_ratio": None,
        "source": "api",
        "checked_at": "2026-08-01T10:00:00+00:00",
    }


def make_malwarebazaar_found_result() -> dict:
    return {
        "provider_key": "malwarebazaar",
        "provider_name": "MalwareBazaar",
        "status": "found",
        "message": "Hash found in MalwareBazaar.",
        "assessment": "malicious",
        "stats": {
            "malicious": 1,
            "suspicious": 0,
            "undetected": 0,
            "harmless": 0,
        },
        "flagged_engines": [
            {
                "provider_key": "malwarebazaar",
                "provider_name": "MalwareBazaar",
                "engine_name": "MalwareBazaar",
                "category": "malicious",
                "result": "ExampleTrojan",
            }
        ],
        "detection_count": 1,
        "malicious_count": 1,
        "suspicious_count": 0,
        "flagged_engine_count": 1,
        "usable_engine_count": 1,
        "unavailable_engine_count": 0,
        "detection_ratio": "1/1",
        "source": "api",
        "checked_at": "2026-08-01T10:00:00+00:00",
    }


def make_hybrid_analysis_disabled_result() -> dict:
    return {
        "provider_key": "hybrid_analysis",
        "provider_name": "Hybrid Analysis",
        "status": "disabled",
        "message": "Hybrid Analysis API key is missing.",
        "assessment": "unavailable",
        "stats": None,
        "flagged_engines": [],
        "detection_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "flagged_engine_count": 0,
        "usable_engine_count": 0,
        "unavailable_engine_count": 0,
        "detection_ratio": None,
        "source": "api",
        "checked_at": "2026-08-01T10:00:00+00:00",
    }


def make_hybrid_analysis_not_found_result() -> dict:
    result = make_hybrid_analysis_disabled_result()
    result.update(
        {
            "status": "not_found",
            "message": "Hash not found in Hybrid Analysis.",
        }
    )
    return result


def make_circl_disabled_result() -> dict:
    return {
        "provider_key": "circl",
        "provider_name": "CIRCL Hashlookup",
        "status": "disabled",
        "message": "CIRCL Hashlookup base URL is missing.",
        "assessment": "unavailable",
        "stats": None,
        "flagged_engines": [],
        "detection_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "flagged_engine_count": 0,
        "usable_engine_count": 0,
        "unavailable_engine_count": 0,
        "detection_ratio": None,
        "source": "api",
        "checked_at": "2026-08-01T10:00:00+00:00",
    }


def make_circl_not_found_result() -> dict:
    result = make_circl_disabled_result()
    result.update(
        {
            "status": "not_found",
            "message": "Hash not found in CIRCL Hashlookup.",
        }
    )
    return result


def make_circl_known_malicious_result() -> dict:
    result = make_circl_disabled_result()
    result.update(
        {
            "status": "found",
            "message": (
                "CIRCL Hashlookup returned known-malicious context for this hash."
            ),
            "assessment": "malicious",
            "classification": "malicious",
            "found": True,
            "detection_count": 1,
            "malicious_count": 1,
            "details": {
                "normalized_evidence_version": CIRCL_NORMALIZED_EVIDENCE_VERSION,
                "metadata": {
                    "KnownMalicious": "malshare.com",
                },
            },
        }
    )
    return result


def make_legacy_circl_found_context_result() -> dict:
    result = make_circl_disabled_result()
    result.update(
        {
            "status": "found",
            "message": (
                "Hash found in CIRCL Hashlookup. The result is known-file "
                "context and not a malware verdict."
            ),
            "assessment": "inconclusive",
            "classification": "unknown",
            "found": True,
            "details": {
                "metadata": {
                    "FileName": "legacy-known-file",
                },
            },
        }
    )
    return result


def make_provider_error_result() -> dict:
    return {
        "provider_key": "malwarebazaar",
        "provider_name": "MalwareBazaar",
        "status": "error",
        "message": "MalwareBazaar Auth-Key is missing.",
        "assessment": "unavailable",
        "stats": None,
        "flagged_engines": [],
        "detection_count": 0,
        "malicious_count": 0,
        "suspicious_count": 0,
        "flagged_engine_count": 0,
        "usable_engine_count": 0,
        "unavailable_engine_count": 0,
        "detection_ratio": None,
        "source": "api",
        "checked_at": "2026-08-01T10:00:00+00:00",
    }


def test_merge_clean_virustotal_and_unknown_malwarebazaar():
    result = threat_intelligence_service.merge_provider_results(
        provider_results=[
            make_virustotal_clean_result(),
            make_malwarebazaar_unknown_result(),
        ],
        source="api",
        checked_at="2026-08-01T10:00:00+00:00",
    )

    assert result["status"] == "found"
    assert result["assessment"] == "clean"
    assert result["detection_ratio"] == "0/70"
    assert result["detection_count"] == 0
    assert result["usable_engine_count"] == 70
    assert result["provider_count"] == 2
    assert result["provider_found_count"] == 1
    assert result["provider_unknown_count"] == 1
    assert result["provider_error_count"] == 0
    assert result["flagged_engines"] == []


def test_merge_two_unknown_providers_returns_unknown():
    result = threat_intelligence_service.merge_provider_results(
        provider_results=[
            make_virustotal_unknown_result(),
            make_malwarebazaar_unknown_result(),
        ],
        source="api",
        checked_at="2026-08-01T10:00:00+00:00",
    )

    assert result["status"] == "unknown"
    assert result["assessment"] == "unavailable"
    assert result["detection_ratio"] is None
    assert result["provider_count"] == 2
    assert result["provider_unknown_count"] == 2
    assert result["provider_success_count"] == 2


def test_merge_malwarebazaar_found_marks_combined_result_malicious():
    result = threat_intelligence_service.merge_provider_results(
        provider_results=[
            make_virustotal_clean_result(),
            make_malwarebazaar_found_result(),
        ],
        source="api",
        checked_at="2026-08-01T10:00:00+00:00",
    )

    assert result["status"] == "found"
    assert result["assessment"] == "malicious"
    assert result["detection_count"] == 1
    assert result["malicious_count"] == 1
    assert result["usable_engine_count"] == 71
    assert result["detection_ratio"] == "1/71"
    assert result["flagged_engine_count"] == 1
    assert result["flagged_engines"][0]["provider_key"] == "malwarebazaar"


def test_merge_circl_known_malicious_context_preserves_malicious_evidence():
    result = threat_intelligence_service.merge_provider_results(
        provider_results=[make_circl_known_malicious_result()],
        source="api",
        checked_at="2026-08-01T10:00:00+00:00",
    )

    assert result["status"] == "found"
    assert result["assessment"] == "malicious"
    assert result["malicious_count"] == 1
    assert result["circl"]["details"]["metadata"]["KnownMalicious"] == (
        "malshare.com"
    )


def test_complete_cache_hit_returns_merged_cached_result_without_provider_calls():
    cached_result = {
        "status": "found",
        "provider_results": [
            make_virustotal_clean_result(),
            make_malwarebazaar_unknown_result(),
            make_hybrid_analysis_disabled_result(),
            make_circl_disabled_result(),
        ],
        "checked_at": "2026-08-01T10:00:00+00:00",
    }

    with (
        patch.object(
            threat_intelligence_service,
            "get_cached_threat_intelligence",
            return_value=cached_result,
        ) as mock_get_cache,
        patch.object(
            threat_intelligence_service,
            "hybrid_analysis_is_enabled",
            return_value=False,
        ),
        patch.object(
            threat_intelligence_service,
            "circl_is_enabled",
            return_value=False,
        ),
        patch.object(
            threat_intelligence_service,
            "lookup_all_providers",
        ) as mock_lookup_all,
        patch.object(
            threat_intelligence_service,
            "save_threat_intelligence",
        ) as mock_save,
    ):
        result = threat_intelligence_service.get_threat_intelligence_for_hash(
            sha256="a" * 64,
        )

    assert result["source"] == "cache"
    assert result["provider_count"] == 4
    assert result["detection_ratio"] == "0/70"

    mock_get_cache.assert_called_once_with(
        sha256="a" * 64,
    )
    mock_lookup_all.assert_not_called()
    mock_save.assert_not_called()


def test_old_virustotal_only_cache_is_ignored_and_providers_are_queried():
    old_cached_result = {
        "status": "found",
        "provider_results": [
            make_virustotal_clean_result(),
        ],
        "checked_at": "2026-08-01T10:00:00+00:00",
    }

    provider_results = [
        make_virustotal_clean_result(),
        make_malwarebazaar_unknown_result(),
        make_hybrid_analysis_disabled_result(),
        make_circl_disabled_result(),
    ]

    with (
        patch.object(
            threat_intelligence_service,
            "get_cached_threat_intelligence",
            return_value=old_cached_result,
        ),
        patch.object(
            threat_intelligence_service,
            "lookup_all_providers",
            return_value=provider_results,
        ) as mock_lookup_all,
        patch.object(
            threat_intelligence_service,
            "save_threat_intelligence",
        ) as mock_save,
    ):
        result = threat_intelligence_service.get_threat_intelligence_for_hash(
            sha256="b" * 64,
        )

    assert result["source"] == "api"
    assert result["provider_count"] == 4
    assert result["detection_ratio"] == "0/70"

    mock_lookup_all.assert_called_once_with(
        sha256="b" * 64,
    )
    mock_save.assert_called_once()


def test_cache_miss_queries_all_providers_and_saves_clean_complete_result():
    provider_results = [
        make_virustotal_clean_result(),
        make_malwarebazaar_unknown_result(),
        make_hybrid_analysis_disabled_result(),
        make_circl_disabled_result(),
    ]

    with (
        patch.object(
            threat_intelligence_service,
            "get_cached_threat_intelligence",
            return_value=None,
        ),
        patch.object(
            threat_intelligence_service,
            "lookup_all_providers",
            return_value=provider_results,
        ) as mock_lookup_all,
        patch.object(
            threat_intelligence_service,
            "save_threat_intelligence",
        ) as mock_save,
    ):
        result = threat_intelligence_service.get_threat_intelligence_for_hash(
            sha256="c" * 64,
        )

    assert result["status"] == "found"
    assert result["assessment"] == "clean"
    assert result["provider_count"] == 4

    mock_lookup_all.assert_called_once_with(
        sha256="c" * 64,
    )
    mock_save.assert_called_once()


def test_provider_error_result_is_returned_but_not_cached():
    provider_results = [
        make_virustotal_clean_result(),
        make_provider_error_result(),
    ]

    with (
        patch.object(
            threat_intelligence_service,
            "get_cached_threat_intelligence",
            return_value=None,
        ),
        patch.object(
            threat_intelligence_service,
            "lookup_all_providers",
            return_value=provider_results,
        ),
        patch.object(
            threat_intelligence_service,
            "save_threat_intelligence",
        ) as mock_save,
    ):
        result = threat_intelligence_service.get_threat_intelligence_for_hash(
            sha256="d" * 64,
        )

    assert result["status"] == "found"
    assert result["assessment"] == "clean"
    assert result["provider_error_count"] == 1
    assert result["provider_count"] == 2

    mock_save.assert_not_called()


def test_legacy_circl_found_cache_without_evidence_version_refreshes():
    cached_result = {
        "status": "found",
        "provider_results": [
            make_virustotal_clean_result(),
            make_malwarebazaar_unknown_result(),
            make_hybrid_analysis_disabled_result(),
            make_legacy_circl_found_context_result(),
        ],
        "checked_at": "2026-08-01T10:00:00+00:00",
    }
    fresh_results = [
        make_virustotal_clean_result(),
        make_malwarebazaar_unknown_result(),
        make_hybrid_analysis_disabled_result(),
        make_circl_known_malicious_result(),
    ]

    with (
        patch.object(
            threat_intelligence_service,
            "get_cached_threat_intelligence",
            return_value=cached_result,
        ),
        patch.object(
            threat_intelligence_service,
            "hybrid_analysis_is_enabled",
            return_value=False,
        ),
        patch.object(
            threat_intelligence_service,
            "circl_is_enabled",
            return_value=True,
        ),
        patch.object(
            threat_intelligence_service,
            "lookup_all_providers",
            return_value=fresh_results,
        ) as mock_lookup_all,
        patch.object(
            threat_intelligence_service,
            "save_threat_intelligence",
        ) as mock_save,
    ):
        result = threat_intelligence_service.get_threat_intelligence_for_hash(
            sha256="e" * 64,
        )

    assert result["source"] == "api"
    assert result["circl"]["assessment"] == "malicious"
    assert result["circl"]["details"]["normalized_evidence_version"] == (
        CIRCL_NORMALIZED_EVIDENCE_VERSION
    )
    mock_lookup_all.assert_called_once_with(sha256="e" * 64)
    mock_save.assert_called_once()


def test_current_circl_found_cache_preserves_malicious_context():
    cached_result = {
        "status": "found",
        "provider_results": [
            make_virustotal_clean_result(),
            make_malwarebazaar_unknown_result(),
            make_hybrid_analysis_disabled_result(),
            make_circl_known_malicious_result(),
        ],
        "checked_at": "2026-08-01T10:00:00+00:00",
    }

    with (
        patch.object(
            threat_intelligence_service,
            "get_cached_threat_intelligence",
            return_value=cached_result,
        ),
        patch.object(
            threat_intelligence_service,
            "hybrid_analysis_is_enabled",
            return_value=False,
        ),
        patch.object(
            threat_intelligence_service,
            "circl_is_enabled",
            return_value=True,
        ),
        patch.object(
            threat_intelligence_service,
            "lookup_all_providers",
        ) as mock_lookup_all,
        patch.object(
            threat_intelligence_service,
            "save_threat_intelligence",
        ) as mock_save,
    ):
        result = threat_intelligence_service.get_threat_intelligence_for_hash(
            sha256="f" * 64,
        )

    assert result["source"] == "cache"
    assert result["circl"]["assessment"] == "malicious"
    assert result["circl"]["message"] == (
        "CIRCL Hashlookup returned known-malicious context for this hash."
    )
    mock_lookup_all.assert_not_called()
    mock_save.assert_not_called()


def test_hybrid_not_found_is_a_non_error_unknown_result():
    result = threat_intelligence_service.merge_provider_results(
        provider_results=[
            make_virustotal_unknown_result(),
            make_malwarebazaar_unknown_result(),
            make_hybrid_analysis_not_found_result(),
        ],
        source="api",
        checked_at="2026-08-01T10:00:00+00:00",
    )

    assert result["status"] == "unknown"
    assert result["provider_not_found_count"] == 1
    assert result["provider_success_count"] == 3
    assert result["provider_error_count"] == 0


def test_circl_not_found_is_a_non_error_unknown_result():
    result = threat_intelligence_service.merge_provider_results(
        provider_results=[
            make_virustotal_unknown_result(),
            make_malwarebazaar_unknown_result(),
            make_hybrid_analysis_not_found_result(),
            make_circl_not_found_result(),
        ],
        source="api",
        checked_at="2026-08-01T10:00:00+00:00",
    )

    assert result["status"] == "unknown"
    assert result["provider_not_found_count"] == 2
    assert result["provider_success_count"] == 4
    assert result["provider_error_count"] == 0


def test_lookup_all_providers_includes_hybrid_analysis_and_circl():
    expected_results = [
        make_virustotal_unknown_result(),
        make_malwarebazaar_unknown_result(),
        make_hybrid_analysis_disabled_result(),
        make_circl_disabled_result(),
    ]

    with (
        patch.object(
            threat_intelligence_service,
            "lookup_virustotal_hash",
            return_value=expected_results[0],
        ) as mock_virustotal,
        patch.object(
            threat_intelligence_service,
            "lookup_malwarebazaar_hash",
            return_value=expected_results[1],
        ) as mock_malwarebazaar,
        patch.object(
            threat_intelligence_service,
            "lookup_hybrid_analysis_hash",
            return_value=expected_results[2],
        ) as mock_hybrid_analysis,
        patch.object(
            threat_intelligence_service,
            "lookup_circl_hash",
            return_value=expected_results[3],
        ) as mock_circl,
    ):
        result = threat_intelligence_service.lookup_all_providers(
            sha256="e" * 64,
            sha1="f" * 40,
            md5="a" * 32,
        )

    assert result == expected_results
    mock_virustotal.assert_called_once_with(sha256="e" * 64)
    mock_malwarebazaar.assert_called_once_with(sha256="e" * 64)
    mock_hybrid_analysis.assert_called_once_with(sha256="e" * 64)
    mock_circl.assert_called_once_with(
        sha256="e" * 64,
        sha1="f" * 40,
        md5="a" * 32,
    )


def test_sha256_only_lookup_keeps_circl_in_sha256_only_mode():
    expected_results = [
        make_virustotal_unknown_result(),
        make_malwarebazaar_unknown_result(),
        make_hybrid_analysis_disabled_result(),
        make_circl_disabled_result(),
    ]

    with (
        patch.object(
            threat_intelligence_service,
            "lookup_virustotal_hash",
            return_value=expected_results[0],
        ) as mock_virustotal,
        patch.object(
            threat_intelligence_service,
            "lookup_malwarebazaar_hash",
            return_value=expected_results[1],
        ) as mock_malwarebazaar,
        patch.object(
            threat_intelligence_service,
            "lookup_hybrid_analysis_hash",
            return_value=expected_results[2],
        ) as mock_hybrid_analysis,
        patch.object(
            threat_intelligence_service,
            "lookup_circl_hash",
            return_value=expected_results[3],
        ) as mock_circl,
    ):
        result = threat_intelligence_service.lookup_all_providers(
            sha256="e" * 64,
        )

    assert result == expected_results
    mock_virustotal.assert_called_once_with(sha256="e" * 64)
    mock_malwarebazaar.assert_called_once_with(sha256="e" * 64)
    mock_hybrid_analysis.assert_called_once_with(sha256="e" * 64)
    mock_circl.assert_called_once_with(
        sha256="e" * 64,
        sha1=None,
        md5=None,
    )


def test_sha1_only_lookup_uses_sha1_for_circl_and_other_provider_lookups():
    expected_results = [
        make_virustotal_unknown_result(),
        make_malwarebazaar_unknown_result(),
        make_hybrid_analysis_disabled_result(),
        make_circl_disabled_result(),
    ]

    with (
        patch.object(
            threat_intelligence_service,
            "lookup_virustotal_hash",
            return_value=expected_results[0],
        ) as mock_virustotal,
        patch.object(
            threat_intelligence_service,
            "lookup_malwarebazaar_hash",
            return_value=expected_results[1],
        ) as mock_malwarebazaar,
        patch.object(
            threat_intelligence_service,
            "lookup_hybrid_analysis_hash",
            return_value=expected_results[2],
        ) as mock_hybrid_analysis,
        patch.object(
            threat_intelligence_service,
            "lookup_circl_hash",
            return_value=expected_results[3],
        ) as mock_circl,
    ):
        result = threat_intelligence_service.lookup_all_providers(
            sha1="f" * 40,
        )

    assert result == expected_results
    mock_virustotal.assert_called_once_with(sha256="f" * 40)
    mock_malwarebazaar.assert_called_once_with(sha256="f" * 40)
    mock_hybrid_analysis.assert_called_once_with(sha256="f" * 40)
    mock_circl.assert_called_once_with(
        sha256=None,
        sha1="f" * 40,
        md5=None,
    )


def test_cacheable_status_set_contains_hybrid_safe_statuses():
    assert threat_intelligence_service.CACHEABLE_THREAT_INTEL_STATUSES == {
        "disabled",
        "found",
        "not_found",
        "unknown",
    }
