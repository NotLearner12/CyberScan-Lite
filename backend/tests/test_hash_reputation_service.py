from unittest.mock import patch

import pytest

from services import hash_reputation_service
from services import report_service
from services.verdict_service import INCONCLUSIVE


def test_normalize_file_hash_accepts_each_supported_algorithm():
    assert hash_reputation_service.normalize_file_hash("a" * 32) == (
        "a" * 32,
        "md5",
    )
    assert hash_reputation_service.normalize_file_hash("B" * 40) == (
        "b" * 40,
        "sha1",
    )
    assert hash_reputation_service.normalize_file_hash("c" * 64) == (
        "c" * 64,
        "sha256",
    )


def test_normalize_file_hash_rejects_invalid_values():
    with pytest.raises(ValueError, match="MD5, SHA-1, or SHA-256"):
        hash_reputation_service.normalize_file_hash("not-a-hash")


@pytest.mark.parametrize(
    ("hash_value", "expected"),
    [
        ("a" * 64, "a" * 64),
        ("B" * 64, "b" * 64),
        ("Ab" * 32, "ab" * 32),
        ("  " + "C" * 64 + "\t", "c" * 64),
    ],
)
def test_normalize_quick_scan_sha256_accepts_one_sha256_and_normalizes(
    hash_value,
    expected,
):
    assert hash_reputation_service.normalize_quick_scan_sha256(
        hash_value,
    ) == expected


@pytest.mark.parametrize(
    ("hash_value", "message"),
    [
        ("", "Enter a SHA-256 hash."),
        ("a", "SHA-256 hashes must contain exactly 64 hexadecimal characters."),
        ("a" * 63, "SHA-256 hashes must contain exactly 64 hexadecimal characters."),
        ("a" * 65, "SHA-256 hashes must contain exactly 64 hexadecimal characters."),
        ("a" * 32, "MD5 hashes are not supported here. Enter a SHA-256 hash."),
        ("a" * 40, "SHA-1 hashes are not supported here. Enter a SHA-256 hash."),
        ("a" * 128, "SHA-512 hashes are not supported here. Enter a SHA-256 hash."),
        ("g" * 64, "SHA-256 hashes may contain only 0-9 and A-F characters."),
        ("a" * 31 + " " + "b" * 32, "SHA-256 hashes may contain only 0-9 and A-F characters."),
        ("a" * 31 + "\t" + "b" * 32, "SHA-256 hashes may contain only 0-9 and A-F characters."),
        ("SHA256: " + "a" * 64, "SHA-256 hashes may contain only 0-9 and A-F characters."),
        ("https://example.test/hash", "SHA-256 hashes may contain only 0-9 and A-F characters."),
        ("sample.exe", "SHA-256 hashes may contain only 0-9 and A-F characters."),
        (
            "a" * 64 + "," + "b" * 64,
            "Only one SHA-256 hash can be checked at a time.",
        ),
        (
            "a" * 64 + " " + "b" * 64,
            "Only one SHA-256 hash can be checked at a time.",
        ),
        (
            "a" * 64 + "\n" + "b" * 64,
            "Only one SHA-256 hash can be checked at a time.",
        ),
    ],
)
def test_normalize_quick_scan_sha256_rejects_invalid_or_multiple_values(
    hash_value,
    message,
):
    with pytest.raises(ValueError, match=message):
        hash_reputation_service.normalize_quick_scan_sha256(
            hash_value,
        )


def test_quick_scan_sha256_reputation_delegates_to_existing_hash_only_service():
    expected_response = {
        "hash": {
            "value": "a" * 64,
            "algorithm": "sha256",
        },
        "local_file_analysis_performed": False,
    }

    with patch.object(
        hash_reputation_service,
        "get_hash_reputation",
        return_value=expected_response,
    ) as mock_hash_reputation:
        result = hash_reputation_service.get_quick_scan_sha256_reputation(
            "A" * 64,
        )

    assert result == expected_response
    mock_hash_reputation.assert_called_once_with(hash_value="a" * 64)


def test_hash_reputation_uses_hash_only_context_without_local_analysis():
    threat_intelligence = {
        "status": "unknown",
        "assessment": "unavailable",
        "provider_results": [
            {
                "provider_key": "circl",
                "status": "not_found",
                "assessment": "unavailable",
            },
        ],
    }

    with patch.object(
        hash_reputation_service,
        "get_threat_intelligence_for_hash",
        return_value=threat_intelligence,
    ) as mock_lookup:
        result = hash_reputation_service.get_hash_reputation(
            "A" * 32,
        )

    assert result["hash"] == {
        "value": "a" * 32,
        "algorithm": "md5",
    }
    assert result["local_file_analysis_performed"] is False
    assert "local file analysis was not performed" in result["message"].lower()
    assert "local file analysis was not performed" in result[
        "final_verdict"
    ]["reasoning"].lower()
    assert result["final_verdict"]["category"] == INCONCLUSIVE
    mock_lookup.assert_called_once_with(md5="a" * 32)


def test_quick_scan_sha256_reputation_persists_a_hash_scan_record():
    result = {
        "message": "Hash reputation lookup completed.",
        "hash": {
            "value": "a" * 64,
            "algorithm": "sha256",
        },
        "scan_type": "hash_reputation",
        "started_at": "2026-08-20T10:00:00+00:00",
        "completed_at": "2026-08-20T10:00:01+00:00",
        "scan_status": "Completed",
        "local_file_analysis_performed": False,
        "threat_intelligence": {
            "status": "not_found",
            "provider_results": [],
        },
        "final_verdict": {
            "category": INCONCLUSIVE,
            "confidence": "Low",
            "reasoning": "No provider confirmed a result.",
            "recommendation": "Treat the hash as untrusted.",
        },
    }

    with patch.object(
        hash_reputation_service,
        "save_scan",
        return_value=42,
    ) as mock_save:
        persisted = hash_reputation_service.persist_quick_scan_hash_result(
            result,
        )

    assert persisted["scan_id"] == 42
    mock_save.assert_called_once()
    assert mock_save.call_args.kwargs["scan_type"] == "hash_reputation"
    assert mock_save.call_args.kwargs["file_name"] == "SHA-256 Hash Check"
    assert mock_save.call_args.kwargs["local_analysis_payload"][
        "analysis_performed"
    ] is False


def test_hash_scan_report_is_generated_without_file_analysis_sections(tmp_path, monkeypatch):
    monkeypatch.setattr(report_service, "REPORTS_DIRECTORY", tmp_path)

    report_path = report_service.create_scan_report(
        {
            "id": 77,
            "scan_type": "hash_reputation",
            "file_name": "SHA-256 Hash Check",
            "sha256": "a" * 64,
            "scanned_at": "2026-08-20T10:00:00+00:00",
            "started_at": "2026-08-20T10:00:00+00:00",
            "completed_at": "2026-08-20T10:00:01+00:00",
            "scan_status": "Completed",
            "final_verdict": INCONCLUSIVE,
            "confidence": "Low",
            "reasoning": "No provider confirmed a result.",
            "recommendation": "Treat the hash as untrusted.",
            "threat_intelligence": {
                "status": "unknown",
                "provider_results": [],
            },
            "local_analysis": {
                "analysis_performed": False,
                "findings": [],
            },
        }
    )

    assert report_path.exists()
    assert report_path.read_bytes().startswith(b"%PDF")
