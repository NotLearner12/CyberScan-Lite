from unittest.mock import patch

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

import main
from schemas.scan_schema import QuickScanHashReputationRequest


def test_hash_reputation_endpoint_returns_hash_only_response():
    expected_response = {
        "message": "Hash reputation lookup completed. Local file analysis was not performed.",
        "local_file_analysis_performed": False,
    }

    with patch.object(
        main,
        "get_hash_reputation",
        return_value=expected_response,
    ) as mock_lookup:
        response = main.hash_reputation_lookup(
            hash_value="a" * 64,
        )

    assert response == expected_response
    mock_lookup.assert_called_once_with(hash_value="a" * 64)


def test_hash_reputation_endpoint_returns_bad_request_for_invalid_hash():
    with patch.object(
        main,
        "get_hash_reputation",
        side_effect=ValueError("Provide a valid MD5, SHA-1, or SHA-256 hash."),
    ):
        with pytest.raises(HTTPException) as error:
            main.hash_reputation_lookup(hash_value="bad")

    assert error.value.status_code == 400
    assert "MD5, SHA-1, or SHA-256" in error.value.detail


def test_quick_scan_hash_reputation_endpoint_uses_the_sha256_only_service():
    expected_response = {
        "message": "Hash reputation lookup completed. Local file analysis was not performed.",
        "local_file_analysis_performed": False,
    }
    request = QuickScanHashReputationRequest(
        sha256="A" * 64,
    )

    with patch.object(
        main,
        "get_quick_scan_sha256_reputation",
        return_value=expected_response,
    ) as mock_lookup:
        response = main.quick_scan_hash_reputation_lookup(
            request=request,
            user={"id": 7},
        )

    assert response == expected_response
    mock_lookup.assert_called_once_with(hash_value="A" * 64, user_id=7)


def test_quick_scan_hash_reputation_endpoint_returns_bad_request_for_invalid_sha256():
    request = QuickScanHashReputationRequest(
        sha256="a" * 32,
    )

    with patch.object(
        main,
        "get_quick_scan_sha256_reputation",
        side_effect=ValueError(
            "MD5 hashes are not supported here. Enter a SHA-256 hash."
        ),
    ):
        with pytest.raises(HTTPException) as error:
            main.quick_scan_hash_reputation_lookup(
                request=request,
                user={"id": 7},
            )

    assert error.value.status_code == 400
    assert error.value.detail == "MD5 hashes are not supported here. Enter a SHA-256 hash."


def test_quick_scan_hash_reputation_request_forbids_lists_and_extra_fields():
    with pytest.raises(ValidationError):
        QuickScanHashReputationRequest(
            sha256=["a" * 64],
        )

    with pytest.raises(ValidationError):
        QuickScanHashReputationRequest(
            sha256="a" * 64,
            hashes=["b" * 64],
        )
