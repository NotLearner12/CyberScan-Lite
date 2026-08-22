from unittest.mock import Mock, call, patch

import requests

from services import circl_hashlookup_service


def test_missing_base_url_returns_disabled_without_request():
    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
        ) as mock_get,
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha256="a" * 64,
        )

    assert result["provider_key"] == "circl"
    assert result["provider_name"] == "CIRCL Hashlookup"
    assert result["status"] == "disabled"
    assert result["assessment"] == "unavailable"
    mock_get.assert_not_called()


def test_sha256_found_result_is_normalized_as_known_file_context():
    fake_response = Mock()
    fake_response.status_code = 200
    fake_response.json.return_value = {
        "FileName": "./usr/bin/openssl",
        "FileSize": "723944",
        "MD5": "b" * 32,
        "SHA-1": "c" * 40,
        "SHA-256": "a" * 64,
        "source": "snap:example",
        "hashlookup:trust": 90,
    }

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            return_value=fake_response,
        ) as mock_get,
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha256="a" * 64,
        )

    assert result["status"] == "found"
    assert result["found"] is True
    assert result["assessment"] == "inconclusive"
    assert result["classification"] == "unknown"
    assert result["detection_count"] == 0
    assert result["flagged_engines"] == []
    assert result["details"]["normalized_evidence_version"] == (
        circl_hashlookup_service.CIRCL_NORMALIZED_EVIDENCE_VERSION
    )
    assert result["details"]["lookup_hash_type"] == "sha256"
    assert result["details"]["metadata"]["hashlookup:trust"] == 90

    mock_get.assert_called_once_with(
        "https://circl.example/lookup/sha256/" + "a" * 64,
        headers={
            "accept": "application/json",
        },
        timeout=15,
    )


def test_known_malicious_context_is_exposed_as_malicious_provider_evidence():
    fake_response = Mock()
    fake_response.status_code = 200
    fake_response.json.return_value = {
        "FileName": "eicar.com",
        "KnownMalicious": "malshare.com",
        "SHA-256": "a" * 64,
        "source": "hashlookup",
    }

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha256="a" * 64,
        )

    assert result["status"] == "found"
    assert result["assessment"] == "malicious"
    assert result["classification"] == "malicious"
    assert result["malicious_count"] == 1
    assert result["details"]["normalized_evidence_version"] == (
        circl_hashlookup_service.CIRCL_NORMALIZED_EVIDENCE_VERSION
    )
    assert result["details"]["metadata"]["KnownMalicious"] == "malshare.com"
    assert "known-malicious context" in result["message"]


def test_uppercase_and_hyphenated_circl_keys_are_normalized():
    fake_response = Mock()
    fake_response.status_code = 200
    fake_response.json.return_value = {
        "file-name": "known-file.bin",
        "file-size": 12,
        "MD5": "b" * 32,
        "SHA-1": "c" * 40,
        "SHA-256": "a" * 64,
        "SHA-512": "d" * 128,
        "mime-type": "application/octet-stream",
        "hashlookup-trust": 90,
        "parents": ["parent-hash"],
    }

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha256="a" * 64,
        )

    metadata = result["details"]["metadata"]
    assert result["status"] == "found"
    assert result["assessment"] == "inconclusive"
    assert metadata["FileName"] == "known-file.bin"
    assert metadata["SHA-1"] == "c" * 40
    assert metadata["SHA-256"] == "a" * 64
    assert metadata["mimetype"] == "application/octet-stream"
    assert metadata["hashlookup:trust"] == 90
    assert metadata["parents"] == ["parent-hash"]


def test_minimal_http_200_response_is_found():
    fake_response = Mock()
    fake_response.status_code = 200
    fake_response.json.return_value = {"source": "hashlookup"}

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha256="a" * 64,
        )

    assert result["status"] == "found"
    assert result["found"] is True


def test_http_400_is_an_error_not_not_found():
    fake_response = Mock()
    fake_response.status_code = 400

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha256="a" * 64,
        )

    assert result["status"] == "error"
    assert result["status"] != "not_found"
    assert "400" in result["message"]


def test_sha1_and_md5_are_used_when_sha256_is_not_found():
    sha256_response = Mock()
    sha256_response.status_code = 404
    sha1_response = Mock()
    sha1_response.status_code = 404
    md5_response = Mock()
    md5_response.status_code = 200
    md5_response.json.return_value = {
        "FileName": "known-file.dll",
        "MD5": "d" * 32,
        "SHA-1": "c" * 40,
    }

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            side_effect=[
                sha256_response,
                sha1_response,
                md5_response,
            ],
        ) as mock_get,
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha256="a" * 64,
            sha1="c" * 40,
            md5="d" * 32,
        )

    assert result["status"] == "found"
    assert result["details"]["lookup_hash_type"] == "md5"
    assert mock_get.call_args_list == [
        call(
            "https://circl.example/lookup/sha256/" + "a" * 64,
            headers={"accept": "application/json"},
            timeout=15,
        ),
        call(
            "https://circl.example/lookup/sha1/" + "c" * 40,
            headers={"accept": "application/json"},
            timeout=15,
        ),
        call(
            "https://circl.example/lookup/md5/" + "d" * 32,
            headers={"accept": "application/json"},
            timeout=15,
        ),
    ]


def test_sha256_only_not_found_does_not_try_circl_fallbacks():
    fake_response = Mock()
    fake_response.status_code = 404

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            return_value=fake_response,
        ) as mock_get,
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha256="a" * 64,
        )

    assert result["status"] == "not_found"
    mock_get.assert_called_once_with(
        "https://circl.example/lookup/sha256/" + "a" * 64,
        headers={"accept": "application/json"},
        timeout=15,
    )


def test_not_found_after_all_available_hashes_are_checked():
    fake_response = Mock()
    fake_response.status_code = 404

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            return_value=fake_response,
        ) as mock_get,
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            sha1="e" * 40,
        )

    assert result["status"] == "not_found"
    assert result["classification"] == "not_found"
    assert result["found"] is False
    mock_get.assert_called_once_with(
        "https://circl.example/lookup/sha1/" + "e" * 40,
        headers={"accept": "application/json"},
        timeout=15,
    )


def test_timeout_and_network_failure_return_unavailable():
    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            side_effect=requests.Timeout(),
        ),
    ):
        timeout_result = circl_hashlookup_service.lookup_file_hash(
            sha256="f" * 64,
        )

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            side_effect=requests.ConnectionError(),
        ),
    ):
        network_result = circl_hashlookup_service.lookup_file_hash(
            sha256="f" * 64,
        )

    assert timeout_result["status"] == "unavailable"
    assert network_result["status"] == "unavailable"


def test_invalid_json_returns_controlled_error():
    fake_response = Mock()
    fake_response.status_code = 200
    fake_response.json.side_effect = ValueError()

    with (
        patch.object(
            circl_hashlookup_service,
            "CIRCL_HASHLOOKUP_BASE_URL",
            "https://circl.example",
        ),
        patch.object(
            circl_hashlookup_service.requests,
            "get",
            return_value=fake_response,
        ),
    ):
        result = circl_hashlookup_service.lookup_file_hash(
            md5="a" * 32,
        )

    assert result["status"] == "error"
    assert "invalid json" in result["message"].lower()
