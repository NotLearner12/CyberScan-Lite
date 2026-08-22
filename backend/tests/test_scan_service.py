import asyncio
from datetime import datetime
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from services import scan_service


class FakeUploadFile:
    def __init__(
        self,
        filename: str,
        content: bytes,
        content_type: str = "application/octet-stream",
    ):
        self.filename = filename
        self._content = content
        self.content_type = content_type
        self.read_sizes = []
        self.closed = False

    async def read(self, size: int = -1) -> bytes:
        self.read_sizes.append(size)
        if size < 0:
            return self._content

        return self._content[:size]

    async def close(self) -> None:
        self.closed = True


def test_default_upload_limit_is_100_mib():
    assert scan_service.settings.max_file_size_mb == 100
    assert scan_service.settings.max_file_size_bytes == 104_857_600


def test_validate_quick_scan_accepts_supported_extension():
    result = scan_service.validate_quick_scan_filename(
        filename="sample.exe",
    )

    assert result == "sample.exe"


def test_validate_quick_scan_strips_directory_path():
    result = scan_service.validate_quick_scan_filename(
        filename=r"C:\Users\Admin\Downloads\sample.exe",
    )

    assert result == "sample.exe"


def test_validate_quick_scan_rejects_missing_filename():
    with pytest.raises(HTTPException) as error:
        scan_service.validate_quick_scan_filename(
            filename="",
        )

    assert error.value.status_code == 400


def test_validate_quick_scan_rejects_file_without_extension():
    with pytest.raises(HTTPException) as error:
        scan_service.validate_quick_scan_filename(
            filename="README",
        )

    assert error.value.status_code == 415
    assert "no extension" in error.value.detail.lower()


def test_validate_quick_scan_rejects_shortcut_file():
    with pytest.raises(HTTPException) as error:
        scan_service.validate_quick_scan_filename(
            filename="GitHub Desktop.lnk",
        )

    assert error.value.status_code == 415
    assert "shortcut files are not supported" in error.value.detail.lower()


def test_validate_quick_scan_rejects_url_shortcut_file():
    with pytest.raises(HTTPException) as error:
        scan_service.validate_quick_scan_filename(
            filename="website.url",
        )

    assert error.value.status_code == 415
    assert "shortcut files are not supported" in error.value.detail.lower()


def test_validate_quick_scan_rejects_unsupported_extension():
    with pytest.raises(HTTPException) as error:
        scan_service.validate_quick_scan_filename(
            filename="movie.mp4",
        )

    assert error.value.status_code == 415
    assert "unsupported file type" in error.value.detail.lower()


def test_scan_uploaded_file_rejects_empty_file():
    fake_file = FakeUploadFile(
        filename="empty.txt",
        content=b"",
        content_type="text/plain",
    )

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            scan_service.scan_uploaded_file(
                file=fake_file,
            )
        )

    assert error.value.status_code == 400
    assert "empty" in error.value.detail.lower()


def test_scan_uploaded_file_rejects_oversized_file():
    fake_file = FakeUploadFile(
        filename="large.txt",
        content=b"a" * 11,
        content_type="text/plain",
    )

    class FakeSettings:
        max_file_size_bytes = 10
        max_file_size_mb = 0

    with patch.object(
        scan_service,
        "settings",
        FakeSettings(),
    ):
        with pytest.raises(HTTPException) as error:
            asyncio.run(
                scan_service.scan_uploaded_file(
                    file=fake_file,
                )
            )

    assert error.value.status_code == 413
    assert "file exceeds" in error.value.detail.lower()
    assert fake_file.read_sizes == [11]
    assert fake_file.closed is True

def test_scan_uploaded_file_success_path_uses_expected_services():
    fake_file = FakeUploadFile(
        filename="sample.txt",
        content=b"hello cyberscan",
        content_type="text/plain",
    )

    fake_hashes = {
        "md5": "md5-test",
        "sha1": "sha1-test",
        "sha256": "a" * 64,
    }

    fake_local_analysis = {
        "extension": ".txt",
        "detected_type": ".txt",
        "file_category": "document",
        "mime_mismatch": False,
        "risk_score": 0,
        "risk_bucket": "Low",
        "findings": [
            "No basic local risk indicators detected.",
        ],
    }

    fake_threat_intelligence = {
        "status": "found",
        "assessment": "clean",
        "stats": {
            "malicious": 0,
            "suspicious": 0,
            "undetected": 70,
            "harmless": 0,
        },
        "flagged_engines": [],
        "usable_engine_count": 70,
        "detection_ratio": "0/70",
        "source": "cache",
    }

    fake_final_verdict = {
        "category": "No Threats Detected",
        "confidence": "Medium",
        "reasoning": "Clean test reasoning.",
        "recommendation": "Open only if trusted.",
    }

    with (
        patch.object(
            scan_service,
            "calculate_hashes",
            return_value=fake_hashes,
        ) as mock_hashes,
        patch.object(
            scan_service,
            "analyze_file",
            return_value=fake_local_analysis,
        ) as mock_analyze,
        patch.object(
            scan_service,
            "get_threat_intelligence_for_hash",
            return_value=fake_threat_intelligence,
        ) as mock_threat_intel,
        patch.object(
            scan_service,
            "build_final_verdict",
            return_value=fake_final_verdict,
        ) as mock_verdict,
        patch.object(
            scan_service,
            "save_scan",
            return_value=123,
        ) as mock_save,
    ):
        result = asyncio.run(
            scan_service.scan_uploaded_file(
                file=fake_file,
            )
        )

    assert result["scan_id"] == 123
    assert result["file_name"] == "sample.txt"
    assert result["file_size"] == len(b"hello cyberscan")
    assert result["mime_type"] == "text/plain"
    assert result["hashes"] == fake_hashes
    assert result["local_analysis"] == fake_local_analysis
    assert result["threat_intelligence"] == fake_threat_intelligence
    assert result["final_verdict"] == fake_final_verdict
    assert result["scan_status"] == "Completed"
    started_at = datetime.fromisoformat(result["started_at"])
    completed_at = datetime.fromisoformat(result["completed_at"])
    assert completed_at >= started_at
    assert fake_file.read_sizes == [scan_service.settings.max_file_size_bytes + 1]
    assert fake_file.closed is True

    mock_hashes.assert_called_once_with(
        b"hello cyberscan",
    )

    mock_analyze.assert_called_once_with(
        filename="sample.txt",
        mime_type="text/plain",
        file_size=len(b"hello cyberscan"),
        file_bytes=b"hello cyberscan",
    )

    mock_threat_intel.assert_called_once_with(
        sha256="a" * 64,
        sha1="sha1-test",
        md5="md5-test",
    )

    mock_verdict.assert_called_once_with(
        local_analysis=fake_local_analysis,
        threat_intelligence=fake_threat_intelligence,
    )

    mock_save.assert_called_once()
    save_kwargs = mock_save.call_args.kwargs
    assert save_kwargs["started_at"] == result["started_at"]
    assert save_kwargs["completed_at"] == result["completed_at"]
    assert save_kwargs["scan_status"] == "Completed"


def test_not_found_provider_result_is_completed_scan_status():
    assert scan_service.get_scan_execution_status(
        {
            "status": "unknown",
            "provider_results": [
                {"status": "not_found"},
                {"status": "disabled"},
            ],
        }
    ) == "Completed"


def test_operational_provider_degradation_is_partial_scan_status():
    assert scan_service.get_scan_execution_status(
        {
            "status": "found",
            "provider_results": [
                {"status": "found"},
                {"status": "rate_limited"},
            ],
        }
    ) == "Partial"
