from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import HTTPException

import main
from services import database_service


FIXED_NOW = datetime(
    2026,
    8,
    19,
    12,
    0,
    0,
    tzinfo=timezone.utc,
)


def configure_temp_database(tmp_path, monkeypatch):
    monkeypatch.setattr(database_service, "DATABASE_DIRECTORY", tmp_path)
    monkeypatch.setattr(
        database_service,
        "DATABASE_PATH",
        tmp_path / "cyberscan.db",
    )
    database_service.init_database()


def seed_scan(file_name: str) -> int:
    return database_service.save_scan(
        file_name=file_name,
        sha256=(file_name.encode().hex() * 64)[:64],
        file_size=1,
        mime_type="text/plain",
        extension=".txt",
        detected_type="text",
        local_risk_score=0,
        local_risk_bucket="Low",
        local_findings=[],
        vt_status="found",
        final_verdict="No Threats Detected",
    )


def set_scan_time(scan_id: int, timestamp: datetime) -> None:
    with database_service.get_connection() as connection:
        connection.execute(
            "UPDATE scans SET scanned_at = ? WHERE id = ?",
            (timestamp.isoformat(), scan_id),
        )


def test_history_uses_inclusive_seven_day_window_without_deleting_rows(
    tmp_path,
    monkeypatch,
):
    configure_temp_database(tmp_path, monkeypatch)

    today_id = seed_scan("today.txt")
    boundary_id = seed_scan("boundary.txt")
    old_id = seed_scan("old.txt")

    set_scan_time(today_id, FIXED_NOW)
    set_scan_time(
        boundary_id,
        FIXED_NOW - timedelta(days=7),
    )
    set_scan_time(
        old_id,
        FIXED_NOW - timedelta(days=7, seconds=1),
    )

    history = database_service.get_recent_scans(
        limit=None,
        retention_days=7,
        now=FIXED_NOW,
    )
    history_ids = {scan["id"] for scan in history}

    assert today_id in history_ids
    assert boundary_id in history_ids
    assert old_id not in history_ids
    assert database_service.get_scan_by_id(old_id) is not None


def test_report_window_keeps_day_eight_to_sixty_and_stats_are_all_time(
    tmp_path,
    monkeypatch,
):
    configure_temp_database(tmp_path, monkeypatch)

    recent_id = seed_scan("recent.txt")
    day_thirty_id = seed_scan("day-thirty.txt")
    day_sixty_id = seed_scan("day-sixty.txt")
    expired_id = seed_scan("expired.txt")

    set_scan_time(recent_id, FIXED_NOW)
    set_scan_time(
        day_thirty_id,
        FIXED_NOW - timedelta(days=30),
    )
    set_scan_time(
        day_sixty_id,
        FIXED_NOW - timedelta(days=60),
    )
    set_scan_time(
        expired_id,
        FIXED_NOW - timedelta(days=60, seconds=1),
    )

    report_scans = database_service.get_report_scans(
        retention_days=60,
        now=FIXED_NOW,
    )
    report_ids = {scan["id"] for scan in report_scans}

    assert recent_id in report_ids
    assert day_thirty_id in report_ids
    assert day_sixty_id in report_ids
    assert expired_id not in report_ids
    assert database_service.get_dashboard_stats()["total_scans"] == 4
    assert database_service.get_scan_by_id(expired_id) is not None


def test_history_endpoint_uses_history_window_and_reports_use_report_window():
    with (
        patch.object(
            main,
            "get_recent_scans",
            return_value=[{"id": 1, "scanned_at": "history"}],
        ) as history_query,
        patch.object(
            main,
            "get_report_scans",
            return_value=[{"id": 2, "scanned_at": "report"}],
        ) as report_query,
    ):
        history_response = main.scan_history(user={"id": 7})
        report_response = main.report_library(user={"id": 7})

    assert history_response["scans"] == [{"id": 1, "scanned_at": "history"}]
    assert report_response["scans"] == [{"id": 2, "scanned_at": "report"}]
    history_query.assert_called_once_with(
        retention_days=main.settings.history_retention_days,
        user_id=7,
    )
    report_query.assert_called_once_with(
        retention_days=main.settings.report_retention_days,
        user_id=7,
    )


def test_expired_report_request_returns_gone_without_generating_pdf():
    expired_timestamp = (
        datetime.now(timezone.utc) - timedelta(days=61)
    ).isoformat()

    with (
        patch.object(
            main,
            "get_scan_by_id",
            return_value={"id": 9, "scanned_at": expired_timestamp},
        ),
        patch.object(main, "create_scan_report") as create_report,
    ):
        with pytest.raises(HTTPException) as error:
            main.download_scan_report(scan_id=9, user={"id": 7})

    assert error.value.status_code == 410
    create_report.assert_not_called()


def test_report_within_sixty_days_is_generated_and_served(tmp_path):
    report_path = tmp_path / "cyberscan-report-10.pdf"
    report_path.write_bytes(b"pdf")
    recent_timestamp = (
        datetime.now(timezone.utc) - timedelta(days=30)
    ).isoformat()

    with (
        patch.object(
            main,
            "get_scan_by_id",
            return_value={"id": 10, "scanned_at": recent_timestamp},
        ),
        patch.object(
            main,
            "create_scan_report",
            return_value=report_path,
        ) as create_report,
    ):
        response = main.download_scan_report(scan_id=10, user={"id": 7})

    assert Path(response.path) == report_path
    create_report.assert_called_once()
