import sqlite3

from services import database_service


def save_test_scan(
    *,
    started_at: str | None,
    completed_at: str | None,
    scan_status: str | None,
) -> int:
    return database_service.save_scan(
        file_name="timing-test.txt",
        sha256="a" * 64,
        file_size=12,
        mime_type="text/plain",
        extension=".txt",
        detected_type="text",
        local_risk_score=0,
        local_risk_bucket="Low",
        local_findings=[],
        vt_status="found",
        final_verdict="No Threats Detected",
        started_at=started_at,
        completed_at=completed_at,
        scan_status=scan_status,
    )


def configure_temp_database(tmp_path, monkeypatch):
    monkeypatch.setattr(database_service, "DATABASE_DIRECTORY", tmp_path)
    monkeypatch.setattr(
        database_service,
        "DATABASE_PATH",
        tmp_path / "cyberscan.db",
    )
    database_service.init_database()


def test_timing_status_fields_round_trip_and_history_exposes_them(
    tmp_path,
    monkeypatch,
):
    configure_temp_database(tmp_path, monkeypatch)

    scan_id = save_test_scan(
        started_at="2026-08-19T10:00:00+00:00",
        completed_at="2026-08-19T10:00:02.400000+00:00",
        scan_status="Completed",
    )

    scan = database_service.get_scan_by_id(scan_id)
    recent_scans = database_service.get_recent_scans()

    assert scan["started_at"] == "2026-08-19T10:00:00+00:00"
    assert scan["completed_at"] == "2026-08-19T10:00:02.400000+00:00"
    assert scan["scan_status"] == "Completed"
    assert recent_scans[0]["started_at"] == scan["started_at"]
    assert recent_scans[0]["completed_at"] == scan["completed_at"]
    assert recent_scans[0]["scan_status"] == "Completed"


def test_legacy_timing_values_remain_nullable(
    tmp_path,
    monkeypatch,
):
    configure_temp_database(tmp_path, monkeypatch)

    scan_id = save_test_scan(
        started_at=None,
        completed_at=None,
        scan_status=None,
    )

    scan = database_service.get_scan_by_id(scan_id)

    assert scan["started_at"] is None
    assert scan["completed_at"] is None
    assert scan["scan_status"] is None


def test_legacy_schema_rows_migrate_without_timing_values(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "cyberscan.db"
    monkeypatch.setattr(database_service, "DATABASE_DIRECTORY", tmp_path)
    monkeypatch.setattr(database_service, "DATABASE_PATH", database_path)

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            """
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                mime_type TEXT NOT NULL,
                extension TEXT NOT NULL,
                detected_type TEXT NOT NULL,
                local_risk_score INTEGER NOT NULL,
                local_risk_bucket TEXT NOT NULL,
                local_findings TEXT NOT NULL,
                vt_status TEXT NOT NULL DEFAULT 'not_checked',
                final_verdict TEXT NOT NULL DEFAULT 'pending',
                scanned_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            INSERT INTO scans (
                file_name,
                sha256,
                file_size,
                mime_type,
                extension,
                detected_type,
                local_risk_score,
                local_risk_bucket,
                local_findings,
                vt_status,
                final_verdict,
                scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "legacy.txt",
                "b" * 64,
                8,
                "text/plain",
                ".txt",
                "text",
                0,
                "Low",
                "[]",
                "unknown",
                "Inconclusive",
                "2026-08-18T10:00:00+00:00",
            ),
        )

    database_service.init_database()
    legacy_scan = database_service.get_recent_scans()[0]

    assert legacy_scan["file_name"] == "legacy.txt"
    assert legacy_scan["started_at"] is None
    assert legacy_scan["completed_at"] is None
    assert legacy_scan["scan_status"] is None
