import json
import sqlite3
from contextlib import contextmanager
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

from core.config import settings


DATABASE_DIRECTORY = settings.database_directory
DATABASE_PATH = settings.database_path
DATABASE_URL = settings.database_url
USE_POSTGRES = settings.uses_postgres
if DATABASE_URL and not USE_POSTGRES:
    raise ValueError("DATABASE_URL must use the postgres:// or postgresql:// scheme.")
POSTGRES_DSN = (
    f"postgresql://{DATABASE_URL[len('postgres://'):]}"
    if DATABASE_URL and DATABASE_URL.lower().startswith("postgres://")
    else DATABASE_URL
)


class DatabaseConnection:
    """Small DB-API adapter that keeps the existing queries portable."""

    def __init__(self, connection: Any, *, postgres: bool) -> None:
        self._connection = connection
        self._postgres = postgres

    def execute(self, query: str, parameters: Any = ()):
        if self._postgres:
            query = query.replace("?", "%s")
        return self._connection.execute(query, parameters)

    def commit(self) -> None:
        self._connection.commit()

    def rollback(self) -> None:
        self._connection.rollback()

    def close(self) -> None:
        self._connection.close()


def inserted_id(cursor: Any) -> int:
    """Read the inserted primary key across SQLite and PostgreSQL."""

    if USE_POSTGRES:
        row = cursor.fetchone()
        if row is None or row.get("id") is None:
            raise RuntimeError("The database did not return the inserted row id.")
        return int(row["id"])
    return int(cursor.lastrowid)


def _null_safe_equals(column_name: str) -> str:
    if USE_POSTGRES:
        return f"{column_name} IS NOT DISTINCT FROM ?"
    return f"{column_name} IS ?"

THREAT_INTEL_CACHE_LIFETIME = (
    settings.threat_intel_cache_lifetime
)


@contextmanager
def get_connection() -> Iterator[DatabaseConnection]:
    if USE_POSTGRES:
        import psycopg
        from psycopg.rows import dict_row

        raw_connection = psycopg.connect(
            POSTGRES_DSN,
            row_factory=dict_row,
        )
    else:
        raw_connection = sqlite3.connect(DATABASE_PATH)
        raw_connection.row_factory = sqlite3.Row
    connection = DatabaseConnection(raw_connection, postgres=USE_POSTGRES)

    try:
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def check_database_health() -> bool:
    """Verify that the configured database can execute a lightweight read query."""

    with get_connection() as connection:
        row = connection.execute(
            "SELECT 1 AS healthy"
        ).fetchone()

    return bool(
        row
        and row["healthy"] == 1
    )


def get_current_utc_time() -> str:
    return datetime.now(
        timezone.utc,
    ).isoformat()


def parse_stored_timestamp(
    value: Any,
) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None

    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def is_within_retention(
    timestamp: Any,
    retention_days: int,
    now: datetime | None = None,
) -> bool:
    parsed_timestamp = parse_stored_timestamp(timestamp)
    if parsed_timestamp is None:
        return False

    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    cutoff = (
        current_time.astimezone(timezone.utc)
        - timedelta(days=max(0, retention_days))
    )

    # The retention boundary is inclusive: exactly 7/60 days old remains
    # visible/downloadable until it crosses the boundary.
    return parsed_timestamp >= cutoff


def json_dumps(
    value: Any,
) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        default=str,
    )


def json_loads(
    value: Any,
    fallback: Any,
) -> Any:
    if value is None:
        return fallback

    if value == "":
        return fallback

    try:
        return json.loads(value)

    except (json.JSONDecodeError, TypeError):
        return fallback


def get_existing_columns(
    connection: DatabaseConnection,
    table_name: str,
) -> set[str]:
    if USE_POSTGRES:
        rows = connection.execute(
            """
            SELECT column_name AS name
            FROM information_schema.columns
            WHERE table_schema = current_schema() AND table_name = ?
            """,
            (table_name,),
        ).fetchall()
    else:
        rows = connection.execute(
            f"PRAGMA table_info({table_name})"
        ).fetchall()

    return {
        row["name"]
        for row in rows
    }


def add_column_if_missing(
    connection: DatabaseConnection,
    table_name: str,
    column_name: str,
    column_definition: str,
) -> None:
    existing_columns = get_existing_columns(
        connection=connection,
        table_name=table_name,
    )

    if column_name in existing_columns:
        return

    connection.execute(
        f"ALTER TABLE {table_name} "
        f"ADD COLUMN {column_name} {column_definition}"
    )


def migrate_scans_table(
    connection: DatabaseConnection,
) -> None:
    """
    Non-destructive schema migration for older CyberScan databases.

    Existing rows are kept. New evidence columns are added only if
    they are missing.
    """

    new_columns = {
        "verdict_confidence": "TEXT",
        "verdict_reasoning": "TEXT",
        "verdict_recommendation": "TEXT",
        "verdict_detection_ratio": "TEXT",
        "threat_assessment": "TEXT",
        "potential_impact": "TEXT",
        "provider_agreement": "TEXT",
        "threat_intel_source": "TEXT",
        "threat_intel_checked_at": "TEXT",
        "threat_intel_detection_ratio": "TEXT",
        "threat_intel_assessment": "TEXT",
        "local_analysis_json": "TEXT",
        "threat_intelligence_json": "TEXT",
        "final_verdict_json": "TEXT",
        "started_at": "TEXT",
        "completed_at": "TEXT",
        "scan_status": "TEXT",
        "scan_type": "TEXT NOT NULL DEFAULT 'file'",
        "user_id": "BIGINT",
    }

    for column_name, column_definition in new_columns.items():
        add_column_if_missing(
            connection=connection,
            table_name="scans",
            column_name=column_name,
            column_definition=column_definition,
        )


def init_database() -> None:
    if not USE_POSTGRES:
        DATABASE_DIRECTORY.mkdir(parents=True, exist_ok=True)

    id_definition = (
        "BIGSERIAL PRIMARY KEY"
        if USE_POSTGRES
        else "INTEGER PRIMARY KEY AUTOINCREMENT"
    )

    with get_connection() as connection:
        connection.execute(
            f"""
            CREATE TABLE IF NOT EXISTS scans (
                id {id_definition},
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

                verdict_confidence TEXT,
                verdict_reasoning TEXT,
                verdict_recommendation TEXT,
                verdict_detection_ratio TEXT,
                threat_assessment TEXT,
                potential_impact TEXT,
                provider_agreement TEXT,

                threat_intel_source TEXT,
                threat_intel_checked_at TEXT,
                threat_intel_detection_ratio TEXT,
                threat_intel_assessment TEXT,

                local_analysis_json TEXT,
                threat_intelligence_json TEXT,
                final_verdict_json TEXT,

                started_at TEXT,
                completed_at TEXT,
                scan_status TEXT,
                scan_type TEXT NOT NULL DEFAULT 'file',
                user_id BIGINT,
                scanned_at TEXT NOT NULL
            )
            """
        )

        migrate_scans_table(
            connection=connection,
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scans_sha256
            ON scans (sha256)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scans_final_verdict
            ON scans (final_verdict)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scans_user_id_id
            ON scans (user_id, id DESC)
            """
        )

        connection.execute(
            f"""
            CREATE TABLE IF NOT EXISTS users (
                id {id_definition},
                created_at TEXT NOT NULL
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS oauth_identities (
                provider TEXT NOT NULL,
                provider_subject TEXT NOT NULL,
                user_id BIGINT NOT NULL REFERENCES users(id),
                display_name TEXT NOT NULL,
                email TEXT,
                PRIMARY KEY (provider, provider_subject)
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id BIGINT NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_id
            ON auth_sessions (user_id)
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS threat_intel_cache (
                sha256 TEXT PRIMARY KEY,
                vt_status TEXT NOT NULL,
                vt_message TEXT NOT NULL,
                vt_stats TEXT,
                checked_at TEXT NOT NULL
            )
            """
        )

        connection.execute(
            f"""
            CREATE TABLE IF NOT EXISTS provider_usage_events (
                id {id_definition},
                provider_name TEXT NOT NULL,
                scan_id BIGINT,
                scan_type TEXT,
                sha256 TEXT,
                event_time TEXT NOT NULL,
                source TEXT NOT NULL,
                provider_status TEXT NOT NULL,
                assessment TEXT,
                http_status INTEGER,
                quota_remaining INTEGER,
                quota_limit INTEGER,
                quota_reset_at TEXT,
                quota_source TEXT NOT NULL,
                message TEXT
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_provider_usage_event_time
            ON provider_usage_events (event_time)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_provider_usage_provider_time
            ON provider_usage_events (provider_name, event_time)
            """
        )


def record_provider_usage_event(
    *,
    provider_name: str,
    scan_id: int | None = None,
    scan_type: str | None = None,
    sha256: str | None = None,
    event_time: str | None = None,
    source: str,
    provider_status: str,
    assessment: str | None = None,
    http_status: int | None = None,
    quota_remaining: int | None = None,
    quota_limit: int | None = None,
    quota_reset_at: str | None = None,
    quota_source: str = "not_exposed",
    message: str | None = None,
) -> int:
    """Persist one sanitized provider usage event."""

    with get_connection() as connection:
        cursor = connection.execute(
            f"""
            INSERT INTO provider_usage_events (
                provider_name,
                scan_id,
                scan_type,
                sha256,
                event_time,
                source,
                provider_status,
                assessment,
                http_status,
                quota_remaining,
                quota_limit,
                quota_reset_at,
                quota_source,
                message
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            {"RETURNING id" if USE_POSTGRES else ""}
            """,
            (
                provider_name,
                scan_id,
                scan_type,
                sha256,
                event_time or get_current_utc_time(),
                source,
                provider_status,
                assessment,
                http_status,
                quota_remaining,
                quota_limit,
                quota_reset_at,
                quota_source,
                message,
            ),
        )

        return inserted_id(cursor)


def get_provider_usage_events(
    *,
    start: str | None = None,
    end: str | None = None,
) -> list[dict[str, Any]]:
    """Return provider usage events inside an optional UTC time window."""

    conditions: list[str] = []
    parameters: list[str] = []
    if start is not None:
        conditions.append("event_time >= ?")
        parameters.append(start)
    if end is not None:
        conditions.append("event_time < ?")
        parameters.append(end)

    where_clause = (
        f"WHERE {' AND '.join(conditions)}"
        if conditions
        else ""
    )

    with get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT *
            FROM provider_usage_events
            {where_clause}
            ORDER BY event_time DESC, id DESC
            """,
            parameters,
        ).fetchall()

    return [dict(row) for row in rows]


def save_scan(
    file_name: str,
    sha256: str,
    file_size: int,
    mime_type: str,
    extension: str,
    detected_type: str,
    local_risk_score: int,
    local_risk_bucket: str,
    local_findings: list[str],
    vt_status: str,
    final_verdict: str,
    final_verdict_details: dict[str, Any] | None = None,
    threat_intelligence: dict[str, Any] | None = None,
    local_analysis_payload: dict[str, Any] | None = None,
    started_at: str | None = None,
    completed_at: str | None = None,
    scan_status: str | None = None,
    scan_type: str = "file",
    user_id: int | None = None,
) -> int:
    scanned_at = get_current_utc_time()

    final_verdict_details = final_verdict_details or {}
    threat_intelligence = threat_intelligence or {}

    if local_analysis_payload is None:
        local_analysis_payload = {
            "extension": extension,
            "detected_type": detected_type,
            "risk_score": local_risk_score,
            "risk_bucket": local_risk_bucket,
            "findings": local_findings,
        }

    verdict_confidence = final_verdict_details.get(
        "confidence",
    )

    verdict_reasoning = final_verdict_details.get(
        "reasoning",
    )

    verdict_recommendation = final_verdict_details.get(
        "recommendation",
    )

    verdict_detection_ratio = (
        final_verdict_details.get("detection_ratio")
        or threat_intelligence.get("detection_ratio")
    )

    threat_assessment = (
        final_verdict_details.get("threat_assessment")
        or threat_intelligence.get("assessment")
    )

    potential_impact = final_verdict_details.get(
        "potential_impact",
    )

    provider_agreement = final_verdict_details.get(
        "provider_agreement",
    )

    threat_intel_source = threat_intelligence.get(
        "source",
    )

    threat_intel_checked_at = threat_intelligence.get(
        "checked_at",
    )

    threat_intel_detection_ratio = threat_intelligence.get(
        "detection_ratio",
    )

    threat_intel_assessment = threat_intelligence.get(
        "assessment",
    )

    with get_connection() as connection:
        cursor = connection.execute(
            f"""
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

                verdict_confidence,
                verdict_reasoning,
                verdict_recommendation,
                verdict_detection_ratio,
                threat_assessment,
                potential_impact,
                provider_agreement,

                threat_intel_source,
                threat_intel_checked_at,
                threat_intel_detection_ratio,
                threat_intel_assessment,

                local_analysis_json,
                threat_intelligence_json,
                final_verdict_json,

                started_at,
                completed_at,
                scan_status,
                scan_type,
                user_id,
                scanned_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            {"RETURNING id" if USE_POSTGRES else ""}
            """,
            (
                file_name,
                sha256,
                file_size,
                mime_type,
                extension,
                detected_type,
                local_risk_score,
                local_risk_bucket,
                json_dumps(local_findings),
                vt_status,
                final_verdict,

                verdict_confidence,
                verdict_reasoning,
                verdict_recommendation,
                verdict_detection_ratio,
                threat_assessment,
                potential_impact,
                provider_agreement,

                threat_intel_source,
                threat_intel_checked_at,
                threat_intel_detection_ratio,
                threat_intel_assessment,

                json_dumps(local_analysis_payload),
                json_dumps(threat_intelligence),
                json_dumps(final_verdict_details),

                started_at,
                completed_at,
                scan_status,
                scan_type,
                user_id,
                scanned_at,
            ),
        )

        return inserted_id(cursor)


def hydrate_scan_row(
    row: sqlite3.Row,
) -> dict:
    scan = dict(row)
    scan.setdefault("scan_type", "file")

    scan["local_findings"] = json_loads(
        value=scan.get("local_findings"),
        fallback=[],
    )

    local_analysis = json_loads(
        value=scan.get("local_analysis_json"),
        fallback={},
    )

    threat_intelligence = json_loads(
        value=scan.get("threat_intelligence_json"),
        fallback={},
    )

    final_verdict_details = json_loads(
        value=scan.get("final_verdict_json"),
        fallback={},
    )

    if not local_analysis:
        local_analysis = {
            "extension": scan.get("extension"),
            "detected_type": scan.get("detected_type"),
            "risk_score": scan.get("local_risk_score"),
            "risk_bucket": scan.get("local_risk_bucket"),
            "findings": scan.get("local_findings", []),
        }

    if not threat_intelligence:
        threat_intelligence = {
            "status": scan.get("vt_status"),
            "source": scan.get("threat_intel_source"),
            "checked_at": scan.get("threat_intel_checked_at"),
            "detection_ratio": scan.get("threat_intel_detection_ratio"),
            "assessment": scan.get("threat_intel_assessment"),
        }

    if not final_verdict_details:
        final_verdict_details = {
            "category": scan.get("final_verdict"),
            "confidence": scan.get("verdict_confidence"),
            "reasoning": scan.get("verdict_reasoning"),
            "recommendation": scan.get("verdict_recommendation"),
            "detection_ratio": scan.get("verdict_detection_ratio"),
            "threat_assessment": scan.get("threat_assessment"),
            "potential_impact": scan.get("potential_impact"),
            "provider_agreement": scan.get("provider_agreement"),
        }

    scan["local_analysis"] = local_analysis
    scan["threat_intelligence"] = threat_intelligence
    scan["final_verdict_details"] = final_verdict_details

    # Compatibility aliases for report_service.py and frontend/history use.
    scan["confidence"] = (
        final_verdict_details.get("confidence")
        or scan.get("verdict_confidence")
    )

    scan["reasoning"] = (
        final_verdict_details.get("reasoning")
        or scan.get("verdict_reasoning")
    )

    scan["recommendation"] = (
        final_verdict_details.get("recommendation")
        or scan.get("verdict_recommendation")
    )

    scan["detection_ratio"] = (
        final_verdict_details.get("detection_ratio")
        or scan.get("verdict_detection_ratio")
        or threat_intelligence.get("detection_ratio")
        or scan.get("threat_intel_detection_ratio")
    )

    scan["threat_assessment"] = (
        final_verdict_details.get("threat_assessment")
        or scan.get("threat_assessment")
        or threat_intelligence.get("assessment")
        or scan.get("threat_intel_assessment")
    )

    scan["potential_impact"] = (
        final_verdict_details.get("potential_impact")
        or scan.get("potential_impact")
    )

    scan["provider_agreement"] = (
        final_verdict_details.get("provider_agreement")
        or scan.get("provider_agreement")
    )

    scan["source"] = (
        threat_intelligence.get("source")
        or scan.get("threat_intel_source")
    )

    scan["checked_at"] = (
        threat_intelligence.get("checked_at")
        or scan.get("threat_intel_checked_at")
    )

    scan["flagged_engines"] = threat_intelligence.get(
        "flagged_engines",
        [],
    )

    scan["stats"] = threat_intelligence.get(
        "stats",
    )

    return scan


def get_recent_scans(
    limit: int = 20,
    retention_days: int | None = None,
    now: datetime | None = None,
    user_id: int | None = None,
) -> list[dict]:
    with get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT *
            FROM scans
            WHERE {_null_safe_equals("user_id")}
            ORDER BY id DESC
            """,
            (user_id,),
        ).fetchall()

    scans = [
        hydrate_scan_row(row)
        for row in rows
    ]

    if retention_days is not None:
        scans = [
            scan
            for scan in scans
            if is_within_retention(
                timestamp=scan.get("scanned_at"),
                retention_days=retention_days,
                now=now,
            )
        ]

    if limit is not None:
        return scans[:limit]

    return scans


def get_report_scans(
    retention_days: int,
    now: datetime | None = None,
    user_id: int | None = None,
) -> list[dict]:
    return get_recent_scans(
        limit=None,
        retention_days=retention_days,
        now=now,
        user_id=user_id,
    )


def get_dashboard_stats(user_id: int | None = None) -> dict:
    with get_connection() as connection:
        row = connection.execute(
            f"""
            SELECT
                COUNT(*) AS total_scans,

                COALESCE(
                    SUM(
                        CASE
                            WHEN final_verdict IN (
                                'No Threats Detected',
                                'Clean'
                            )
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS clean,

                COALESCE(
                    SUM(
                        CASE
                            WHEN final_verdict IN (
                                'No Threats Detected',
                                'Clean'
                            )
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS no_threats_detected,

                COALESCE(
                    SUM(
                        CASE
                            WHEN final_verdict = 'Suspicious'
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS suspicious,

                COALESCE(
                    SUM(
                        CASE
                            WHEN final_verdict = 'Dangerous'
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS dangerous,

                COALESCE(
                    SUM(
                        CASE
                            WHEN final_verdict IN (
                                'Inconclusive',
                                'Unknown'
                            )
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS unknown,

                COALESCE(
                    SUM(
                        CASE
                            WHEN final_verdict IN (
                                'Inconclusive',
                                'Unknown'
                            )
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS inconclusive,

                COALESCE(
                    SUM(
                        CASE
                            WHEN final_verdict = 'pending'
                            THEN 1
                            ELSE 0
                        END
                    ),
                    0
                ) AS pending

            FROM scans
            WHERE {_null_safe_equals("user_id")}
            """,
            (user_id,),
        ).fetchone()

    if row is None:
        return {
            "total_scans": 0,
            "clean": 0,
            "no_threats_detected": 0,
            "suspicious": 0,
            "dangerous": 0,
            "unknown": 0,
            "inconclusive": 0,
            "pending": 0,
        }

    return dict(row)


def parse_cache_datetime(
    checked_at: str,
) -> datetime | None:
    try:
        cached_datetime = datetime.fromisoformat(
            checked_at,
        )

    except (TypeError, ValueError):
        return None

    if cached_datetime.tzinfo is None:
        cached_datetime = cached_datetime.replace(
            tzinfo=timezone.utc,
        )

    return cached_datetime.astimezone(
        timezone.utc,
    )


def is_cache_expired(
    checked_at: str,
) -> bool:
    cached_datetime = parse_cache_datetime(
        checked_at,
    )

    if cached_datetime is None:
        return True

    current_datetime = datetime.now(
        timezone.utc,
    )

    cache_age = current_datetime - cached_datetime

    return cache_age >= THREAT_INTEL_CACHE_LIFETIME


def delete_cached_threat_intelligence(
    sha256: str,
) -> bool:
    with get_connection() as connection:
        cursor = connection.execute(
            """
            DELETE FROM threat_intel_cache
            WHERE sha256 = ?
            """,
            (sha256,),
        )

    return cursor.rowcount > 0


def get_cached_threat_intelligence(
    sha256: str,
) -> dict | None:
    with get_connection() as connection:
        row = connection.execute(
            f"""
            SELECT *
            FROM threat_intel_cache
            WHERE sha256 = ?
            """,
            (sha256,),
        ).fetchone()

    if row is None:
        return None

    cached_result = dict(row)

    checked_at = cached_result.get(
        "checked_at",
        "",
    )

    if is_cache_expired(checked_at):
        delete_cached_threat_intelligence(
            sha256=sha256,
        )
        return None

    stored_payload = json_loads(
        value=cached_result.get("vt_stats"),
        fallback={},
    )

    if (
        isinstance(stored_payload, dict)
        and isinstance(stored_payload.get("payload"), dict)
    ):
        threat_intelligence = dict(
            stored_payload["payload"]
        )
        threat_intelligence["source"] = "cache"
        threat_intelligence["checked_at"] = checked_at
        return threat_intelligence

    if (
        isinstance(stored_payload, dict)
        and "stats" in stored_payload
    ):
        stats = stored_payload.get(
            "stats",
        )

        flagged_engines = stored_payload.get(
            "flagged_engines",
            [],
        )

    else:
        stats = (
            stored_payload
            if isinstance(stored_payload, dict)
            else None
        )

        flagged_engines = []

    if not isinstance(flagged_engines, list):
        flagged_engines = []

    return {
        "status": cached_result["vt_status"],
        "message": cached_result["vt_message"],
        "stats": stats,
        "flagged_engines": flagged_engines,
        "source": "cache",
        "checked_at": checked_at,
    }


def save_threat_intelligence(
    sha256: str,
    threat_intelligence: dict,
) -> None:
    checked_at = get_current_utc_time()

    cache_payload = {
        "payload": threat_intelligence,
        "stats": threat_intelligence.get(
            "stats",
        ),
        "flagged_engines": threat_intelligence.get(
            "flagged_engines",
            [],
        ),
    }

    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO threat_intel_cache (
                sha256,
                vt_status,
                vt_message,
                vt_stats,
                checked_at
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (sha256) DO UPDATE SET
                vt_status = excluded.vt_status,
                vt_message = excluded.vt_message,
                vt_stats = excluded.vt_stats,
                checked_at = excluded.checked_at
            """,
            (
                sha256,
                threat_intelligence.get(
                    "status",
                    "unknown",
                ),
                threat_intelligence.get(
                    "message",
                    "",
                ),
                json_dumps(cache_payload),
                checked_at,
            ),
        )


def get_scan_by_id(
    scan_id: int,
    user_id: int | None = None,
) -> dict | None:
    with get_connection() as connection:
        row = connection.execute(
            f"""
            SELECT *
            FROM scans
            WHERE id = ? AND {_null_safe_equals("user_id")}
            """,
            (scan_id, user_id),
        ).fetchone()

    if row is None:
        return None

    return hydrate_scan_row(row)
