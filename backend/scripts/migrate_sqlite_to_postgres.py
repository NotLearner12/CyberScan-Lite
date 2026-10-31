"""Copy an existing local CyberScan SQLite database into an empty Postgres DB.

Run this once with the backend stopped. DATABASE_URL must point to the target
database, and --source may point at the local SQLite file to preserve.
"""

import argparse
import sqlite3
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from core.config import settings
from services import database_service


TABLES_IN_COPY_ORDER = (
    "users",
    "scans",
    "oauth_identities",
    "auth_sessions",
    "threat_intel_cache",
    "provider_usage_events",
)
SEQUENCE_TABLES = ("users", "scans", "provider_usage_events")
BATCH_SIZE = 1000


def existing_sqlite_tables(connection: sqlite3.Connection) -> set[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    ).fetchall()
    return {str(row[0]) for row in rows}


def assert_target_empty() -> None:
    with psycopg.connect(
        database_service.POSTGRES_DSN,
        row_factory=dict_row,
    ) as destination:
        existing_tables = {
            row["table_name"]
            for row in destination.execute(
                """
                SELECT table_name
                FROM information_schema.tables
                WHERE table_schema = current_schema()
                """
            ).fetchall()
        }
        for table in TABLES_IN_COPY_ORDER:
            if table not in existing_tables:
                continue
            has_rows = destination.execute(
                sql.SQL("SELECT EXISTS (SELECT 1 FROM {} LIMIT 1) AS has_rows").format(
                    sql.Identifier(table)
                )
            ).fetchone()["has_rows"]
            if has_rows:
                raise RuntimeError(
                    "Destination Postgres must be empty before migration. "
                    "No rows were copied."
                )


def migrate(source_path: Path) -> dict[str, int]:
    if not database_service.USE_POSTGRES or not database_service.DATABASE_URL:
        raise RuntimeError("Set DATABASE_URL to the destination Postgres database first.")
    if not source_path.is_file():
        raise FileNotFoundError(f"SQLite source database does not exist: {source_path}")

    assert_target_empty()
    database_service.init_database()
    counts: dict[str, int] = {}
    source_connection = sqlite3.connect(source_path)
    source_connection.row_factory = sqlite3.Row

    try:
        source_tables = existing_sqlite_tables(source_connection)
        with psycopg.connect(
            database_service.POSTGRES_DSN,
            row_factory=dict_row,
        ) as destination:
            for table in TABLES_IN_COPY_ORDER:
                if table not in source_tables:
                    counts[table] = 0
                    continue

                already_has_rows = destination.execute(
                    sql.SQL(
                        "SELECT EXISTS (SELECT 1 FROM {} LIMIT 1) AS has_rows"
                    ).format(
                        sql.Identifier(table)
                    )
                ).fetchone()["has_rows"]
                if already_has_rows:
                    raise RuntimeError(
                        "Destination Postgres must be empty before migration. "
                        "No rows were copied."
                    )

                columns = [
                    str(row["name"])
                    for row in source_connection.execute(
                        f"PRAGMA table_info({table})"
                    ).fetchall()
                ]
                statement = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                    sql.Identifier(table),
                    sql.SQL(", ").join(map(sql.Identifier, columns)),
                    sql.SQL(", ").join(sql.Placeholder() for _ in columns),
                )
                source_cursor = source_connection.execute(
                    f"SELECT * FROM {table}"
                )
                copied = 0
                while rows := source_cursor.fetchmany(BATCH_SIZE):
                    values = [
                        tuple(row[column] for column in columns)
                        for row in rows
                    ]
                    destination.cursor().executemany(statement, values)
                    copied += len(rows)
                counts[table] = copied

            for table in SEQUENCE_TABLES:
                destination.execute(
                    sql.SQL(
                        "SELECT setval(pg_get_serial_sequence(%s, 'id'), "
                        "COALESCE(MAX(id), 1), COUNT(*) > 0) FROM {}"
                    ).format(sql.Identifier(table)),
                    (table,),
                )

    finally:
        source_connection.close()

    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        type=Path,
        default=settings.database_path,
        help="Path to the existing SQLite database (defaults to the configured local database).",
    )
    arguments = parser.parse_args()
    counts = migrate(arguments.source.resolve())
    total = sum(counts.values())
    print(f"Migration complete. Copied {total} rows across {len(counts)} tables.")
    for table, count in counts.items():
        print(f"{table}: {count}")


if __name__ == "__main__":
    main()
