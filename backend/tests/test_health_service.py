from datetime import datetime, timezone
from unittest.mock import patch

import main
from services import database_service
from services.health_service import get_system_health


def test_database_health_executes_a_real_sqlite_query(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        database_service,
        "DATABASE_PATH",
        tmp_path / "health-check.db",
    )

    assert database_service.check_database_health() is True


def test_system_health_reports_healthy_api_and_database():
    checked_at = datetime(
        2026,
        8,
        28,
        12,
        30,
        tzinfo=timezone.utc,
    )

    with patch(
        "services.health_service.check_database_health",
        return_value=True,
    ):
        result = get_system_health(now=checked_at)

    assert result == {
        "status": "ok",
        "checked_at": "2026-08-28T12:30:00+00:00",
        "components": {
            "api": {"status": "ok"},
            "database": {"status": "ok"},
        },
    }


def test_system_health_degrades_without_exposing_database_errors():
    with patch(
        "services.health_service.check_database_health",
        side_effect=RuntimeError("private database path"),
    ):
        result = get_system_health()

    assert result["status"] == "degraded"
    assert result["components"]["api"]["status"] == "ok"
    assert result["components"]["database"]["status"] == "unavailable"
    assert "private database path" not in str(result)


def test_health_endpoint_returns_the_service_payload():
    expected = {
        "status": "ok",
        "checked_at": "2026-08-28T12:30:00+00:00",
        "components": {
            "api": {"status": "ok"},
            "database": {"status": "ok"},
        },
    }

    with patch.object(
        main,
        "get_system_health",
        return_value=expected,
    ) as health_service:
        result = main.health_check()

    assert result == expected
    health_service.assert_called_once_with()
