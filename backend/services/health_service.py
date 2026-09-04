from datetime import datetime, timezone
from typing import Any

from services.database_service import check_database_health


def get_system_health(
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return API and database health without exposing internal details."""

    checked_at = now or datetime.now(timezone.utc)
    if checked_at.tzinfo is None:
        checked_at = checked_at.replace(tzinfo=timezone.utc)

    try:
        database_healthy = check_database_health()
    except Exception:
        database_healthy = False

    return {
        "status": "ok" if database_healthy else "degraded",
        "checked_at": checked_at.astimezone(timezone.utc).isoformat(),
        "components": {
            "api": {
                "status": "ok",
            },
            "database": {
                "status": "ok" if database_healthy else "unavailable",
            },
        },
    }
