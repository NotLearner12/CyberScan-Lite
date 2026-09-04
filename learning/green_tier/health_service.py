"""Health response logic kept separate from the HTTP route."""

from .config import ENVIRONMENT
from .schemas import HealthResponse


def get_system_health() -> HealthResponse:
    """Return a small, predictable health response."""

    return HealthResponse(
        status="ok",
        environment=ENVIRONMENT,
        components={
            "api": "ok",
            "database": "not_configured_yet",
        },
    )

