"""OAuth identities and revocable, database-backed browser sessions."""

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from authlib.integrations.starlette_client import OAuth
from fastapi import Depends, HTTPException, Request

from core.config import settings
from services.database_service import (
    USE_POSTGRES,
    get_connection,
    get_current_utc_time,
    inserted_id,
)


SESSION_COOKIE = "cyberscan_session"
OAUTH_PROVIDERS = ("github", "google", "linkedin")
oauth = OAuth()


def _register_oauth_clients() -> None:
    # Without the shared signing secret, an OAuth state cookie cannot be
    # verified reliably across workers or restarts. Sign-in stays disabled.
    if not settings.auth_session_secret:
        return

    if settings.github_client_id and settings.github_client_secret:
        oauth.register(
            name="github",
            client_id=settings.github_client_id,
            client_secret=settings.github_client_secret,
            authorize_url="https://github.com/login/oauth/authorize",
            access_token_url="https://github.com/login/oauth/access_token",
            api_base_url="https://api.github.com/",
            client_kwargs={"scope": "read:user"},
        )

    if settings.google_client_id and settings.google_client_secret:
        oauth.register(
            name="google",
            client_id=settings.google_client_id,
            client_secret=settings.google_client_secret,
            server_metadata_url=(
                "https://accounts.google.com/.well-known/openid-configuration"
            ),
            client_kwargs={"scope": "openid profile email"},
        )

    if settings.linkedin_client_id and settings.linkedin_client_secret:
        oauth.register(
            name="linkedin",
            client_id=settings.linkedin_client_id,
            client_secret=settings.linkedin_client_secret,
            server_metadata_url=(
                "https://www.linkedin.com/oauth/.well-known/openid-configuration"
            ),
            client_kwargs={"scope": "openid profile email"},
        )


_register_oauth_clients()


def get_oauth_client(provider: str):
    if provider not in OAUTH_PROVIDERS:
        raise HTTPException(status_code=404, detail="Unknown sign-in provider.")
    client = oauth.create_client(provider)
    if client is None:
        raise HTTPException(
            status_code=503,
            detail="This sign-in provider is not configured.",
        )
    return client


def enabled_providers() -> list[str]:
    return [
        provider
        for provider in OAUTH_PROVIDERS
        if oauth.create_client(provider) is not None
    ]


def normalize_identity(provider: str, profile: dict[str, Any]) -> dict[str, str | None]:
    """Use immutable provider IDs; never join accounts by email or handle."""

    subject = profile.get("id") if provider == "github" else profile.get("sub")
    if subject is None or not str(subject).strip():
        raise HTTPException(status_code=401, detail="Sign-in identity is invalid.")

    display_name = (
        profile.get("name")
        or profile.get("login")
        or f"{provider.title()} user"
    )
    email = profile.get("email")
    return {
        "provider": provider,
        "subject": str(subject),
        "display_name": str(display_name)[:200],
        "email": str(email)[:320] if email else None,
    }


def upsert_oauth_user(identity: dict[str, str | None]) -> int:
    with get_connection() as connection:
        existing = connection.execute(
            """
            SELECT user_id FROM oauth_identities
            WHERE provider = ? AND provider_subject = ?
            """,
            (identity["provider"], identity["subject"]),
        ).fetchone()
        if existing is not None:
            connection.execute(
                """
                UPDATE oauth_identities SET display_name = ?, email = ?
                WHERE provider = ? AND provider_subject = ?
                """,
                (
                    identity["display_name"], identity["email"],
                    identity["provider"], identity["subject"],
                ),
            )
            return int(existing["user_id"])

        cursor = connection.execute(
            f"INSERT INTO users (created_at) VALUES (?) "
            f"{'RETURNING id' if USE_POSTGRES else ''}",
            (get_current_utc_time(),),
        )
        user_id = inserted_id(cursor)
        connection.execute(
            """
            INSERT INTO oauth_identities
                (provider, provider_subject, user_id, display_name, email)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                identity["provider"], identity["subject"], user_id,
                identity["display_name"], identity["email"],
            ),
        )
        return user_id


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(48)
    expires_at = (
        datetime.now(timezone.utc)
        + timedelta(days=max(1, settings.auth_session_days))
    ).isoformat()
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO auth_sessions
                (token_hash, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (_token_hash(token), user_id, get_current_utc_time(), expires_at),
        )
    return token


def revoke_session(token: str | None) -> None:
    if not token:
        return
    with get_connection() as connection:
        connection.execute(
            "DELETE FROM auth_sessions WHERE token_hash = ?",
            (_token_hash(token),),
        )


def find_session(token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT s.user_id, s.expires_at,
                   i.provider, i.display_name, i.email
            FROM auth_sessions AS s
            JOIN oauth_identities AS i ON i.user_id = s.user_id
            WHERE s.token_hash = ?
            ORDER BY i.provider LIMIT 1
            """,
            (_token_hash(token),),
        ).fetchone()
    if row is None:
        return None
    try:
        if datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
            return None
    except (TypeError, ValueError):
        return None
    return {
        "id": int(row["user_id"]),
        "provider": row["provider"],
        "display_name": row["display_name"],
        "email": row["email"],
    }


def csrf_token_for_session(token: str) -> str:
    if not settings.auth_session_secret:
        raise HTTPException(status_code=503, detail="Sign-in is not configured.")
    return hmac.new(
        settings.auth_session_secret.encode("utf-8"),
        f"csrf:{token}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def optional_user(request: Request) -> dict[str, Any] | None:
    return find_session(request.cookies.get(SESSION_COOKIE))


def require_user(request: Request) -> dict[str, Any]:
    user = optional_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Sign in to use CyberScan.")
    return user


def require_csrf(
    request: Request,
    user: dict[str, Any] = Depends(require_user),
) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE)
    supplied = request.headers.get("X-CSRF-Token", "")
    if not token or not hmac.compare_digest(
        supplied, csrf_token_for_session(token)
    ):
        raise HTTPException(status_code=403, detail="Invalid request token.")
    origin = request.headers.get("Origin")
    if origin and origin not in settings.cors_origins:
        raise HTTPException(status_code=403, detail="Origin is not allowed.")
    return user
