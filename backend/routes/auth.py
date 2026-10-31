"""Social sign-in, session status, and logout endpoints."""

from typing import Any

from authlib.integrations.base_client import OAuthError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse

from core.config import settings
from services.auth_service import (
    SESSION_COOKIE,
    create_session,
    csrf_token_for_session,
    enabled_providers,
    get_oauth_client,
    normalize_identity,
    optional_user,
    require_csrf,
    revoke_session,
    upsert_oauth_user,
)


router = APIRouter(prefix="/auth", tags=["authentication"])


@router.get("/providers")
def providers() -> dict[str, list[str]]:
    return {"providers": enabled_providers()}


@router.get("/me")
def current_session(request: Request) -> dict[str, Any]:
    user = optional_user(request)
    if user is None:
        return {"authenticated": False, "user": None, "csrf_token": None}
    return {
        "authenticated": True,
        "user": user,
        "csrf_token": csrf_token_for_session(request.cookies[SESSION_COOKIE]),
    }


@router.get("/login/{provider}")
async def begin_login(provider: str, request: Request):
    client = get_oauth_client(provider)
    callback_url = (
        f"{settings.backend_public_url.rstrip('/')}/auth/callback/{provider}"
    )
    return await client.authorize_redirect(request, callback_url)


@router.get("/callback/{provider}")
async def finish_login(provider: str, request: Request):
    client = get_oauth_client(provider)
    try:
        token = await client.authorize_access_token(request)
        if provider == "github":
            profile_response = await client.get("user", token=token)
            profile_response.raise_for_status()
            profile = profile_response.json()
        else:
            # Authlib validates the OIDC ID token signature, issuer, audience,
            # expiry and nonce using the provider discovery document.
            profile = token.get("userinfo")
        if not isinstance(profile, dict):
            raise HTTPException(status_code=401, detail="Sign-in identity is invalid.")
        identity = normalize_identity(provider, profile)
    except OAuthError as error:
        raise HTTPException(status_code=401, detail="Sign-in failed.") from error

    user_id = upsert_oauth_user(identity)
    session_token = create_session(user_id)
    request.session.clear()
    response = RedirectResponse(
        f"{settings.frontend_origin.rstrip('/')}/?auth=success",
        status_code=302,
    )
    response.set_cookie(
        SESSION_COOKIE,
        session_token,
        max_age=max(1, settings.auth_session_days) * 86400,
        httponly=True,
        secure=settings.auth_cookie_secure,
        samesite=settings.auth_cookie_samesite,
        path="/",
    )
    return response


@router.post("/logout")
def logout(
    request: Request,
    user: dict[str, Any] = Depends(require_csrf),
) -> Response:
    del user
    revoke_session(request.cookies.get(SESSION_COOKIE))
    response = Response(status_code=204)
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        secure=settings.auth_cookie_secure,
        samesite=settings.auth_cookie_samesite,
    )
    return response
