"""Authorization boundaries for scans and revocable social-login sessions."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import main
from routes import auth as auth_routes
from services import auth_service, database_service, scan_service


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    monkeypatch.setattr(database_service, "DATABASE_DIRECTORY", tmp_path)
    monkeypatch.setattr(
        database_service, "DATABASE_PATH", tmp_path / "cyberscan.db"
    )
    database_service.init_database()
    monkeypatch.setattr(
        auth_service,
        "settings",
        SimpleNamespace(
            auth_session_secret="test-session-secret",
            auth_session_days=7,
            cors_origins=["http://localhost:5173"],
        ),
    )
    return tmp_path


def _user(subject: str, provider: str = "google", email: str = "same@example.test"):
    return auth_service.upsert_oauth_user(
        auth_service.normalize_identity(
            provider,
            {
                "id" if provider == "github" else "sub": subject,
                "name": subject,
                "email": email,
            },
        )
    )


def _client_for_user(user_id: int) -> tuple[TestClient, str]:
    token = auth_service.create_session(user_id)
    client = TestClient(main.app)
    client.cookies.set(auth_service.SESSION_COOKIE, token)
    return client, auth_service.csrf_token_for_session(token)


def _scan(owner_id: int | None, name: str) -> int:
    return database_service.save_scan(
        file_name=name,
        sha256="a" * 64,
        file_size=1,
        mime_type="text/plain",
        extension=".txt",
        detected_type="text",
        local_risk_score=0,
        local_risk_bucket="Low",
        local_findings=[],
        vt_status="not_found",
        final_verdict="Inconclusive",
        user_id=owner_id,
    )


def test_guest_cannot_use_scan_or_read_private_data(isolated_database):
    client = TestClient(main.app)
    session_response = client.get("/auth/me")
    assert session_response.json()["authenticated"] is False
    assert "no-store" in session_response.headers["cache-control"]
    assert client.get("/health").status_code == 200
    assert client.get("/history").status_code == 401
    assert client.get("/reports").status_code == 401
    assert client.get("/reports/1").status_code == 401
    assert client.get("/stats").status_code == 401
    assert client.get("/provider-usage").status_code == 401
    assert client.get("/hash-reputation/" + "a" * 64).status_code == 401
    assert client.post("/scan", files={"file": ("a.txt", b"a")}).status_code == 401
    assert client.post(
        "/quick-scan/hash-reputation", json={"sha256": "a" * 64}
    ).status_code == 401


def test_scan_history_reports_and_stats_are_scoped_to_owner(
    isolated_database, monkeypatch
):
    alice = _user("alice")
    bob = _user("bob")
    alice_scan = _scan(alice, "alice.txt")
    bob_scan = _scan(bob, "bob.txt")
    legacy_scan = _scan(None, "legacy.txt")
    alice_client, _ = _client_for_user(alice)
    bob_client, _ = _client_for_user(bob)

    assert [row["id"] for row in alice_client.get("/history").json()["scans"]] == [alice_scan]
    assert "no-store" in alice_client.get("/history").headers["cache-control"]
    assert [row["id"] for row in bob_client.get("/history").json()["scans"]] == [bob_scan]
    assert [row["id"] for row in alice_client.get("/reports").json()["scans"]] == [alice_scan]
    assert alice_client.get("/stats").json()["total_scans"] == 1
    assert bob_client.get("/stats").json()["total_scans"] == 1
    assert legacy_scan not in {
        row["id"] for row in alice_client.get("/history").json()["scans"]
    }
    assert alice_client.get(f"/reports/{legacy_scan}").status_code == 404

    generated = isolated_database / "test-report.pdf"
    generated.write_bytes(b"%PDF-1.4\nprivate")
    with patch.object(main, "create_scan_report", return_value=generated) as report:
        assert bob_client.get(f"/reports/{alice_scan}").status_code == 404
        report.assert_not_called()
        assert alice_client.get(f"/reports/{alice_scan}").status_code == 200
        report.assert_called_once()


def test_post_requires_csrf_and_binds_hash_result_to_user(isolated_database):
    alice = _user("alice")
    alice_client, csrf = _client_for_user(alice)
    payload = {"sha256": "a" * 64}
    with patch.object(main, "get_quick_scan_sha256_reputation", return_value={"scan_id": 9}) as lookup:
        assert alice_client.post("/quick-scan/hash-reputation", json=payload).status_code == 403
        lookup.assert_not_called()
        response = alice_client.post(
            "/quick-scan/hash-reputation",
            json=payload,
            headers={"X-CSRF-Token": csrf, "Origin": "http://localhost:5173"},
        )
        assert response.status_code == 200
        lookup.assert_called_once_with(hash_value="a" * 64, user_id=alice)

    assert alice_client.post(
        "/quick-scan/hash-reputation",
        json=payload,
        headers={"X-CSRF-Token": csrf, "Origin": "https://evil.test"},
    ).status_code == 403


def test_file_scan_from_session_persists_its_owner(isolated_database):
    alice = _user("alice")
    bob = _user("bob")
    alice_client, csrf = _client_for_user(alice)
    bob_client, _ = _client_for_user(bob)
    local_result = {
        "extension": ".txt", "detected_type": "text", "risk_score": 0,
        "risk_bucket": "Low", "findings": [],
    }
    intelligence = {"status": "not_found", "provider_results": []}
    verdict = {
        "category": "Inconclusive", "confidence": "Low",
        "reasoning": "No known result.", "recommendation": "Use caution.",
    }
    with (
        patch.object(scan_service, "analyze_file", return_value=local_result),
        patch.object(scan_service, "get_threat_intelligence_for_hash", return_value=intelligence),
        patch.object(scan_service, "build_final_verdict", return_value=verdict),
        patch.object(scan_service, "record_provider_results"),
    ):
        response = alice_client.post(
            "/scan", files={"file": ("sample.txt", b"hello", "text/plain")},
            headers={"X-CSRF-Token": csrf},
        )
    assert response.status_code == 200
    scan_id = response.json()["scan_id"]
    assert database_service.get_scan_by_id(scan_id, user_id=alice) is not None
    assert database_service.get_scan_by_id(scan_id, user_id=bob) is None
    assert [row["id"] for row in bob_client.get("/history").json()["scans"]] == []


def test_sessions_expire_and_logout_revokes_them(isolated_database):
    alice = _user("alice")
    client, csrf = _client_for_user(alice)
    assert client.get("/auth/me").json()["user"]["id"] == alice
    assert client.post("/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
    assert client.get("/history").status_code == 401

    token = auth_service.create_session(alice)
    with database_service.get_connection() as connection:
        connection.execute(
            "UPDATE auth_sessions SET expires_at = ? WHERE token_hash = ?",
            (
                (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
                auth_service._token_hash(token),
            ),
        )
    client.cookies.set(auth_service.SESSION_COOKIE, token)
    assert client.get("/history").status_code == 401


def test_provider_subject_is_stable_and_email_does_not_merge_accounts(
    isolated_database,
):
    first = _user("google-subject", "google")
    assert _user("google-subject", "google") == first
    assert _user("github-id", "github") != first


def test_oauth_callback_creates_a_session_without_exposing_provider_token(
    isolated_database, monkeypatch
):
    class FakeClient:
        async def authorize_access_token(self, request):
            del request
            return {
                "access_token": "never-return-this-token",
                "userinfo": {"sub": "oidc-subject", "name": "Tester"},
            }

    monkeypatch.setattr(auth_routes, "get_oauth_client", lambda provider: FakeClient())
    client = TestClient(main.app)
    response = client.get("/auth/callback/google", follow_redirects=False)
    assert response.status_code == 302
    assert "never-return-this-token" not in str(response.headers)
    assert "httponly" in response.headers["set-cookie"].lower()
    assert client.get("/auth/me").json()["user"]["display_name"] == "Tester"
