"""Database-backed local signup -> verify -> bootstrap consent contract; SMTP/HIBP are explicit fakes."""

from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlencode, urlsplit

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI

import icuhub.api.browser as browser
import icuhub.api.consumer as consumer_api
from icuhub.api.browser import get_local_auth_service, register_browser_routes
from icuhub.api.consumer import register_consumer_routes
from icuhub.api.consumer_auth import get_consumer_oauth_service
from icuhub.core.consumer_oauth import BOOTSTRAP_SCOPES, ConsumerOAuthService
from icuhub.core.consumer_tokens import ConsumerOAuthConfig, pkce_challenge
from icuhub.core.local_auth import IssuedBrowserSession, LocalAuthService, LocalPrincipal
from icuhub.settings import Settings, get_settings
from icuhub.storage.local_auth import account_by_email

HUB_ORIGIN = "https://hub.example.test"
CLIENT_ID = "aila-local-test"
CLIENT_SECRET = "client-secret-" + secrets.token_urlsafe(32)
REDIRECT_URI = "https://aila.example.test/oauth/callback"


class FakeMailer:
    def __init__(self) -> None:
        self.verification: list[dict[str, Any]] = []

    async def send_verification(
        self, *, email: str, token: str, expires_at: datetime, request_id: uuid.UUID
    ) -> None:
        self.verification.append(
            {"email": email, "token": token, "expires_at": expires_at, "request_id": request_id}
        )

    async def send_recovery(
        self, *, email: str, token: str, expires_at: datetime, request_id: uuid.UUID
    ) -> None:
        raise AssertionError("recovery is outside this focused flow")


class NeverBreached:
    async def is_breached(self, password: str) -> bool:
        return False


def _private_key(path: Path) -> None:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(
        private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def _hidden(body: bytes, name: str) -> str:
    match = re.search(rb'name="' + name.encode() + rb'" value="([^"]+)"', body)
    assert match
    return match.group(1).decode()


def test_local_signup_verify_and_empty_bootstrap_consent(
    tmp_path: Path,
    clean_database: None,
    app_database_url: str,
    monkeypatch: pytest.MonkeyPatch,
    asgi: Any,
) -> None:
    key_file = tmp_path / "consumer.pem"
    _private_key(key_file)
    settings = Settings(
        database_url=app_database_url,
        public_base_url=HUB_ORIGIN,
        local_auth_enabled=True,
        signup_enabled=True,
        smtp_host="smtp.example.test",
        smtp_port=2525,
        smtp_from="icuhub@example.test",
    )
    monkeypatch.setenv("ICUHUB_DATABASE_URL", app_database_url)
    get_settings.cache_clear()
    monkeypatch.setattr(browser, "get_settings", lambda: settings)
    monkeypatch.setattr(consumer_api, "get_settings", lambda: settings)
    mailer = FakeMailer()
    local = LocalAuthService(settings, mailer=mailer, breach_checker=NeverBreached())
    consumer = ConsumerOAuthService(
        ConsumerOAuthConfig(
            issuer=HUB_ORIGIN,
            signing_key_file=key_file,
            token_ttl_seconds=60,
            grant_ttl_seconds=3600,
            authorization_ttl_seconds=300,
            code_ttl_seconds=60,
        )
    )
    issued_sessions: list[IssuedBrowserSession] = []
    create_session = local.create_browser_session

    async def capture_session(principal: LocalPrincipal) -> IssuedBrowserSession:
        issued = await create_session(principal)
        issued_sessions.append(issued)
        return issued

    monkeypatch.setattr(local, "create_browser_session", capture_session)
    asyncio.run(
        consumer.provision_client(
            client_id=CLIENT_ID,
            display_name="AILA local test",
            secret=CLIENT_SECRET,
            redirect_uris=(REDIRECT_URI,),
            allowed_scopes=tuple(BOOTSTRAP_SCOPES) + ("operations:execute", "actions:execute"),
        )
    )
    app = FastAPI()
    app.dependency_overrides[get_local_auth_service] = lambda: local
    app.dependency_overrides[get_consumer_oauth_service] = lambda: consumer
    register_browser_routes(app)
    register_consumer_routes(app)
    call = asgi(app)

    verifier = secrets.token_urlsafe(48)
    state = "state-" + secrets.token_urlsafe(24)
    nonce = "nonce-" + secrets.token_urlsafe(24)
    query = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "offline_access connections:read connections:manage",
        "state": state,
        "nonce": nonce,
        "code_challenge": pkce_challenge(verifier),
        "code_challenge_method": "S256",
        "authorization_mode": "bootstrap",
    }
    status, headers, body = call("GET", "/oauth/authorize?" + urlencode(query))
    assert status == 302, body
    request_id = parse_qs(urlsplit(headers["location"]).query)["request_id"][0]
    assert set(parse_qs(urlsplit(headers["location"]).query)) == {"request_id"}
    assert asyncio.run(account_by_email("person@example.test")) is None

    status, _, body = call("GET", f"/auth/signup?request_id={request_id}")
    assert status == 200
    form_csrf = _hidden(body, "form_csrf")
    password = "local-password-that-is-not-breached"
    signup = {
        "request_id": request_id,
        "email": "Person@Example.Test",
        "display_name": "Local Person",
        "password": password,
        "form_csrf": form_csrf,
    }
    status, headers, body = call(
        "POST",
        "/auth/signup",
        {
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": HUB_ORIGIN,
            "Cookie": f"__Host-icuhub_form={form_csrf}",
        },
        urlencode(signup).encode(),
    )
    assert status == 303, body
    assert password not in headers["location"]
    assert len(mailer.verification) == 1
    message = mailer.verification[0]
    assert message["request_id"] == uuid.UUID(request_id)
    pending = asyncio.run(account_by_email("person@example.test"))
    assert pending is not None and pending.user_id is None and pending.tenant_id is None

    token = message["token"]
    assert call("GET", "/auth/verify")[0] == 200
    still_pending = asyncio.run(account_by_email("person@example.test"))
    assert still_pending is not None and still_pending.user_id is None
    status, headers, body = call(
        "POST",
        "/auth/verify",
        {"Content-Type": "application/x-www-form-urlencoded", "Origin": HUB_ORIGIN},
        urlencode({"request_id": request_id, "token": token}).encode(),
    )
    assert status == 303, body
    assert token not in headers["location"]
    assert len(issued_sessions) == 1
    verified = asyncio.run(account_by_email("person@example.test"))
    assert verified is not None and verified.user_id is not None and verified.tenant_id is not None

    issued = issued_sessions[0]
    cookie = f"__Host-icuhub_session={issued.token}; __Host-icuhub_csrf={issued.csrf_token}"
    status, _, body = call("GET", f"/oauth/authorize?request_id={request_id}", {"Cookie": cookie})
    assert status == 200, body
    assert b"Local Person" in body and b"Bootstrap permits an empty selection" in body
    consent = {
        "request_id": request_id,
        "consent_token": _hidden(body, "consent_token"),
        "csrf_token": issued.csrf_token,
        "consent": "approve",
    }
    status, headers, body = call(
        "POST",
        "/oauth/authorize",
        {
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": HUB_ORIGIN,
            "Cookie": cookie,
        },
        urlencode(consent).encode(),
    )
    assert status == 302, body
    callback = urlsplit(headers["location"])
    assert f"{callback.scheme}://{callback.netloc}{callback.path}" == REDIRECT_URI
    callback_query = parse_qs(callback.query)
    assert callback_query["state"] == [state]
    code = callback_query["code"][0]

    credential = f"{quote_plus(CLIENT_ID)}:{quote_plus(CLIENT_SECRET)}".encode()
    status, _, body = call(
        "POST",
        "/oauth/token",
        {
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": "Basic " + base64.b64encode(credential).decode("ascii"),
        },
        urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
                "audience": "icuhub-api",
            }
        ).encode(),
    )
    assert status == 200, body
    payload = json.loads(body)
    assert payload["connection_ids"] == []
    assert set(payload["scope"].split()) == BOOTSTRAP_SCOPES
    assert payload["sub"] == str(verified.user_id)
    assert payload["tenant_id"] == str(verified.tenant_id)
    get_settings.cache_clear()
