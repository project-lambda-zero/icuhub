"""Focused hosted-browser route contracts with fake identity adapters (not live SMTP/IdP acceptance)."""

from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from fastapi import FastAPI

import icuhub.api.browser as browser
from icuhub.api.browser import get_local_auth_service, register_browser_routes
from icuhub.api.consumer_auth import get_consumer_oauth_service
from icuhub.core.consumer_oauth import ConsumerAuthorizationStart
from icuhub.core.local_auth import (
    GENERIC_EMAIL_REQUEST_RESPONSE,
    IssuedBrowserSession,
    LocalAuthDisabledError,
    LocalBrowserSession,
    LocalCsrfError,
    LocalPrincipal,
)
from icuhub.settings import Settings

PUBLIC_ORIGIN = "https://hub.example.test"
REQUEST_ID = uuid.uuid4()
PRINCIPAL = LocalPrincipal(
    account_id=uuid.uuid4(),
    user_id=uuid.uuid4(),
    tenant_id=uuid.uuid4(),
    email="person@example.test",
    display_name="Person Example",
    roles=frozenset(),
    groups=frozenset(),
)


class FakeConsumer:
    def __init__(self) -> None:
        self.requests: list[uuid.UUID] = []

    async def get_authorization(self, request_id: uuid.UUID) -> ConsumerAuthorizationStart:
        self.requests.append(request_id)
        return ConsumerAuthorizationStart(request_id, "AILA", datetime.now(UTC) + timedelta(minutes=5))


class FakeLocal:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.logins: list[tuple[str, str, str]] = []
        self.signups: list[dict[str, Any]] = []
        self.recoveries: list[dict[str, Any]] = []
        self.verified: list[str] = []
        self.completed_recoveries: list[dict[str, Any]] = []
        self.sessions = 0

    def require_exact_origin(self, origin: str | None) -> None:
        if origin != PUBLIC_ORIGIN:
            raise LocalCsrfError("invalid origin")

    async def login(self, *, email: str, password: str, source_key: str) -> LocalPrincipal:
        if not self.settings.local_auth_enabled:
            raise LocalAuthDisabledError("disabled")
        self.logins.append((email, password, source_key))
        return PRINCIPAL

    async def signup(self, **values: Any) -> str:
        if not self.settings.signup_enabled:
            raise LocalAuthDisabledError("disabled")
        self.signups.append(values)
        return GENERIC_EMAIL_REQUEST_RESPONSE

    async def resend_verification(self, **values: Any) -> str:
        if not self.settings.signup_enabled:
            raise LocalAuthDisabledError("disabled")
        return GENERIC_EMAIL_REQUEST_RESPONSE

    async def request_recovery(self, **values: Any) -> str:
        if not self.settings.recovery_enabled:
            raise LocalAuthDisabledError("disabled")
        self.recoveries.append(values)
        return GENERIC_EMAIL_REQUEST_RESPONSE

    async def verify_email(self, *, token: str) -> LocalPrincipal:
        if not self.settings.signup_enabled:
            raise LocalAuthDisabledError("disabled")
        self.verified.append(token)
        return PRINCIPAL

    async def complete_recovery(self, **values: Any) -> LocalPrincipal:
        if not self.settings.recovery_enabled:
            raise LocalAuthDisabledError("disabled")
        self.completed_recoveries.append(values)
        return PRINCIPAL

    async def create_browser_session(self, principal: LocalPrincipal) -> IssuedBrowserSession:
        self.sessions += 1
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        csrf_hash = hashlib.sha256(f"icuhub-local-browser-csrf\0{csrf}".encode()).hexdigest()
        session = LocalBrowserSession(
            session_id=uuid.uuid4(),
            principal=principal,
            csrf_hash=csrf_hash,
            created_at=now,
            last_seen_at=now,
            expires_at=now + timedelta(hours=1),
            idle_expires_at=now + timedelta(hours=1),
        )
        return IssuedBrowserSession(session, token, csrf)

    async def revoke_browser_session(self, token: str) -> bool:
        return True


def _app(monkeypatch: pytest.MonkeyPatch, asgi: Any, **changes: Any):
    values = {"public_base_url": PUBLIC_ORIGIN, "local_auth_enabled": True, **changes}
    settings = Settings().model_copy(update=values)
    local = FakeLocal(settings)
    consumers = FakeConsumer()
    app = FastAPI()
    app.dependency_overrides[get_local_auth_service] = lambda: local
    app.dependency_overrides[get_consumer_oauth_service] = lambda: consumers
    monkeypatch.setattr(browser, "get_settings", lambda: settings)
    register_browser_routes(app)
    return asgi(app), local, consumers


def _post(call: Any, path: str, values: dict[str, str], *, origin: str | None = PUBLIC_ORIGIN):
    csrf = values.get("form_csrf")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if origin is not None:
        headers["Origin"] = origin
    if csrf is not None:
        headers["Cookie"] = f"__Host-icuhub_form={csrf}"
    return call("POST", path, headers, urlencode(values).encode())


def _form_csrf(body: bytes) -> str:
    match = re.search(rb'name="form_csrf" value="([^"]+)"', body)
    assert match
    return match.group(1).decode()


def test_login_uses_opaque_request_and_post_prg(monkeypatch: pytest.MonkeyPatch, asgi: Any) -> None:
    call, local, consumers = _app(monkeypatch, asgi, signup_enabled=True, recovery_enabled=True)
    status, headers, body = call("GET", f"/auth/login?request_id={REQUEST_ID}")
    assert status == 200
    assert headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["x-frame-options"] == "DENY"
    assert consumers.requests == [REQUEST_ID]
    csrf = _form_csrf(body)
    assert str(REQUEST_ID).encode() in body
    assert b"Create an ICUHUB account" in body

    status, _, _ = _post(
        call,
        "/auth/login",
        {"request_id": str(REQUEST_ID), "email": PRINCIPAL.email, "password": "secret", "form_csrf": csrf},
        origin="https://attacker.example.test",
    )
    assert status == 303
    assert local.logins == []

    status, headers, body = _post(
        call,
        "/auth/login",
        {"request_id": str(REQUEST_ID), "email": PRINCIPAL.email, "password": "secret", "form_csrf": csrf},
    )
    assert status == 303, body
    location = headers["location"]
    assert parse_qs(urlsplit(location).query) == {"request_id": [str(REQUEST_ID)]}
    assert "secret" not in location and PRINCIPAL.email not in location
    assert local.logins == [(PRINCIPAL.email, "secret", "testclient")]
    assert local.sessions == 1
    assert "__Host-icuhub_csrf" in headers["set-cookie"]


def test_signup_passes_request_id_to_resumable_email_without_secret_urls(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(monkeypatch, asgi, signup_enabled=True)
    status, _, body = call("GET", f"/auth/signup?request_id={REQUEST_ID}")
    csrf = _form_csrf(body)
    password = "a sufficiently long password"
    status, headers, _ = _post(
        call,
        "/auth/signup",
        {
            "request_id": str(REQUEST_ID),
            "email": PRINCIPAL.email,
            "display_name": PRINCIPAL.display_name,
            "password": password,
            "form_csrf": csrf,
        },
    )
    assert status == 303
    location = headers["location"]
    assert parse_qs(urlsplit(location).query)["notice"] == ["verification"]
    assert password not in location and PRINCIPAL.email not in location
    assert local.signups[0]["request_id"] == REQUEST_ID


def test_email_capability_is_fragment_only_and_consumed_by_post(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(monkeypatch, asgi, signup_enabled=True)
    status, headers, body = call("GET", "/auth/verify")
    assert status == 200
    assert local.verified == []
    assert b'<input type="hidden" name="token" value="">' in body
    assert b'<script src="/auth/email-capability.js" defer>' in body
    assert headers["referrer-policy"] == "no-referrer"
    status, _, script = call("GET", "/auth/email-capability.js")
    assert status == 200
    assert b"location.hash" in script
    assert b"history.replaceState" in script

    token = secrets.token_urlsafe(32)
    status, headers, body = _post(call, "/auth/verify", {"request_id": str(REQUEST_ID), "token": token})
    assert status == 303, body
    assert parse_qs(urlsplit(headers["location"]).query) == {"request_id": [str(REQUEST_ID)]}
    assert token not in headers["location"]
    assert local.verified == [token]
    assert local.sessions == 1


def test_recovery_capability_posts_to_confirmation_route(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(monkeypatch, asgi, recovery_enabled=True)
    status, headers, body = call("GET", "/auth/recover/confirm")
    assert status == 200
    assert b'<form method="post" action="/auth/recover/confirm">' in body
    assert b'name="token" value=""' in body
    assert b'name="password"' in body and b'autocomplete="new-password"' in body
    assert b'history.replaceState' not in body  # The script is same-origin and external.
    token = secrets.token_urlsafe(32)
    password = "a replacement password that is long enough"
    status, headers, body = _post(
        call,
        "/auth/recover/confirm",
        {"request_id": str(REQUEST_ID), "token": token, "password": password},
    )
    assert status == 303, body
    assert parse_qs(urlsplit(headers["location"]).query) == {"request_id": [str(REQUEST_ID)]}
    assert token not in headers["location"] and password not in headers["location"]
    assert local.completed_recoveries[0]["token"] == token
    assert local.completed_recoveries[0]["password"] == password
    assert local.sessions == 1


def test_disabled_local_modes_reject_routes(monkeypatch: pytest.MonkeyPatch, asgi: Any) -> None:
    call, local, _ = _app(
        monkeypatch,
        asgi,
        local_auth_enabled=False,
        signup_enabled=False,
        recovery_enabled=False,
    )
    assert call("GET", f"/auth/signup?request_id={REQUEST_ID}")[0] == 400
    assert call("GET", f"/auth/recover?request_id={REQUEST_ID}")[0] == 400
    assert call("GET", "/auth/verify")[0] == 404
    assert call("GET", "/auth/recover/confirm")[0] == 404
    status, headers, _ = _post(
        call,
        "/auth/login",
        {"request_id": str(REQUEST_ID), "email": PRINCIPAL.email, "password": "secret", "form_csrf": "x" * 43},
    )
    assert status == 303
    assert parse_qs(urlsplit(headers["location"]).query)["error"] == ["disabled"]
    assert local.sessions == 0
