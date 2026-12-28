"""Focused hosted-browser route contracts with fake identity adapters (not live SMTP/IdP acceptance)."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from fastapi import FastAPI

import icuhub.api.app as app_module
import icuhub.api.browser as browser
from icuhub.api.browser import get_local_auth_service, register_browser_routes
from icuhub.api.consumer_auth import get_consumer_oauth_service
from icuhub.core.consumer_oauth import ConsumerAuthorizationStart
from icuhub.core.local_auth import (
    GENERIC_EMAIL_REQUEST_RESPONSE,
    IssuedBrowserSession,
    LocalAuthDisabledError,
    LocalAuthService,
    LocalBrowserSession,
    LocalCsrfError,
    LocalPrincipal,
)
from icuhub.settings import Settings

PUBLIC_ORIGIN = "https://hub.example.test"
AILA_ORIGIN = "https://aila.example.test"
LOCAL_PUBLIC_ORIGIN = "http://localhost:8000"
LOCAL_AILA_ORIGIN = "http://localhost:3000"
SMTP = {"smtp_host": "smtp.example.test", "smtp_port": 2525, "smtp_from": "icuhub@example.test"}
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


class NeverBreached:
    async def is_breached(self, password: str) -> bool:
        return False


class FakeLocal:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.logins: list[tuple[str, str, str]] = []
        self.signups: list[dict[str, Any]] = []
        self.resent: list[dict[str, Any]] = []
        self.recoveries: list[dict[str, Any]] = []
        self.verified: list[str] = []
        self.completed_recoveries: list[dict[str, Any]] = []
        self.sessions = 0

    def require_exact_origin(self, origin: str | None) -> None:
        if origin != PUBLIC_ORIGIN:
            raise LocalCsrfError("invalid origin")

    @property
    def email_delivery_enabled(self) -> bool:
        return self.settings.smtp_delivery_configured

    def require_aila_origin(self, origin: str | None) -> None:
        if origin != self.settings.aila_origin:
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
        if not self.settings.signup_enabled or not self.email_delivery_enabled:
            raise LocalAuthDisabledError("disabled")
        self.resent.append(values)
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


def _post_json(
    call: Any,
    path: str,
    values: dict[str, str],
    *,
    origin: str | None = AILA_ORIGIN,
    cookie_name: str = "__Host-icuhub_form",
):
    csrf = values.get("form_csrf")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if origin is not None:
        headers["Origin"] = origin
    if csrf is not None:
        headers["Cookie"] = f"{cookie_name}={csrf}"
    return call("POST", path, headers, json.dumps(values).encode())


def _payload(body: bytes) -> dict[str, Any]:
    value = json.loads(body)
    assert isinstance(value, dict)
    return value


def _form_csrf(body: bytes) -> str:
    match = re.search(rb'name="form_csrf" value="([^"]+)"', body)
    assert match
    return match.group(1).decode()


def test_api_listener_is_loopback_by_default_and_public_only_when_explicit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(app_module.uvicorn, "run", lambda _app, **kwargs: calls.append(kwargs))

    assert app_module.main([]) == 0
    assert app_module.main(["--host", "0.0.0.0", "--port", "8080"]) == 0

    assert calls[0]["host"] == "127.0.0.1"
    assert calls[1]["host"] == "0.0.0.0"
    assert calls[1]["port"] == 8080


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


def test_cross_origin_aila_configuration_keeps_hosted_cookies_lax(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, _, _ = _app(monkeypatch, asgi, aila_origin=AILA_ORIGIN)
    status, headers, body = call("GET", f"/auth/login?request_id={REQUEST_ID}")
    assert status == 200
    hosted_csrf = _form_csrf(body)
    assert "SameSite=Lax" in headers["set-cookie"]
    assert "SameSite=None" not in headers["set-cookie"]
    assert "__Host-icuhub_form=" in headers["set-cookie"] and "Secure" in headers["set-cookie"]

    hosted_values = {
        "request_id": str(REQUEST_ID),
        "email": PRINCIPAL.email,
        "password": "secret",
        "form_csrf": hosted_csrf,
    }
    status, headers, _ = _post(call, "/auth/login", hosted_values)
    assert status == 303
    assert "SameSite=Lax" in headers["set-cookie"]
    assert "SameSite=None" not in headers["set-cookie"]
    assert "__Host-icuhub_csrf=" in headers["set-cookie"] and "Secure" in headers["set-cookie"]

    status, headers, body = call(
        "GET", f"/auth/login?request_id={REQUEST_ID}", {"Accept": "application/json"}
    )
    assert status == 200
    json_csrf = _payload(body)["form_csrf"]
    assert "SameSite=None" in headers["set-cookie"]
    json_values = {**hosted_values, "form_csrf": json_csrf}
    status, headers, _ = _post_json(call, "/auth/login", json_values)
    assert status == 200
    assert "SameSite=None" in headers["set-cookie"] and "Secure" in headers["set-cookie"]


def test_http_localhost_hosted_and_json_account_cookies_are_lax_without_secure(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(
        monkeypatch,
        asgi,
        public_base_url=LOCAL_PUBLIC_ORIGIN,
        aila_origin=LOCAL_AILA_ORIGIN,
    )
    status, headers, _ = call("GET", f"/auth/login?request_id={REQUEST_ID}")
    assert status == 200
    assert "icuhub_form=" in headers["set-cookie"]
    assert "__Host-" not in headers["set-cookie"] and "Secure" not in headers["set-cookie"]
    assert "SameSite=Lax" in headers["set-cookie"]

    status, headers, body = call(
        "GET",
        f"/auth/login?request_id={REQUEST_ID}",
        {"Accept": "application/json", "Origin": LOCAL_AILA_ORIGIN},
    )
    assert status == 200
    csrf = _payload(body)["form_csrf"]
    assert "icuhub_form=" in headers["set-cookie"]
    assert "__Host-" not in headers["set-cookie"] and "Secure" not in headers["set-cookie"]
    assert "SameSite=Lax" in headers["set-cookie"] and "SameSite=None" not in headers["set-cookie"]

    values = {
        "request_id": str(REQUEST_ID),
        "email": PRINCIPAL.email,
        "password": "secret",
        "form_csrf": csrf,
    }
    status, headers, body = _post_json(
        call,
        "/auth/login",
        values,
        origin=LOCAL_AILA_ORIGIN,
        cookie_name="icuhub_form",
    )
    assert status == 200, body
    assert "icuhub_csrf=" in headers["set-cookie"]
    assert "__Host-" not in headers["set-cookie"] and "Secure" not in headers["set-cookie"]
    assert "SameSite=Lax" in headers["set-cookie"] and "SameSite=None" not in headers["set-cookie"]
    assert local.sessions == 1


def test_signup_passes_request_id_to_resumable_email_without_secret_urls(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(monkeypatch, asgi, signup_enabled=True, **SMTP)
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


def test_no_smtp_signup_returns_account_created_and_disables_resend(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(monkeypatch, asgi, aila_origin=AILA_ORIGIN, signup_enabled=True)
    status, _, body = call("GET", f"/auth/login?request_id={REQUEST_ID}")
    assert status == 200
    assert b"Create an ICUHUB account" in body
    assert b"Resend verification email" not in body
    assert call("GET", f"/auth/resend?request_id={REQUEST_ID}")[0] == 400

    status, _, body = call("GET", f"/auth/signup?request_id={REQUEST_ID}")
    csrf = _form_csrf(body)
    status, headers, _ = _post(
        call,
        "/auth/signup",
        {
            "request_id": str(REQUEST_ID),
            "email": PRINCIPAL.email,
            "display_name": PRINCIPAL.display_name,
            "password": "a sufficiently long password",
            "form_csrf": csrf,
        },
    )
    assert status == 303
    assert parse_qs(urlsplit(headers["location"]).query)["notice"] == ["account_created"]
    status, _, body = call("GET", headers["location"])
    assert status == 200
    assert b"Account ready. Sign in to continue." in body

    _, _, body = call("GET", f"/auth/login?request_id={REQUEST_ID}", {"Accept": "application/json"})
    json_csrf = _payload(body)["form_csrf"]
    status, _, body = _post_json(
        call,
        "/auth/signup",
        {
            "request_id": str(REQUEST_ID),
            "email": PRINCIPAL.email,
            "display_name": PRINCIPAL.display_name,
            "password": "a sufficiently long password",
            "form_csrf": json_csrf,
        },
    )
    assert status == 200
    assert _payload(body) == {"status": "account_created", "request_id": str(REQUEST_ID)}
    status, _, body = _post_json(
        call,
        "/auth/resend",
        {"request_id": str(REQUEST_ID), "email": PRINCIPAL.email, "form_csrf": json_csrf},
    )
    assert status == 403
    assert local.resent == []


def test_no_smtp_signup_api_returns_same_response_for_new_and_duplicate_email(
    monkeypatch: pytest.MonkeyPatch, asgi: Any, clean_database: None
) -> None:
    settings = Settings(
        public_base_url=PUBLIC_ORIGIN,
        aila_origin=AILA_ORIGIN,
        local_auth_enabled=True,
        signup_enabled=True,
        recovery_enabled=False,
        smtp_host=None,
        smtp_port=None,
        smtp_from=None,
        local_auth_throttle_limit=20,
    )
    local = LocalAuthService(settings, mailer=None, breach_checker=NeverBreached())
    consumers = FakeConsumer()
    app = FastAPI()
    app.dependency_overrides[get_local_auth_service] = lambda: local
    app.dependency_overrides[get_consumer_oauth_service] = lambda: consumers
    monkeypatch.setattr(browser, "get_settings", lambda: settings)
    register_browser_routes(app)
    call = asgi(app)

    status, _, body = call("GET", f"/auth/login?request_id={REQUEST_ID}", {"Accept": "application/json"})
    assert status == 200
    signup = {
        "request_id": str(REQUEST_ID),
        "email": PRINCIPAL.email,
        "display_name": PRINCIPAL.display_name,
        "password": "original sufficiently long password",
        "form_csrf": _payload(body)["form_csrf"],
    }
    new_status, _, new_body = _post_json(call, "/auth/signup", signup)
    duplicate = {
        **signup,
        "email": PRINCIPAL.email.upper(),
        "display_name": "Replacement User",
        "password": "submitted duplicate password",
    }
    duplicate_status, _, duplicate_body = _post_json(call, "/auth/signup", duplicate)

    assert new_status == duplicate_status == 200
    assert new_body == duplicate_body
    assert _payload(new_body) == {"status": "account_created", "request_id": str(REQUEST_ID)}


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


def test_json_login_form_capabilities_csrf_origin_and_session(monkeypatch: pytest.MonkeyPatch, asgi: Any) -> None:
    call, local, consumers = _app(
        monkeypatch,
        asgi,
        aila_origin=AILA_ORIGIN,
        signup_enabled=True,
        recovery_enabled=True,
    )
    status, headers, body = call(
        "GET", f"/auth/login?request_id={REQUEST_ID}", {"Accept": "application/json"}
    )
    assert status == 200
    form = _payload(body)
    assert form["status"] == "form"
    assert form["request_id"] == str(REQUEST_ID)
    assert form["capabilities"] == {
        "local_auth": True,
        "signup": True,
        "recovery": True,
        "email_delivery": False,
        "enterprise_sso_url": None,
    }
    csrf = form["form_csrf"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", csrf)
    assert "__Host-icuhub_form=" in headers["set-cookie"]
    assert "SameSite=None" in headers["set-cookie"] and "Secure" in headers["set-cookie"]
    assert consumers.requests == [REQUEST_ID]

    values = {
        "request_id": str(REQUEST_ID),
        "email": PRINCIPAL.email,
        "password": "secret",
        "form_csrf": csrf,
    }
    status, _, body = _post_json(call, "/auth/login", values, origin=PUBLIC_ORIGIN)
    assert status == 403
    assert _payload(body)["error"] == "invalid_origin"
    assert local.logins == []

    status, headers, body = _post_json(call, "/auth/login", values)
    assert status == 200
    assert _payload(body) == {"status": "authenticated", "request_id": str(REQUEST_ID)}
    assert "location" not in headers
    assert "SameSite=None" in headers["set-cookie"] and "Secure" in headers["set-cookie"]
    assert local.logins == [(PRINCIPAL.email, "secret", "testclient")]
    assert local.sessions == 1
    assert b"secret" not in body and PRINCIPAL.email.encode() not in body


def test_json_auth_body_rejects_duplicate_keys_and_non_string_values(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(monkeypatch, asgi, aila_origin=AILA_ORIGIN)
    _, _, body = call("GET", f"/auth/login?request_id={REQUEST_ID}", {"Accept": "application/json"})
    csrf = _payload(body)["form_csrf"]
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Origin": AILA_ORIGIN,
        "Cookie": f"__Host-icuhub_form={csrf}",
    }
    duplicate = (
        f'{{"request_id":"{REQUEST_ID}","request_id":"{REQUEST_ID}",'
        f'"email":"{PRINCIPAL.email}","password":"secret","form_csrf":"{csrf}"}}'
    ).encode()
    status, _, body = call("POST", "/auth/login", headers, duplicate)
    assert status == 400
    assert _payload(body)["error"] == "invalid"

    invalid_type = {
        "request_id": str(REQUEST_ID),
        "email": [PRINCIPAL.email],
        "password": "secret",
        "form_csrf": csrf,
    }
    status, _, body = call("POST", "/auth/login", headers, json.dumps(invalid_type).encode())
    assert status == 400
    assert _payload(body)["error"] == "invalid"
    assert local.logins == []


def test_json_capabilities_use_absolute_configured_enterprise_sso_url(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, _, _ = _app(
        monkeypatch,
        asgi,
        aila_origin=AILA_ORIGIN,
        oidc_browser_client_id="enterprise-client",
        oidc_browser_redirect_uri=f"{PUBLIC_ORIGIN}/auth/oidc/callback",
    )
    status, _, body = call(
        "GET", f"/auth/login?request_id={REQUEST_ID}", {"Accept": "application/json"}
    )
    assert status == 200
    capabilities = _payload(body)["capabilities"]
    assert capabilities == {
        "local_auth": True,
        "signup": True,
        "recovery": False,
        "email_delivery": False,
        "enterprise_sso_url": f"{PUBLIC_ORIGIN}/auth/oidc/start?request_id={REQUEST_ID}",
    }


def test_json_signup_resend_and_recovery_share_login_form_csrf(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(
        monkeypatch,
        asgi,
        aila_origin=AILA_ORIGIN,
        signup_enabled=True,
        recovery_enabled=True,
        **SMTP,
    )
    _, _, body = call("GET", f"/auth/login?request_id={REQUEST_ID}", {"Accept": "application/json"})
    csrf = _payload(body)["form_csrf"]
    common = {"request_id": str(REQUEST_ID), "email": PRINCIPAL.email, "form_csrf": csrf}
    password = "a sufficiently long password"

    status, headers, body = _post_json(
        call,
        "/auth/signup",
        {**common, "display_name": PRINCIPAL.display_name, "password": password},
    )
    assert status == 200
    assert _payload(body) == {"status": "verification_required", "request_id": str(REQUEST_ID)}
    assert "location" not in headers
    status, _, body = _post_json(call, "/auth/resend", common)
    assert status == 200
    assert _payload(body)["status"] == "verification_required"
    status, _, body = _post_json(call, "/auth/recover", common)
    assert status == 200
    assert _payload(body) == {"status": "recovery_sent", "request_id": str(REQUEST_ID)}
    assert local.signups[0]["request_id"] == REQUEST_ID
    assert local.resent[0]["request_id"] == REQUEST_ID
    assert local.recoveries[0]["request_id"] == REQUEST_ID


def test_json_email_capabilities_create_sessions_without_form_csrf(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(
        monkeypatch,
        asgi,
        aila_origin=AILA_ORIGIN,
        signup_enabled=True,
        recovery_enabled=True,
    )
    verification_token = secrets.token_urlsafe(32)
    status, headers, body = _post_json(
        call, "/auth/verify", {"request_id": str(REQUEST_ID), "token": verification_token}
    )
    assert status == 200
    assert _payload(body) == {"status": "authenticated", "request_id": str(REQUEST_ID)}
    assert "SameSite=None" in headers["set-cookie"]
    assert local.verified == [verification_token]

    recovery_token = secrets.token_urlsafe(32)
    status, _, body = _post_json(
        call,
        "/auth/recover/confirm",
        {
            "request_id": str(REQUEST_ID),
            "token": recovery_token,
            "password": "a replacement password that is long enough",
        },
    )
    assert status == 200
    assert _payload(body) == {"status": "authenticated", "request_id": str(REQUEST_ID)}
    assert local.completed_recoveries[0]["token"] == recovery_token
    assert local.sessions == 2


def test_json_email_capabilities_report_completion_when_local_login_is_disabled(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    call, local, _ = _app(
        monkeypatch,
        asgi,
        aila_origin=AILA_ORIGIN,
        local_auth_enabled=False,
        signup_enabled=True,
        recovery_enabled=True,
    )
    status, _, body = _post_json(
        call, "/auth/verify", {"request_id": str(REQUEST_ID), "token": secrets.token_urlsafe(32)}
    )
    assert status == 200
    assert _payload(body)["status"] == "verified"
    status, _, body = _post_json(
        call,
        "/auth/recover/confirm",
        {
            "request_id": str(REQUEST_ID),
            "token": secrets.token_urlsafe(32),
            "password": "a replacement password that is long enough",
        },
    )
    assert status == 200
    assert _payload(body)["status"] == "recovered"
    assert local.sessions == 0
