"""Focused local identity lifecycle, revocation, throttling, and browser capability tests."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from icuhub.core.local_auth import (
    ACCOUNT_CREATED_RESPONSE,
    BROWSER_SESSION_COOKIE_NAME,
    GENERIC_EMAIL_REQUEST_RESPONSE,
    DeploymentSmtpMailer,
    HibpPasswordBreachChecker,
    LocalAuthenticationError,
    LocalAuthService,
    LocalAuthThrottledError,
    LocalAuthUnavailableError,
    LocalCsrfError,
    LocalPasswordRejectedError,
    LocalPrincipal,
    browser_session_cookie,
    clear_browser_session_cookie,
    normalize_email,
)
from icuhub.settings import Settings
from icuhub.storage import local_auth as store
from icuhub.storage.db import create_engine
from icuhub.storage.system import disable_end_user

_PASSWORD = "correct horse battery staple"
_NEW_PASSWORD = "a new correct horse battery staple"
_NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
_REQUEST_ID = uuid.uuid4()


@dataclass
class _Clock:
    value: datetime = _NOW

    def __call__(self) -> datetime:
        return self.value

    def advance(self, seconds: int) -> None:
        self.value += timedelta(seconds=seconds)


@dataclass
class _BreachChecker:
    breached: set[str] = field(default_factory=set)
    calls: int = 0

    async def is_breached(self, password: str) -> bool:
        self.calls += 1
        return password in self.breached


@dataclass
class _Mailer:
    verification: list[tuple[str, str, datetime, uuid.UUID]] = field(default_factory=list)
    recovery: list[tuple[str, str, datetime, uuid.UUID]] = field(default_factory=list)

    async def send_verification(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
    ) -> None:
        self.verification.append((email, token, expires_at, request_id))

    async def send_recovery(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
    ) -> None:
        self.recovery.append((email, token, expires_at, request_id))


class _BlockingMailer(_Mailer):
    def __init__(self) -> None:
        super().__init__()
        self.release = asyncio.Event()
        self.completed = 0

    async def send_verification(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
    ) -> None:
        self.verification.append((email, token, expires_at, request_id))
        await self.release.wait()
        self.completed += 1

    async def send_recovery(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
    ) -> None:
        self.recovery.append((email, token, expires_at, request_id))
        await self.release.wait()
        self.completed += 1


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "local_auth_enabled": True,
        "signup_enabled": True,
        "recovery_enabled": True,
        "smtp_host": "smtp.example.test",
        "smtp_port": 587,
        "smtp_from": "icuhub@example.test",
        "public_base_url": "https://icuhub.example.test",
        "local_auth_throttle_limit": 20,
    }
    values.update(overrides)
    return Settings(**values)


def _service(
    settings: Settings,
    engine: AsyncEngine,
    mailer: _Mailer,
    clock: _Clock,
    breach: _BreachChecker | None = None,
) -> LocalAuthService:
    return LocalAuthService(
        settings,
        engine=engine,
        mailer=mailer,
        breach_checker=breach or _BreachChecker(),
        clock=clock,
    )


def _run_app(database_url: str, scenario: Callable[[AsyncEngine], Awaitable[Any]]) -> Any:
    async def run() -> Any:
        engine = create_engine(database_url)
        try:
            return await scenario(engine)
        finally:
            await engine.dispose()

    return asyncio.run(run())


async def _owner_rows(database_url: str, sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    engine = create_engine(database_url)
    try:
        async with engine.connect() as connection:
            result = await connection.execute(text(sql), params or {})
            return [dict(row) for row in result.mappings().all()]
    finally:
        await engine.dispose()


async def _owner_execute(database_url: str, sql: str, params: dict[str, Any]) -> None:
    engine = create_engine(database_url)
    try:
        async with engine.begin() as connection:
            await connection.execute(text(sql), params)
    finally:
        await engine.dispose()


async def _signup_and_verify(
    service: LocalAuthService, mailer: _Mailer, email: str = "Alice@Example.TEST"
) -> LocalPrincipal:
    assert await service.signup(
        email=email,
        display_name="Alice Example",
        password=_PASSWORD,
        source_key="192.0.2.10",
        request_id=_REQUEST_ID,
    ) == GENERIC_EMAIL_REQUEST_RESPONSE
    await service._drain_deliveries()
    token = mailer.verification[-1][1]
    return await service.verify_email(token=token)


def test_local_modes_default_on_without_smtp_and_delivery_modes_fail_closed() -> None:
    settings = Settings()
    assert settings.local_auth_enabled
    assert settings.signup_enabled
    assert not settings.recovery_enabled
    assert not settings.smtp_delivery_configured
    assert settings.browser_base_url == "http://127.0.0.1:8000"
    assert (
        settings.consumer_oauth_start_throttle_limit,
        settings.consumer_oauth_start_throttle_window_seconds,
        settings.consumer_oauth_start_throttle_block_seconds,
        settings.consumer_oauth_cleanup_interval_seconds,
    ) == (30, 300, 300, 60)
    with pytest.raises(ValidationError, match="recovery requires deployment SMTP"):
        Settings(recovery_enabled=True)
    with pytest.raises(ValidationError, match="configured together"):
        Settings(smtp_host="smtp.example.test")
    with pytest.raises(ValidationError, match="HTTPS ICUHUB"):
        Settings(public_base_url="http://icuhub.example.test")
    public = Settings(public_base_url="https://icuhub.example.test")
    assert public.local_auth_enabled and public.signup_enabled
    assert public.browser_base_url == "https://icuhub.example.test"
    with pytest.raises(ValidationError, match="HTTPS ICUHUB"):
        Settings(
            recovery_enabled=True,
            smtp_host="smtp.example.test",
            smtp_port=587,
            smtp_from="icuhub@example.test",
            public_base_url="http://icuhub.example.test",
        )
    loopback = Settings(
        local_auth_enabled=True,
        public_base_url="http://localhost:8000",
        aila_origin="http://localhost:3000",
    )
    assert loopback.public_base_url == "http://localhost:8000"
    assert loopback.aila_origin == "http://localhost:3000"
    with pytest.raises(ValidationError, match="same-origin/same-site reverse proxy"):
        Settings(
            local_auth_enabled=True,
            public_base_url="http://localhost:8000",
            aila_origin="https://aila.example.test",
        )
    with pytest.raises(ValidationError, match="maximum password length"):
        Settings(local_auth_password_min_length=20, local_auth_password_max_length=19)
    with pytest.raises(ValidationError, match="idle TTL"):
        Settings(local_auth_browser_session_ttl_seconds=300, local_auth_browser_idle_ttl_seconds=3600)


def test_loopback_http_browser_cookies_drop_secure_and_host_prefix_only_for_lax() -> None:
    cookie = browser_session_cookie("A" * 43, _NOW, secure=False)
    assert cookie.startswith("icuhub_session=")
    assert "__Host-" not in cookie and "Secure" not in cookie
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Domain=" not in cookie
    cleared = clear_browser_session_cookie(secure=False)
    assert cleared.startswith("icuhub_session=") and "Secure" not in cleared
    with pytest.raises(ValueError, match="SameSite=None cookies require Secure"):
        browser_session_cookie("A" * 43, _NOW, same_site="None", secure=False)


def test_email_normalization_and_hibp_k_anonymity() -> None:
    assert normalize_email("  Alice@ExAmPlE.TEST ") == "alice@example.test"
    assert normalize_email("User@bücher.example") == "user@xn--bcher-kva.example"
    for invalid in ("missing-at.example", "two@@example.test", ".alice@example.test", "alice @example.test"):
        with pytest.raises(ValueError, match="invalid email"):
            normalize_email(invalid)

    password = "a unique password never sent to HIBP"
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    seen: dict[str, str] = {}

    async def scenario() -> None:
        def handler(request: httpx2.Request) -> httpx2.Response:
            seen["path"] = request.url.path
            seen["padding"] = request.headers.get("Add-Padding", "")
            seen["body"] = request.content.decode()
            return httpx2.Response(200, text=f"{digest[5:]}:7\r\n")

        checker = HibpPasswordBreachChecker(transport=httpx2.MockTransport(handler))
        try:
            assert await checker.is_breached(password)
        finally:
            await checker.aclose()

    asyncio.run(scenario())
    assert seen == {"path": f"/range/{digest[:5]}", "padding": "true", "body": ""}
    assert password not in seen["path"]


def test_hibp_malformed_or_empty_range_fails_closed() -> None:
    async def scenario() -> None:
        for body in ("", "not-a-range"):
            checker = HibpPasswordBreachChecker(
                transport=httpx2.MockTransport(lambda _request: httpx2.Response(200, text=body))
            )
            try:
                with pytest.raises(LocalAuthUnavailableError, match="screening is unavailable"):
                    await checker.is_breached("fifteen character password")
            finally:
                await checker.aclose()

    asyncio.run(scenario())


def test_deployment_mailer_uses_fragment_only_confirmation_links(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class _FakeSmtpClient:
        def __init__(self, **kwargs: Any) -> None:
            captured["config"] = kwargs

        async def send(self, message: Any, recipients: list[str]) -> dict[str, Any]:
            captured["body"] = message.get_content()
            captured["recipients"] = recipients
            return {"message_id": "test", "refused": {}}

    monkeypatch.setattr("icuhub.core.local_auth.SmtplibClient", _FakeSmtpClient)

    async def scenario() -> None:
        mailer = DeploymentSmtpMailer(_settings())
        token = "r" * 43
        await mailer.send_recovery(
            email="alice@example.test", token=token, request_id=_REQUEST_ID, expires_at=_NOW
        )
        assert "/auth/recover/confirm#token=" + token + "&request_id=" + str(_REQUEST_ID) in captured["body"]
        assert "?token=" not in captured["body"]
        await mailer.send_verification(
            email="alice@example.test", token=token, request_id=_REQUEST_ID, expires_at=_NOW
        )
        assert "/auth/verify#token=" + token + "&request_id=" + str(_REQUEST_ID) in captured["body"]

        aila_mailer = DeploymentSmtpMailer(_settings(aila_origin="https://aila.example.test"))
        await aila_mailer.send_verification(
            email="alice@example.test", token=token, request_id=_REQUEST_ID, expires_at=_NOW
        )
        assert (
            "https://aila.example.test/?settings=icuhub&icuhub_auth=verify"
            f"#token={token}&request_id={_REQUEST_ID}"
        ) in captured["body"]
        await aila_mailer.send_recovery(
            email="alice@example.test", token=token, request_id=_REQUEST_ID, expires_at=_NOW
        )
        assert (
            "https://aila.example.test/?settings=icuhub&icuhub_auth=recover"
            f"#token={token}&request_id={_REQUEST_ID}"
        ) in captured["body"]
        assert "/auth/recover/confirm" not in captured["body"]

    asyncio.run(scenario())
    assert captured["recipients"] == ["alice@example.test"]
    assert captured["config"]["security"] == "starttls"


def test_signup_resend_and_recovery_do_not_await_delayed_smtp(
    app_database_url: str, clean_database: None
) -> None:
    async def scenario(engine: AsyncEngine) -> None:
        mailer = _BlockingMailer()
        service = _service(_settings(), engine, mailer, _Clock())
        responses: list[str] = []

        async def wait_until_started(count: int) -> None:
            async def poll() -> None:
                while len(mailer.verification) + len(mailer.recovery) < count:
                    await asyncio.sleep(0)

            await asyncio.wait_for(poll(), timeout=1)

        responses.append(
            await asyncio.wait_for(
                service.signup(
                    email="delay@example.test",
                    display_name="Delay",
                    password=_PASSWORD,
                    source_key="192.0.2.10",
                    request_id=_REQUEST_ID,
                ),
                timeout=2,
            )
        )
        await wait_until_started(1)
        assert mailer.completed == 0
        responses.append(
            await asyncio.wait_for(
                service.resend_verification(
                    email="delay@example.test", source_key="192.0.2.10", request_id=_REQUEST_ID
                ),
                timeout=2,
            )
        )
        await wait_until_started(2)
        assert mailer.completed == 0
        await service.verify_email(token=mailer.verification[-1][1])
        responses.append(
            await asyncio.wait_for(
                service.request_recovery(
                    email="delay@example.test", source_key="192.0.2.10", request_id=_REQUEST_ID
                ),
                timeout=2,
            )
        )
        await wait_until_started(3)
        assert mailer.completed == 0
        responses.append(
            await asyncio.wait_for(
                service.request_recovery(
                    email="unknown@example.test", source_key="192.0.2.10", request_id=_REQUEST_ID
                ),
                timeout=2,
            )
        )
        await asyncio.sleep(0)
        assert len(mailer.recovery) == 1
        assert responses == [GENERIC_EMAIL_REQUEST_RESPONSE] * 4
        mailer.release.set()
        await service.aclose()
        assert mailer.completed == 3
        assert not service._delivery_tasks

    _run_app(app_database_url, scenario)


def test_background_mail_failure_is_drained_without_unhandled_task_exception(
    app_database_url: str, clean_database: None
) -> None:
    class _FailingMailer(_Mailer):
        async def send_verification(
            self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
        ) -> None:
            raise LocalAuthUnavailableError("mail unavailable")

    async def scenario(engine: AsyncEngine) -> None:
        service = _service(_settings(), engine, _FailingMailer(), _Clock())
        assert await service.signup(
            email="failure@example.test",
            display_name="Failure",
            password=_PASSWORD,
            source_key="192.0.2.10",
            request_id=_REQUEST_ID,
        ) == GENERIC_EMAIL_REQUEST_RESPONSE
        await service.aclose()
        assert not service._delivery_tasks

    _run_app(app_database_url, scenario)


def test_password_policy_rejects_short_and_breached_passwords_before_persistence(
    app_database_url: str, owner_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        breach = _BreachChecker({_PASSWORD})
        service = _service(_settings(), engine, mailer, clock, breach)
        with pytest.raises(LocalPasswordRejectedError, match="security requirements"):
            await service.signup(
                email="short@example.test",
                display_name="Short",
                password="too short",
                source_key="192.0.2.10",
                request_id=_REQUEST_ID,
            )
        with pytest.raises(LocalPasswordRejectedError, match="security requirements"):
            await service.signup(
                email="breached@example.test",
                display_name="Breached",
                password=_PASSWORD,
                source_key="192.0.2.10",
                request_id=_REQUEST_ID,
            )
        assert mailer.verification == []
        assert await _owner_rows(owner_database_url, "SELECT id FROM local_account") == []

    _run_app(app_database_url, scenario)


def test_no_smtp_signup_atomically_creates_usable_local_account(
    app_database_url: str, owner_database_url: str, clean_database: None
) -> None:
    settings = _settings(
        smtp_host=None,
        smtp_port=None,
        smtp_from=None,
        recovery_enabled=False,
    )

    async def scenario(engine: AsyncEngine) -> None:
        service = LocalAuthService(
            settings,
            engine=engine,
            mailer=None,
            breach_checker=_BreachChecker(),
            clock=_Clock(),
        )
        first_response = await service.signup(
            email="immediate@example.test",
            display_name="Immediate User",
            password=_PASSWORD,
            source_key="192.0.2.10",
            request_id=_REQUEST_ID,
        )
        assert first_response == ACCOUNT_CREATED_RESPONSE
        account = await store.account_by_email("immediate@example.test", engine=engine)
        assert account is not None
        assert account.user_id is not None and account.tenant_id is not None
        assert account.verified_at == _NOW

        duplicate_response = await service.signup(
            email="IMMEDIATE@example.test",
            display_name="Replacement User",
            password=_NEW_PASSWORD,
            source_key="192.0.2.10",
            request_id=_REQUEST_ID,
        )
        assert duplicate_response == first_response
        duplicate = await store.account_by_email("immediate@example.test", engine=engine)
        assert duplicate == account
        with pytest.raises(LocalAuthenticationError, match="invalid email or password"):
            await service.login(
                email="immediate@example.test", password=_NEW_PASSWORD, source_key="192.0.2.10"
            )

        principal = await service.login(
            email="IMMEDIATE@example.test", password=_PASSWORD, source_key="192.0.2.10"
        )
        assert principal.account_id == account.account_id
        assert principal.user_id == account.user_id
        assert principal.tenant_id == account.tenant_id
        assert len(await _owner_rows(owner_database_url, "SELECT id FROM end_user")) == 1
        tokens = await _owner_rows(
            owner_database_url,
            "SELECT consumed_at FROM local_auth_token WHERE account_id = :account_id",
            {"account_id": account.account_id},
        )
        assert len(tokens) == 1 and tokens[0]["consumed_at"] == _NOW

    _run_app(app_database_url, scenario)


def test_signup_is_pre_tenant_idempotent_and_verification_creates_local_ownership(
    app_database_url: str, owner_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        service = _service(_settings(), engine, mailer, clock)
        await service.signup(
            email="Alice@Example.TEST",
            display_name="Alice Example",
            password=_PASSWORD,
            source_key="192.0.2.10",
            request_id=_REQUEST_ID,
        )
        await service._drain_deliveries()
        account = await store.account_by_email("alice@example.test", engine=engine)
        assert account is not None
        assert account.user_id is None and account.verified_at is None
        assert account.password_hash.startswith("$argon2id$")
        assert _PASSWORD not in account.password_hash and _PASSWORD not in repr(account)
        assert await _owner_rows(owner_database_url, "SELECT id FROM end_user") == []
        token = mailer.verification[0][1]
        token_rows = await _owner_rows(owner_database_url, "SELECT token_hash FROM local_auth_token")
        assert len(token_rows) == 1 and token not in token_rows[0]["token_hash"]

        original_hash = account.password_hash
        await service.signup(
            email="alice@example.test",
            display_name="Replacement",
            password=_NEW_PASSWORD,
            source_key="192.0.2.10",
            request_id=_REQUEST_ID,
        )
        duplicate = await store.account_by_email("alice@example.test", engine=engine)
        assert duplicate is not None and duplicate.password_hash == original_hash
        assert len(mailer.verification) == 1

        principal = await service.verify_email(token=token)
        identity = await _owner_rows(
            owner_database_url,
            "SELECT i.oidc_issuer, i.oidc_subject, u.tenant_id, t.slug "
            "FROM user_identity AS i JOIN end_user AS u ON u.id = i.user_id "
            "JOIN tenant AS t ON t.id = u.tenant_id WHERE i.user_id = :user_id",
            {"user_id": principal.user_id},
        )
        assert identity == [
            {
                "oidc_issuer": "local",
                "oidc_subject": str(principal.account_id),
                "tenant_id": principal.tenant_id,
                "slug": f"personal-{principal.tenant_id}",
            }
        ]
        with pytest.raises(LocalAuthenticationError, match="verification could not be completed"):
            await service.verify_email(token=token)
        logged_in = await service.login(
            email="ALICE@example.test", password=_PASSWORD, source_key="192.0.2.10"
        )
        assert logged_in == principal

    _run_app(app_database_url, scenario)


def test_verification_token_has_one_atomic_winner(
    app_database_url: str, owner_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        service = _service(_settings(), engine, mailer, clock)
        await service.signup(
            email="race@example.test",
            display_name="Race",
            password=_PASSWORD,
            source_key="192.0.2.10",
            request_id=_REQUEST_ID,
        )
        await service._drain_deliveries()
        token = mailer.verification[0][1]
        outcomes = await asyncio.gather(
            service.verify_email(token=token), service.verify_email(token=token), return_exceptions=True
        )
        assert sum(isinstance(outcome, LocalPrincipal) for outcome in outcomes) == 1
        assert sum(isinstance(outcome, LocalAuthenticationError) for outcome in outcomes) == 1
        assert len(await _owner_rows(owner_database_url, "SELECT id FROM end_user")) == 1

    _run_app(app_database_url, scenario)


def test_recovery_preserves_password_until_post_then_revokes_all_downstream_access(
    app_database_url: str, owner_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()
    grant_id = uuid.uuid4()

    async def scenario(engine: AsyncEngine) -> None:
        service = _service(_settings(), engine, mailer, clock)
        principal = await _signup_and_verify(service, mailer)
        browser = await service.create_browser_session(principal)
        await _owner_execute(
            owner_database_url,
            "INSERT INTO consumer_client (id, display_name, secret_hash, redirect_uris, allowed_scopes) "
            "VALUES ('client', 'Client', :hash, ARRAY['https://consumer.example.test/callback'], "
            "ARRAY['connections:read'])",
            {"hash": "0" * 64},
        )
        await _owner_execute(
            owner_database_url,
            "INSERT INTO consumer_grant (id, tenant_id, user_id, client_id, scopes, expires_at) "
            "VALUES (:id, :tenant_id, :user_id, 'client', ARRAY['connections:read'], :expires)",
            {
                "id": grant_id,
                "tenant_id": principal.tenant_id,
                "user_id": principal.user_id,
                "expires": clock.value + timedelta(days=1),
            },
        )
        await _owner_execute(
            owner_database_url,
            "INSERT INTO consumer_access_token (jti_hash, grant_id, tenant_id, user_id, client_id, "
            "audience, scopes, issued_at, not_before, expires_at) VALUES "
            "(:jti, :grant_id, :tenant_id, :user_id, 'client', 'icuhub-api', "
            "ARRAY['connections:read'], :now, :now, :expires)",
            {
                "jti": "a" * 64,
                "grant_id": grant_id,
                "tenant_id": principal.tenant_id,
                "user_id": principal.user_id,
                "now": clock.value,
                "expires": clock.value + timedelta(minutes=5),
            },
        )
        await service.request_recovery(
            email=principal.email, source_key="192.0.2.11", request_id=_REQUEST_ID
        )
        await service._drain_deliveries()
        recovery_token = mailer.recovery[0][1]
        assert await service.login(email=principal.email, password=_PASSWORD, source_key="192.0.2.11")

        outcomes = await asyncio.gather(
            service.complete_recovery(token=recovery_token, password=_NEW_PASSWORD, source_key="192.0.2.11"),
            service.complete_recovery(token=recovery_token, password=_NEW_PASSWORD, source_key="192.0.2.11"),
            return_exceptions=True,
        )
        assert sum(isinstance(outcome, LocalPrincipal) for outcome in outcomes) == 1
        assert sum(isinstance(outcome, LocalAuthenticationError) for outcome in outcomes) == 1
        with pytest.raises(LocalAuthenticationError, match="invalid email or password"):
            await service.login(email=principal.email, password=_PASSWORD, source_key="192.0.2.11")
        assert await service.login(email=principal.email, password=_NEW_PASSWORD, source_key="192.0.2.11")
        with pytest.raises(LocalAuthenticationError, match="invalid or expired browser session"):
            await service.authenticate_browser_session(browser.token)
        with pytest.raises(LocalAuthenticationError, match="recovery could not be completed"):
            await service.complete_recovery(token=recovery_token, password=_NEW_PASSWORD, source_key="192.0.2.11")
        revoked = await _owner_rows(
            owner_database_url,
            "SELECT g.status, g.revoked_at, t.revoked_at AS token_revoked_at "
            "FROM consumer_grant AS g JOIN consumer_access_token AS t ON t.grant_id = g.id WHERE g.id = :id",
            {"id": grant_id},
        )
        assert revoked[0]["status"] == "revoked"
        assert revoked[0]["revoked_at"] is not None and revoked[0]["token_revoked_at"] is not None
        hashes = await _owner_rows(owner_database_url, "SELECT token_hash FROM local_auth_token")
        assert all(recovery_token not in row["token_hash"] for row in hashes)

    _run_app(app_database_url, scenario)


def test_concurrent_recovery_request_and_consume_do_not_deadlock(
    app_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        service = _service(_settings(), engine, mailer, clock)
        principal = await _signup_and_verify(service, mailer)
        await service.request_recovery(
            email=principal.email, source_key="192.0.2.10", request_id=_REQUEST_ID
        )
        await service._drain_deliveries()
        original_token = mailer.recovery[-1][1]
        requested, consumed = await asyncio.wait_for(
            asyncio.gather(
                service.request_recovery(
                    email=principal.email, source_key="192.0.2.10", request_id=_REQUEST_ID
                ),
                service.complete_recovery(
                    token=original_token, password=_NEW_PASSWORD, source_key="192.0.2.11"
                ),
                return_exceptions=True,
            ),
            timeout=15,
        )
        await service._drain_deliveries()
        assert requested == GENERIC_EMAIL_REQUEST_RESPONSE
        if isinstance(consumed, LocalPrincipal):
            assert await service.login(email=principal.email, password=_NEW_PASSWORD, source_key="192.0.2.12")
        else:
            assert isinstance(consumed, LocalAuthenticationError)
            assert await service.login(email=principal.email, password=_PASSWORD, source_key="192.0.2.12")

    _run_app(app_database_url, scenario)


def test_concurrent_disable_and_recovery_consume_do_not_deadlock(
    app_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        service = _service(_settings(), engine, mailer, clock)
        principal = await _signup_and_verify(service, mailer)
        await service.request_recovery(
            email=principal.email, source_key="192.0.2.10", request_id=_REQUEST_ID
        )
        await service._drain_deliveries()
        token = mailer.recovery[-1][1]
        disabled, consumed = await asyncio.wait_for(
            asyncio.gather(
                service.disable_account(principal.account_id),
                service.complete_recovery(token=token, password=_NEW_PASSWORD, source_key="192.0.2.11"),
                return_exceptions=True,
            ),
            timeout=15,
        )
        assert disabled is True
        assert isinstance(consumed, (LocalPrincipal, LocalAuthenticationError))
        account = await store.account_by_email(principal.email, engine=engine)
        assert account is not None and account.disabled_at is not None
        assert account.end_user_disabled_at is not None
        with pytest.raises(LocalAuthenticationError, match="invalid email or password"):
            await service.login(email=principal.email, password=_NEW_PASSWORD, source_key="192.0.2.12")

    _run_app(app_database_url, scenario)


def test_verification_and_recovery_tokens_expire_without_changing_account_state(
    app_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        settings = _settings(local_auth_verification_ttl_seconds=300, local_auth_recovery_ttl_seconds=60)
        service = _service(settings, engine, mailer, clock)
        await service.signup(
            email="expiry@example.test",
            display_name="Expiry",
            password=_PASSWORD,
            source_key="192.0.2.10",
            request_id=_REQUEST_ID,
        )
        await service._drain_deliveries()
        expired_verification = mailer.verification[-1][1]
        clock.advance(301)
        with pytest.raises(LocalAuthenticationError, match="verification could not be completed"):
            await service.verify_email(token=expired_verification)
        await service.resend_verification(
            email="expiry@example.test", source_key="192.0.2.10", request_id=_REQUEST_ID
        )
        await service._drain_deliveries()
        principal = await service.verify_email(token=mailer.verification[-1][1])
        await service.request_recovery(
            email=principal.email, source_key="192.0.2.10", request_id=_REQUEST_ID
        )
        await service._drain_deliveries()
        expired_recovery = mailer.recovery[-1][1]
        clock.advance(61)
        with pytest.raises(LocalAuthenticationError, match="recovery could not be completed"):
            await service.complete_recovery(token=expired_recovery, password=_NEW_PASSWORD, source_key="192.0.2.10")
        assert await service.login(email=principal.email, password=_PASSWORD, source_key="192.0.2.10")

    _run_app(app_database_url, scenario)


def test_disable_end_user_revokes_local_sessions_and_login(
    app_database_url: str, owner_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        service = _service(_settings(), engine, mailer, clock)
        principal = await _signup_and_verify(service, mailer)
        browser = await service.create_browser_session(principal)
        assert await disable_end_user(principal.tenant_id, principal.user_id, engine=engine)
        with pytest.raises(LocalAuthenticationError, match="invalid or expired browser session"):
            await service.authenticate_browser_session(browser.token)
        with pytest.raises(LocalAuthenticationError, match="invalid email or password"):
            await service.login(email=principal.email, password=_PASSWORD, source_key="192.0.2.10")
        account = await store.account_by_email(principal.email, engine=engine)
        assert account is not None and account.disabled_at is not None
        session_rows = await _owner_rows(
            owner_database_url, "SELECT revoked_at FROM local_browser_session WHERE id = :id", {"id": browser.session.session_id}
        )
        assert session_rows[0]["revoked_at"] is not None

    _run_app(app_database_url, scenario)


def test_browser_cookie_csrf_rotation_revocation_and_idle_expiry(
    app_database_url: str, owner_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        settings = _settings(local_auth_browser_session_ttl_seconds=600, local_auth_browser_idle_ttl_seconds=60)
        service = _service(settings, engine, mailer, clock)
        principal = await _signup_and_verify(service, mailer)
        issued = await service.create_browser_session(principal)
        cookie = browser_session_cookie(issued.token, issued.session.expires_at)
        assert cookie.startswith(f"{BROWSER_SESSION_COOKIE_NAME}=")
        assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Domain=" not in cookie
        assert "Max-Age=0" in clear_browser_session_cookie()
        cross_origin_cookie = browser_session_cookie(issued.token, issued.session.expires_at, same_site="None")
        assert "SameSite=None" in cross_origin_cookie and "Secure" in cross_origin_cookie
        assert "SameSite=None" in clear_browser_session_cookie(same_site="None")
        with pytest.raises(LocalCsrfError, match="CSRF"):
            await service.authenticate_browser_session(issued.token, csrf_token="wrong", require_csrf=True)
        session = await service.authenticate_browser_session(
            issued.token, csrf_token=issued.csrf_token, require_csrf=True
        )
        assert session.principal == principal and session.csrf_matches(issued.csrf_token)

        rotated = await service.rotate_browser_session(issued.token, csrf_token=issued.csrf_token)
        assert rotated.token != issued.token and rotated.csrf_token != issued.csrf_token
        with pytest.raises(LocalAuthenticationError, match="invalid or expired browser session"):
            await service.authenticate_browser_session(issued.token)
        clock.advance(61)
        with pytest.raises(LocalAuthenticationError, match="invalid or expired browser session"):
            await service.authenticate_browser_session(rotated.token, csrf_token=rotated.csrf_token)
        assert await service.revoke_browser_session(rotated.token)
        persisted = await _owner_rows(
            owner_database_url, "SELECT token_hash, csrf_hash FROM local_browser_session"
        )
        assert all(issued.token not in row["token_hash"] and rotated.token not in row["token_hash"] for row in persisted)
        assert all(
            issued.csrf_token not in row["csrf_hash"] and rotated.csrf_token not in row["csrf_hash"]
            for row in persisted
        )

    _run_app(app_database_url, scenario)


def test_successful_login_does_not_clear_shared_source_throttle(
    app_database_url: str, clean_database: None
) -> None:
    mailer, clock = _Mailer(), _Clock()

    async def scenario(engine: AsyncEngine) -> None:
        service = _service(_settings(local_auth_throttle_limit=3), engine, mailer, clock)
        principal = await _signup_and_verify(service, mailer)
        for _ in range(2):
            with pytest.raises(LocalAuthenticationError, match="invalid email or password"):
                await service.login(
                    email=principal.email, password="definitely wrong password", source_key="198.51.100.20"
                )
        assert await service.login(
            email=principal.email, password=_PASSWORD, source_key="198.51.100.20"
        )
        with pytest.raises(LocalAuthThrottledError):
            await service.login(email=principal.email, password=_PASSWORD, source_key="198.51.100.20")

    _run_app(app_database_url, scenario)


def test_shared_multi_key_throttle_is_atomic_and_stores_only_hashes(
    app_database_url: str, owner_database_url: str, clean_database: None
) -> None:
    async def scenario(engine: AsyncEngine) -> None:
        keys = ("login:email:alice@example.test", "login:source:192.0.2.10")
        outcomes = await asyncio.gather(
            *(
                store.acquire_throttle(
                    keys,
                    limit=3,
                    window_seconds=300,
                    block_seconds=900,
                    now=_NOW,
                    engine=engine,
                )
                for _ in range(9)
            )
        )
        assert sum(outcome is None for outcome in outcomes) == 3
        assert sum(outcome is not None for outcome in outcomes) == 6
        with pytest.raises(LocalAuthThrottledError):
            # The service applies the same shared limit before any password verification.
            service = _service(_settings(local_auth_throttle_limit=3), engine, _Mailer(), _Clock())
            await service._acquire(keys, _NOW)
        rows = await _owner_rows(
            owner_database_url, "SELECT key_hash, attempt_count FROM local_auth_throttle ORDER BY key_hash"
        )
        assert len(rows) == 2 and {row["attempt_count"] for row in rows} == {3}
        assert all(row["key_hash"] not in keys and len(row["key_hash"]) == 64 for row in rows)
        await store.clear_throttle(keys, engine=engine)
        assert await store.acquire_throttle(
            keys, limit=3, window_seconds=300, block_seconds=900, now=_NOW, engine=engine
        ) is None

    _run_app(app_database_url, scenario)
