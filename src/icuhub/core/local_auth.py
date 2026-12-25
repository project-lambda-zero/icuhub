"""OIDC-independent local identity, recovery, and browser-session primitives.

This module deliberately returns :class:`LocalPrincipal`, not an API ``Caller``.
Browser sessions are first-factor state for designated browser/auth/consent routes;
they are never PATs, device grants, bearer credentials, or AILA-asserted identities.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import os
import re
import secrets
import smtplib
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

import httpx2
from argon2 import PasswordHasher
from argon2.exceptions import HashingError, InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type
from sqlalchemy.ext.asyncio import AsyncEngine

from icuhub.connectors.smtp.client import SmtplibClient, build_message
from icuhub.kit.connector import SecretResolver
from icuhub.kit.types import SecretRef
from icuhub.settings import Settings
from icuhub.storage import local_auth as store

__all__ = [
    "ACCOUNT_CREATED_RESPONSE",
    "BROWSER_SESSION_COOKIE_NAME",
    "GENERIC_EMAIL_REQUEST_RESPONSE",
    "DeploymentSmtpMailer",
    "HibpPasswordBreachChecker",
    "IssuedBrowserSession",
    "LocalAuthConfigurationError",
    "LocalAuthDisabledError",
    "LocalAuthError",
    "LocalAuthMailer",
    "LocalAuthService",
    "LocalAuthThrottledError",
    "LocalAuthUnavailableError",
    "LocalAuthenticationError",
    "LocalBrowserSession",
    "LocalCsrfError",
    "LocalPasswordRejectedError",
    "LocalPrincipal",
    "PasswordBreachChecker",
    "browser_cookie_name",
    "browser_session_cookie",
    "clear_browser_session_cookie",
    "normalize_email",
]

BROWSER_SESSION_COOKIE_NAME = "__Host-icuhub_session"
ACCOUNT_CREATED_RESPONSE = "Account ready. Sign in to continue."
GENERIC_EMAIL_REQUEST_RESPONSE = "If the request is permitted, an email with next steps has been sent."
_GENERIC_LOGIN = "invalid email or password"
_GENERIC_VERIFICATION = "email verification could not be completed"
_GENERIC_RECOVERY = "password recovery could not be completed"
_GENERIC_SESSION = "invalid or expired browser session"
_HIBP_BASE_URL = "https://api.pwnedpasswords.com"
_HIBP_MAX_RESPONSE_BYTES = 1_000_000
_SECRET_BYTES = 32
_MAX_SECRET_BYTES = 64 * 1024
_EMAIL_LOCAL = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+$")
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class LocalAuthError(Exception):
    """Base class for safe, fixed-message local authentication failures."""


class LocalAuthConfigurationError(LocalAuthError):
    """A selected local identity mode lacks its required deployment configuration."""


class LocalAuthDisabledError(LocalAuthError):
    """The requested independent local mode is disabled."""


class LocalAuthenticationError(LocalAuthError):
    """Generic credential, capability, or account-state failure."""


class LocalPasswordRejectedError(LocalAuthError):
    """A password violates length or breached-password policy."""


class LocalAuthUnavailableError(LocalAuthError):
    """A required password-screening or SMTP service cannot complete safely."""


class LocalCsrfError(LocalAuthenticationError):
    """A browser request lacks its session-bound CSRF capability or exact Origin."""


class LocalAuthThrottledError(LocalAuthError):
    """A shared multi-key limit denied the attempt before account work."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("too many local authentication attempts")
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True, slots=True)
class LocalPrincipal:
    """A verified local account and its existing personal ownership mapping."""

    account_id: uuid.UUID
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    email: str
    display_name: str
    roles: frozenset[str]
    groups: frozenset[str]
    issuer: str = "local"

    @property
    def identity_subject(self) -> str:
        return str(self.account_id)


@dataclass(frozen=True, slots=True)
class LocalBrowserSession:
    session_id: uuid.UUID
    principal: LocalPrincipal
    csrf_hash: str = field(repr=False)
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    idle_expires_at: datetime

    def csrf_matches(self, token: str) -> bool:
        try:
            candidate = _capability_hash("browser-csrf", token)
        except ValueError:
            return False
        return hmac.compare_digest(candidate, self.csrf_hash)


@dataclass(frozen=True, slots=True)
class IssuedBrowserSession:
    """Raw cookie and CSRF values exist only in this return object and the browser response."""

    session: LocalBrowserSession
    token: str = field(repr=False)
    csrf_token: str = field(repr=False)


class PasswordBreachChecker(Protocol):
    async def is_breached(self, password: str) -> bool: ...


class LocalAuthMailer(Protocol):
    """Deployment mail delivery; raw capabilities are used only to construct ICUHUB fragment links."""

    async def send_verification(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
    ) -> None: ...

    async def send_recovery(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
    ) -> None: ...


class HibpPasswordBreachChecker:
    """HIBP k-anonymity range queries; only the first five SHA-1 hex characters leave ICUHUB."""

    def __init__(self, *, timeout_seconds: float = 5.0, transport: Any = None) -> None:
        self._client = httpx2.AsyncClient(
            base_url=_HIBP_BASE_URL,
            timeout=httpx2.Timeout(timeout_seconds),
            follow_redirects=False,
            transport=transport,
        )

    async def is_breached(self, password: str) -> bool:
        digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
        try:
            response = await self._client.get(f"/range/{digest[:5]}", headers={"Add-Padding": "true"})
        except httpx2.HTTPError as exc:
            raise LocalAuthUnavailableError("password screening is unavailable") from exc
        if response.status_code != 200 or len(response.content) > _HIBP_MAX_RESPONSE_BYTES:
            raise LocalAuthUnavailableError("password screening is unavailable")
        try:
            body = response.content.decode("ascii")
            matches = {}
            for line in body.splitlines():
                suffix, separator, count_text = line.strip().partition(":")
                count = int(count_text)
                if not separator or re.fullmatch(r"[0-9A-Fa-f]{35}", suffix) is None or count < 0:
                    raise ValueError("malformed HIBP range")
                matches[suffix.upper()] = count
            if not matches:
                raise ValueError("empty HIBP range")
        except (UnicodeError, ValueError) as exc:
            raise LocalAuthUnavailableError("password screening is unavailable") from exc
        return matches.get(digest[5:], 0) > 0

    async def aclose(self) -> None:
        await self._client.aclose()


class _DeploymentSecrets:
    """Resolve only deployment ``env:NAME`` and absolute ``file:PATH`` references."""

    async def resolve(self, ref: SecretRef) -> bytes:
        value = ref.ref
        if value.startswith("env:"):
            name = value[4:]
            if not _ENV_NAME.fullmatch(name):
                raise ValueError("malformed environment secret reference")
            raw = os.environ.get(name)
            if not raw:
                raise ValueError("environment secret is unset or empty")
            resolved = raw.encode()
        elif value.startswith("file:"):
            path = Path(value[5:])
            if not path.is_absolute():
                raise ValueError("file secret reference must be an absolute path")
            try:
                resolved = path.read_bytes()
            except OSError as exc:
                raise ValueError("file secret cannot be read") from exc
            if resolved.endswith(b"\r\n"):
                resolved = resolved[:-2]
            elif resolved.endswith((b"\r", b"\n")):
                resolved = resolved[:-1]
        else:
            raise ValueError("unsupported deployment secret reference")
        if not resolved or len(resolved) > _MAX_SECRET_BYTES:
            raise ValueError("deployment secret is empty or exceeds its size bound")
        return resolved


class DeploymentSmtpMailer:
    """Reuse the verified-TLS deployment SMTP client and non-secret settings for local email."""

    def __init__(self, settings: Settings, *, secrets: SecretResolver | None = None) -> None:
        self._settings = settings
        self._secrets = secrets or _DeploymentSecrets()

    async def _send(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime, purpose: str
    ) -> None:
        settings = self._settings
        if not all((settings.smtp_host, settings.smtp_port, settings.smtp_from, settings.public_base_url)):
            raise LocalAuthConfigurationError("deployment SMTP and public base URL are required")
        assert settings.smtp_host is not None
        assert settings.smtp_port is not None
        assert settings.smtp_from is not None
        assert settings.public_base_url is not None
        username: str | None = None
        password: str | None = None
        try:
            if settings.smtp_username_ref is not None and settings.smtp_password_ref is not None:
                username = (await self._secrets.resolve(settings.smtp_username_ref)).decode("utf-8")
                password = (await self._secrets.resolve(settings.smtp_password_ref)).decode("utf-8")
        except (ValueError, UnicodeError) as exc:
            raise LocalAuthUnavailableError("deployment SMTP authentication is unavailable") from exc
        client = SmtplibClient(
            host=settings.smtp_host,
            port=settings.smtp_port,
            security=settings.smtp_security,
            from_address=settings.smtp_from,
            username=username,
            password=password,
            timeout_s=settings.smtp_timeout_seconds,
        )
        subject = "Verify your ICUHUB account" if purpose == "verification" else "Recover your ICUHUB account"
        action = "verification" if purpose == "verification" else "recovery"
        # Fragments stay out of HTTP request targets; the AILA or hosted page posts the capability to ICUHUB.
        if settings.aila_origin is not None:
            auth_action = "verify" if purpose == "verification" else "recover"
            link = (
                f"{settings.aila_origin}/?settings=icuhub&icuhub_auth={auth_action}"
                f"#token={token}&request_id={request_id}"
            )
            destination = "AILA"
        else:
            base_url = settings.public_base_url.rstrip("/")
            path = "verify" if purpose == "verification" else "recover/confirm"
            link = f"{base_url}/auth/{path}#token={token}&request_id={request_id}"
            destination = "ICUHUB"
        body = (
            f"Open this {destination} page to complete {action}:\n\n{link}\n\n"
            f"This link expires at {expires_at.astimezone(UTC).isoformat()}."
        )
        message = build_message(settings.smtp_from, [email], subject, body)
        try:
            result = await client.send(message, [email])
        except (OSError, smtplib.SMTPException) as exc:
            raise LocalAuthUnavailableError("local authentication email could not be sent") from exc
        if result.get("refused"):
            raise LocalAuthUnavailableError("local authentication email could not be sent")

    async def send_verification(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
    ) -> None:
        await self._send(
            email=email, token=token, request_id=request_id, expires_at=expires_at, purpose="verification"
        )

    async def send_recovery(
        self, *, email: str, token: str, request_id: uuid.UUID, expires_at: datetime
    ) -> None:
        await self._send(
            email=email, token=token, request_id=request_id, expires_at=expires_at, purpose="recovery"
        )


def normalize_email(value: str) -> str:
    """Return a bounded case-insensitive ASCII email key suitable for the unique account mapping."""
    value = value.strip()
    if len(value) > 320 or value.count("@") != 1 or any(char.isspace() or ord(char) < 32 for char in value):
        raise ValueError("invalid email address")
    local, domain = value.rsplit("@", 1)
    if (
        not 1 <= len(local) <= 64
        or not _EMAIL_LOCAL.fullmatch(local)
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or not domain
        or len(domain) > 255
    ):
        raise ValueError("invalid email address")
    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:
        raise ValueError("invalid email address") from exc
    labels = ascii_domain.split(".")
    if any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ValueError("invalid email address")
    normalized = f"{local.casefold()}@{ascii_domain}"
    if len(normalized) > 320:
        raise ValueError("invalid email address")
    return normalized


def _display_name(value: str) -> str:
    normalized = value.strip()
    if not 1 <= len(normalized) <= 200 or any(ord(char) < 32 or ord(char) == 127 for char in normalized):
        raise ValueError("display name must contain between 1 and 200 printable characters")
    return normalized


def _new_secret() -> str:
    return secrets.token_urlsafe(_SECRET_BYTES)


def _capability_hash(purpose: str, token: str) -> str:
    if not 1 <= len(token) <= 512 or any(char.isspace() for char in token):
        raise ValueError("invalid local capability")
    return hashlib.sha256(f"icuhub-local-{purpose}\0{token}".encode()).hexdigest()


def _verify_sync(hasher: PasswordHasher, encoded: str, candidate: str) -> bool:
    try:
        return hasher.verify(encoded, candidate)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _principal(row: store.LocalPrincipalRow) -> LocalPrincipal:
    return LocalPrincipal(
        account_id=row.account_id,
        user_id=row.user_id,
        tenant_id=row.tenant_id,
        email=row.email,
        display_name=row.display_name,
        roles=frozenset(row.roles),
        groups=frozenset(row.groups),
    )


def _browser_session(row: store.LocalBrowserSessionRow) -> LocalBrowserSession:
    principal = LocalPrincipal(
        account_id=row.account_id,
        user_id=row.user_id,
        tenant_id=row.tenant_id,
        email=row.email,
        display_name=row.display_name,
        roles=frozenset(row.roles),
        groups=frozenset(row.groups),
    )
    return LocalBrowserSession(
        session_id=row.session_id,
        principal=principal,
        csrf_hash=row.csrf_hash,
        created_at=row.created_at,
        last_seen_at=row.last_seen_at,
        expires_at=row.expires_at,
        idle_expires_at=row.idle_expires_at,
    )


def browser_cookie_name(name: str, *, secure: bool) -> str:
    """Drop the Secure-only __Host- prefix only for explicit non-Secure loopback cookies."""
    if not secure and name.startswith("__Host-"):
        return name.removeprefix("__Host-")
    return name


def _validate_cookie_security(same_site: Literal["Lax", "None"], secure: bool) -> None:
    if same_site == "None" and not secure:
        raise ValueError("SameSite=None cookies require Secure; use HTTPS or a same-site connection")


def browser_session_cookie(
    token: str, expires_at: datetime, *, same_site: Literal["Lax", "None"] = "Lax", secure: bool = True
) -> str:
    """Serialize the local browser cookie with the deployment's SameSite and Secure policy."""
    _capability_hash("browser-session", token)
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise ValueError("invalid browser session token")
    _validate_cookie_security(same_site, secure)
    expires = format_datetime(expires_at.astimezone(UTC), usegmt=True)
    name = browser_cookie_name(BROWSER_SESSION_COOKIE_NAME, secure=secure)
    secure_attribute = "; Secure" if secure else ""
    return (
        f"{name}={token}; Path=/{secure_attribute}; HttpOnly; SameSite={same_site}; Expires={expires}"
    )


def clear_browser_session_cookie(*, same_site: Literal["Lax", "None"] = "Lax", secure: bool = True) -> str:
    _validate_cookie_security(same_site, secure)
    name = browser_cookie_name(BROWSER_SESSION_COOKIE_NAME, secure=secure)
    secure_attribute = "; Secure" if secure else ""
    return (
        f"{name}=; Path=/{secure_attribute}; HttpOnly; SameSite={same_site}; "
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0"
    )


class LocalAuthService:
    """Complete local account lifecycle over function-only PostgreSQL persistence."""

    def __init__(
        self,
        settings: Settings,
        *,
        engine: AsyncEngine | None = None,
        mailer: LocalAuthMailer | None = None,
        breach_checker: PasswordBreachChecker | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        email_delivery_required = settings.recovery_enabled or (
            settings.signup_enabled and settings.smtp_delivery_configured
        )
        if email_delivery_required and mailer is None:
            raise LocalAuthConfigurationError("verification and recovery delivery require a deployment SMTP mailer")
        self.settings = settings
        self._engine = engine
        self._mailer = mailer
        self._clock = clock or (lambda: datetime.now(UTC))
        self._hasher = PasswordHasher(type=Type.ID)
        self._dummy_password = secrets.token_urlsafe(_SECRET_BYTES)
        # Generated once, then verified for unknown accounts and every recovery request.
        self._dummy_hash = self._hasher.hash(self._dummy_password)
        self._breach_checker = breach_checker or HibpPasswordBreachChecker(
            timeout_seconds=settings.local_auth_hibp_timeout_seconds
        )
        self._delivery_tasks: set[asyncio.Task[None]] = set()

    def _delivery_done(self, task: asyncio.Task[None]) -> None:
        self._delivery_tasks.discard(task)
        if not task.cancelled():
            # Retrieve every exception so failed delivery never produces an unhandled-task warning.
            task.exception()

    def _schedule_delivery(self, delivery: Awaitable[None]) -> None:
        task = asyncio.create_task(delivery)
        self._delivery_tasks.add(task)
        task.add_done_callback(self._delivery_done)

    async def _drain_deliveries(self) -> None:
        while self._delivery_tasks:
            await asyncio.gather(*tuple(self._delivery_tasks), return_exceptions=True)

    async def aclose(self) -> None:
        await self._drain_deliveries()
        if isinstance(self._breach_checker, HibpPasswordBreachChecker):
            await self._breach_checker.aclose()

    @property
    def email_delivery_enabled(self) -> bool:
        return self._mailer is not None

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None:
            raise LocalAuthConfigurationError("local authentication clock must be timezone-aware")
        return now.astimezone(UTC)

    @staticmethod
    def _source(source_key: str) -> str:
        if not 1 <= len(source_key) <= 256 or any(ord(char) < 32 or ord(char) == 127 for char in source_key):
            return "unknown"
        return source_key

    def _keys(self, operation: str, email: str, source_key: str) -> tuple[str, str]:
        return (f"{operation}:email:{email}", f"{operation}:source:{self._source(source_key)}")

    async def _acquire(self, keys: tuple[str, ...], now: datetime) -> None:
        blocked_until = await store.acquire_throttle(
            keys,
            limit=self.settings.local_auth_throttle_limit,
            window_seconds=self.settings.local_auth_throttle_window_seconds,
            block_seconds=self.settings.local_auth_throttle_block_seconds,
            now=now,
            engine=self._engine,
        )
        if blocked_until is not None and blocked_until > now:
            retry_after = max(1, math.ceil((blocked_until - now).total_seconds()))
            raise LocalAuthThrottledError(retry_after)

    async def _screen_and_hash(self, password: str) -> str:
        if not self.settings.local_auth_password_min_length <= len(password) <= self.settings.local_auth_password_max_length:
            raise LocalPasswordRejectedError("password does not meet local security requirements")
        breached = await self._breach_checker.is_breached(password)
        if breached:
            raise LocalPasswordRejectedError("password does not meet local security requirements")
        try:
            return await asyncio.to_thread(self._hasher.hash, password)
        except HashingError as exc:
            raise LocalAuthUnavailableError("password processing is unavailable") from exc

    async def _recovery_dummy_work(self) -> None:
        # Both known and unknown recovery requests pay the same Argon2id verification cost.
        await asyncio.to_thread(_verify_sync, self._hasher, self._dummy_hash, self._dummy_password)

    async def signup(
        self, *, email: str, display_name: str, password: str, source_key: str, request_id: uuid.UUID
    ) -> str:
        if not self.settings.signup_enabled:
            raise LocalAuthDisabledError("local signup is disabled")
        normalized_email = normalize_email(email)
        normalized_name = _display_name(display_name)
        now = self._now()
        await self._acquire(self._keys("signup", normalized_email, source_key), now)
        # Hash and screen before the unique lookup so duplicate signups follow the same password-work path.
        password_hash = await self._screen_and_hash(password)
        token = _new_secret()
        expires_at = now + timedelta(seconds=self.settings.local_auth_verification_ttl_seconds)
        if self._mailer is None:
            # Existing accounts are an idempotent no-op; response parity avoids account enumeration.
            await store.create_active_account(
                normalized_email,
                normalized_name,
                password_hash,
                _capability_hash("verification", token),
                now,
                expires_at,
                engine=self._engine,
            )
            return ACCOUNT_CREATED_RESPONSE
        account_id = await store.create_pending_account(
            normalized_email,
            normalized_name,
            password_hash,
            _capability_hash("verification", token),
            now,
            expires_at,
            engine=self._engine,
        )
        if account_id is not None and self._mailer is not None:
            self._schedule_delivery(
                self._mailer.send_verification(
                    email=normalized_email, token=token, request_id=request_id, expires_at=expires_at
                )
            )
        return GENERIC_EMAIL_REQUEST_RESPONSE

    async def resend_verification(self, *, email: str, source_key: str, request_id: uuid.UUID) -> str:
        if not self.settings.signup_enabled or self._mailer is None:
            raise LocalAuthDisabledError("email verification delivery is disabled")
        normalized_email = normalize_email(email)
        now = self._now()
        await self._acquire(self._keys("verification-resend", normalized_email, source_key), now)
        token = _new_secret()
        expires_at = now + timedelta(seconds=self.settings.local_auth_verification_ttl_seconds)
        issued = await store.resend_verification(
            normalized_email,
            _capability_hash("verification", token),
            now,
            expires_at,
            engine=self._engine,
        )
        if issued and self._mailer is not None:
            self._schedule_delivery(
                self._mailer.send_verification(
                    email=normalized_email, token=token, request_id=request_id, expires_at=expires_at
                )
            )
        return GENERIC_EMAIL_REQUEST_RESPONSE

    async def verify_email(self, *, token: str) -> LocalPrincipal:
        if not self.settings.signup_enabled:
            raise LocalAuthDisabledError("local signup is disabled")
        try:
            token_hash = _capability_hash("verification", token)
        except ValueError as exc:
            raise LocalAuthenticationError(_GENERIC_VERIFICATION) from exc
        row = await store.consume_verification(token_hash, self._now(), engine=self._engine)
        if row is None:
            raise LocalAuthenticationError(_GENERIC_VERIFICATION)
        return _principal(row)

    async def login(self, *, email: str, password: str, source_key: str) -> LocalPrincipal:
        if not self.settings.local_auth_enabled:
            raise LocalAuthDisabledError("local authentication is disabled")
        try:
            normalized_email = normalize_email(email)
            email_valid = True
        except ValueError:
            normalized_email = "invalid@invalid.local"
            email_valid = False
        now = self._now()
        keys = self._keys("login", normalized_email, source_key)
        await self._acquire(keys, now)
        account = await store.account_by_email(normalized_email, engine=self._engine) if email_valid else None
        expected_hash = account.password_hash if account is not None else self._dummy_hash
        bounded = len(password) <= self.settings.local_auth_password_max_length
        candidate = password if bounded else self._dummy_password
        verified = await asyncio.to_thread(_verify_sync, self._hasher, expected_hash, candidate)
        active = (
            account is not None
            and account.user_id is not None
            and account.tenant_id is not None
            and account.verified_at is not None
            and account.disabled_at is None
            and account.end_user_disabled_at is None
        )
        if not bounded or not verified or not active or account is None:
            raise LocalAuthenticationError(_GENERIC_LOGIN)
        await store.clear_throttle(keys[:1], engine=self._engine)
        assert account.user_id is not None and account.tenant_id is not None
        return LocalPrincipal(
            account_id=account.account_id,
            user_id=account.user_id,
            tenant_id=account.tenant_id,
            email=account.email,
            display_name=account.display_name,
            roles=frozenset(account.roles),
            groups=frozenset(account.groups),
        )

    async def request_recovery(self, *, email: str, source_key: str, request_id: uuid.UUID) -> str:
        if not self.settings.recovery_enabled:
            raise LocalAuthDisabledError("local recovery is disabled")
        normalized_email = normalize_email(email)
        now = self._now()
        await self._acquire(self._keys("recovery-request", normalized_email, source_key), now)
        await self._recovery_dummy_work()
        token = _new_secret()
        expires_at = now + timedelta(seconds=self.settings.local_auth_recovery_ttl_seconds)
        issued = await store.request_recovery(
            normalized_email,
            _capability_hash("recovery", token),
            now,
            expires_at,
            engine=self._engine,
        )
        if issued and self._mailer is not None:
            self._schedule_delivery(
                self._mailer.send_recovery(
                    email=normalized_email, token=token, request_id=request_id, expires_at=expires_at
                )
            )
        return GENERIC_EMAIL_REQUEST_RESPONSE

    async def complete_recovery(self, *, token: str, password: str, source_key: str) -> LocalPrincipal:
        if not self.settings.recovery_enabled:
            raise LocalAuthDisabledError("local recovery is disabled")
        now = self._now()
        try:
            token_hash = _capability_hash("recovery", token)
        except ValueError:
            token_hash = hashlib.sha256(b"invalid-local-recovery-capability").hexdigest()
        keys = (f"recovery-complete:token:{token_hash}", f"recovery-complete:source:{self._source(source_key)}")
        await self._acquire(keys, now)
        # Screening and hashing happen for unknown, expired, and replayed tokens too.
        password_hash = await self._screen_and_hash(password)
        row = await store.consume_recovery(token_hash, password_hash, now, engine=self._engine)
        if row is None:
            raise LocalAuthenticationError(_GENERIC_RECOVERY)
        return _principal(row)

    async def disable_account(self, account_id: uuid.UUID) -> bool:
        return await store.disable_local_account(account_id, self._now(), engine=self._engine)

    def _expiry(self, now: datetime) -> tuple[datetime, datetime]:
        expires_at = now + timedelta(seconds=self.settings.local_auth_browser_session_ttl_seconds)
        idle_expires_at = now + timedelta(seconds=self.settings.local_auth_browser_idle_ttl_seconds)
        return expires_at, idle_expires_at

    def _new_browser_secret_pair(self) -> tuple[str, str, str, str]:
        token, csrf_token = _new_secret(), _new_secret()
        return (
            token,
            csrf_token,
            _capability_hash("browser-session", token),
            _capability_hash("browser-csrf", csrf_token),
        )

    async def create_browser_session(self, principal: LocalPrincipal) -> IssuedBrowserSession:
        if not self.settings.local_auth_enabled:
            raise LocalAuthDisabledError("local authentication is disabled")
        now = self._now()
        expires_at, idle_expires_at = self._expiry(now)
        token, csrf_token, token_hash, csrf_hash = self._new_browser_secret_pair()
        row = await store.create_browser_session(
            principal.account_id,
            token_hash,
            csrf_hash,
            now,
            expires_at,
            idle_expires_at,
            engine=self._engine,
        )
        if row is None:
            raise LocalAuthenticationError(_GENERIC_SESSION)
        return IssuedBrowserSession(_browser_session(row), token, csrf_token)

    async def authenticate_browser_session(
        self, token: str, *, csrf_token: str | None = None, require_csrf: bool = False
    ) -> LocalBrowserSession:
        if not self.settings.local_auth_enabled:
            raise LocalAuthDisabledError("local authentication is disabled")
        try:
            token_hash = _capability_hash("browser-session", token)
        except ValueError as exc:
            raise LocalAuthenticationError(_GENERIC_SESSION) from exc
        now = self._now()
        idle_expires_at = now + timedelta(seconds=self.settings.local_auth_browser_idle_ttl_seconds)
        row = await store.lookup_browser_session(token_hash, now, idle_expires_at, engine=self._engine)
        if row is None:
            raise LocalAuthenticationError(_GENERIC_SESSION)
        session = _browser_session(row)
        if (require_csrf and csrf_token is None) or (
            csrf_token is not None and not session.csrf_matches(csrf_token)
        ):
            raise LocalCsrfError("browser request CSRF validation failed")
        return session

    async def rotate_browser_session(
        self, token: str, *, csrf_token: str, require_csrf: bool = True
    ) -> IssuedBrowserSession:
        current = await self.authenticate_browser_session(token, csrf_token=csrf_token, require_csrf=require_csrf)
        now = self._now()
        expires_at, idle_expires_at = self._expiry(now)
        new_token, new_csrf, new_hash, new_csrf_hash = self._new_browser_secret_pair()
        row = await store.rotate_browser_session(
            _capability_hash("browser-session", token),
            new_hash,
            new_csrf_hash,
            now,
            expires_at,
            idle_expires_at,
            engine=self._engine,
        )
        if row is None or row.account_id != current.principal.account_id:
            raise LocalAuthenticationError(_GENERIC_SESSION)
        return IssuedBrowserSession(_browser_session(row), new_token, new_csrf)

    async def revoke_browser_session(self, token: str) -> bool:
        try:
            token_hash = _capability_hash("browser-session", token)
        except ValueError:
            return False
        return await store.revoke_browser_session(token_hash, self._now(), engine=self._engine)

    def require_exact_origin(self, origin: str | None) -> None:
        """Require the exact configured ICUHUB Origin on hosted browser POSTs."""
        base = self.settings.browser_base_url
        parsed = urlsplit(base)
        expected = f"{parsed.scheme}://{parsed.netloc}"
        if origin is None or not hmac.compare_digest(origin, expected):
            raise LocalCsrfError("browser request Origin validation failed")

    def require_aila_origin(self, origin: str | None) -> None:
        """Require the configured AILA Origin on content-negotiated JSON browser POSTs."""
        expected = self.settings.aila_origin
        if not expected:
            raise LocalAuthConfigurationError("AILA browser Origin validation is not configured")
        if origin is None or not hmac.compare_digest(origin, expected):
            raise LocalCsrfError("browser request Origin validation failed")
