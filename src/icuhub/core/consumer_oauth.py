"""Standards-bound consumer authorization, offline grants, and token lifecycle."""

from __future__ import annotations

import hmac
import math
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from icuhub.core.audit import append as audit_append
from icuhub.core.auth_types import Caller, require_direct_caller
from icuhub.core.consumer_tokens import (
    CONSUMER_AUDIENCES,
    ConsumerOAuthConfig,
    ConsumerTokenManager,
    ConsumerTokenValidationError,
    IssuedConsumerToken,
    digest_secret,
    parse_scopes,
    pkce_challenge,
    random_protocol_secret,
)
from icuhub.kit._urls import is_loopback_host
from icuhub.kit.errors import PermissionDenied
from icuhub.settings import get_settings
from icuhub.storage import consumer as store
from icuhub.storage.consumer import ConsumerClientRow, ConsumerConnectionMetadata, ConsumerGrantMetadata
from icuhub.storage.db import session_scope
from icuhub.storage.local_auth import acquire_throttle
from icuhub.storage.models import Connection, EndUser

__all__ = [
    "BOOTSTRAP_SCOPES",
    "ConsumerAuthorizationDecision",
    "ConsumerAuthorizationParameters",
    "ConsumerAuthorizationStart",
    "ConsumerConsent",
    "ConsumerIdentity",
    "ConsumerOAuthError",
    "ConsumerOAuthService",
    "ConsumerTokenResult",
]

BOOTSTRAP_SCOPES = frozenset({"offline_access", "connections:read", "connections:manage"})
_CLIENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_PKCE_CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_DUMMY_SECRET_HASH = "0" * 64


class ConsumerOAuthError(Exception):
    """A safe OAuth 2.0 error; descriptions are fixed and never echo protocol values."""

    def __init__(
        self,
        error: str,
        description: str,
        *,
        status: int = 400,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status
        self.headers = headers or {}


def _invalid_request(description: str = "invalid authorization request") -> ConsumerOAuthError:
    return ConsumerOAuthError("invalid_request", description)


def _invalid_grant(description: str = "invalid or expired authorization grant") -> ConsumerOAuthError:
    return ConsumerOAuthError("invalid_grant", description)


def _invalid_client() -> ConsumerOAuthError:
    return ConsumerOAuthError(
        "invalid_client",
        "consumer client authentication failed",
        status=401,
        headers={"WWW-Authenticate": 'Basic realm="icuhub-consumer", charset="UTF-8"'},
    )


@dataclass(frozen=True, slots=True)
class ConsumerAuthorizationParameters:
    client_id: str
    redirect_uri: str
    scopes: tuple[str, ...]
    state: str
    nonce: str
    code_challenge: str
    authorization_mode: Literal["full", "bootstrap"] = "full"

    @classmethod
    def of(
        cls,
        *,
        client_id: str,
        redirect_uri: str,
        scope: str,
        state: str,
        nonce: str,
        code_challenge: str,
        authorization_mode: str = "full",
    ) -> ConsumerAuthorizationParameters:
        if not _CLIENT_ID.fullmatch(client_id):
            raise _invalid_request("invalid consumer client")
        _validate_redirect_uri(redirect_uri)
        _validate_state_or_nonce(state, "state")
        _validate_state_or_nonce(nonce, "nonce")
        if not _PKCE_CHALLENGE.fullmatch(code_challenge):
            raise _invalid_request("S256 PKCE is required")
        if authorization_mode not in {"full", "bootstrap"}:
            raise _invalid_request("invalid authorization mode")
        try:
            scopes = parse_scopes(scope)
        except ValueError as exc:
            raise ConsumerOAuthError("invalid_scope", "invalid requested scope") from exc
        if authorization_mode == "bootstrap" and not (set(scopes) == BOOTSTRAP_SCOPES and len(scopes) == 3):
            raise ConsumerOAuthError(
                "invalid_scope", "bootstrap requires exactly offline_access, connections:read, and connections:manage"
            )
        return cls(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scopes=scopes,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            authorization_mode=cast(Literal["full", "bootstrap"], authorization_mode),
        )


@dataclass(frozen=True, slots=True)
class ConsumerAuthorizationStart:
    request_id: uuid.UUID
    client_display_name: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class ConsumerConsent:
    request_id: uuid.UUID
    consent_token: str
    client_display_name: str
    user_display_name: str
    parameters: ConsumerAuthorizationParameters
    connections: tuple[ConsumerConnectionMetadata, ...]
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class ConsumerAuthorizationDecision:
    redirect_uri: str
    state: str
    code: str | None = None


@dataclass(frozen=True, slots=True)
class ConsumerTokenResult:
    issued: IssuedConsumerToken
    grant: ConsumerGrantMetadata
    scopes: tuple[str, ...]
    audience: str


@dataclass(frozen=True, slots=True)
class ConsumerIdentity:
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    client_id: str
    grant_id: uuid.UUID
    audience: str
    scopes: tuple[str, ...]
    roles: frozenset[str] = frozenset()
    groups: frozenset[str] = frozenset()
    connection_ids: tuple[uuid.UUID, ...] = ()
    kind: Literal["consumer"] = "consumer"

    @property
    def id(self) -> str:
        return f"consumer:{self.client_id}:{self.user_id}"

    def allows_connection(self, connection_id: uuid.UUID) -> bool:
        return connection_id in self.connection_ids


def _validate_redirect_uri(value: str) -> None:
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise _invalid_request("invalid redirect URI") from exc
    if (
        len(value) > 2048
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
        or parsed.scheme not in {"https", "http"}
        or (parsed.scheme == "http" and not is_loopback_host(parsed.hostname or ""))
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise _invalid_request("invalid redirect URI")


def _validate_state_or_nonce(value: str, name: str) -> None:
    if not 16 <= len(value) <= 512 or any(ord(char) < 0x21 or ord(char) == 0x7F for char in value):
        raise _invalid_request(f"invalid OIDC {name}")


def _require_end_user(caller: Caller) -> tuple[uuid.UUID, uuid.UUID]:
    if caller.kind != "oidc" or caller.user_id is None or caller.tenant_id is None:
        raise ConsumerOAuthError("access_denied", "mapped local or OIDC end-user authentication is required", status=403)
    return caller.user_id, caller.tenant_id


def _audit_caller(client_id: str) -> str:
    return f"consumer:{client_id}"


async def _audit_token_issue(
    session: Any, grant: ConsumerGrantMetadata, issued: IssuedConsumerToken, audience: str, scopes: tuple[str, ...]
) -> None:
    await audit_append(
        session,
        grant.tenant_id,
        ts=issued.issued_at,
        caller_id=_audit_caller(grant.client_id),
        operation="consumer.token.issue",
        status="succeeded",
        detail_json={
            "grant_id": str(grant.id),
            "client_id": grant.client_id,
            "user_id": str(grant.user_id),
            "audience": audience,
            "scopes": list(scopes),
            "jti_hash": issued.jti_hash,
            "expires_at": issued.expires_at.isoformat(),
        },
    )


class ConsumerOAuthService:
    """Complete consumer flow backed by PostgreSQL; no protocol state is process-local."""

    def __init__(self, config: ConsumerOAuthConfig, *, engine: AsyncEngine | None = None) -> None:
        self.config = config
        self.tokens = ConsumerTokenManager(config)
        self._engine = engine

    async def provision_client(
        self,
        *,
        client_id: str,
        display_name: str,
        secret: str,
        redirect_uris: tuple[str, ...],
        allowed_scopes: tuple[str, ...],
    ) -> ConsumerClientRow:
        if not _CLIENT_ID.fullmatch(client_id) or not 1 <= len(display_name) <= 200:
            raise ValueError("invalid consumer client registration")
        if not 32 <= len(secret) <= 512:
            raise ValueError("consumer client secrets must contain between 32 and 512 characters")
        if not redirect_uris or len(redirect_uris) > 16 or len(set(redirect_uris)) != len(redirect_uris):
            raise ValueError("at least one unique consumer redirect URI is required")
        for redirect_uri in redirect_uris:
            _validate_redirect_uri(redirect_uri)
        try:
            scopes = parse_scopes(allowed_scopes)
        except ValueError as exc:
            raise ValueError("invalid consumer client scope registration") from exc
        return await store.register_client(
            client_id,
            display_name,
            digest_secret(secret),
            redirect_uris,
            scopes,
            engine=self._engine,
        )

    async def disable_client(self, client_id: str, *, caller: Caller | None = None) -> bool:
        if caller is None:
            return await store.disable_client(client_id, engine=self._engine)
        require_direct_caller(caller)
        if caller.tenant_id is None or not caller.has_role("admin"):
            raise PermissionDenied("consumer client administration requires an administrator")
        disabled_at = datetime.now(UTC)
        async with session_scope(caller.tenant_id, user_id=caller.user_id, engine=self._engine) as session:
            changed = await store.disable_client(client_id, session=session)
            if changed:
                await audit_append(
                    session,
                    caller.tenant_id,
                    ts=disabled_at,
                    caller_id=caller.id,
                    operation="consumer.client.disable",
                    status="succeeded",
                    detail_json={"client_id": client_id, "disabled_at": disabled_at.isoformat()},
                )
        return changed

    async def authenticate_client(self, client_id: str, secret: str) -> ConsumerClientRow:
        candidate = digest_secret(secret)
        client = await store.client_by_id(client_id, engine=self._engine)
        expected = client.secret_hash if client is not None else _DUMMY_SECRET_HASH
        if client is None or client.disabled_at is not None or not hmac.compare_digest(candidate, expected):
            raise _invalid_client()
        return client

    async def start_authorization(
        self,
        parameters: ConsumerAuthorizationParameters,
        *,
        source_key: str = "unknown",
        throttle: bool = False,
    ) -> ConsumerAuthorizationStart:
        """Validate and optionally throttle before persisting every protocol binding."""
        client = await store.client_by_id(parameters.client_id, engine=self._engine)
        if client is None or client.disabled_at is not None:
            raise _invalid_request("unknown or disabled consumer client")
        if parameters.redirect_uri not in client.redirect_uris:
            raise _invalid_request("redirect URI does not exactly match a registered URI")
        if not set(parameters.scopes).issubset(client.allowed_scopes):
            raise ConsumerOAuthError("invalid_scope", "requested scope is not registered for this consumer")
        now = datetime.now(UTC)
        if throttle:
            settings = get_settings()
            if not 1 <= len(source_key) <= 256 or any(
                ord(char) < 32 or ord(char) == 127 for char in source_key
            ):
                source_key = "unknown"
            blocked_until = await acquire_throttle(
                (
                    f"consumer-authorize:client:{parameters.client_id}",
                    f"consumer-authorize:source:{source_key}",
                ),
                limit=settings.consumer_oauth_start_throttle_limit,
                window_seconds=settings.consumer_oauth_start_throttle_window_seconds,
                block_seconds=settings.consumer_oauth_start_throttle_block_seconds,
                now=now,
                engine=self._engine,
            )
            if blocked_until is not None and blocked_until > now:
                retry_after = max(1, math.ceil((blocked_until - now).total_seconds()))
                raise ConsumerOAuthError(
                    "temporarily_unavailable",
                    "too many authorization requests",
                    status=429,
                    headers={"Retry-After": str(retry_after)},
                )
        expires_at = now + timedelta(seconds=self.config.authorization_ttl_seconds)
        request_id = await store.start_authorization(
            parameters.client_id,
            parameters.redirect_uri,
            parameters.scopes,
            parameters.state,
            digest_secret(parameters.state),
            parameters.nonce,
            parameters.code_challenge,
            parameters.authorization_mode,
            expires_at,
            engine=self._engine,
        )
        if request_id is None:
            raise _invalid_request()
        return ConsumerAuthorizationStart(request_id, client.display_name, expires_at)

    async def get_authorization(self, request_id: uuid.UUID) -> ConsumerAuthorizationStart:
        row = await store.authorization_by_id(request_id, engine=self._engine)
        now = datetime.now(UTC)
        if (
            row is None
            or row.expires_at <= now
            or row.approved_at is not None
            or row.denied_at is not None
            or row.consumed_at is not None
        ):
            raise _invalid_request("authorization request is unknown, expired, or already decided")
        client = await store.client_by_id(row.client_id, engine=self._engine)
        if client is None or client.disabled_at is not None:
            raise _invalid_request("unknown or disabled consumer client")
        return ConsumerAuthorizationStart(row.id, client.display_name, row.expires_at)

    async def _connections(
        self, tenant_id: uuid.UUID, user_id: uuid.UUID
    ) -> tuple[ConsumerConnectionMetadata, ...]:
        async with session_scope(tenant_id, user_id=user_id, engine=self._engine) as session:
            rows = (
                (
                    await session.execute(
                        select(Connection).where(
                            Connection.tenant_id == tenant_id,
                            Connection.owner_user_id == user_id,
                            Connection.quarantine_reason.is_(None),
                            Connection.status != "disabled",
                        )
                    )
                )
                .scalars()
                .all()
            )
        return tuple(
            ConsumerConnectionMetadata(
                id=row.id,
                kind=row.kind,
                slug=row.slug,
                display_name=row.display_name,
                status=row.status,
                allowed_operations=tuple(row.allowed_operations) if row.allowed_operations is not None else None,
            )
            for row in sorted(rows, key=lambda item: (item.slug, item.id))
        )

    async def continue_authorization(
        self,
        caller: Caller,
        request_id: uuid.UUID,
        *,
        user_display_name: str | None = None,
        browser_token_hash: str | None = None,
    ) -> ConsumerConsent:
        """Bind an authenticated EndUser and rotate the consent capability atomically."""
        user_id, tenant_id = _require_end_user(caller)
        consent_token = random_protocol_secret()
        row = await store.bind_authorization(
            request_id,
            user_id,
            digest_secret(consent_token),
            browser_token_hash,
            datetime.now(UTC),
            engine=self._engine,
        )
        if row is None or row.state is None:
            raise _invalid_request("authorization request is unknown, expired, already decided, or bound to another user")
        connections = await self._connections(tenant_id, user_id)
        client = await store.client_by_id(row.client_id, engine=self._engine)
        if client is None or client.disabled_at is not None:
            raise _invalid_request("unknown or disabled consumer client")
        parameters = ConsumerAuthorizationParameters(
            client_id=row.client_id,
            redirect_uri=row.redirect_uri,
            scopes=row.scopes,
            state=row.state,
            nonce=row.oidc_nonce,
            code_challenge=row.code_challenge,
            authorization_mode=cast(Literal["full", "bootstrap"], row.authorization_mode),
        )
        return ConsumerConsent(
            request_id=request_id,
            consent_token=consent_token,
            client_display_name=client.display_name,
            user_display_name=user_display_name or caller.oidc_subject or str(user_id),
            parameters=parameters,
            connections=connections,
            expires_at=row.expires_at,
        )

    async def begin_authorization(
        self, caller: Caller, parameters: ConsumerAuthorizationParameters
    ) -> ConsumerConsent:
        started = await self.start_authorization(parameters)
        return await self.continue_authorization(caller, started.request_id)

    async def _enterprise_browser_caller(
        self, request_id: uuid.UUID, browser_token: str
    ) -> tuple[Caller, str]:
        if not browser_token or len(browser_token) > 512:
            raise ConsumerOAuthError("access_denied", "enterprise browser authentication is invalid", status=401)
        row = await store.authorization_for_browser(
            request_id, digest_secret(browser_token), datetime.now(UTC), engine=self._engine
        )
        if row is None or row.user_id is None or row.tenant_id is None:
            raise ConsumerOAuthError("access_denied", "enterprise browser authentication is invalid", status=401)
        async with session_scope(row.tenant_id, user_id=row.user_id, engine=self._engine) as session:
            user = await session.get(EndUser, row.user_id)
        if user is None or user.disabled_at is not None:
            raise ConsumerOAuthError("access_denied", "enterprise browser authentication is invalid", status=401)
        caller = Caller(
            id=str(user.id),
            tenant_id=user.tenant_id,
            user_id=user.id,
            roles=frozenset(user.roles),
            groups=frozenset(user.groups),
            kind="oidc",
            oidc_subject=str(user.id),
        )
        return caller, user.display_name

    async def bind_enterprise_authorization(self, request_id: uuid.UUID, caller: Caller) -> str:
        browser_token = random_protocol_secret()
        await self.continue_authorization(
            caller, request_id, browser_token_hash=digest_secret(browser_token)
        )
        return browser_token

    async def continue_enterprise_authorization(
        self, request_id: uuid.UUID, browser_token: str
    ) -> ConsumerConsent:
        caller, display_name = await self._enterprise_browser_caller(request_id, browser_token)
        return await self.continue_authorization(
            caller,
            request_id,
            user_display_name=display_name,
            browser_token_hash=digest_secret(browser_token),
        )

    async def decide_enterprise_authorization(
        self,
        request_id: uuid.UUID,
        browser_token: str,
        *,
        consent_token: str,
        decision: Literal["approve", "deny"],
        connection_ids: tuple[uuid.UUID, ...],
    ) -> ConsumerAuthorizationDecision:
        caller, _ = await self._enterprise_browser_caller(request_id, browser_token)
        return await self.decide_authorization(
            caller,
            request_id=request_id,
            consent_token=consent_token,
            decision=decision,
            connection_ids=connection_ids,
        )

    async def decide_authorization(
        self,
        caller: Caller,
        *,
        request_id: uuid.UUID,
        consent_token: str,
        decision: Literal["approve", "deny"],
        connection_ids: tuple[uuid.UUID, ...],
    ) -> ConsumerAuthorizationDecision:
        user_id, _ = _require_end_user(caller)
        row = await store.authorization_for_user(request_id, user_id, engine=self._engine)
        if row is None or row.state is None or row.tenant_id is None or row.user_id is None:
            raise _invalid_request("authorization request is unknown or has changed")
        if len(consent_token) > 512:
            raise _invalid_request()
        now = datetime.now(UTC)
        state_hash = digest_secret(row.state)
        if decision == "deny":
            async with session_scope(row.tenant_id, user_id=user_id, engine=self._engine) as session:
                redirect_uri = await store.deny_authorization(
                    request_id,
                    user_id,
                    digest_secret(consent_token),
                    state_hash,
                    now,
                    session=session,
                )
                if redirect_uri is None:
                    raise _invalid_request("authorization request is expired or already decided")
                await audit_append(
                    session,
                    row.tenant_id,
                    ts=now,
                    caller_id=f"oidc:{user_id}",
                    operation="consumer.consent",
                    status="denied",
                    detail_json={"request_id": str(request_id), "client_id": row.client_id, "decision": "deny"},
                )
            return ConsumerAuthorizationDecision(redirect_uri=redirect_uri, state=row.state)

        if len(connection_ids) > 50 or len(set(connection_ids)) != len(connection_ids):
            raise _invalid_request("connection selection must contain unique personal connections")
        if not connection_ids and row.authorization_mode != "bootstrap":
            raise _invalid_request("at least one personal connection must be selected in full mode")
        if row.authorization_mode == "bootstrap" and not (
            len(row.scopes) == 3 and set(row.scopes) == BOOTSTRAP_SCOPES
        ):
            raise ConsumerOAuthError("invalid_scope", "bootstrap authorization has invalid scopes")
        code = random_protocol_secret()
        async with session_scope(row.tenant_id, user_id=user_id, engine=self._engine) as session:
            redirect_uri = await store.approve_authorization(
                request_id,
                user_id,
                digest_secret(consent_token),
                state_hash,
                digest_secret(code),
                connection_ids,
                now,
                now + timedelta(seconds=self.config.code_ttl_seconds),
                session=session,
            )
            if redirect_uri is None:
                raise _invalid_request("authorization request is expired, already decided, or has invalid connections")
            await audit_append(
                session,
                row.tenant_id,
                ts=now,
                caller_id=f"oidc:{user_id}",
                operation="consumer.consent",
                status="approved",
                detail_json={
                    "request_id": str(request_id),
                    "client_id": row.client_id,
                    "decision": "approve",
                    "scopes": list(row.scopes),
                    "connection_ids": [str(value) for value in connection_ids],
                },
            )
        return ConsumerAuthorizationDecision(redirect_uri=redirect_uri, state=row.state, code=code)

    def _token_parameters(
        self, audience: str, scope: str | None, default_scopes: tuple[str, ...]
    ) -> tuple[str, tuple[str, ...]]:
        if audience not in CONSUMER_AUDIENCES:
            raise _invalid_request("audience must be exactly icuhub-api or icuhub-mcp")
        try:
            scopes = default_scopes if scope is None else parse_scopes(scope)
        except ValueError as exc:
            raise ConsumerOAuthError("invalid_scope", "invalid requested scope") from exc
        if not set(scopes).issubset(default_scopes):
            raise ConsumerOAuthError("invalid_scope", "requested scope exceeds the grant")
        return audience, scopes

    async def exchange_authorization_code(
        self,
        client: ConsumerClientRow,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str,
        audience: str,
        scope: str | None,
    ) -> ConsumerTokenResult:
        if not code or len(code) > 512:
            raise _invalid_grant()
        code_hash = digest_secret(code)
        row = await store.authorization_by_code(code_hash, client.id, engine=self._engine)
        if row is None or row.tenant_id is None or row.user_id is None:
            raise _invalid_grant()
        try:
            challenge = pkce_challenge(code_verifier)
        except ValueError as exc:
            raise _invalid_grant("invalid PKCE verifier") from exc
        if redirect_uri != row.redirect_uri or not hmac.compare_digest(challenge, row.code_challenge):
            raise _invalid_grant("authorization code binding failed")
        audience, scopes = self._token_parameters(audience, scope, row.scopes)
        now = datetime.now(UTC)
        grant_id = uuid.uuid4()
        issued = self.tokens.issue_access_token(
            subject=row.user_id,
            client_id=client.id,
            grant_id=grant_id,
            audience=audience,
            scopes=scopes,
            now=now,
        )
        async with session_scope(row.tenant_id, user_id=row.user_id, engine=self._engine) as session:
            exchanged = await store.exchange_code(
                code_hash=code_hash,
                client_id=client.id,
                redirect_uri=redirect_uri,
                pkce_challenge=challenge,
                grant_id=grant_id,
                grant_expires_at=now + timedelta(seconds=self.config.grant_ttl_seconds),
                jti_hash=issued.jti_hash,
                audience=audience,
                scopes=scopes,
                issued_at=issued.issued_at,
                not_before=issued.not_before,
                expires_at=issued.expires_at,
                now=now,
                session=session,
            )
            if exchanged is None:
                raise _invalid_grant()
            await audit_append(
                session,
                exchanged.grant.tenant_id,
                ts=now,
                caller_id=_audit_caller(client.id),
                operation="consumer.grant.create",
                status="succeeded",
                detail_json={
                    "grant_id": str(exchanged.grant.id),
                    "client_id": client.id,
                    "user_id": str(exchanged.grant.user_id),
                    "scopes": list(exchanged.grant.scopes),
                    "connection_ids": [str(value.id) for value in exchanged.grant.connections],
                    "expires_at": exchanged.grant.expires_at.isoformat(),
                },
            )
            await _audit_token_issue(session, exchanged.grant, issued, audience, scopes)
        return ConsumerTokenResult(issued, exchanged.grant, scopes, audience)

    async def renew_token(
        self,
        client: ConsumerClientRow,
        *,
        grant_id: uuid.UUID,
        audience: str,
        scope: str | None,
    ) -> ConsumerTokenResult:
        grant = await store.grant_for_client(grant_id, client.id, engine=self._engine)
        if grant is None:
            raise _invalid_grant("offline grant is unavailable")
        audience, scopes = self._token_parameters(audience, scope, grant.scopes)
        now = datetime.now(UTC)
        issued = self.tokens.issue_access_token(
            subject=grant.user_id,
            client_id=client.id,
            grant_id=grant.id,
            audience=audience,
            scopes=scopes,
            now=now,
        )
        async with session_scope(grant.tenant_id, user_id=grant.user_id, engine=self._engine) as session:
            inserted = await store.issue_token(
                grant_id=grant.id,
                client_id=client.id,
                jti_hash=issued.jti_hash,
                audience=audience,
                scopes=scopes,
                issued_at=issued.issued_at,
                not_before=issued.not_before,
                expires_at=issued.expires_at,
                session=session,
            )
            if not inserted:
                raise _invalid_grant("offline grant is expired, revoked, or no longer permitted")
            await _audit_token_issue(session, grant, issued, audience, scopes)
        return ConsumerTokenResult(issued, grant, scopes, audience)

    async def get_grant(self, client: ConsumerClientRow, grant_id: uuid.UUID) -> ConsumerGrantMetadata:
        grant = await store.grant_for_client(grant_id, client.id, engine=self._engine)
        if grant is None:
            raise ConsumerOAuthError("invalid_grant", "offline grant not found", status=404)
        return grant

    async def revoke_grant(self, client: ConsumerClientRow, grant_id: uuid.UUID) -> None:
        grant = await self.get_grant(client, grant_id)
        now = datetime.now(UTC)
        async with session_scope(grant.tenant_id, user_id=grant.user_id, engine=self._engine) as session:
            if not await store.revoke_grant(grant.id, client.id, now, session=session):
                raise ConsumerOAuthError("invalid_grant", "offline grant not found", status=404)
            await audit_append(
                session,
                grant.tenant_id,
                ts=now,
                caller_id=_audit_caller(client.id),
                operation="consumer.grant.revoke",
                status="succeeded",
                detail_json={"grant_id": str(grant.id), "client_id": client.id, "user_id": str(grant.user_id)},
            )

    async def revoke_access_token(self, client: ConsumerClientRow, token: str) -> None:
        """RFC 7009: unknown/foreign tokens are ignored; authenticated clients get no token oracle."""
        try:
            claims = self.tokens.decode_for_revocation(token, client_id=client.id)
        except ConsumerTokenValidationError:
            return
        grant = await store.grant_for_client(claims.grant_id, client.id, engine=self._engine)
        if grant is None:
            return
        now = datetime.now(UTC)
        async with session_scope(grant.tenant_id, user_id=grant.user_id, engine=self._engine) as session:
            revoked = await store.revoke_token(claims.jti_hash, client.id, now, session=session)
            if revoked:
                await audit_append(
                    session,
                    grant.tenant_id,
                    ts=now,
                    caller_id=_audit_caller(client.id),
                    operation="consumer.token.revoke",
                    status="succeeded",
                    detail_json={
                        "grant_id": str(grant.id),
                        "client_id": client.id,
                        "user_id": str(grant.user_id),
                        "jti_hash": claims.jti_hash,
                    },
                )

    async def consume_access_token(
        self,
        token: str,
        *,
        required_audience: str,
        required_scopes: tuple[str, ...] = (),
    ) -> ConsumerIdentity:
        claims = self.tokens.decode_access_token(token, required_audience=required_audience)
        if required_scopes and not set(required_scopes).issubset(claims.scopes):
            raise ConsumerTokenValidationError("consumer token lacks the required scope")
        consumed = await store.consume_token(
            jti_hash=claims.jti_hash,
            grant_id=claims.grant_id,
            user_id=claims.subject,
            client_id=claims.client_id,
            audience=claims.audience,
            scopes=claims.scopes,
            now=datetime.now(UTC),
            engine=self._engine,
        )
        if consumed is None:
            raise ConsumerTokenValidationError("consumer token is expired, revoked, or already used")
        return ConsumerIdentity(
            tenant_id=consumed.tenant_id,
            user_id=consumed.user_id,
            client_id=consumed.client_id,
            grant_id=consumed.grant_id,
            audience=claims.audience,
            scopes=consumed.scopes,
            roles=consumed.roles,
            groups=consumed.groups,
            connection_ids=consumed.connection_ids,
        )
