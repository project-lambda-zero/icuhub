"""ICUHUB-owned vendor OAuth enrollment, revocation, and refresh coordination."""

from __future__ import annotations

import base64
import secrets
import uuid
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from icuhub.core.auth_types import Caller
from icuhub.core.connections import get_connection, require_personal_owner
from icuhub.core.credentials import CredentialBroker, CredentialError
from icuhub.kit.auth import RefreshTokenLease
from icuhub.kit.connector import Connector
from icuhub.kit.errors import (
    AuthFailed,
    ConfigError,
    Conflict,
    ConnectorError,
    RefreshTokenNotPersisted,
    TransientVendorError,
)
from icuhub.kit.oauth import (
    OAuthAuthorization,
    OAuthClient,
    OAuthError,
    OAuthState,
    OAuthTokens,
    VendorOAuthAdapter,
    attempt_expired,
    attempt_invalid,
    authorization_url,
    exact_callback_url,
    hash_oauth_value,
    new_nonce,
    new_pkce_verifier,
    token_http_for_config,
)
from icuhub.kit.types import SecretRef
from icuhub.storage.db import session_scope
from icuhub.storage.models import Connection
from icuhub.storage.vendor_oauth_models import VendorOAuthAttempt, VendorOAuthGrant

__all__ = ["VendorOAuthService", "refresh_coordinator_for_session"]

CallbackOutcome = Literal["authorized", "failed", "cancelled"]


class VendorOAuthService:
    """Own every vendor enrollment secret and all enrollment state transitions."""

    def __init__(
        self,
        broker: CredentialBroker,
        registry: Mapping[str, type[Connector]],
        *,
        public_base_url: str,
        transport: Any = None,
        engine: AsyncEngine | None = None,
        attempt_ttl: timedelta = timedelta(minutes=10),
    ) -> None:
        if not public_base_url:
            raise ConfigError("ICUHUB public_base_url is required for vendor OAuth")
        if attempt_ttl <= timedelta(0):
            raise ConfigError("vendor OAuth attempt TTL must be positive")
        self._broker = broker
        self._registry = registry
        self._public_base_url = public_base_url
        self._transport = transport
        self._engine = engine
        self._attempt_ttl = attempt_ttl

    async def authorize(
        self,
        session: AsyncSession,
        caller: Caller,
        connection_id: uuid.UUID,
        requested: Mapping[str, Any],
    ) -> OAuthAuthorization:
        owner = require_personal_owner(caller)
        connection = await self._locked_connection(session, caller, connection_id)
        cls, adapter = self._adapter(connection.kind)
        config = cls.config_model.model_validate(connection.config_json)
        provider = adapter.provider(config)
        selection = dict(adapter.selection(config, requested))
        now = datetime.now(UTC)
        existing = await session.scalars(
            select(VendorOAuthAttempt)
            .where(
                VendorOAuthAttempt.connection_id == connection.id,
                VendorOAuthAttempt.state.in_(("authorization_pending", "exchanging")),
            )
            .with_for_update()
        )
        for attempt in existing:
            if attempt.state == "exchanging":
                raise Conflict("a vendor authorization callback is already being exchanged")
            attempt.state = "expired"
            attempt.completed_at = now
            attempt.updated_at = now

        attempt_id = uuid.uuid4()
        state, _ = OAuthState.generate(connection.tenant_id, owner, attempt_id)
        nonce = new_nonce() if provider.use_nonce else None
        verifier = new_pkce_verifier() if provider.use_pkce else None
        verifier_ref: SecretRef | None = None
        if verifier is not None:
            verifier_ref = await self._broker.store(
                connection.tenant_id,
                f"{connection.kind}.oauth_pkce_verifier",
                verifier.encode("ascii"),
                owner_user_id=owner,
                connection_id=connection.id,
                field_name="oauth_pkce_verifier",
                session=session,
            )
        callback_url = exact_callback_url(self._public_base_url, connection.kind)
        expires_at = now + self._attempt_ttl
        attempt = VendorOAuthAttempt(
            id=attempt_id,
            tenant_id=connection.tenant_id,
            owner_user_id=owner,
            connection_id=connection.id,
            kind=connection.kind,
            state="authorization_pending",
            state_hash=hash_oauth_value(state),
            nonce_hash=hash_oauth_value(nonce) if nonce is not None else None,
            pkce_verifier_ref=verifier_ref.ref if verifier_ref is not None else None,
            callback_url=callback_url,
            resource_json=selection,
            error_class=None,
            expires_at=expires_at,
            completed_at=None,
        )
        session.add(attempt)
        connection.status = "paused"
        connection.updated_at = now
        await session.flush()

        return OAuthAuthorization(
            authorization_url(
                provider,
                client_id=self._client_id(config),
                callback_url=callback_url,
                state=state,
                nonce=nonce,
                verifier=verifier,
            ),
            str(attempt_id),
            expires_at,
        )

    async def callback(self, *, kind: str, state: str, code: str, error: str) -> CallbackOutcome:
        parsed = OAuthState.parse(state)
        try:
            async with session_scope(uuid.UUID(parsed.tenant_id), user_id=uuid.UUID(parsed.owner_user_id), engine=self._engine) as session:
                attempt = await self._attempt(session, parsed, kind)
                now = datetime.now(UTC)
                if error:
                    if now >= attempt.expires_at:
                        attempt.state = "expired"
                    elif attempt.state != "authorization_pending":
                        raise attempt_invalid()
                    elif error == "access_denied":
                        attempt.state = "denied"
                    else:
                        attempt.state = "exchange_failed"
                    attempt.error_class = "OAuthDenied" if error == "access_denied" else "VendorAuthorizationError"
                    attempt.completed_at = now
                    attempt.updated_at = now
                    return "cancelled" if error == "access_denied" else "failed"
                if now >= attempt.expires_at:
                    if attempt.state == "authorization_pending":
                        attempt.state = "expired"
                        attempt.error_class = "OAuthAttemptExpired"
                        attempt.completed_at = now
                        attempt.updated_at = now
                        return "failed"
                    raise attempt_expired()
                if attempt.state != "authorization_pending" or not code:
                    raise attempt_invalid()
                attempt.state = "exchanging"
                attempt.updated_at = now
                await session.flush()
                try:
                    await self._exchange(session, attempt, code, now)
                except (ConnectorError, CredentialError, UnicodeError, ValueError) as exc:
                    completed = datetime.now(UTC)
                    attempt.state = "exchange_failed"
                    attempt.error_class = type(exc).__name__
                    attempt.completed_at = completed
                    attempt.updated_at = completed
                    connection = await session.get(Connection, attempt.connection_id)
                    if connection is not None:
                        connection.status = "paused"
                        connection.updated_at = completed
                    return "failed"
                return "authorized"
        except OAuthError:
            raise
        except (SQLAlchemyError, OSError) as exc:
            raise OAuthError(503, "oauth-store-unavailable", "OAuth store unavailable", "vendor authorization state is unavailable") from exc

    async def revoke(self, session: AsyncSession, caller: Caller, connection_id: uuid.UUID) -> None:
        connection = await self._locked_connection(session, caller, connection_id)
        _, adapter = self._adapter(connection.kind)
        grant = await self._grant(session, connection)
        if grant.state == "revoked":
            return

        config: Any = None
        tokens: OAuthTokens | None = None
        client: OAuthClient | None = None
        client_id = ""
        client_secret = ""
        preparation_failed = False
        remote_ready = False
        try:
            config = self._registry[connection.kind].config_model.model_validate(connection.config_json)
            refresh = await self._resolve(grant, "refresh_token", grant.refresh_token_ref, session)
            access = await self._resolve(grant, "access_token", grant.access_token_ref, session)
            tokens = OAuthTokens(access, refresh, grant.access_expires_at)
            client = self._client(config)
            client_id = self._client_id(config)
            client_secret = await self._client_secret(config, connection, session)
            remote_ready = True
        except (ConnectorError, CredentialError, UnicodeError, ValueError):
            # Missing or corrupt material must not prevent local erasure and disablement.
            preparation_failed = True

        erasure_failed = False
        for field_name, ref in (
            ("refresh_token", grant.refresh_token_ref),
            ("access_token", grant.access_token_ref),
        ):
            try:
                await self._broker.rotate(
                    grant.tenant_id,
                    SecretRef(ref=ref),
                    secrets.token_bytes(48),
                    owner_user_id=grant.owner_user_id,
                    connection_id=grant.connection_id,
                    field_name=field_name,
                    session=session,
                )
            except CredentialError:
                # A missing row is already cryptographically absent; other credential
                # failures are reported only after the grant and connection are safe.
                erasure_failed = True

        now = datetime.now(UTC)
        grant.state = "revoked"
        grant.revoked_at = now
        grant.updated_at = now
        grant.error_class = None
        connection.status = "disabled"
        connection.updated_at = now
        await session.flush()
        # The request session will roll back when a fixed error is raised below.
        # Commit the local safety controls before any vendor operation can fail.
        await session.commit()

        failure_class: str | None = None
        if preparation_failed or erasure_failed:
            failure_class = "CredentialResolutionFailed" if preparation_failed else "CredentialErasureFailed"
        if remote_ready and tokens is not None and client is not None:
            try:
                await adapter.revoke(
                    client,
                    config,
                    tokens,
                    client_id=client_id,
                    client_secret=client_secret,
                )
            except Exception:  # noqa: BLE001 - post-commit vendor boundary returns fixed non-secret metadata
                failure_class = "RemoteRevocationFailed"

        if failure_class is not None:
            try:
                async with session_scope(
                    grant.tenant_id,
                    user_id=grant.owner_user_id,
                    engine=self._engine,
                ) as failed:
                    persisted = await failed.scalar(
                        select(VendorOAuthGrant)
                        .where(VendorOAuthGrant.id == grant.id)
                        .with_for_update()
                    )
                    if persisted is not None:
                        persisted.error_class = failure_class
                        persisted.updated_at = datetime.now(UTC)
            except (SQLAlchemyError, OSError):
                # Local revocation is already durable; metadata persistence cannot
                # be allowed to restore or expose the old credential.
                pass
            raise TransientVendorError(
                "vendor OAuth remote revocation could not be confirmed; local access is disabled"
            )

    async def _exchange(self, session: AsyncSession, attempt: VendorOAuthAttempt, code: str, now: datetime) -> None:
        connection = await session.get(Connection, attempt.connection_id, with_for_update=True)
        if connection is None or connection.owner_user_id != attempt.owner_user_id or connection.kind != attempt.kind:
            raise attempt_invalid()
        cls, adapter = self._adapter(connection.kind)
        config = cls.config_model.model_validate(connection.config_json)
        provider = adapter.provider(config)
        client_secret = await self._client_secret(config, connection, session)
        verifier: str | None = None
        if attempt.pkce_verifier_ref is not None:
            raw = await self._broker.resolve(
                attempt.tenant_id,
                SecretRef(ref=attempt.pkce_verifier_ref),
                owner_user_id=attempt.owner_user_id,
                connection_id=attempt.connection_id,
                field_name="oauth_pkce_verifier",
                session=session,
            )
            verifier = raw.decode("ascii")
        client = self._client(config)
        tokens = await client.exchange(
            provider,
            client_id=self._client_id(config),
            client_secret=client_secret,
            code=code,
            callback_url=attempt.callback_url,
            verifier=verifier,
            now=now,
        )
        completion = await adapter.complete(client, config, attempt.resource_json, tokens)
        merged = {**connection.config_json, **dict(completion.config_update)}
        cls.config_model.model_validate(merged)
        grant = await session.scalar(
            select(VendorOAuthGrant)
            .where(VendorOAuthGrant.connection_id == connection.id)
            .with_for_update()
        )
        if grant is None:
            refresh_ref, access_ref = await self._store_tokens(connection, tokens, session)
            grant = VendorOAuthGrant(
                id=uuid.uuid4(),
                tenant_id=connection.tenant_id,
                owner_user_id=connection.owner_user_id,
                connection_id=connection.id,
                kind=connection.kind,
                state="active",
                refresh_token_ref=refresh_ref,
                access_token_ref=access_ref,
                access_expires_at=tokens.expires_at,
                callback_url=attempt.callback_url,
                resource_json=dict(completion.resource),
                version=0,
                refreshed_at=now,
                revoked_at=None,
            )
            session.add(grant)
        else:
            await self._rotate_tokens(grant, tokens.refresh_token, tokens.access_token, session)
            grant.state = "active"
            grant.access_expires_at = tokens.expires_at
            grant.callback_url = attempt.callback_url
            grant.resource_json = dict(completion.resource)
            grant.version += 1
            grant.refreshed_at = now
            grant.revoked_at = None
            grant.error_class = None
            grant.updated_at = now
        connection.config_json = merged
        connection.status = "active"
        connection.updated_at = now
        attempt.state = "active"
        attempt.error_class = None
        attempt.completed_at = now
        attempt.updated_at = now
        await session.flush()

    async def _store_tokens(self, connection: Connection, tokens: OAuthTokens, session: AsyncSession) -> tuple[str, str]:
        if connection.owner_user_id is None:
            raise ConfigError("personal connection owner is required")
        refresh = await self._broker.store(
            connection.tenant_id,
            f"{connection.kind}.refresh_token",
            tokens.refresh_token.encode("utf-8"),
            owner_user_id=connection.owner_user_id,
            connection_id=connection.id,
            field_name="refresh_token",
            session=session,
        )
        access = await self._broker.store(
            connection.tenant_id,
            f"{connection.kind}.access_token",
            tokens.access_token.encode("utf-8"),
            owner_user_id=connection.owner_user_id,
            connection_id=connection.id,
            field_name="access_token",
            session=session,
        )
        return refresh.ref, access.ref

    async def _rotate_tokens(self, grant: VendorOAuthGrant, refresh: str, access: str, session: AsyncSession) -> None:
        for field_name, ref, value in (
            ("refresh_token", grant.refresh_token_ref, refresh),
            ("access_token", grant.access_token_ref, access),
        ):
            await self._broker.rotate(
                grant.tenant_id,
                SecretRef(ref=ref),
                value.encode("utf-8"),
                owner_user_id=grant.owner_user_id,
                connection_id=grant.connection_id,
                field_name=field_name,
                session=session,
            )

    async def _attempt(self, session: AsyncSession, state: OAuthState, kind: str) -> VendorOAuthAttempt:
        attempt = await session.scalar(
            select(VendorOAuthAttempt)
            .where(
                VendorOAuthAttempt.id == uuid.UUID(state.attempt_id),
                VendorOAuthAttempt.tenant_id == uuid.UUID(state.tenant_id),
                VendorOAuthAttempt.owner_user_id == uuid.UUID(state.owner_user_id),
                VendorOAuthAttempt.kind == kind,
            )
            .with_for_update()
        )
        if attempt is None or not secrets.compare_digest(hash_oauth_value(self._state_value(state)), attempt.state_hash):
            raise attempt_invalid()
        return attempt

    @staticmethod
    def _state_value(state: OAuthState) -> str:
        raw = uuid.UUID(state.tenant_id).bytes + uuid.UUID(state.owner_user_id).bytes + uuid.UUID(state.attempt_id).bytes + state.secret
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    async def _locked_connection(self, session: AsyncSession, caller: Caller, connection_id: uuid.UUID) -> Connection:
        connection = await get_connection(session, caller, connection_id)
        locked = await session.scalar(select(Connection).where(Connection.id == connection.id).with_for_update())
        if locked is None:
            raise ConfigError("connection not found")
        return locked

    async def _grant(self, session: AsyncSession, connection: Connection) -> VendorOAuthGrant:
        grant = await session.scalar(
            select(VendorOAuthGrant)
            .where(
                VendorOAuthGrant.connection_id == connection.id,
                VendorOAuthGrant.tenant_id == connection.tenant_id,
                VendorOAuthGrant.owner_user_id == connection.owner_user_id,
            )
            .with_for_update()
        )
        if grant is None:
            raise ConfigError("vendor OAuth enrollment has not completed")
        return grant

    def _adapter(self, kind: str) -> tuple[type[Connector], VendorOAuthAdapter]:
        try:
            cls = self._registry[kind]
        except KeyError as exc:
            raise ConfigError("unknown connector kind") from exc
        adapter = getattr(cls, "vendor_oauth", None)
        if adapter is None:
            raise ConfigError(f"{kind} does not implement vendor OAuth enrollment")
        return cls, adapter

    def _client(self, config: Any) -> OAuthClient:
        return OAuthClient(
            token_http_for_config(config, transport=self._transport),
            allow_plain_http_loopback=config.allow_plain_http_loopback,
        )

    @staticmethod
    def _client_id(config: Any) -> str:
        value = getattr(config, "client_id", None)
        if not isinstance(value, str) or not value:
            raise ConfigError("OAuth client_id is required")
        return value

    async def _client_secret(self, config: Any, connection: Connection, session: AsyncSession) -> str:
        ref = getattr(config, "client_secret", None)
        if not isinstance(ref, SecretRef) or connection.owner_user_id is None:
            raise ConfigError("OAuth client_secret is required")
        raw = await self._broker.resolve(
            connection.tenant_id,
            ref,
            owner_user_id=connection.owner_user_id,
            connection_id=connection.id,
            field_name="client_secret",
            session=session,
        )
        return raw.decode("utf-8")

    async def _resolve(self, grant: VendorOAuthGrant, field_name: str, ref: str, session: AsyncSession) -> str:
        raw = await self._broker.resolve(
            grant.tenant_id,
            SecretRef(ref=ref),
            owner_user_id=grant.owner_user_id,
            connection_id=grant.connection_id,
            field_name=field_name,
            session=session,
        )
        return raw.decode("utf-8")


def refresh_coordinator_for_session(
    broker: CredentialBroker,
    connection: Connection,
    request_session: AsyncSession,
):
    """Bind a connector refresh strategy to a database row lock and durable token store."""

    @asynccontextmanager
    async def coordinate() -> AsyncGenerator[RefreshTokenLease]:
        persisted = False
        try:
            async with session_scope(connection.tenant_id, user_id=connection.owner_user_id) as session:
                if connection.owner_user_id is None:
                    raise AuthFailed("vendor OAuth grant has no personal owner")
                grant = await session.scalar(
                    select(VendorOAuthGrant)
                    .where(
                        VendorOAuthGrant.connection_id == connection.id,
                        VendorOAuthGrant.tenant_id == connection.tenant_id,
                        VendorOAuthGrant.owner_user_id == connection.owner_user_id,
                    )
                    .with_for_update()
                )
                if grant is None or grant.state == "revoked":
                    raise AuthFailed("vendor OAuth grant is not active")
                leased = grant
                refresh = await _resolve_bound(broker, leased, "refresh_token", leased.refresh_token_ref, session)
                access = await _resolve_bound(broker, leased, "access_token", leased.access_token_ref, session)

                async def persist(rotated: str, access_token: str, expires_at: datetime) -> None:
                    nonlocal persisted
                    persisted = True
                    await _rotate_bound(broker, leased, "refresh_token", leased.refresh_token_ref, rotated, session)
                    await _rotate_bound(broker, leased, "access_token", leased.access_token_ref, access_token, session)
                    now = datetime.now(UTC)
                    leased.access_expires_at = expires_at
                    leased.state = "active"
                    leased.error_class = None
                    leased.refreshed_at = now
                    leased.updated_at = now
                    leased.version += 1
                    current = await session.get(Connection, connection.id, with_for_update=True)
                    if current is not None and current.status == "degraded":
                        current.status = "active"
                        current.updated_at = now

                yield RefreshTokenLease(refresh, access, leased.access_expires_at, persist, leased.callback_url)
        except Exception as exc:
            try:
                async with session_scope(connection.tenant_id, user_id=connection.owner_user_id) as failed:
                    grant = await failed.scalar(
                        select(VendorOAuthGrant)
                        .where(VendorOAuthGrant.connection_id == connection.id)
                        .with_for_update()
                    )
                    if grant is not None and grant.state != "revoked":
                        now = datetime.now(UTC)
                        grant.state = "refresh_failed"
                        grant.error_class = type(exc).__name__
                        grant.updated_at = now
                        current = await failed.get(Connection, connection.id, with_for_update=True)
                        if current is not None and current.status == "active":
                            current.status = "degraded"
                            current.updated_at = now
            except (SQLAlchemyError, OSError):
                pass
            if persisted and isinstance(exc, SQLAlchemyError):
                raise RefreshTokenNotPersisted("refreshed vendor tokens could not be committed") from exc
            raise

    return coordinate


async def _resolve_bound(
    broker: CredentialBroker,
    grant: VendorOAuthGrant,
    field_name: str,
    ref: str,
    session: AsyncSession,
) -> str:
    raw = await broker.resolve(
        grant.tenant_id,
        SecretRef(ref=ref),
        owner_user_id=grant.owner_user_id,
        connection_id=grant.connection_id,
        field_name=field_name,
        session=session,
    )
    return raw.decode("utf-8")


async def _rotate_bound(
    broker: CredentialBroker,
    grant: VendorOAuthGrant,
    field_name: str,
    ref: str,
    value: str,
    session: AsyncSession,
) -> None:
    await broker.rotate(
        grant.tenant_id,
        SecretRef(ref=ref),
        value.encode("utf-8"),
        owner_user_id=grant.owner_user_id,
        connection_id=grant.connection_id,
        field_name=field_name,
        session=session,
    )
