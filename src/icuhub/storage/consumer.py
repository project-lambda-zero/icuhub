"""Typed wrappers for the function-only consumer OAuth persistence surface."""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from icuhub.storage.db import admin_session

__all__ = [
    "ConsumedConsumerToken",
    "ConsumerActionAuthorization",
    "ConsumerAuthorizationRow",
    "ConsumerClientRow",
    "ConsumerConnectionMetadata",
    "ConsumerExchangeRow",
    "ConsumerEnterpriseAuthorization",
    "ConsumerGrantMetadata",
    "approve_authorization",
    "authorization_by_code",
    "authorization_by_id",
    "authorization_for_browser",
    "authorization_for_user",
    "bind_authorization",
    "client_by_id",
    "cleanup_authorizations",
    "consume_enterprise_authorization",
    "consume_token",
    "consumer_action_authorization",
    "deny_authorization",
    "disable_client",
    "exchange_code",
    "grant_for_client",
    "issue_token",
    "register_client",
    "revoke_grant",
    "revoke_token",
    "start_authorization",
    "start_enterprise_authorization",
]


@dataclass(frozen=True, slots=True)
class ConsumerClientRow:
    id: str
    display_name: str
    secret_hash: str
    redirect_uris: tuple[str, ...]
    allowed_scopes: tuple[str, ...]
    disabled_at: datetime | None


@dataclass(frozen=True, slots=True)
class ConsumerAuthorizationRow:
    id: uuid.UUID
    tenant_id: uuid.UUID | None
    user_id: uuid.UUID | None
    client_id: str
    redirect_uri: str
    scopes: tuple[str, ...]
    state: str | None
    state_hash: str
    oidc_nonce: str
    consent_token_hash: str | None
    code_challenge: str
    authorization_mode: str
    browser_session_hash: str | None
    browser_session_expires_at: datetime | None
    selected_connection_ids: tuple[uuid.UUID, ...] | None
    grant_id: uuid.UUID | None
    code_hash: str | None
    created_at: datetime
    expires_at: datetime
    approved_at: datetime | None
    denied_at: datetime | None
    consumed_at: datetime | None
    code_expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class ConsumerEnterpriseAuthorization:
    authorization_request_id: uuid.UUID
    oidc_nonce: str
    code_verifier: str


@dataclass(frozen=True, slots=True)
class ConsumerConnectionMetadata:
    id: uuid.UUID
    kind: str
    slug: str
    display_name: str
    status: str
    allowed_operations: tuple[str, ...] | None
    egress_class: str = "vendor_tenant"
    last_health_at: datetime | None = None
    health: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class ConsumerGrantMetadata:
    id: uuid.UUID
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    user_display_name: str
    oidc_issuer: str
    oidc_subject: str
    client_id: str
    client_display_name: str
    scopes: tuple[str, ...]
    status: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    superseded_at: datetime | None
    connections: tuple[ConsumerConnectionMetadata, ...]


@dataclass(frozen=True, slots=True)
class ConsumerExchangeRow:
    grant: ConsumerGrantMetadata


@dataclass(frozen=True, slots=True)
class ConsumerActionAuthorization:
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    grant_id: uuid.UUID
    client_id: str
    scopes: tuple[str, ...]
    connection_ids: tuple[uuid.UUID, ...]


@dataclass(frozen=True, slots=True)
class ConsumedConsumerToken:
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    grant_id: uuid.UUID
    client_id: str
    scopes: tuple[str, ...]
    roles: frozenset[str]
    groups: frozenset[str]
    connection_ids: tuple[uuid.UUID, ...]


@asynccontextmanager
async def _session(
    session: AsyncSession | None, engine: AsyncEngine | None
) -> AsyncGenerator[AsyncSession]:
    if session is not None:
        yield session
    else:
        async with admin_session(engine=engine) as owned:
            yield owned


async def _rows(session: AsyncSession, sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    result = await session.execute(text(sql), params)
    return [dict(row) for row in result.mappings().all()]


def _client(row: dict[str, Any]) -> ConsumerClientRow:
    return ConsumerClientRow(
        id=row["id"],
        display_name=row["display_name"],
        secret_hash=row["secret_hash"],
        redirect_uris=tuple(row["redirect_uris"] or ()),
        allowed_scopes=tuple(row["allowed_scopes"] or ()),
        disabled_at=row["disabled_at"],
    )


def _authorization(row: dict[str, Any]) -> ConsumerAuthorizationRow:
    selected = row["selected_connection_ids"]
    return ConsumerAuthorizationRow(
        id=row["id"],
        tenant_id=row["tenant_id"],
        user_id=row["user_id"],
        client_id=row["client_id"],
        redirect_uri=row["redirect_uri"],
        scopes=tuple(row["scopes"] or ()),
        state=row["state"],
        state_hash=row["state_hash"],
        oidc_nonce=row["oidc_nonce"],
        consent_token_hash=row["consent_token_hash"],
        code_challenge=row["code_challenge"],
        authorization_mode=row["authorization_mode"],
        browser_session_hash=row["browser_session_hash"],
        browser_session_expires_at=row["browser_session_expires_at"],
        selected_connection_ids=None if selected is None else tuple(uuid.UUID(str(value)) for value in selected),
        grant_id=row["grant_id"],
        code_hash=row["code_hash"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        approved_at=row["approved_at"],
        denied_at=row["denied_at"],
        consumed_at=row["consumed_at"],
        code_expires_at=row["code_expires_at"],
    )


def _connections(raw: Any) -> tuple[ConsumerConnectionMetadata, ...]:
    if not isinstance(raw, list):
        return ()
    result: list[ConsumerConnectionMetadata] = []
    for value in raw:
        if not isinstance(value, dict):
            continue
        allowed = value.get("allowed_operations")
        health_at = value.get("last_health_at")
        health = value.get("last_health")
        result.append(
            ConsumerConnectionMetadata(
                id=uuid.UUID(str(value["id"])),
                kind=str(value["kind"]),
                slug=str(value["slug"]),
                display_name=str(value["display_name"]),
                status=str(value["status"]),
                allowed_operations=None if allowed is None else tuple(str(item) for item in allowed),
                egress_class=str(value.get("egress_class") or "vendor_tenant"),
                last_health_at=datetime.fromisoformat(str(health_at)) if health_at is not None else None,
                health=dict(health) if isinstance(health, dict) else None,
            )
        )
    return tuple(result)


def _grant(row: dict[str, Any]) -> ConsumerGrantMetadata:
    return ConsumerGrantMetadata(
        id=row["grant_id"],
        tenant_id=row["tenant_id"],
        user_id=row["user_id"],
        user_display_name=row["user_display_name"],
        oidc_issuer=row["oidc_issuer"],
        oidc_subject=row["oidc_subject"],
        client_id=row["client_id"],
        client_display_name=row["client_display_name"],
        scopes=tuple(row["scopes"] or ()),
        status=row["status"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        revoked_at=row["revoked_at"],
        superseded_at=row["superseded_at"],
        connections=_connections(row["connections"]),
    )


async def client_by_id(
    client_id: str, *, session: AsyncSession | None = None, engine: AsyncEngine | None = None
) -> ConsumerClientRow | None:
    async with _session(session, engine) as current:
        rows = await _rows(current, "SELECT * FROM icuhub_consumer_client_lookup(:client_id)", {"client_id": client_id})
    return _client(rows[0]) if rows else None


async def register_client(
    client_id: str,
    display_name: str,
    secret_hash: str,
    redirect_uris: tuple[str, ...],
    allowed_scopes: tuple[str, ...],
    *,
    engine: AsyncEngine | None = None,
) -> ConsumerClientRow:
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_consumer_client_register(:id, :name, :hash, :redirects, :scopes)"),
            {
                "id": client_id,
                "name": display_name,
                "hash": secret_hash,
                "redirects": list(redirect_uris),
                "scopes": list(allowed_scopes),
            },
        )
        if not result.scalar_one():
            raise RuntimeError("consumer client registration failed")
        rows = await _rows(current, "SELECT * FROM icuhub_consumer_client_lookup(:client_id)", {"client_id": client_id})
    if not rows:
        raise RuntimeError("consumer client registration returned no client")
    return _client(rows[0])


async def disable_client(
    client_id: str,
    *,
    session: AsyncSession | None = None,
    engine: AsyncEngine | None = None,
) -> bool:
    async with _session(session, engine) as current:
        result = await current.execute(text("SELECT icuhub_consumer_client_disable(:id)"), {"id": client_id})
        return bool(result.scalar_one())


async def start_authorization(
    client_id: str,
    redirect_uri: str,
    scopes: tuple[str, ...],
    state: str,
    state_hash: str,
    oidc_nonce: str,
    code_challenge: str,
    authorization_mode: str,
    expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> uuid.UUID | None:
    async with _session(None, engine) as current:
        result = await current.execute(
            text(
                "SELECT icuhub_consumer_authorization_start("
                ":client_id, :redirect_uri, :scopes, :state, :state_hash, :nonce, "
                ":challenge, :mode, :expires_at)"
            ),
            {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scopes": list(scopes),
                "state": state,
                "state_hash": state_hash,
                "nonce": oidc_nonce,
                "challenge": code_challenge,
                "mode": authorization_mode,
                "expires_at": expires_at,
            },
        )
        return result.scalar_one_or_none()


async def bind_authorization(
    request_id: uuid.UUID,
    user_id: uuid.UUID,
    consent_token_hash: str,
    browser_session_hash: str | None,
    now: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> ConsumerAuthorizationRow | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_authorization_bind("
            ":request_id, :user_id, :consent_hash, :browser_hash, :now)",
            {
                "request_id": request_id,
                "user_id": user_id,
                "consent_hash": consent_token_hash,
                "browser_hash": browser_session_hash,
                "now": now,
            },
        )
    return _authorization(rows[0]) if rows else None


async def authorization_by_id(
    request_id: uuid.UUID, *, engine: AsyncEngine | None = None
) -> ConsumerAuthorizationRow | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_authorization_by_id(:request_id)",
            {"request_id": request_id},
        )
    return _authorization(rows[0]) if rows else None


async def authorization_for_browser(
    request_id: uuid.UUID,
    browser_session_hash: str,
    now: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> ConsumerAuthorizationRow | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_authorization_for_browser(:request_id, :browser_hash, :now)",
            {"request_id": request_id, "browser_hash": browser_session_hash, "now": now},
        )
    return _authorization(rows[0]) if rows else None


async def cleanup_authorizations(
    now: datetime | None = None, *, engine: AsyncEngine | None = None
) -> int:
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_consumer_authorization_cleanup(:now)"),
            {"now": now or datetime.now(UTC)},
        )
        return int(result.scalar_one())


async def start_enterprise_authorization(
    request_id: uuid.UUID,
    state_hash: str,
    oidc_nonce: str,
    code_verifier: str,
    expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> uuid.UUID | None:
    async with _session(None, engine) as current:
        result = await current.execute(
            text(
                "SELECT icuhub_consumer_enterprise_start("
                ":request_id, :state_hash, :nonce, :verifier, :expires_at)"
            ),
            {
                "request_id": request_id,
                "state_hash": state_hash,
                "nonce": oidc_nonce,
                "verifier": code_verifier,
                "expires_at": expires_at,
            },
        )
        return result.scalar_one_or_none()


async def consume_enterprise_authorization(
    state_hash: str, now: datetime, *, engine: AsyncEngine | None = None
) -> ConsumerEnterpriseAuthorization | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_enterprise_consume(:state_hash, :now)",
            {"state_hash": state_hash, "now": now},
        )
    if not rows:
        return None
    return ConsumerEnterpriseAuthorization(
        authorization_request_id=rows[0]["authorization_request_id"],
        oidc_nonce=rows[0]["oidc_nonce"],
        code_verifier=rows[0]["code_verifier"],
    )


async def authorization_for_user(
    request_id: uuid.UUID, user_id: uuid.UUID, *, engine: AsyncEngine | None = None
) -> ConsumerAuthorizationRow | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_authorization_for_user(:request_id, :user_id)",
            {"request_id": request_id, "user_id": user_id},
        )
    return _authorization(rows[0]) if rows else None


async def authorization_by_code(
    code_hash: str, client_id: str, *, engine: AsyncEngine | None = None
) -> ConsumerAuthorizationRow | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_authorization_by_code(:code_hash, :client_id)",
            {"code_hash": code_hash, "client_id": client_id},
        )
    return _authorization(rows[0]) if rows else None


async def approve_authorization(
    request_id: uuid.UUID,
    user_id: uuid.UUID,
    consent_token_hash: str,
    state_hash: str,
    code_hash: str,
    connection_ids: tuple[uuid.UUID, ...],
    approved_at: datetime,
    code_expires_at: datetime,
    grant_id: uuid.UUID,
    grant_expires_at: datetime,
    *,
    session: AsyncSession | None = None,
    engine: AsyncEngine | None = None,
) -> str | None:
    async with _session(session, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_authorization_approve("
            ":request_id, :user_id, :consent_hash, :state_hash, :code_hash, "
            ":connection_ids, :approved_at, :code_expires_at, :grant_id, :grant_expires_at)",
            {
                "request_id": request_id,
                "user_id": user_id,
                "consent_hash": consent_token_hash,
                "state_hash": state_hash,
                "code_hash": code_hash,
                "connection_ids": list(connection_ids),
                "approved_at": approved_at,
                "code_expires_at": code_expires_at,
                "grant_id": grant_id,
                "grant_expires_at": grant_expires_at,
            },
        )
    return str(rows[0]["redirect_uri"]) if rows else None


async def deny_authorization(
    request_id: uuid.UUID,
    user_id: uuid.UUID,
    consent_token_hash: str,
    state_hash: str,
    denied_at: datetime,
    *,
    session: AsyncSession | None = None,
    engine: AsyncEngine | None = None,
) -> str | None:
    async with _session(session, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_authorization_deny("
            ":request_id, :user_id, :consent_hash, :state_hash, :denied_at)",
            {
                "request_id": request_id,
                "user_id": user_id,
                "consent_hash": consent_token_hash,
                "state_hash": state_hash,
                "denied_at": denied_at,
            },
        )
    return str(rows[0]["redirect_uri"]) if rows else None


async def exchange_code(
    *,
    code_hash: str,
    client_id: str,
    redirect_uri: str,
    pkce_challenge: str,
    jti_hash: str,
    audience: str,
    scopes: tuple[str, ...],
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    now: datetime,
    session: AsyncSession,
) -> ConsumerExchangeRow | None:
    rows = await _rows(
        session,
        "SELECT * FROM icuhub_consumer_exchange_code("
        ":code_hash, :client_id, :redirect_uri, :challenge, "
        ":jti_hash, :audience, :scopes, :issued_at, :not_before, :expires_at, :now)",
        {
            "code_hash": code_hash,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "challenge": pkce_challenge,
            "jti_hash": jti_hash,
            "audience": audience,
            "scopes": list(scopes),
            "issued_at": issued_at,
            "not_before": not_before,
            "expires_at": expires_at,
            "now": now,
        },
    )
    return ConsumerExchangeRow(grant=_grant(rows[0])) if rows else None


async def grant_for_client(
    grant_id: uuid.UUID, client_id: str, *, engine: AsyncEngine | None = None
) -> ConsumerGrantMetadata | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_grant_for_client(:grant_id, :client_id)",
            {"grant_id": grant_id, "client_id": client_id},
        )
    return _grant(rows[0]) if rows else None


async def issue_token(
    *,
    grant_id: uuid.UUID,
    client_id: str,
    jti_hash: str,
    audience: str,
    scopes: tuple[str, ...],
    issued_at: datetime,
    not_before: datetime,
    expires_at: datetime,
    session: AsyncSession,
) -> bool:
    rows = await _rows(
        session,
        "SELECT * FROM icuhub_consumer_issue_token("
        ":grant_id, :client_id, :jti_hash, :audience, :scopes, :issued_at, :not_before, :expires_at)",
        {
            "grant_id": grant_id,
            "client_id": client_id,
            "jti_hash": jti_hash,
            "audience": audience,
            "scopes": list(scopes),
            "issued_at": issued_at,
            "not_before": not_before,
            "expires_at": expires_at,
        },
    )
    return bool(rows)


async def revoke_grant(
    grant_id: uuid.UUID, client_id: str, now: datetime, *, session: AsyncSession
) -> bool:
    result = await session.execute(
        text("SELECT icuhub_consumer_revoke_grant(:grant_id, :client_id, :now)"),
        {"grant_id": grant_id, "client_id": client_id, "now": now},
    )
    return bool(result.scalar_one())


async def revoke_token(
    jti_hash: str, client_id: str, now: datetime, *, session: AsyncSession
) -> bool:
    result = await session.execute(
        text("SELECT icuhub_consumer_revoke_token(:jti_hash, :client_id, :now)"),
        {"jti_hash": jti_hash, "client_id": client_id, "now": now},
    )
    return bool(result.scalar_one())


async def consumer_action_authorization(
    action_request_id: uuid.UUID,
    now: datetime,
    *,
    session: AsyncSession,
) -> ConsumerActionAuthorization | None:
    rows = await _rows(
        session,
        "SELECT * FROM icuhub_consumer_action_authorization(:action_request_id, :now)",
        {"action_request_id": action_request_id, "now": now},
    )
    if not rows:
        return None
    row = rows[0]
    return ConsumerActionAuthorization(
        tenant_id=row["tenant_id"],
        user_id=row["user_id"],
        grant_id=row["grant_id"],
        client_id=row["client_id"],
        scopes=tuple(row["scopes"] or ()),
        connection_ids=tuple(row["connection_ids"] or ()),
    )


async def consume_token(
    *,
    jti_hash: str,
    grant_id: uuid.UUID,
    user_id: uuid.UUID,
    client_id: str,
    audience: str,
    scopes: tuple[str, ...],
    now: datetime,
    engine: AsyncEngine | None = None,
) -> ConsumedConsumerToken | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_consumer_consume_token("
            ":jti_hash, :grant_id, :user_id, :client_id, :audience, :scopes, :now)",
            {
                "jti_hash": jti_hash,
                "grant_id": grant_id,
                "user_id": user_id,
                "client_id": client_id,
                "audience": audience,
                "scopes": list(scopes),
                "now": now,
            },
        )
    if not rows:
        return None
    row = rows[0]
    return ConsumedConsumerToken(
        tenant_id=row["tenant_id"],
        user_id=row["user_id"],
        grant_id=row["grant_id"],
        client_id=row["client_id"],
        scopes=tuple(row["scopes"] or ()),
        roles=frozenset(row["roles"] or ()),
        groups=frozenset(row["groups"] or ()),
        connection_ids=tuple(row["connection_ids"] or ()),
    )
