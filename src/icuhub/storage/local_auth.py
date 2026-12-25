"""Function-only persistence for local identities and opaque browser capabilities.

Every token-like value crossing this boundary is already a domain-separated SHA-256
hash. Raw email capabilities, passwords, browser cookies, and CSRF tokens never reach
these functions or the application role's table privileges.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from icuhub.storage.db import admin_session

__all__ = [
    "LocalAccountRow",
    "LocalBrowserSessionRow",
    "LocalPrincipalRow",
    "account_by_email",
    "acquire_throttle",
    "clear_throttle",
    "consume_recovery",
    "consume_verification",
    "create_active_account",
    "create_browser_session",
    "create_pending_account",
    "disable_local_account",
    "lookup_browser_session",
    "request_recovery",
    "resend_verification",
    "revoke_browser_session",
    "rotate_browser_session",
]


@dataclass(frozen=True, slots=True)
class LocalAccountRow:
    account_id: uuid.UUID
    email: str
    display_name: str
    password_hash: str = field(repr=False)
    user_id: uuid.UUID | None = None
    tenant_id: uuid.UUID | None = None
    verified_at: datetime | None = None
    disabled_at: datetime | None = None
    end_user_disabled_at: datetime | None = None
    roles: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LocalPrincipalRow:
    account_id: uuid.UUID
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    email: str
    display_name: str
    roles: tuple[str, ...]
    groups: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LocalBrowserSessionRow:
    session_id: uuid.UUID
    account_id: uuid.UUID
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    email: str
    display_name: str
    roles: tuple[str, ...]
    groups: tuple[str, ...]
    csrf_hash: str = field(repr=False)
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    idle_expires_at: datetime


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


def _account(row: dict[str, Any]) -> LocalAccountRow:
    return LocalAccountRow(
        account_id=row["account_id"],
        email=row["email"],
        display_name=row["display_name"],
        password_hash=row["password_hash"],
        user_id=row["user_id"],
        tenant_id=row["tenant_id"],
        verified_at=row["verified_at"],
        disabled_at=row["disabled_at"],
        end_user_disabled_at=row["end_user_disabled_at"],
        roles=tuple(row["roles"] or ()),
        groups=tuple(row["groups"] or ()),
    )


def _principal(row: dict[str, Any]) -> LocalPrincipalRow:
    return LocalPrincipalRow(
        account_id=row["account_id"],
        user_id=row["user_id"],
        tenant_id=row["tenant_id"],
        email=row["email"],
        display_name=row["display_name"],
        roles=tuple(row["roles"] or ()),
        groups=tuple(row["groups"] or ()),
    )


def _browser_session(row: dict[str, Any]) -> LocalBrowserSessionRow:
    return LocalBrowserSessionRow(
        session_id=row["session_id"],
        account_id=row["account_id"],
        user_id=row["user_id"],
        tenant_id=row["tenant_id"],
        email=row["email"],
        display_name=row["display_name"],
        roles=tuple(row["roles"] or ()),
        groups=tuple(row["groups"] or ()),
        csrf_hash=row["csrf_hash"],
        created_at=row["created_at"],
        last_seen_at=row["last_seen_at"],
        expires_at=row["expires_at"],
        idle_expires_at=row["idle_expires_at"],
    )


async def account_by_email(
    email: str, *, session: AsyncSession | None = None, engine: AsyncEngine | None = None
) -> LocalAccountRow | None:
    async with _session(session, engine) as current:
        rows = await _rows(current, "SELECT * FROM icuhub_local_account_by_email(:email)", {"email": email})
    return _account(rows[0]) if rows else None


async def create_pending_account(
    email: str,
    display_name: str,
    password_hash: str,
    verification_hash: str,
    now: datetime,
    expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> uuid.UUID | None:
    """Insert only a pre-tenant account; an existing email is an idempotent no-op."""
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_local_signup(:email, :name, :password, :hash, :now, :expires)"),
            {
                "email": email,
                "name": display_name,
                "password": password_hash,
                "hash": verification_hash,
                "now": now,
                "expires": expires_at,
            },
        )
        return result.scalar_one_or_none()


async def create_active_account(
    email: str,
    display_name: str,
    password_hash: str,
    verification_hash: str,
    now: datetime,
    expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> bool:
    """Create and verify an account and its personal ownership in one transaction."""
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_local_signup(:email, :name, :password, :hash, :now, :expires)"),
            {
                "email": email,
                "name": display_name,
                "password": password_hash,
                "hash": verification_hash,
                "now": now,
                "expires": expires_at,
            },
        )
        account_id = result.scalar_one_or_none()
        if account_id is None:
            return False
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_local_verification_consume(:hash, :now)",
            {"hash": verification_hash, "now": now},
        )
        if not rows:
            raise RuntimeError("active local signup did not bootstrap personal ownership")
        return True


async def resend_verification(
    email: str,
    verification_hash: str,
    now: datetime,
    expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> bool:
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_local_verification_resend(:email, :hash, :now, :expires)"),
            {"email": email, "hash": verification_hash, "now": now, "expires": expires_at},
        )
        return bool(result.scalar_one())


async def consume_verification(
    token_hash: str, now: datetime, *, engine: AsyncEngine | None = None
) -> LocalPrincipalRow | None:
    """Consume once and create the personal tenant/user/local identity in the same transaction."""
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_local_verification_consume(:hash, :now)",
            {"hash": token_hash, "now": now},
        )
    return _principal(rows[0]) if rows else None


async def request_recovery(
    email: str,
    recovery_hash: str,
    now: datetime,
    expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> bool:
    """Rotate the live recovery capability without changing the current password."""
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_local_recovery_request(:email, :hash, :now, :expires)"),
            {"email": email, "hash": recovery_hash, "now": now, "expires": expires_at},
        )
        return bool(result.scalar_one())


async def consume_recovery(
    token_hash: str,
    password_hash: str,
    now: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> LocalPrincipalRow | None:
    """Reset and revoke sessions, outstanding authorizations, grants, and access tokens atomically."""
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_local_recovery_consume(:hash, :password, :now)",
            {"hash": token_hash, "password": password_hash, "now": now},
        )
    return _principal(rows[0]) if rows else None


async def disable_local_account(
    account_id: uuid.UUID, now: datetime, *, engine: AsyncEngine | None = None
) -> bool:
    """Disable local and downstream authority; external OIDC identities are not selected."""
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_local_account_disable(:account_id, :now)"),
            {"account_id": account_id, "now": now},
        )
        return bool(result.scalar_one())


async def create_browser_session(
    account_id: uuid.UUID,
    token_hash: str,
    csrf_hash: str,
    now: datetime,
    expires_at: datetime,
    idle_expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> LocalBrowserSessionRow | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_local_browser_session_create("
            ":account_id, :token_hash, :csrf_hash, :now, :expires, :idle_expires)",
            {
                "account_id": account_id,
                "token_hash": token_hash,
                "csrf_hash": csrf_hash,
                "now": now,
                "expires": expires_at,
                "idle_expires": idle_expires_at,
            },
        )
    return _browser_session(rows[0]) if rows else None


async def lookup_browser_session(
    token_hash: str,
    now: datetime,
    idle_expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> LocalBrowserSessionRow | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_local_browser_session_lookup(:token_hash, :now, :idle_expires)",
            {"token_hash": token_hash, "now": now, "idle_expires": idle_expires_at},
        )
    return _browser_session(rows[0]) if rows else None


async def rotate_browser_session(
    old_token_hash: str,
    new_token_hash: str,
    csrf_hash: str,
    now: datetime,
    expires_at: datetime,
    idle_expires_at: datetime,
    *,
    engine: AsyncEngine | None = None,
) -> LocalBrowserSessionRow | None:
    async with _session(None, engine) as current:
        rows = await _rows(
            current,
            "SELECT * FROM icuhub_local_browser_session_rotate("
            ":old_hash, :new_hash, :csrf_hash, :now, :expires, :idle_expires)",
            {
                "old_hash": old_token_hash,
                "new_hash": new_token_hash,
                "csrf_hash": csrf_hash,
                "now": now,
                "expires": expires_at,
                "idle_expires": idle_expires_at,
            },
        )
    return _browser_session(rows[0]) if rows else None


async def revoke_browser_session(
    token_hash: str, now: datetime, *, engine: AsyncEngine | None = None
) -> bool:
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_local_browser_session_revoke(:hash, :now)"),
            {"hash": token_hash, "now": now},
        )
        return bool(result.scalar_one())


def _throttle_hashes(keys: Sequence[str]) -> list[str]:
    if not 1 <= len(keys) <= 8 or any(not key or len(key) > 1024 for key in keys):
        raise ValueError("between one and eight bounded throttle keys are required")
    return sorted(
        {
            hashlib.sha256(f"icuhub-local-throttle\0{key}".encode()).hexdigest()
            for key in keys
        }
    )


async def acquire_throttle(
    keys: Sequence[str],
    *,
    limit: int,
    window_seconds: int,
    block_seconds: int,
    now: datetime,
    engine: AsyncEngine | None = None,
) -> datetime | None:
    """Atomically lock, check, and increment every key; return a future block deadline if denied."""
    hashed = _throttle_hashes(keys)
    async with _session(None, engine) as current:
        result = await current.execute(
            text("SELECT icuhub_local_throttle_acquire(:keys, :limit, :window, :block, :now)"),
            {
                "keys": hashed,
                "limit": limit,
                "window": window_seconds,
                "block": block_seconds,
                "now": now,
            },
        )
        return result.scalar_one_or_none()


async def clear_throttle(
    keys: Sequence[str], *, engine: AsyncEngine | None = None
) -> None:
    """Clear only after a successful password authentication, never after an email request."""
    hashed = _throttle_hashes(keys)
    async with _session(None, engine) as current:
        await current.execute(text("SELECT icuhub_local_throttle_clear(:keys)"), {"keys": hashed})
