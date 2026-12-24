"""Isolated vendor OAuth enrollment and durable refresh state.

Only broker references and non-secret resource metadata are stored here. Access,
refresh, client, and PKCE secrets remain envelope-encrypted by CredentialBroker.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from icuhub.storage.models import Base

__all__ = ["VendorOAuthAttempt", "VendorOAuthGrant"]


def _pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def _tenant() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)


def _owner() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("end_user.id", ondelete="CASCADE"), index=True)


def _connection() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("connection.id", ondelete="CASCADE"), index=True)


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class VendorOAuthAttempt(Base):
    """One owner-bound, one-time vendor authorization redirect."""

    __tablename__ = "vendor_oauth_attempt"
    __table_args__ = (
        Index(
            "uq_vendor_oauth_attempt_open_connection",
            "connection_id",
            unique=True,
            postgresql_where=text("state IN ('authorization_pending', 'exchanging')"),
        ),
    )

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    owner_user_id: Mapped[uuid.UUID] = _owner()
    connection_id: Mapped[uuid.UUID] = _connection()
    kind: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(32))
    state_hash: Mapped[str] = mapped_column(String(64), unique=True)
    nonce_hash: Mapped[str | None] = mapped_column(String(64))
    pkce_verifier_ref: Mapped[str | None] = mapped_column(Text)
    callback_url: Mapped[str] = mapped_column(Text)
    resource_json: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    error_class: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class VendorOAuthGrant(Base):
    """Durable token references and cross-process refresh coordination state."""

    __tablename__ = "vendor_oauth_grant"
    __table_args__ = (UniqueConstraint("connection_id", name="uq_vendor_oauth_grant_connection"),)

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    owner_user_id: Mapped[uuid.UUID] = _owner()
    connection_id: Mapped[uuid.UUID] = _connection()
    kind: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(32), server_default=text("'active'"))
    refresh_token_ref: Mapped[str] = mapped_column(Text)
    access_token_ref: Mapped[str] = mapped_column(Text)
    access_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    callback_url: Mapped[str] = mapped_column(Text)
    resource_json: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    error_class: Mapped[str | None] = mapped_column(String(100))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    refreshed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
