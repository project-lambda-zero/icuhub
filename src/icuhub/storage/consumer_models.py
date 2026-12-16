"""Database models for consumer OAuth grants and short-lived delegated tokens.

Raw authorization codes, client secrets, PKCE verifiers, consent tokens, and JWTs are
never stored. The transient records below carry only hashes and non-secret OAuth/OIDC
protocol state. All runtime access goes through the narrow functions installed by
migration ``0009_consumer_grants``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from icuhub.storage.base import Base

__all__ = [
    "ConsumerAccessToken",
    "ConsumerAuthorizationRequest",
    "ConsumerClient",
    "ConsumerEnterpriseRequest",
    "ConsumerGrant",
    "ConsumerGrantConnection",
]


def _pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def _tenant() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)


def _user() -> Mapped[uuid.UUID]:
    return mapped_column(ForeignKey("end_user.id", ondelete="CASCADE"), index=True)


def _client() -> Mapped[str]:
    return mapped_column(ForeignKey("consumer_client.id", ondelete="CASCADE"), index=True)


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class ConsumerClient(Base):
    """A registered confidential consumer; only the high-entropy secret digest persists."""

    __tablename__ = "consumer_client"

    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(200))
    secret_hash: Mapped[str] = mapped_column(String(64))
    redirect_uris: Mapped[list[str]] = mapped_column(ARRAY(Text))
    allowed_scopes: Mapped[list[str]] = mapped_column(ARRAY(Text))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())
    disabled_at: Mapped[datetime | None]


class ConsumerAuthorizationRequest(Base):
    """Transient authorization/consent/code state bound to one mapped end user."""

    __tablename__ = "consumer_authorization_request"
    __table_args__ = (
        Index("ix_consumer_authorization_code_hash", "code_hash", unique=True),
        Index("ix_consumer_authorization_request_expires_at", "expires_at"),
        UniqueConstraint("grant_id", name="uq_consumer_authorization_grant"),
    )

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("end_user.id", ondelete="CASCADE"), index=True)
    client_id: Mapped[str] = _client()
    redirect_uri: Mapped[str] = mapped_column(Text)
    scopes: Mapped[list[str]] = mapped_column(ARRAY(Text))
    state: Mapped[str | None] = mapped_column(Text)
    state_hash: Mapped[str] = mapped_column(String(64))
    oidc_nonce: Mapped[str] = mapped_column(Text)
    consent_token_hash: Mapped[str | None] = mapped_column(String(64))
    code_challenge: Mapped[str] = mapped_column(String(43))
    authorization_mode: Mapped[str] = mapped_column(String(16), server_default=text("'full'"))
    browser_session_hash: Mapped[str | None] = mapped_column(String(64))
    browser_session_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    selected_connection_ids: Mapped[list[Any] | None] = mapped_column(JSONB)
    grant_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("consumer_grant.id", ondelete="CASCADE"))
    code_hash: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]
    approved_at: Mapped[datetime | None]
    denied_at: Mapped[datetime | None]
    consumed_at: Mapped[datetime | None]
    code_expires_at: Mapped[datetime | None]


class ConsumerEnterpriseRequest(Base):
    """Short-lived OIDC state; the verifier is deleted atomically on callback consumption."""

    __tablename__ = "consumer_enterprise_request"
    __table_args__ = (UniqueConstraint("authorization_request_id"), UniqueConstraint("state_hash"))

    id: Mapped[uuid.UUID] = _pk()
    authorization_request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("consumer_authorization_request.id", ondelete="CASCADE")
    )
    state_hash: Mapped[str] = mapped_column(String(64))
    oidc_nonce: Mapped[str] = mapped_column(Text)
    code_verifier: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]


class ConsumerGrant(Base):
    """One explicit offline delegation from a user to a confidential consumer."""

    __tablename__ = "consumer_grant"
    __table_args__ = (
        Index(
            "uq_consumer_grant_active_user_client",
            "user_id",
            "client_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
        Index("ix_consumer_grant_expires_at", "expires_at"),
    )

    id: Mapped[uuid.UUID] = _pk()
    tenant_id: Mapped[uuid.UUID] = _tenant()
    user_id: Mapped[uuid.UUID] = _user()
    client_id: Mapped[str] = _client()
    scopes: Mapped[list[str]] = mapped_column(ARRAY(Text))
    status: Mapped[str] = mapped_column(String(16), server_default=text("'active'"))
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    superseded_at: Mapped[datetime | None]


class ConsumerGrantConnection(Base):
    """The immutable connection selection for a grant; future connections are excluded."""

    __tablename__ = "consumer_grant_connection"

    grant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("consumer_grant.id", ondelete="CASCADE"), primary_key=True
    )
    connection_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("connection.id", ondelete="CASCADE"), primary_key=True
    )
    tenant_id: Mapped[uuid.UUID] = _tenant()
    user_id: Mapped[uuid.UUID] = _user()
    created_at: Mapped[datetime] = _created()


class ConsumerAccessToken(Base):
    """Single-use access-token metadata, keyed by SHA-256 of the JWT identifier."""

    __tablename__ = "consumer_access_token"
    __table_args__ = (Index("ix_consumer_access_token_expires_at", "expires_at"),)

    jti_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    grant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("consumer_grant.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[uuid.UUID] = _tenant()
    user_id: Mapped[uuid.UUID] = _user()
    client_id: Mapped[str] = _client()
    audience: Mapped[str] = mapped_column(String(32))
    scopes: Mapped[list[str]] = mapped_column(ARRAY(Text))
    token_use: Mapped[str] = mapped_column(String(16), server_default=text("'access_token'"))
    issued_at: Mapped[datetime]
    not_before: Mapped[datetime]
    expires_at: Mapped[datetime]
    consumed_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
