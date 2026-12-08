"""Vendor OAuth authorization attempts and durable token grant state."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0010_vendor_oauth"
down_revision: str | None = "0009_consumer_grants"
branch_labels: str | None = None
depends_on: str | None = None

_TABLES = ("vendor_oauth_attempt", "vendor_oauth_grant")
_PERSONAL = (
    "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid "
    "AND owner_user_id = nullif(current_setting('app.user_id', true), '')::uuid "
    "AND icuhub_personal_user_active(owner_user_id)"
)


def _uuid(name: str) -> sa.Column:
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=False)


def _common() -> list[sa.Column]:
    return [
        _uuid("id"),
        _uuid("tenant_id"),
        _uuid("owner_user_id"),
        _uuid("connection_id"),
        sa.Column("kind", sa.String(64), nullable=False),
        sa.Column("state", sa.String(32), nullable=False),
    ]


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
            ) THEN
                RAISE EXCEPTION 'vendor OAuth RLS requires a superuser or BYPASSRLS migration owner';
            END IF;
        END
        $$;
        """
    )
    op.create_table(
        "vendor_oauth_attempt",
        *_common(),
        sa.Column("state_hash", sa.String(64), nullable=False),
        sa.Column("nonce_hash", sa.String(64), nullable=True),
        sa.Column("pkce_verifier_ref", sa.Text(), nullable=True),
        sa.Column("callback_url", sa.Text(), nullable=False),
        sa.Column("resource_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("error_class", sa.String(100), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_vendor_oauth_attempt"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name="fk_vendor_oauth_attempt_tenant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_user_id"], ["end_user.id"], name="fk_vendor_oauth_attempt_owner", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["connection_id"], ["connection.id"], name="fk_vendor_oauth_attempt_connection", ondelete="CASCADE"),
        sa.UniqueConstraint("state_hash", name="uq_vendor_oauth_attempt_state_hash"),
        sa.CheckConstraint("state_hash ~ '^[0-9a-f]{64}$'", name="ck_vendor_oauth_attempt_state_hash"),
        sa.CheckConstraint(
            "state IN ('authorization_pending', 'exchanging', 'denied', 'expired', 'exchange_failed', 'active')",
            name="ck_vendor_oauth_attempt_state",
        ),
        sa.CheckConstraint("expires_at > created_at", name="ck_vendor_oauth_attempt_expiry"),
    )
    op.create_index("ix_vendor_oauth_attempt_tenant_id", "vendor_oauth_attempt", ["tenant_id"])
    op.create_index("ix_vendor_oauth_attempt_owner_user_id", "vendor_oauth_attempt", ["owner_user_id"])
    op.create_index("ix_vendor_oauth_attempt_connection_id", "vendor_oauth_attempt", ["connection_id"])
    op.create_index("ix_vendor_oauth_attempt_expires_at", "vendor_oauth_attempt", ["expires_at"])
    op.create_index(
        "uq_vendor_oauth_attempt_open_connection",
        "vendor_oauth_attempt",
        ["connection_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('authorization_pending', 'exchanging')"),
    )

    op.create_table(
        "vendor_oauth_grant",
        *_common(),
        sa.Column("refresh_token_ref", sa.Text(), nullable=False),
        sa.Column("access_token_ref", sa.Text(), nullable=False),
        sa.Column("access_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("callback_url", sa.Text(), nullable=False),
        sa.Column("resource_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("error_class", sa.String(100), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("refreshed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_vendor_oauth_grant"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name="fk_vendor_oauth_grant_tenant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_user_id"], ["end_user.id"], name="fk_vendor_oauth_grant_owner", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["connection_id"], ["connection.id"], name="fk_vendor_oauth_grant_connection", ondelete="CASCADE"),
        sa.UniqueConstraint("connection_id", name="uq_vendor_oauth_grant_connection"),
        sa.CheckConstraint("state IN ('active', 'refresh_failed', 'revoked')", name="ck_vendor_oauth_grant_state"),
        sa.CheckConstraint("version >= 0", name="ck_vendor_oauth_grant_version"),
        sa.CheckConstraint(
            "(state = 'revoked' AND revoked_at IS NOT NULL) OR (state <> 'revoked' AND revoked_at IS NULL)",
            name="ck_vendor_oauth_grant_revocation",
        ),
    )
    op.create_index("ix_vendor_oauth_grant_tenant_id", "vendor_oauth_grant", ["tenant_id"])
    op.create_index("ix_vendor_oauth_grant_owner_user_id", "vendor_oauth_grant", ["owner_user_id"])

    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY personal_owner_isolation ON {table} USING ({_PERSONAL}) WITH CHECK ({_PERSONAL})"
        )
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON vendor_oauth_attempt, vendor_oauth_grant TO icuhub_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                REVOKE SELECT, INSERT, UPDATE, DELETE ON vendor_oauth_attempt, vendor_oauth_grant FROM icuhub_app;
            END IF;
        END
        $$;
        """
    )
    op.drop_table("vendor_oauth_grant")
    op.drop_table("vendor_oauth_attempt")
