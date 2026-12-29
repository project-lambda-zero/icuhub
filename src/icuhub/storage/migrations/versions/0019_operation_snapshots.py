"""Add owner, tenant, grant, and connection-bound encrypted operation snapshots."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0019_operation_snapshots"
down_revision: str | None = "0018_local_browser_session_csrf_contract"
branch_labels: str | None = None
depends_on: str | None = None

_TENANT = "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    op.create_table(
        "operation_snapshot",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("grant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("connection_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("raw_batch_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("kind", sa.String(length=100), nullable=False),
        sa.Column("query_hash", sa.String(length=64), nullable=False),
        sa.Column("complete", sa.Boolean(), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("record_count >= 0", name="ck_operation_snapshot_record_count_nonnegative"),
        sa.CheckConstraint("expires_at > created_at", name="ck_operation_snapshot_expiry_after_creation"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant.id"], name="fk_operation_snapshot_tenant_id_tenant", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["end_user.id"], name="fk_operation_snapshot_owner_user_id_end_user", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["grant_id"], ["consumer_grant.id"], name="fk_operation_snapshot_grant_id_consumer_grant", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["connection_id"], ["connection.id"], name="fk_operation_snapshot_connection_id_connection", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["raw_batch_id"], ["raw_batch.id"], name="fk_operation_snapshot_raw_batch_id_raw_batch", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_operation_snapshot"),
        sa.UniqueConstraint("raw_batch_id", name="uq_operation_snapshot_raw_batch_id"),
    )
    op.create_index("ix_operation_snapshot_tenant_id", "operation_snapshot", ["tenant_id"])
    op.create_index("ix_operation_snapshot_owner_user_id", "operation_snapshot", ["owner_user_id"])
    op.create_index("ix_operation_snapshot_grant_id", "operation_snapshot", ["grant_id"])
    op.create_index("ix_operation_snapshot_connection_id", "operation_snapshot", ["connection_id"])
    op.create_index("ix_operation_snapshot_expires_at", "operation_snapshot", ["expires_at"])
    op.create_index(
        "ix_operation_snapshot_owner_connection",
        "operation_snapshot",
        ["owner_user_id", "connection_id", "created_at"],
    )
    op.execute("ALTER TABLE operation_snapshot ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE operation_snapshot FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON operation_snapshot USING ({_TENANT}) WITH CHECK ({_TENANT})")
    op.execute("REVOKE ALL ON operation_snapshot FROM PUBLIC")
    op.execute("GRANT SELECT, INSERT, DELETE ON operation_snapshot TO icuhub_app")


def downgrade() -> None:
    op.drop_table("operation_snapshot")
