"""Raw payload expiry index, dependency-safe GC, and durable non-secret evidence metadata."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012_raw_batch_retention"
down_revision: str | None = "0011_deferred_action_grants"
branch_labels: str | None = None
depends_on: str | None = None

_TENANT = "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid"
_GC_FUNCTION = "icuhub_gc_raw_batches(integer)"


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
            ) THEN
                RAISE EXCEPTION
                    'migration owner % must be a superuser or hold BYPASSRLS: raw GC deletes across tenants',
                    current_user;
            END IF;
        END
        $$;
        """
    )
    op.create_index("ix_raw_batch_expires_at", "raw_batch", ["expires_at"])
    op.create_table(
        "raw_batch_tombstone",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("connection_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sync_run_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("stream", sa.String(100), nullable=False),
        sa.Column("digest", sa.String(71), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("parser_version", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("purged_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_raw_batch_tombstone"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant.id"], name="fk_raw_batch_tombstone_tenant_id_tenant", ondelete="CASCADE"
        ),
    )
    op.create_index("ix_raw_batch_tombstone_tenant_id", "raw_batch_tombstone", ["tenant_id"])
    op.execute("ALTER TABLE raw_batch_tombstone ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE raw_batch_tombstone FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON raw_batch_tombstone USING ({_TENANT}) WITH CHECK ({_TENANT})"
    )
    op.execute("REVOKE ALL ON raw_batch_tombstone FROM PUBLIC")
    op.execute("GRANT SELECT ON raw_batch_tombstone TO icuhub_app")

    op.drop_constraint("fk_quarantine_item_raw_batch_id_raw_batch", "quarantine_item", type_="foreignkey")
    op.alter_column("quarantine_item", "raw_batch_id", nullable=True)
    op.create_foreign_key(
        "fk_quarantine_item_raw_batch_id_raw_batch",
        "quarantine_item",
        "raw_batch",
        ["raw_batch_id"],
        ["id"],
        ondelete="SET NULL",
    )

    op.execute(
        """
        CREATE FUNCTION icuhub_gc_raw_batches(p_limit integer)
        RETURNS integer
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_count integer;
            v_now timestamptz;
        BEGIN
            IF p_limit IS NULL OR p_limit < 1 OR p_limit > 10000 THEN
                RAISE EXCEPTION 'raw GC requires a batch size between 1 and 10000';
            END IF;
            v_now := now();
            WITH expired AS (
                SELECT id, tenant_id, connection_id, sync_run_id, origin, stream, digest,
                       record_count, parser_version, created_at, expires_at
                  FROM raw_batch
                 WHERE expires_at <= v_now
                 ORDER BY expires_at, id
                 LIMIT p_limit
                 FOR UPDATE SKIP LOCKED
            ), tombstoned AS (
                INSERT INTO raw_batch_tombstone (
                    id, tenant_id, connection_id, sync_run_id, origin, stream, digest,
                    record_count, parser_version, created_at, expires_at, purged_at
                )
                SELECT id, tenant_id, connection_id, sync_run_id, origin, stream, digest,
                       record_count, parser_version, created_at, expires_at, v_now
                  FROM expired
                ON CONFLICT (id) DO NOTHING
                RETURNING id
            ), quarantined AS (
                UPDATE quarantine_item AS q SET raw_batch_id = NULL
                  FROM expired AS e WHERE q.raw_batch_id = e.id
                RETURNING q.id
            ), imports AS (
                UPDATE file_import AS f
                   SET raw_batch_id = NULL,
                       state = CASE WHEN f.state IN ('queued', 'running') THEN 'failed' ELSE f.state END,
                       error = CASE WHEN f.state IN ('queued', 'running') THEN 'RawBatchExpired' ELSE f.error END,
                       finished_at = CASE
                           WHEN f.state IN ('queued', 'running') THEN v_now ELSE f.finished_at
                       END
                  FROM expired AS e WHERE f.raw_batch_id = e.id
                RETURNING f.id
            ), webhooks AS (
                UPDATE webhook_delivery AS w
                   SET raw_batch_id = NULL,
                       status = CASE WHEN w.status = 'received' THEN 'failed' ELSE w.status END,
                       error = CASE WHEN w.status = 'received' THEN 'RawBatchExpired' ELSE w.error END,
                       processed_at = CASE WHEN w.status = 'received' THEN v_now ELSE w.processed_at END
                  FROM expired AS e WHERE w.raw_batch_id = e.id
                RETURNING w.id
            ), findings AS (
                UPDATE finding AS f SET raw_batch_id = NULL
                  FROM expired AS e WHERE f.raw_batch_id = e.id
                RETURNING f.id
            ), sources AS (
                UPDATE source_record AS s SET raw_batch_id = NULL
                  FROM expired AS e WHERE s.raw_batch_id = e.id
                RETURNING s.id
            ), deleted AS (
                DELETE FROM raw_batch AS r USING expired AS e WHERE r.id = e.id RETURNING r.id
            )
            SELECT count(*) INTO v_count FROM deleted;
            RETURN v_count;
        END
        $$;
        """
    )
    op.execute(f"REVOKE ALL ON FUNCTION {_GC_FUNCTION} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {_GC_FUNCTION} TO icuhub_app")


def downgrade() -> None:
    op.execute(f"DROP FUNCTION {_GC_FUNCTION}")
    op.drop_constraint("fk_quarantine_item_raw_batch_id_raw_batch", "quarantine_item", type_="foreignkey")
    op.alter_column("quarantine_item", "raw_batch_id", nullable=False)
    op.create_foreign_key(
        "fk_quarantine_item_raw_batch_id_raw_batch",
        "quarantine_item",
        "raw_batch",
        ["raw_batch_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.drop_table("raw_batch_tombstone")
    op.drop_index("ix_raw_batch_expires_at", table_name="raw_batch")
