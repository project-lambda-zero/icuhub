"""Expand personal identity, immutable ownership, credential binding, and execution owner columns."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_personal_identity_expand"
down_revision: str | None = "0005_action_natural_key"
branch_labels: str | None = None
depends_on: str | None = None

_OWNER_TABLES = ("connection", "credential", "action_request", "file_import", "webhook_delivery")


def _owner_column() -> sa.Column:
    return sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=True)


def upgrade() -> None:
    op.create_table(
        "end_user",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("display_name", sa.String(200), nullable=False),
        sa.Column("roles", postgresql.ARRAY(sa.Text()), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("groups", postgresql.ARRAY(sa.Text()), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_end_user"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name="fk_end_user_tenant_id_tenant", ondelete="CASCADE"),
    )
    op.create_table(
        "user_identity",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("oidc_issuer", sa.Text(), nullable=False),
        sa.Column("oidc_subject", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.PrimaryKeyConstraint("id", name="pk_user_identity"),
        sa.ForeignKeyConstraint(["user_id"], ["end_user.id"], name="fk_user_identity_user_id_end_user", ondelete="CASCADE"),
        sa.UniqueConstraint("oidc_issuer", "oidc_subject", name="uq_user_identity_oidc_issuer_oidc_subject"),
    )
    op.create_index("ix_user_identity_user_id", "user_identity", ["user_id"])
    op.create_table(
        "personal_connection_owner_map",
        sa.Column("connection_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.PrimaryKeyConstraint("connection_id", name="pk_personal_connection_owner_map"),
        sa.ForeignKeyConstraint(
            ["connection_id"], ["connection.id"], name="fk_personal_owner_map_connection", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["end_user.id"], name="fk_personal_owner_map_end_user", ondelete="CASCADE"
        ),
    )

    for table in _OWNER_TABLES:
        op.add_column(table, _owner_column())
        op.create_foreign_key(
            f"fk_{table}_owner_user_id_end_user",
            table,
            "end_user",
            ["owner_user_id"],
            ["id"],
            ondelete="CASCADE",
        )
        op.create_index(f"ix_{table}_owner_user_id", table, ["owner_user_id"])

    op.add_column("connection", sa.Column("quarantine_reason", sa.String(64), nullable=True))
    op.add_column("credential", sa.Column("connection_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.add_column("credential", sa.Column("field_name", sa.String(200), nullable=True))
    op.add_column("credential", sa.Column("quarantine_reason", sa.String(64), nullable=True))
    op.add_column("credential", sa.Column("aad_version", sa.SmallInteger(), nullable=True))
    op.create_foreign_key(
        "fk_credential_connection_id_connection",
        "credential",
        "connection",
        ["connection_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_index("ix_credential_connection_id", "credential", ["connection_id"])

    op.drop_constraint("uq_connection_tenant_id_slug", "connection", type_="unique")
    op.create_unique_constraint("uq_connection_owner_user_id_slug", "connection", ["owner_user_id", "slug"])


def downgrade() -> None:
    op.drop_constraint("uq_connection_owner_user_id_slug", "connection", type_="unique")
    op.create_unique_constraint("uq_connection_tenant_id_slug", "connection", ["tenant_id", "slug"])
    op.drop_index("ix_credential_connection_id", table_name="credential")
    op.drop_constraint("fk_credential_connection_id_connection", "credential", type_="foreignkey")
    for column in ("aad_version", "quarantine_reason", "field_name", "connection_id"):
        op.drop_column("credential", column)
    op.drop_column("connection", "quarantine_reason")
    for table in reversed(_OWNER_TABLES):
        op.drop_index(f"ix_{table}_owner_user_id", table_name=table)
        op.drop_constraint(f"fk_{table}_owner_user_id_end_user", table, type_="foreignkey")
        op.drop_column(table, "owner_user_id")
    op.drop_table("personal_connection_owner_map")
    op.drop_index("ix_user_identity_user_id", table_name="user_identity")
    op.drop_table("user_identity")
    op.drop_table("end_user")
