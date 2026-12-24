"""Grant least-privilege runtime insertion of personal connection owner mappings."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0015_personal_owner_map_runtime_insert"
down_revision: str | None = "0014_consumer_browser_onboarding"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    # Alembic writes this revision after upgrade(); widen its pre-existing
    # version table first so upgrades from 0013 and earlier can commit it.
    op.alter_column(
        "alembic_version",
        "version_num",
        existing_type=sa.String(length=32),
        type_=sa.String(length=128),
        nullable=False,
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                GRANT INSERT ON personal_connection_owner_map TO icuhub_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    # Keep the widened column: this migration's 38-character revision is still
    # stored while downgrade() runs, so narrowing here would fail or truncate.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                REVOKE INSERT ON personal_connection_owner_map FROM icuhub_app;
            END IF;
        END
        $$;
        """
    )
