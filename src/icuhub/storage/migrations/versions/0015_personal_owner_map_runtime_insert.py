"""Grant least-privilege runtime insertion of personal connection owner mappings."""

from __future__ import annotations

from alembic import op

revision: str = "0015_personal_owner_map_runtime_insert"
down_revision: str | None = "0014_consumer_browser_onboarding"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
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
