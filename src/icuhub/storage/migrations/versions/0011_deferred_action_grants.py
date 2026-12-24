"""Durable action initiators and current delegated-grant authorization."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0011_deferred_action_grants"
down_revision: str | None = "0010_vendor_oauth"
branch_labels: str | None = None
depends_on: str | None = None

_FUNCTION = "icuhub_consumer_action_authorization(uuid, timestamptz)"


def upgrade() -> None:
    op.add_column(
        "action_request",
        sa.Column(
            "initiator_kind",
            sa.String(24),
            nullable=False,
            server_default=sa.text("'service_account'"),
        ),
    )
    op.add_column(
        "action_request",
        sa.Column("initiator_grant_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.execute("UPDATE action_request SET initiator_kind = 'consumer' WHERE caller_id LIKE 'consumer:%'")
    op.create_foreign_key(
        "fk_action_request_initiator_grant",
        "action_request",
        "consumer_grant",
        ["initiator_grant_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_action_request_initiator_grant_id",
        "action_request",
        ["initiator_grant_id"],
    )
    op.create_check_constraint(
        "ck_action_request_initiator_kind",
        "action_request",
        "initiator_kind IN ('oidc', 'service_account', 'consumer')",
    )
    op.create_check_constraint(
        "ck_action_request_initiator_grant",
        "action_request",
        "initiator_kind = 'consumer' OR initiator_grant_id IS NULL",
    )
    op.execute(
        """
        CREATE FUNCTION icuhub_consumer_action_authorization(
            p_action_request_id uuid, p_now timestamptz
        ) RETURNS TABLE(
            tenant_id uuid, user_id uuid, grant_id uuid, client_id text,
            scopes text[], connection_ids uuid[]
        ) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_action action_request%ROWTYPE;
            v_grant consumer_grant%ROWTYPE;
            v_client consumer_client%ROWTYPE;
        BEGIN
            SELECT ar.* INTO v_action FROM action_request AS ar WHERE ar.id = p_action_request_id;
            IF NOT FOUND OR v_action.initiator_kind <> 'consumer'
               OR v_action.initiator_grant_id IS NULL OR v_action.owner_user_id IS NULL THEN
                RETURN;
            END IF;
            IF nullif(current_setting('app.tenant_id', true), '') IS NULL
               OR nullif(current_setting('app.user_id', true), '') IS NULL
               OR v_action.tenant_id <> nullif(current_setting('app.tenant_id', true), '')::uuid
               OR v_action.owner_user_id <> nullif(current_setting('app.user_id', true), '')::uuid THEN
                RETURN;
            END IF;

            -- Lock client before grant, matching whole-client disable and its revocation trigger.
            SELECT g.* INTO v_grant FROM consumer_grant AS g WHERE g.id = v_action.initiator_grant_id;
            IF NOT FOUND THEN RETURN; END IF;
            SELECT c.* INTO v_client FROM consumer_client AS c WHERE c.id = v_grant.client_id FOR UPDATE;
            IF NOT FOUND THEN RETURN; END IF;
            SELECT g.* INTO v_grant FROM consumer_grant AS g
             WHERE g.id = v_action.initiator_grant_id FOR UPDATE;
            IF NOT FOUND THEN RETURN; END IF;

            IF v_grant.tenant_id <> v_action.tenant_id
               OR v_grant.user_id <> v_action.owner_user_id
               OR v_grant.status <> 'active' OR v_grant.expires_at <= p_now
               OR v_grant.revoked_at IS NOT NULL OR v_grant.superseded_at IS NOT NULL
               OR v_client.disabled_at IS NOT NULL
               OR NOT ('actions:execute' = ANY(v_grant.scopes))
               OR NOT ('actions:execute' = ANY(v_client.allowed_scopes))
               OR NOT EXISTS (
                   SELECT 1 FROM end_user AS u
                    WHERE u.id = v_action.owner_user_id AND u.tenant_id = v_action.tenant_id
                      AND u.disabled_at IS NULL
               )
               OR NOT EXISTS (
                   SELECT 1 FROM consumer_grant_connection AS gc
                    JOIN connection AS selected ON selected.id = gc.connection_id
                    WHERE gc.grant_id = v_grant.id AND gc.connection_id = v_action.connection_id
                      AND gc.tenant_id = v_action.tenant_id AND gc.user_id = v_action.owner_user_id
                      AND selected.tenant_id = v_action.tenant_id
                      AND selected.owner_user_id = v_action.owner_user_id
                      AND selected.quarantine_reason IS NULL
                      AND selected.status IN ('active', 'degraded')
               ) THEN
                RETURN;
            END IF;

            RETURN QUERY
            SELECT v_action.tenant_id, v_action.owner_user_id, v_grant.id, v_grant.client_id::text,
                   ARRAY(
                       SELECT requested_scope FROM unnest(v_grant.scopes) AS requested_scope
                        WHERE requested_scope = ANY(v_client.allowed_scopes)
                   ),
                   ARRAY(
                       SELECT gc.connection_id FROM consumer_grant_connection AS gc
                        WHERE gc.grant_id = v_grant.id AND gc.tenant_id = v_action.tenant_id
                          AND gc.user_id = v_action.owner_user_id
                   );
        END
        $$;
        """
    )
    op.execute(f"REVOKE EXECUTE ON FUNCTION {_FUNCTION} FROM PUBLIC")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                GRANT EXECUTE ON FUNCTION {_FUNCTION} TO icuhub_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute(f"DROP FUNCTION IF EXISTS {_FUNCTION}")
    op.drop_constraint("ck_action_request_initiator_grant", "action_request", type_="check")
    op.drop_constraint("ck_action_request_initiator_kind", "action_request", type_="check")
    op.drop_index("ix_action_request_initiator_grant_id", table_name="action_request")
    op.drop_constraint("fk_action_request_initiator_grant", "action_request", type_="foreignkey")
    op.drop_column("action_request", "initiator_grant_id")
    op.drop_column("action_request", "initiator_kind")
