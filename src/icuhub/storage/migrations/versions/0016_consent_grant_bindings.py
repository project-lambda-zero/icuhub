"""Persist explicitly approved grants and their personal connection bindings."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016_consent_grant_bindings"
down_revision: str | None = "0015_personal_owner_map_runtime_insert"
branch_labels: str | None = None
depends_on: str | None = None

_BOOTSTRAP_SCOPES = "ARRAY['connections:manage', 'connections:read', 'offline_access']::text[]"
_OLD_APPROVE = (
    "icuhub_consumer_authorization_approve("
    "uuid, uuid, text, text, text, uuid[], timestamptz, timestamptz)"
)
_NEW_APPROVE = (
    "icuhub_consumer_authorization_approve("
    "uuid, uuid, text, text, text, uuid[], timestamptz, timestamptz, uuid, timestamptz)"
)
_OLD_EXCHANGE = (
    "icuhub_consumer_exchange_code("
    "text, text, text, text, uuid, timestamptz, text, text, text[], "
    "timestamptz, timestamptz, timestamptz, timestamptz)"
)
_NEW_EXCHANGE = (
    "icuhub_consumer_exchange_code("
    "text, text, text, text, text, text, text[], timestamptz, timestamptz, timestamptz, timestamptz)"
)
_END_USER_BY_ID = "icuhub_end_user_by_id(uuid)"


def _grant(signature: str) -> None:
    op.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                EXECUTE 'GRANT EXECUTE ON FUNCTION {signature} TO icuhub_app';
            END IF;
        END
        $$;
        """
    )


def _create_old_approve() -> None:
    op.execute(
        f"""CREATE FUNCTION icuhub_consumer_authorization_approve(
            p_request_id uuid, p_user_id uuid, p_consent_token_hash text,
            p_state_hash text, p_code_hash text, p_connection_ids uuid[],
            p_approved_at timestamptz, p_code_expires_at timestamptz
        ) RETURNS TABLE(redirect_uri text) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_request consumer_authorization_request%ROWTYPE;
            v_selected integer;
        BEGIN
            SELECT r.* INTO v_request FROM consumer_authorization_request AS r
             WHERE r.id = p_request_id AND r.user_id = p_user_id FOR UPDATE;
            IF NOT FOUND OR v_request.expires_at <= p_approved_at
               OR v_request.approved_at IS NOT NULL OR v_request.denied_at IS NOT NULL
               OR v_request.consumed_at IS NOT NULL
               OR v_request.consent_token_hash <> p_consent_token_hash
               OR v_request.state_hash <> p_state_hash OR p_connection_ids IS NULL
               OR cardinality(p_connection_ids) <> cardinality(ARRAY(SELECT DISTINCT unnest(p_connection_ids)))
               OR (v_request.authorization_mode = 'full' AND cardinality(p_connection_ids) = 0)
               OR (v_request.authorization_mode = 'bootstrap' AND NOT (
                   cardinality(v_request.scopes) = 3 AND v_request.scopes <@ {_BOOTSTRAP_SCOPES}
                   AND v_request.scopes @> {_BOOTSTRAP_SCOPES}
               )) THEN RETURN; END IF;
            IF NOT EXISTS (SELECT 1 FROM end_user AS u WHERE u.id = p_user_id AND u.disabled_at IS NULL)
               OR NOT EXISTS (SELECT 1 FROM consumer_client AS c WHERE c.id = v_request.client_id AND c.disabled_at IS NULL) THEN
                RETURN;
            END IF;
            SELECT count(*) INTO v_selected
              FROM unnest(p_connection_ids) AS requested(id)
              JOIN connection AS c ON c.id = requested.id
             WHERE c.tenant_id = v_request.tenant_id AND c.owner_user_id = p_user_id
               AND c.quarantine_reason IS NULL AND c.status = 'active';
            IF v_selected <> cardinality(p_connection_ids) THEN RETURN; END IF;
            UPDATE consumer_authorization_request AS r SET
                approved_at = p_approved_at, code_hash = p_code_hash,
                code_expires_at = p_code_expires_at, selected_connection_ids = to_jsonb(p_connection_ids)
             WHERE r.id = p_request_id;
            RETURN QUERY SELECT v_request.redirect_uri;
        END
        $$;"""
    )


def _create_old_exchange() -> None:
    op.execute(
        f"""CREATE FUNCTION icuhub_consumer_exchange_code(
            p_code_hash text, p_client_id text, p_redirect_uri text, p_pkce_challenge text,
            p_grant_id uuid, p_grant_expires_at timestamptz, p_jti_hash text,
            p_audience text, p_scopes text[], p_issued_at timestamptz,
            p_not_before timestamptz, p_expires_at timestamptz, p_now timestamptz
        ) RETURNS TABLE(
            grant_id uuid, tenant_id uuid, user_id uuid, user_display_name text,
            oidc_issuer text, oidc_subject text, client_id text, client_display_name text,
            scopes text[], status text, created_at timestamptz, expires_at timestamptz,
            revoked_at timestamptz, superseded_at timestamptz, connections jsonb
        ) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_request consumer_authorization_request%ROWTYPE;
            v_client consumer_client%ROWTYPE;
            v_user end_user%ROWTYPE;
            v_selected integer;
        BEGIN
            SELECT r.* INTO v_request FROM consumer_authorization_request AS r
             WHERE r.code_hash = p_code_hash AND r.client_id = p_client_id FOR UPDATE;
            IF NOT FOUND OR v_request.consumed_at IS NOT NULL OR v_request.approved_at IS NULL
               OR v_request.denied_at IS NOT NULL OR v_request.code_expires_at IS NULL
               OR v_request.code_expires_at <= p_now OR v_request.redirect_uri <> p_redirect_uri
               OR v_request.code_challenge <> p_pkce_challenge OR v_request.user_id IS NULL
               OR v_request.tenant_id IS NULL OR v_request.selected_connection_ids IS NULL
               OR (v_request.authorization_mode = 'full' AND jsonb_array_length(v_request.selected_connection_ids) = 0)
               OR (v_request.authorization_mode = 'bootstrap' AND NOT (
                   cardinality(v_request.scopes) = 3 AND v_request.scopes <@ {_BOOTSTRAP_SCOPES}
                   AND v_request.scopes @> {_BOOTSTRAP_SCOPES}
               )) OR p_audience NOT IN ('icuhub-api', 'icuhub-mcp') THEN RETURN; END IF;
            SELECT c.* INTO v_client FROM consumer_client AS c
             WHERE c.id = p_client_id AND c.disabled_at IS NULL FOR UPDATE;
            IF NOT FOUND OR NOT (p_scopes <@ v_client.allowed_scopes)
               OR p_redirect_uri <> ALL(v_client.redirect_uris)
               OR NOT (p_scopes <@ v_request.scopes) OR cardinality(p_scopes) = 0 THEN RETURN; END IF;
            SELECT u.* INTO v_user FROM end_user AS u
             WHERE u.id = v_request.user_id AND u.disabled_at IS NULL;
            IF NOT FOUND OR v_user.tenant_id <> v_request.tenant_id THEN RETURN; END IF;
            SELECT count(*) INTO v_selected
              FROM jsonb_array_elements_text(v_request.selected_connection_ids) AS requested(id)
              JOIN connection AS c ON c.id = requested.id::uuid
             WHERE c.tenant_id = v_request.tenant_id AND c.owner_user_id = v_request.user_id
               AND c.quarantine_reason IS NULL AND c.status = 'active';
            IF v_selected <> jsonb_array_length(v_request.selected_connection_ids) THEN RETURN; END IF;
            UPDATE consumer_access_token AS t SET revoked_at = p_now
             WHERE t.revoked_at IS NULL AND EXISTS (
                 SELECT 1 FROM consumer_grant AS old
                  WHERE old.id = t.grant_id AND old.user_id = v_request.user_id
                    AND old.client_id = p_client_id AND old.status = 'active'
             );
            UPDATE consumer_grant AS old SET status = 'superseded', superseded_at = p_now, revoked_at = p_now
             WHERE old.user_id = v_request.user_id AND old.client_id = p_client_id AND old.status = 'active';
            INSERT INTO consumer_grant (id, tenant_id, user_id, client_id, scopes, status, expires_at)
            VALUES (p_grant_id, v_request.tenant_id, v_request.user_id, p_client_id,
                    v_request.scopes, 'active', p_grant_expires_at);
            INSERT INTO consumer_grant_connection (grant_id, connection_id, tenant_id, user_id)
            SELECT p_grant_id, requested.id::uuid, v_request.tenant_id, v_request.user_id
              FROM jsonb_array_elements_text(v_request.selected_connection_ids) AS requested(id);
            INSERT INTO consumer_access_token (
                jti_hash, grant_id, tenant_id, user_id, client_id, audience, scopes,
                token_use, issued_at, not_before, expires_at
            ) VALUES (
                p_jti_hash, p_grant_id, v_request.tenant_id, v_request.user_id, p_client_id,
                p_audience, p_scopes, 'access_token', p_issued_at, p_not_before, p_expires_at
            );
            UPDATE consumer_authorization_request AS r SET consumed_at = p_now WHERE r.id = v_request.id;
            RETURN QUERY
            SELECT g.id, g.tenant_id, g.user_id, u.display_name::text, i.oidc_issuer, i.oidc_subject,
                   g.client_id::text, c.display_name::text, g.scopes, g.status::text, g.created_at, g.expires_at,
                   g.revoked_at, g.superseded_at,
                   COALESCE((SELECT jsonb_agg(jsonb_build_object(
                       'id', gc.connection_id, 'kind', selected.kind, 'slug', selected.slug,
                       'display_name', selected.display_name, 'status', selected.status,
                       'allowed_operations', selected.allowed_operations, 'egress_class', selected.egress_class,
                       'last_health_at', selected.last_health_at, 'last_health', selected.last_health_json
                   ) ORDER BY selected.slug, gc.connection_id)
                     FROM consumer_grant_connection AS gc
                     JOIN connection AS selected ON selected.id = gc.connection_id
                    WHERE gc.grant_id = g.id), '[]'::jsonb)
              FROM consumer_grant AS g JOIN end_user AS u ON u.id = g.user_id
              JOIN user_identity AS i ON i.user_id = g.user_id
              JOIN consumer_client AS c ON c.id = g.client_id
             WHERE g.id = p_grant_id;
        END
        $$;"""
    )


def _create_old_cleanup() -> None:
    op.execute(
        """CREATE OR REPLACE FUNCTION icuhub_consumer_authorization_cleanup(p_now timestamptz)
        RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_deleted integer;
        BEGIN
            DELETE FROM consumer_enterprise_request WHERE expires_at <= p_now;
            WITH deleted AS (
                DELETE FROM consumer_authorization_request AS r
                 WHERE r.consumed_at IS NOT NULL OR r.denied_at IS NOT NULL
                    OR (r.expires_at <= p_now AND r.approved_at IS NULL)
                    OR (r.consumed_at IS NULL AND r.code_expires_at IS NOT NULL AND r.code_expires_at <= p_now)
                RETURNING r.id
            )
            SELECT count(*) INTO v_deleted FROM deleted;
            RETURN v_deleted;
        END
        $$;"""
    )


def upgrade() -> None:
    op.execute(
        """CREATE FUNCTION icuhub_end_user_by_id(p_user_id uuid)
        RETURNS TABLE (id uuid, tenant_id uuid, display_name text, roles text[], groups text[],
                       disabled_at timestamptz)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT u.id, u.tenant_id, u.display_name::text, u.roles, u.groups, u.disabled_at
              FROM end_user AS u WHERE u.id = p_user_id;
        $$;"""
    )
    _grant(_END_USER_BY_ID)
    op.drop_constraint("ck_consumer_grant_status", "consumer_grant", type_="check")
    op.create_check_constraint(
        "ck_consumer_grant_status", "consumer_grant", "status IN ('active', 'pending', 'revoked', 'superseded')"
    )
    op.add_column(
        "consumer_authorization_request",
        sa.Column("grant_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_consumer_authorization_grant",
        "consumer_authorization_request",
        "consumer_grant",
        ["grant_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_unique_constraint(
        "uq_consumer_authorization_grant", "consumer_authorization_request", ["grant_id"]
    )
    op.execute(f"DROP FUNCTION {_OLD_APPROVE}")
    op.execute(f"DROP FUNCTION {_OLD_EXCHANGE}")

    op.execute(
        f"""CREATE FUNCTION icuhub_consumer_authorization_approve(
            p_request_id uuid, p_user_id uuid, p_consent_token_hash text,
            p_state_hash text, p_code_hash text, p_connection_ids uuid[],
            p_approved_at timestamptz, p_code_expires_at timestamptz,
            p_grant_id uuid, p_grant_expires_at timestamptz
        ) RETURNS TABLE(redirect_uri text) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_request consumer_authorization_request%ROWTYPE;
            v_user end_user%ROWTYPE;
            v_selected integer;
        BEGIN
            SELECT r.* INTO v_request FROM consumer_authorization_request AS r
             WHERE r.id = p_request_id AND r.user_id = p_user_id FOR UPDATE;
            IF NOT FOUND OR v_request.expires_at <= p_approved_at
               OR v_request.approved_at IS NOT NULL OR v_request.denied_at IS NOT NULL
               OR v_request.consumed_at IS NOT NULL
               OR v_request.consent_token_hash <> p_consent_token_hash
               OR v_request.state_hash <> p_state_hash OR p_connection_ids IS NULL
               OR p_grant_id IS NULL OR p_grant_expires_at <= p_approved_at
               OR p_code_expires_at <= p_approved_at
               OR cardinality(p_connection_ids) <> cardinality(ARRAY(SELECT DISTINCT unnest(p_connection_ids)))
               OR (v_request.authorization_mode = 'full' AND cardinality(p_connection_ids) = 0)
               OR (v_request.authorization_mode = 'bootstrap' AND NOT (
                   cardinality(v_request.scopes) = 3 AND v_request.scopes <@ {_BOOTSTRAP_SCOPES}
                   AND v_request.scopes @> {_BOOTSTRAP_SCOPES}
               )) THEN RETURN; END IF;
            SELECT u.* INTO v_user FROM end_user AS u
             WHERE u.id = p_user_id AND u.tenant_id = v_request.tenant_id AND u.disabled_at IS NULL FOR UPDATE;
            IF NOT FOUND OR NOT EXISTS (
                SELECT 1 FROM consumer_client AS c WHERE c.id = v_request.client_id AND c.disabled_at IS NULL
            ) THEN RETURN; END IF;
            SELECT count(*) INTO v_selected
              FROM unnest(p_connection_ids) AS requested(id)
              JOIN connection AS c ON c.id = requested.id
             WHERE c.tenant_id = v_request.tenant_id AND c.owner_user_id = p_user_id
               AND c.quarantine_reason IS NULL AND c.status = 'active';
            IF v_selected <> cardinality(p_connection_ids) THEN RETURN; END IF;

            INSERT INTO consumer_grant (id, tenant_id, user_id, client_id, scopes, status, expires_at)
            VALUES (p_grant_id, v_request.tenant_id, p_user_id, v_request.client_id,
                    v_request.scopes, 'pending', p_grant_expires_at);
            INSERT INTO consumer_grant_connection (grant_id, connection_id, tenant_id, user_id)
            SELECT p_grant_id, requested.id, v_request.tenant_id, p_user_id
              FROM unnest(p_connection_ids) AS requested(id)
              JOIN connection AS c ON c.id = requested.id
             WHERE c.tenant_id = v_request.tenant_id AND c.owner_user_id = p_user_id
               AND c.quarantine_reason IS NULL AND c.status = 'active';
            UPDATE consumer_authorization_request AS r SET
                approved_at = p_approved_at, code_hash = p_code_hash,
                code_expires_at = p_code_expires_at, selected_connection_ids = to_jsonb(p_connection_ids),
                grant_id = p_grant_id
             WHERE r.id = p_request_id;
            RETURN QUERY SELECT v_request.redirect_uri;
        END
        $$;"""
    )

    op.execute(
        f"""CREATE FUNCTION icuhub_consumer_exchange_code(
            p_code_hash text, p_client_id text, p_redirect_uri text, p_pkce_challenge text,
            p_jti_hash text, p_audience text, p_scopes text[], p_issued_at timestamptz,
            p_not_before timestamptz, p_expires_at timestamptz, p_now timestamptz
        ) RETURNS TABLE(
            grant_id uuid, tenant_id uuid, user_id uuid, user_display_name text,
            oidc_issuer text, oidc_subject text, client_id text, client_display_name text,
            scopes text[], status text, created_at timestamptz, expires_at timestamptz,
            revoked_at timestamptz, superseded_at timestamptz, connections jsonb
        ) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_request consumer_authorization_request%ROWTYPE;
            v_client consumer_client%ROWTYPE;
            v_user end_user%ROWTYPE;
            v_grant consumer_grant%ROWTYPE;
            v_selected integer;
        BEGIN
            SELECT r.* INTO v_request FROM consumer_authorization_request AS r
             WHERE r.code_hash = p_code_hash AND r.client_id = p_client_id FOR UPDATE;
            IF NOT FOUND OR v_request.consumed_at IS NOT NULL OR v_request.approved_at IS NULL
               OR v_request.denied_at IS NOT NULL OR v_request.code_expires_at IS NULL
               OR v_request.code_expires_at <= p_now OR v_request.redirect_uri <> p_redirect_uri
               OR v_request.code_challenge <> p_pkce_challenge OR v_request.user_id IS NULL
               OR v_request.tenant_id IS NULL OR v_request.selected_connection_ids IS NULL
               OR v_request.grant_id IS NULL
               OR (v_request.authorization_mode = 'full' AND jsonb_array_length(v_request.selected_connection_ids) = 0)
               OR (v_request.authorization_mode = 'bootstrap' AND NOT (
                   cardinality(v_request.scopes) = 3 AND v_request.scopes <@ {_BOOTSTRAP_SCOPES}
                   AND v_request.scopes @> {_BOOTSTRAP_SCOPES}
               )) OR p_audience NOT IN ('icuhub-api', 'icuhub-mcp') THEN RETURN; END IF;
            SELECT c.* INTO v_client FROM consumer_client AS c
             WHERE c.id = p_client_id AND c.disabled_at IS NULL FOR UPDATE;
            IF NOT FOUND OR NOT (p_scopes <@ v_client.allowed_scopes)
               OR p_redirect_uri <> ALL(v_client.redirect_uris)
               OR NOT (p_scopes <@ v_request.scopes) OR cardinality(p_scopes) = 0 THEN RETURN; END IF;
            SELECT u.* INTO v_user FROM end_user AS u
             WHERE u.id = v_request.user_id AND u.disabled_at IS NULL;
            IF NOT FOUND OR v_user.tenant_id <> v_request.tenant_id THEN RETURN; END IF;
            SELECT g.* INTO v_grant FROM consumer_grant AS g
             WHERE g.id = v_request.grant_id AND g.tenant_id = v_request.tenant_id
               AND g.user_id = v_request.user_id AND g.client_id = p_client_id
               AND g.scopes = v_request.scopes AND g.status = 'pending' AND g.expires_at > p_now FOR UPDATE;
            IF NOT FOUND THEN RETURN; END IF;
            SELECT count(*) INTO v_selected
              FROM consumer_grant_connection AS gc
              JOIN connection AS c ON c.id = gc.connection_id
             WHERE gc.grant_id = v_grant.id AND gc.tenant_id = v_request.tenant_id
               AND gc.user_id = v_request.user_id AND c.tenant_id = gc.tenant_id
               AND c.owner_user_id = gc.user_id AND c.quarantine_reason IS NULL AND c.status = 'active';
            IF v_selected <> jsonb_array_length(v_request.selected_connection_ids) THEN RETURN; END IF;

            UPDATE consumer_access_token AS t SET revoked_at = p_now
             WHERE t.revoked_at IS NULL AND EXISTS (
                 SELECT 1 FROM consumer_grant AS old
                  WHERE old.id = t.grant_id AND old.user_id = v_request.user_id
                    AND old.client_id = p_client_id AND old.status = 'active'
             );
            UPDATE consumer_grant AS old SET status = 'superseded', superseded_at = p_now, revoked_at = p_now
             WHERE old.user_id = v_request.user_id AND old.client_id = p_client_id AND old.status = 'active';
            UPDATE consumer_grant AS approved SET status = 'active' WHERE approved.id = v_grant.id;
            INSERT INTO consumer_access_token (
                jti_hash, grant_id, tenant_id, user_id, client_id, audience, scopes,
                token_use, issued_at, not_before, expires_at
            ) VALUES (
                p_jti_hash, v_grant.id, v_grant.tenant_id, v_grant.user_id, p_client_id,
                p_audience, p_scopes, 'access_token', p_issued_at, p_not_before, p_expires_at
            );
            UPDATE consumer_authorization_request AS r SET consumed_at = p_now WHERE r.id = v_request.id;
            RETURN QUERY
            SELECT g.id, g.tenant_id, g.user_id, u.display_name::text, i.oidc_issuer, i.oidc_subject,
                   g.client_id::text, c.display_name::text, g.scopes, g.status::text, g.created_at, g.expires_at,
                   g.revoked_at, g.superseded_at,
                   COALESCE((SELECT jsonb_agg(jsonb_build_object(
                       'id', gc.connection_id, 'kind', selected.kind, 'slug', selected.slug,
                       'display_name', selected.display_name, 'status', selected.status,
                       'allowed_operations', selected.allowed_operations, 'egress_class', selected.egress_class,
                       'last_health_at', selected.last_health_at, 'last_health', selected.last_health_json
                   ) ORDER BY selected.slug, gc.connection_id)
                     FROM consumer_grant_connection AS gc
                     JOIN connection AS selected ON selected.id = gc.connection_id
                    WHERE gc.grant_id = g.id), '[]'::jsonb)
              FROM consumer_grant AS g JOIN end_user AS u ON u.id = g.user_id
              JOIN user_identity AS i ON i.user_id = g.user_id
              JOIN consumer_client AS c ON c.id = g.client_id
             WHERE g.id = v_grant.id;
        END
        $$;"""
    )
    op.execute(
        """CREATE OR REPLACE FUNCTION icuhub_consumer_authorization_cleanup(p_now timestamptz)
        RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_deleted integer;
        BEGIN
            DELETE FROM consumer_enterprise_request WHERE expires_at <= p_now;
            WITH deleted AS (
                DELETE FROM consumer_authorization_request AS r
                 WHERE r.consumed_at IS NOT NULL OR r.denied_at IS NOT NULL
                    OR (r.expires_at <= p_now AND r.approved_at IS NULL)
                    OR (r.consumed_at IS NULL AND r.code_expires_at IS NOT NULL AND r.code_expires_at <= p_now)
                RETURNING r.id, r.grant_id, r.consumed_at
            ), deleted_grants AS (
                DELETE FROM consumer_grant AS g USING deleted AS d
                 WHERE g.id = d.grant_id AND d.consumed_at IS NULL
            )
            SELECT count(*) INTO v_deleted FROM deleted;
            RETURN v_deleted;
        END
        $$;"""
    )
    _grant(_NEW_APPROVE)
    _grant(_NEW_EXCHANGE)


def downgrade() -> None:
    op.execute(f"DROP FUNCTION {_NEW_APPROVE}")
    op.execute(f"DROP FUNCTION {_NEW_EXCHANGE}")
    op.execute(f"DROP FUNCTION {_END_USER_BY_ID}")
    # Pending grants have not issued tokens and cannot be consumed by the
    # restored exchange contract; remove them with their authorization requests.
    op.execute("DELETE FROM consumer_grant WHERE status = 'pending'")
    op.drop_constraint("ck_consumer_grant_status", "consumer_grant", type_="check")
    op.create_check_constraint(
        "ck_consumer_grant_status", "consumer_grant", "status IN ('active', 'revoked', 'superseded')"
    )
    _create_old_cleanup()
    _create_old_approve()
    _create_old_exchange()
    op.drop_constraint("uq_consumer_authorization_grant", "consumer_authorization_request", type_="unique")
    op.drop_constraint("fk_consumer_authorization_grant", "consumer_authorization_request", type_="foreignkey")
    op.drop_column("consumer_authorization_request", "grant_id")
    _grant(_OLD_APPROVE)
    _grant(_OLD_EXCHANGE)
