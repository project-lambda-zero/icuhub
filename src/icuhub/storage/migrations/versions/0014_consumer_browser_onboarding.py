"""Pre-authentication consumer requests, bootstrap mode, and enterprise browser transactions."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014_consumer_browser_onboarding"
down_revision: str | None = "0013_local_authentication"
branch_labels: str | None = None
depends_on: str | None = None

_NEW_FUNCTIONS = (
    "icuhub_consumer_authorization_start(text, text, text[], text, text, text, text, text, timestamptz)",
    "icuhub_consumer_authorization_bind(uuid, uuid, text, text, timestamptz)",
    "icuhub_consumer_authorization_by_id(uuid)",
    "icuhub_consumer_authorization_for_browser(uuid, text, timestamptz)",
    "icuhub_consumer_enterprise_start(uuid, text, text, text, timestamptz)",
    "icuhub_consumer_enterprise_consume(text, timestamptz)",
    "icuhub_consumer_authorization_cleanup(timestamptz)",
)
_BOOTSTRAP_SCOPES = "ARRAY['connections:manage', 'connections:read', 'offline_access']::text[]"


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


def upgrade() -> None:
    op.alter_column("consumer_authorization_request", "tenant_id", nullable=True)
    op.alter_column("consumer_authorization_request", "user_id", nullable=True)
    op.alter_column("consumer_authorization_request", "consent_token_hash", nullable=True)
    op.add_column("consumer_authorization_request", sa.Column("state", sa.Text(), nullable=True))
    op.add_column(
        "consumer_authorization_request",
        sa.Column("authorization_mode", sa.String(length=16), nullable=False, server_default="full"),
    )
    op.add_column("consumer_authorization_request", sa.Column("browser_session_hash", sa.String(length=64), nullable=True))
    op.add_column(
        "consumer_authorization_request", sa.Column("browser_session_expires_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_check_constraint(
        "ck_consumer_authorization_identity",
        "consumer_authorization_request",
        "(user_id IS NULL AND tenant_id IS NULL AND consent_token_hash IS NULL AND approved_at IS NULL "
        "AND denied_at IS NULL) OR (user_id IS NOT NULL AND tenant_id IS NOT NULL AND consent_token_hash IS NOT NULL)",
    )
    op.create_check_constraint(
        "ck_consumer_authorization_mode",
        "consumer_authorization_request",
        "authorization_mode IN ('full', 'bootstrap') AND (authorization_mode <> 'bootstrap' OR "
        f"(cardinality(scopes) = 3 AND scopes <@ {_BOOTSTRAP_SCOPES} AND scopes @> {_BOOTSTRAP_SCOPES}))",
    )
    op.create_check_constraint(
        "ck_consumer_authorization_browser_session",
        "consumer_authorization_request",
        "(browser_session_hash IS NULL AND browser_session_expires_at IS NULL) OR "
        "(browser_session_hash IS NOT NULL AND browser_session_hash ~ '^[0-9a-f]{64}$' "
        "AND browser_session_expires_at IS NOT NULL)",
    )

    op.create_table(
        "consumer_enterprise_request",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("authorization_request_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("state_hash", sa.String(length=64), nullable=False),
        sa.Column("oidc_nonce", sa.Text(), nullable=False),
        sa.Column("code_verifier", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_consumer_enterprise_request"),
        sa.ForeignKeyConstraint(
            ["authorization_request_id"],
            ["consumer_authorization_request.id"],
            name="fk_consumer_enterprise_authorization",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("authorization_request_id", name="uq_consumer_enterprise_authorization"),
        sa.UniqueConstraint("state_hash", name="uq_consumer_enterprise_state_hash"),
        sa.CheckConstraint("state_hash ~ '^[0-9a-f]{64}$'", name="ck_consumer_enterprise_state_hash"),
        sa.CheckConstraint("code_verifier ~ '^[A-Za-z0-9._~-]{43,128}$'", name="ck_consumer_enterprise_pkce"),
        sa.CheckConstraint("expires_at > created_at", name="ck_consumer_enterprise_expiry"),
    )
    op.execute("ALTER TABLE consumer_enterprise_request ENABLE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON consumer_enterprise_request FROM PUBLIC")

    op.execute("DROP FUNCTION icuhub_consumer_authorization_create(uuid, text, text, text[], text, text, text, text, timestamptz)")
    statements = (
        f"""CREATE FUNCTION icuhub_consumer_authorization_start(
            p_client_id text, p_redirect_uri text, p_scopes text[], p_state text, p_state_hash text,
            p_oidc_nonce text, p_code_challenge text, p_mode text, p_expires_at timestamptz
        ) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_id uuid;
        BEGIN
            IF p_state IS NULL OR length(p_state) NOT BETWEEN 16 AND 512
               OR p_oidc_nonce IS NULL OR length(p_oidc_nonce) NOT BETWEEN 16 AND 512
               OR p_state_hash !~ '^[0-9a-f]{{64}}$'
               OR p_code_challenge !~ '^[A-Za-z0-9_-]{{43}}$'
               OR p_mode NOT IN ('full', 'bootstrap')
               OR (p_mode = 'bootstrap' AND NOT (
                   cardinality(p_scopes) = 3 AND p_scopes <@ {_BOOTSTRAP_SCOPES} AND p_scopes @> {_BOOTSTRAP_SCOPES}
               ))
               OR p_scopes IS NULL OR cardinality(p_scopes) = 0
               OR cardinality(p_scopes) <> cardinality(ARRAY(SELECT DISTINCT unnest(p_scopes)))
               OR p_expires_at <= now() THEN
                RETURN NULL;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM consumer_client AS c
                 WHERE c.id = p_client_id AND c.disabled_at IS NULL
                   AND p_redirect_uri = ANY(c.redirect_uris) AND p_scopes <@ c.allowed_scopes
            ) THEN RETURN NULL; END IF;
            INSERT INTO consumer_authorization_request (
                id, client_id, redirect_uri, scopes, state, state_hash, oidc_nonce,
                code_challenge, authorization_mode, expires_at
            ) VALUES (
                gen_random_uuid(), p_client_id, p_redirect_uri, p_scopes, p_state, p_state_hash,
                p_oidc_nonce, p_code_challenge, p_mode, p_expires_at
            ) RETURNING id INTO v_id;
            RETURN v_id;
        END
        $$;""",

        f"""CREATE FUNCTION icuhub_consumer_authorization_bind(
            p_request_id uuid, p_user_id uuid, p_consent_hash text, p_browser_hash text, p_now timestamptz
        ) RETURNS SETOF consumer_authorization_request LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_request consumer_authorization_request%ROWTYPE;
            v_tenant_id uuid;
        BEGIN
            SELECT r.* INTO v_request FROM consumer_authorization_request AS r WHERE r.id = p_request_id FOR UPDATE;
            IF NOT FOUND OR v_request.expires_at <= p_now OR v_request.approved_at IS NOT NULL
               OR v_request.denied_at IS NOT NULL OR v_request.consumed_at IS NOT NULL
               OR (v_request.user_id IS NOT NULL AND v_request.user_id <> p_user_id)
               OR p_consent_hash !~ '^[0-9a-f]{{64}}$'
               OR (p_browser_hash IS NOT NULL AND p_browser_hash !~ '^[0-9a-f]{{64}}$') THEN RETURN; END IF;
            SELECT u.tenant_id INTO v_tenant_id FROM end_user AS u WHERE u.id = p_user_id AND u.disabled_at IS NULL;
            IF NOT FOUND OR (v_request.tenant_id IS NOT NULL AND v_request.tenant_id <> v_tenant_id) THEN RETURN; END IF;
            IF NOT EXISTS (
                SELECT 1 FROM consumer_client AS c WHERE c.id = v_request.client_id AND c.disabled_at IS NULL
                  AND v_request.redirect_uri = ANY(c.redirect_uris) AND v_request.scopes <@ c.allowed_scopes
            ) OR (v_request.authorization_mode = 'bootstrap' AND NOT (
                cardinality(v_request.scopes) = 3 AND v_request.scopes <@ {_BOOTSTRAP_SCOPES}
                AND v_request.scopes @> {_BOOTSTRAP_SCOPES}
            )) THEN RETURN; END IF;
            UPDATE consumer_authorization_request AS r SET tenant_id = v_tenant_id, user_id = p_user_id,
                consent_token_hash = p_consent_hash, browser_session_hash = p_browser_hash,
                browser_session_expires_at = CASE WHEN p_browser_hash IS NULL THEN NULL ELSE r.expires_at END
             WHERE r.id = p_request_id;
            RETURN QUERY SELECT r.* FROM consumer_authorization_request AS r WHERE r.id = p_request_id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_authorization_by_id(p_request_id uuid)
        RETURNS SETOF consumer_authorization_request LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT r FROM consumer_authorization_request AS r WHERE r.id = p_request_id;
        $$;""",

        """CREATE FUNCTION icuhub_consumer_authorization_for_browser(
            p_request_id uuid, p_browser_hash text, p_now timestamptz
        ) RETURNS SETOF consumer_authorization_request LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT r FROM consumer_authorization_request AS r
             WHERE r.id = p_request_id AND r.user_id IS NOT NULL
               AND r.browser_session_hash = p_browser_hash AND r.browser_session_expires_at > p_now;
        $$;""",

        """CREATE FUNCTION icuhub_consumer_enterprise_start(
            p_request_id uuid, p_state_hash text, p_oidc_nonce text, p_code_verifier text, p_expires_at timestamptz
        ) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_id uuid;
        BEGIN
            IF p_state_hash !~ '^[0-9a-f]{64}$' OR length(p_oidc_nonce) NOT BETWEEN 16 AND 512
               OR p_code_verifier !~ '^[A-Za-z0-9._~-]{43,128}$' OR p_expires_at <= now() THEN RETURN NULL; END IF;
            IF NOT EXISTS (
                SELECT 1 FROM consumer_authorization_request AS r
                 WHERE r.id = p_request_id AND r.user_id IS NULL AND r.approved_at IS NULL
                   AND r.denied_at IS NULL AND r.consumed_at IS NULL AND r.expires_at > now()
            ) THEN RETURN NULL; END IF;
            INSERT INTO consumer_enterprise_request (
                id, authorization_request_id, state_hash, oidc_nonce, code_verifier, expires_at
            ) VALUES (
                gen_random_uuid(), p_request_id, p_state_hash, p_oidc_nonce, p_code_verifier, p_expires_at
            ) ON CONFLICT (authorization_request_id) DO UPDATE SET
                state_hash = EXCLUDED.state_hash, oidc_nonce = EXCLUDED.oidc_nonce,
                code_verifier = EXCLUDED.code_verifier, expires_at = EXCLUDED.expires_at
            RETURNING id INTO v_id;
            RETURN v_id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_enterprise_consume(p_state_hash text, p_now timestamptz)
        RETURNS TABLE(authorization_request_id uuid, oidc_nonce text, code_verifier text)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            DELETE FROM consumer_enterprise_request AS e
             WHERE e.state_hash = p_state_hash AND e.expires_at > p_now
            RETURNING e.authorization_request_id, e.oidc_nonce, e.code_verifier;
        $$;""",

        f"""CREATE OR REPLACE FUNCTION icuhub_consumer_authorization_approve(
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
               AND c.quarantine_reason IS NULL AND c.status <> 'disabled';
            IF v_selected <> cardinality(p_connection_ids) THEN RETURN; END IF;
            UPDATE consumer_authorization_request AS r SET
                approved_at = p_approved_at, code_hash = p_code_hash,
                code_expires_at = p_code_expires_at, selected_connection_ids = to_jsonb(p_connection_ids)
             WHERE r.id = p_request_id;
            RETURN QUERY SELECT v_request.redirect_uri;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_authorization_cleanup(p_now timestamptz)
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
        $$;""",

        f"""CREATE OR REPLACE FUNCTION icuhub_consumer_exchange_code(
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
               AND c.quarantine_reason IS NULL AND c.status <> 'disabled';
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
        $$;""",
    )
    for statement in statements:
        op.execute(statement)
    for signature in _NEW_FUNCTIONS:
        _grant(signature)
    op.execute("REVOKE EXECUTE ON FUNCTION icuhub_consumer_authorization_approve(uuid, uuid, text, text, text, uuid[], timestamptz, timestamptz) FROM PUBLIC")
    op.execute("REVOKE EXECUTE ON FUNCTION icuhub_consumer_exchange_code(text, text, text, text, uuid, timestamptz, text, text, text[], timestamptz, timestamptz, timestamptz, timestamptz) FROM PUBLIC")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                GRANT EXECUTE ON FUNCTION icuhub_consumer_authorization_approve(uuid, uuid, text, text, text, uuid[], timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_exchange_code(text, text, text, text, uuid, timestamptz, text, text, text[], timestamptz, timestamptz, timestamptz, timestamptz) TO icuhub_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DELETE FROM consumer_authorization_request WHERE user_id IS NULL OR authorization_mode = 'bootstrap'")
    for signature in reversed(_NEW_FUNCTIONS):
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    op.execute("DROP TABLE IF EXISTS consumer_enterprise_request CASCADE")
    op.drop_constraint(
        "ck_consumer_authorization_browser_session", "consumer_authorization_request", type_="check"
    )
    op.drop_constraint("ck_consumer_authorization_mode", "consumer_authorization_request", type_="check")
    op.drop_constraint("ck_consumer_authorization_identity", "consumer_authorization_request", type_="check")
    op.execute("ALTER TABLE consumer_authorization_request DROP COLUMN browser_session_expires_at")
    op.execute("ALTER TABLE consumer_authorization_request DROP COLUMN browser_session_hash")
    op.execute("ALTER TABLE consumer_authorization_request DROP COLUMN authorization_mode")
    op.execute("ALTER TABLE consumer_authorization_request DROP COLUMN state")
    op.execute("ALTER TABLE consumer_authorization_request ALTER COLUMN consent_token_hash SET NOT NULL")
    op.execute("ALTER TABLE consumer_authorization_request ALTER COLUMN user_id SET NOT NULL")
    op.execute("ALTER TABLE consumer_authorization_request ALTER COLUMN tenant_id SET NOT NULL")

    # Downgrade restores the original full-mode creation/approval contracts. Existing grants are untouched.
    op.execute(
        """CREATE FUNCTION icuhub_consumer_authorization_create(
            p_user_id uuid, p_client_id text, p_redirect_uri text, p_scopes text[],
            p_state_hash text, p_oidc_nonce text, p_consent_token_hash text,
            p_code_challenge text, p_expires_at timestamptz
        ) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE v_id uuid; v_tenant_id uuid;
        BEGIN
            SELECT u.tenant_id INTO v_tenant_id FROM end_user AS u WHERE u.id = p_user_id AND u.disabled_at IS NULL;
            IF NOT FOUND THEN RETURN NULL; END IF;
            IF NOT EXISTS (SELECT 1 FROM consumer_client AS c WHERE c.id = p_client_id AND c.disabled_at IS NULL
               AND p_redirect_uri = ANY(c.redirect_uris) AND p_scopes <@ c.allowed_scopes AND cardinality(p_scopes) > 0)
            THEN RETURN NULL; END IF;
            INSERT INTO consumer_authorization_request (
                id, tenant_id, user_id, client_id, redirect_uri, scopes, state_hash,
                oidc_nonce, consent_token_hash, code_challenge, expires_at
            ) VALUES (gen_random_uuid(), v_tenant_id, p_user_id, p_client_id, p_redirect_uri,
                p_scopes, p_state_hash, p_oidc_nonce, p_consent_token_hash, p_code_challenge, p_expires_at)
            RETURNING id INTO v_id;
            RETURN v_id;
        END
        $$;"""
    )
    op.execute(
        """CREATE OR REPLACE FUNCTION icuhub_consumer_authorization_approve(
            p_request_id uuid, p_user_id uuid, p_consent_token_hash text, p_state_hash text, p_code_hash text,
            p_connection_ids uuid[], p_approved_at timestamptz, p_code_expires_at timestamptz
        ) RETURNS TABLE(redirect_uri text) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE v_request consumer_authorization_request%ROWTYPE; v_selected integer;
        BEGIN
            SELECT r.* INTO v_request FROM consumer_authorization_request AS r
             WHERE r.id = p_request_id AND r.user_id = p_user_id FOR UPDATE;
            IF NOT FOUND OR v_request.expires_at <= p_approved_at OR v_request.approved_at IS NOT NULL
               OR v_request.denied_at IS NOT NULL OR v_request.consumed_at IS NOT NULL
               OR v_request.consent_token_hash <> p_consent_token_hash OR v_request.state_hash <> p_state_hash
               OR cardinality(p_connection_ids) = 0
               OR cardinality(p_connection_ids) <> cardinality(ARRAY(SELECT DISTINCT unnest(p_connection_ids))) THEN RETURN; END IF;
            IF NOT EXISTS (SELECT 1 FROM end_user AS u WHERE u.id = p_user_id AND u.disabled_at IS NULL)
               OR NOT EXISTS (SELECT 1 FROM consumer_client AS c WHERE c.id = v_request.client_id AND c.disabled_at IS NULL)
            THEN RETURN; END IF;
            SELECT count(*) INTO v_selected FROM unnest(p_connection_ids) AS requested(id)
              JOIN connection AS c ON c.id = requested.id
             WHERE c.tenant_id = v_request.tenant_id AND c.owner_user_id = p_user_id
               AND c.quarantine_reason IS NULL AND c.status <> 'disabled';
            IF v_selected <> cardinality(p_connection_ids) THEN RETURN; END IF;
            UPDATE consumer_authorization_request AS r SET approved_at = p_approved_at, code_hash = p_code_hash,
                code_expires_at = p_code_expires_at, selected_connection_ids = to_jsonb(p_connection_ids)
             WHERE r.id = p_request_id;
            RETURN QUERY SELECT v_request.redirect_uri;
        END
        $$;"""
    )
    op.execute(
        """CREATE OR REPLACE FUNCTION icuhub_consumer_exchange_code(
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
               OR v_request.code_challenge <> p_pkce_challenge
               OR p_audience NOT IN ('icuhub-api', 'icuhub-mcp') THEN RETURN; END IF;
            SELECT c.* INTO v_client FROM consumer_client AS c
             WHERE c.id = p_client_id AND c.disabled_at IS NULL FOR UPDATE;
            IF NOT FOUND OR NOT (p_scopes <@ v_client.allowed_scopes)
               OR p_redirect_uri <> ALL(v_client.redirect_uris)
               OR NOT (p_scopes <@ v_request.scopes) OR cardinality(p_scopes) = 0 THEN RETURN; END IF;
            SELECT u.* INTO v_user FROM end_user AS u WHERE u.id = v_request.user_id AND u.disabled_at IS NULL;
            IF NOT FOUND OR v_user.tenant_id <> v_request.tenant_id THEN RETURN; END IF;
            SELECT count(*) INTO v_selected
              FROM jsonb_array_elements_text(v_request.selected_connection_ids) AS requested(id)
              JOIN connection AS c ON c.id = requested.id::uuid
             WHERE c.tenant_id = v_request.tenant_id AND c.owner_user_id = v_request.user_id
               AND c.quarantine_reason IS NULL AND c.status <> 'disabled';
            IF v_selected <> jsonb_array_length(v_request.selected_connection_ids) THEN RETURN; END IF;
            UPDATE consumer_access_token AS t SET revoked_at = p_now
             WHERE t.revoked_at IS NULL AND EXISTS (
                 SELECT 1 FROM consumer_grant AS old WHERE old.id = t.grant_id
                   AND old.user_id = v_request.user_id AND old.client_id = p_client_id AND old.status = 'active'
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
            ) VALUES (p_jti_hash, p_grant_id, v_request.tenant_id, v_request.user_id, p_client_id,
                p_audience, p_scopes, 'access_token', p_issued_at, p_not_before, p_expires_at);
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
    _grant("icuhub_consumer_authorization_create(uuid, text, text, text[], text, text, text, text, timestamptz)")
