"""Consumer OAuth clients, explicit offline grants, and single-use delegated tokens.

All consumer tables deny direct application-role access. Narrow SECURITY DEFINER
functions own cross-tenant lookup and mutation, follow migration 0003's privilege
pattern, and recheck current user, client, grant, scope, and token state in the same
transaction as each mutation.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_consumer_grants"
down_revision: str | None = "0008_personal_identity_contract"
branch_labels: str | None = None
depends_on: str | None = None

_TABLES = (
    "consumer_access_token",
    "consumer_grant_connection",
    "consumer_authorization_request",
    "consumer_grant",
    "consumer_client",
)
_FUNCTIONS = (
    "icuhub_consumer_client_lookup(text)",
    "icuhub_consumer_client_register(text, text, text, text[], text[])",
    "icuhub_consumer_client_disable(text)",
    "icuhub_consumer_authorization_create(uuid, text, text, text[], text, text, text, text, timestamptz)",
    "icuhub_consumer_authorization_for_user(uuid, uuid)",
    "icuhub_consumer_authorization_by_code(text, text)",
    "icuhub_consumer_authorization_approve(uuid, uuid, text, text, text, uuid[], timestamptz, timestamptz)",
    "icuhub_consumer_authorization_deny(uuid, uuid, text, text, timestamptz)",
    "icuhub_consumer_exchange_code(text, text, text, text, uuid, timestamptz, text, text, text[], timestamptz, timestamptz, timestamptz, timestamptz)",
    "icuhub_consumer_grant_for_client(uuid, text)",
    "icuhub_consumer_issue_token(uuid, text, text, text, text[], timestamptz, timestamptz, timestamptz)",
    "icuhub_consumer_revoke_grant(uuid, text, timestamptz)",
    "icuhub_consumer_revoke_token(text, text, timestamptz)",
    "icuhub_consumer_consume_token(text, uuid, uuid, text, text, text[], timestamptz)",
)


def _uuid(name: str, *, nullable: bool = False) -> sa.Column:
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=nullable)


def _created() -> sa.Column:
    return sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"))


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
            ) THEN
                RAISE EXCEPTION 'consumer grant functions require a superuser or BYPASSRLS migration owner';
            END IF;
        END
        $$;
        """
    )
    op.create_table(
        "consumer_client",
        sa.Column("id", sa.String(100), nullable=False),
        sa.Column("display_name", sa.String(200), nullable=False),
        sa.Column("secret_hash", sa.String(64), nullable=False),
        sa.Column("redirect_uris", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("allowed_scopes", postgresql.ARRAY(sa.Text()), nullable=False),
        _created(),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_consumer_client"),
        sa.CheckConstraint("secret_hash ~ '^[0-9a-f]{64}$'", name="ck_consumer_client_secret_hash"),
        sa.CheckConstraint("cardinality(redirect_uris) > 0", name="ck_consumer_client_redirects"),
        sa.CheckConstraint("cardinality(allowed_scopes) > 0", name="ck_consumer_client_scopes"),
    )
    op.create_table(
        "consumer_authorization_request",
        _uuid("id"),
        _uuid("tenant_id"),
        _uuid("user_id"),
        sa.Column("client_id", sa.String(100), nullable=False),
        sa.Column("redirect_uri", sa.Text(), nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("state_hash", sa.String(64), nullable=False),
        sa.Column("oidc_nonce", sa.Text(), nullable=False),
        sa.Column("consent_token_hash", sa.String(64), nullable=False),
        sa.Column("code_challenge", sa.String(43), nullable=False),
        sa.Column("selected_connection_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("code_hash", sa.String(64), nullable=True),
        _created(),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("denied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("code_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_consumer_authorization_request"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name="fk_consumer_authorization_tenant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["end_user.id"], name="fk_consumer_authorization_user", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["client_id"], ["consumer_client.id"], name="fk_consumer_authorization_client", ondelete="CASCADE"),
        sa.CheckConstraint("cardinality(scopes) > 0", name="ck_consumer_authorization_scopes"),
        sa.CheckConstraint("code_challenge ~ '^[A-Za-z0-9_-]{43}$'", name="ck_consumer_authorization_pkce"),
        sa.CheckConstraint(
            "(approved_at IS NULL AND code_hash IS NULL AND code_expires_at IS NULL AND selected_connection_ids IS NULL) "
            "OR (approved_at IS NOT NULL AND code_hash IS NOT NULL AND code_expires_at IS NOT NULL "
            "AND selected_connection_ids IS NOT NULL)",
            name="ck_consumer_authorization_approval",
        ),
    )
    op.create_index("ix_consumer_authorization_request_tenant_id", "consumer_authorization_request", ["tenant_id"])
    op.create_index("ix_consumer_authorization_request_user_id", "consumer_authorization_request", ["user_id"])
    op.create_index("ix_consumer_authorization_request_client_id", "consumer_authorization_request", ["client_id"])
    op.create_index("ix_consumer_authorization_code_hash", "consumer_authorization_request", ["code_hash"], unique=True)
    op.create_index("ix_consumer_authorization_request_expires_at", "consumer_authorization_request", ["expires_at"])

    op.create_table(
        "consumer_grant",
        _uuid("id"),
        _uuid("tenant_id"),
        _uuid("user_id"),
        sa.Column("client_id", sa.String(100), nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default=sa.text("'active'")),
        _created(),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("superseded_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_consumer_grant"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name="fk_consumer_grant_tenant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["end_user.id"], name="fk_consumer_grant_user", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["client_id"], ["consumer_client.id"], name="fk_consumer_grant_client", ondelete="CASCADE"),
        sa.CheckConstraint("status IN ('active', 'revoked', 'superseded')", name="ck_consumer_grant_status"),
        sa.CheckConstraint("cardinality(scopes) > 0", name="ck_consumer_grant_scopes"),
    )
    op.create_index("ix_consumer_grant_tenant_id", "consumer_grant", ["tenant_id"])
    op.create_index("ix_consumer_grant_user_id", "consumer_grant", ["user_id"])
    op.create_index("ix_consumer_grant_client_id", "consumer_grant", ["client_id"])
    op.create_index("ix_consumer_grant_expires_at", "consumer_grant", ["expires_at"])
    op.create_index(
        "uq_consumer_grant_active_user_client",
        "consumer_grant",
        ["user_id", "client_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )

    op.create_table(
        "consumer_grant_connection",
        _uuid("grant_id"),
        _uuid("connection_id"),
        _uuid("tenant_id"),
        _uuid("user_id"),
        _created(),
        sa.PrimaryKeyConstraint("grant_id", "connection_id", name="pk_consumer_grant_connection"),
        sa.ForeignKeyConstraint(["grant_id"], ["consumer_grant.id"], name="fk_consumer_grant_connection_grant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["connection_id"], ["connection.id"], name="fk_consumer_grant_connection_connection", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name="fk_consumer_grant_connection_tenant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["end_user.id"], name="fk_consumer_grant_connection_user", ondelete="CASCADE"),
    )
    op.create_index("ix_consumer_grant_connection_tenant_id", "consumer_grant_connection", ["tenant_id"])
    op.create_index("ix_consumer_grant_connection_user_id", "consumer_grant_connection", ["user_id"])

    op.create_table(
        "consumer_access_token",
        sa.Column("jti_hash", sa.String(64), nullable=False),
        _uuid("grant_id"),
        _uuid("tenant_id"),
        _uuid("user_id"),
        sa.Column("client_id", sa.String(100), nullable=False),
        sa.Column("audience", sa.String(32), nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("token_use", sa.String(16), nullable=False, server_default=sa.text("'access_token'")),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("jti_hash", name="pk_consumer_access_token"),
        sa.ForeignKeyConstraint(["grant_id"], ["consumer_grant.id"], name="fk_consumer_access_token_grant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], name="fk_consumer_access_token_tenant", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["end_user.id"], name="fk_consumer_access_token_user", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["client_id"], ["consumer_client.id"], name="fk_consumer_access_token_client", ondelete="CASCADE"),
        sa.CheckConstraint("audience IN ('icuhub-api', 'icuhub-mcp')", name="ck_consumer_access_token_audience"),
        sa.CheckConstraint("token_use = 'access_token'", name="ck_consumer_access_token_use"),
        sa.CheckConstraint("cardinality(scopes) > 0", name="ck_consumer_access_token_scopes"),
        sa.CheckConstraint("expires_at > issued_at AND not_before = issued_at", name="ck_consumer_access_token_times"),
        sa.CheckConstraint("jti_hash ~ '^[0-9a-f]{64}$'", name="ck_consumer_access_token_jti_hash"),
    )
    op.create_index("ix_consumer_access_token_grant_id", "consumer_access_token", ["grant_id"])
    op.create_index("ix_consumer_access_token_tenant_id", "consumer_access_token", ["tenant_id"])
    op.create_index("ix_consumer_access_token_user_id", "consumer_access_token", ["user_id"])
    op.create_index("ix_consumer_access_token_client_id", "consumer_access_token", ["client_id"])
    op.create_index("ix_consumer_access_token_expires_at", "consumer_access_token", ["expires_at"])

    # These tables are intentionally function-only. RLS is a second deny-by-default
    # boundary in case table privileges are granted accidentally in a later migration.
    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")

    for statement in (
        """CREATE FUNCTION icuhub_consumer_client_lookup(p_client_id text)
        RETURNS SETOF consumer_client LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT c FROM consumer_client AS c WHERE c.id = p_client_id;
        $$;""",

        """CREATE FUNCTION icuhub_consumer_client_register(
            p_client_id text, p_display_name text, p_secret_hash text,
            p_redirect_uris text[], p_allowed_scopes text[]
        ) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        BEGIN
            INSERT INTO consumer_client (
                id, display_name, secret_hash, redirect_uris, allowed_scopes, disabled_at
            ) VALUES (
                p_client_id, p_display_name, p_secret_hash, p_redirect_uris, p_allowed_scopes, NULL
            )
            ON CONFLICT (id) DO UPDATE SET
                display_name = EXCLUDED.display_name,
                secret_hash = EXCLUDED.secret_hash,
                redirect_uris = EXCLUDED.redirect_uris,
                allowed_scopes = EXCLUDED.allowed_scopes,
                updated_at = now()
            WHERE consumer_client.disabled_at IS NULL;
            RETURN true;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_client_disable(p_client_id text)
        RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            WITH changed AS (
                UPDATE consumer_client SET disabled_at = now(), updated_at = now()
                 WHERE id = p_client_id AND disabled_at IS NULL
                RETURNING id
            )
            SELECT EXISTS (SELECT 1 FROM changed) OR EXISTS (
                SELECT 1 FROM consumer_client WHERE id = p_client_id AND disabled_at IS NOT NULL
            );
        $$;""",

        """CREATE FUNCTION icuhub_consumer_authorization_create(
            p_user_id uuid, p_client_id text, p_redirect_uri text, p_scopes text[],
            p_state_hash text, p_oidc_nonce text, p_consent_token_hash text,
            p_code_challenge text, p_expires_at timestamptz
        ) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_id uuid;
            v_tenant_id uuid;
        BEGIN
            SELECT u.tenant_id INTO v_tenant_id FROM end_user AS u
             WHERE u.id = p_user_id AND u.disabled_at IS NULL;
            IF NOT FOUND THEN RETURN NULL; END IF;
            IF NOT EXISTS (
                SELECT 1 FROM consumer_client AS c
                 WHERE c.id = p_client_id AND c.disabled_at IS NULL
                   AND p_redirect_uri = ANY(c.redirect_uris)
                   AND p_scopes <@ c.allowed_scopes AND cardinality(p_scopes) > 0
            ) THEN RETURN NULL; END IF;
            INSERT INTO consumer_authorization_request (
                id, tenant_id, user_id, client_id, redirect_uri, scopes, state_hash,
                oidc_nonce, consent_token_hash, code_challenge, expires_at
            ) VALUES (
                gen_random_uuid(), v_tenant_id, p_user_id, p_client_id, p_redirect_uri,
                p_scopes, p_state_hash, p_oidc_nonce, p_consent_token_hash,
                p_code_challenge, p_expires_at
            ) RETURNING id INTO v_id;
            RETURN v_id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_authorization_for_user(p_request_id uuid, p_user_id uuid)
        RETURNS SETOF consumer_authorization_request LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT r FROM consumer_authorization_request AS r
             WHERE r.id = p_request_id AND r.user_id = p_user_id;
        $$;""",

        """CREATE FUNCTION icuhub_consumer_authorization_by_code(p_code_hash text, p_client_id text)
        RETURNS SETOF consumer_authorization_request LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT r FROM consumer_authorization_request AS r
             WHERE r.code_hash = p_code_hash AND r.client_id = p_client_id;
        $$;""",

        """CREATE FUNCTION icuhub_consumer_authorization_approve(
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
               OR v_request.state_hash <> p_state_hash
               OR cardinality(p_connection_ids) = 0
               OR cardinality(p_connection_ids) <> cardinality(ARRAY(SELECT DISTINCT unnest(p_connection_ids))) THEN
                RETURN;
            END IF;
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
                code_expires_at = p_code_expires_at,
                selected_connection_ids = to_jsonb(p_connection_ids)
             WHERE r.id = p_request_id;
            RETURN QUERY SELECT v_request.redirect_uri;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_authorization_deny(
            p_request_id uuid, p_user_id uuid, p_consent_token_hash text,
            p_state_hash text, p_denied_at timestamptz
        ) RETURNS TABLE(redirect_uri text) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_request consumer_authorization_request%ROWTYPE;
        BEGIN
            SELECT r.* INTO v_request FROM consumer_authorization_request AS r
             WHERE r.id = p_request_id AND r.user_id = p_user_id FOR UPDATE;
            IF NOT FOUND OR v_request.expires_at <= p_denied_at
               OR v_request.approved_at IS NOT NULL OR v_request.denied_at IS NOT NULL
               OR v_request.consumed_at IS NOT NULL
               OR v_request.consent_token_hash <> p_consent_token_hash
               OR v_request.state_hash <> p_state_hash THEN RETURN; END IF;
            UPDATE consumer_authorization_request AS r SET denied_at = p_denied_at WHERE r.id = p_request_id;
            RETURN QUERY SELECT v_request.redirect_uri;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_exchange_code(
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
            INSERT INTO consumer_grant (
                id, tenant_id, user_id, client_id, scopes, status, expires_at
            ) VALUES (
                p_grant_id, v_request.tenant_id, v_request.user_id, p_client_id,
                v_request.scopes, 'active', p_grant_expires_at
            );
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
              FROM consumer_grant AS g
              JOIN end_user AS u ON u.id = g.user_id
              JOIN user_identity AS i ON i.user_id = g.user_id
              JOIN consumer_client AS c ON c.id = g.client_id
             WHERE g.id = p_grant_id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_grant_for_client(p_grant_id uuid, p_client_id text)
        RETURNS TABLE(
            grant_id uuid, tenant_id uuid, user_id uuid, user_display_name text,
            oidc_issuer text, oidc_subject text, client_id text, client_display_name text,
            scopes text[], status text, created_at timestamptz, expires_at timestamptz,
            revoked_at timestamptz, superseded_at timestamptz, connections jsonb
        ) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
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
              FROM consumer_grant AS g
              JOIN end_user AS u ON u.id = g.user_id
              JOIN user_identity AS i ON i.user_id = g.user_id
              JOIN consumer_client AS c ON c.id = g.client_id
             WHERE g.id = p_grant_id AND g.client_id = p_client_id;
        $$;""",

        """CREATE FUNCTION icuhub_consumer_issue_token(
            p_grant_id uuid, p_client_id text, p_jti_hash text, p_audience text,
            p_scopes text[], p_issued_at timestamptz, p_not_before timestamptz,
            p_expires_at timestamptz
        ) RETURNS TABLE(tenant_id uuid, user_id uuid) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_grant consumer_grant%ROWTYPE;
        BEGIN
            SELECT g.* INTO v_grant FROM consumer_grant AS g
             WHERE g.id = p_grant_id AND g.client_id = p_client_id AND g.status = 'active'
               AND g.expires_at > p_issued_at FOR UPDATE;
            IF NOT FOUND OR p_audience NOT IN ('icuhub-api', 'icuhub-mcp')
               OR cardinality(p_scopes) = 0 OR NOT (p_scopes <@ v_grant.scopes) THEN RETURN; END IF;
            IF NOT EXISTS (SELECT 1 FROM end_user AS u WHERE u.id = v_grant.user_id AND u.disabled_at IS NULL)
               OR NOT EXISTS (SELECT 1 FROM consumer_client AS c
                    WHERE c.id = p_client_id AND c.disabled_at IS NULL AND p_scopes <@ c.allowed_scopes) THEN RETURN; END IF;
            INSERT INTO consumer_access_token (
                jti_hash, grant_id, tenant_id, user_id, client_id, audience, scopes,
                token_use, issued_at, not_before, expires_at
            ) VALUES (
                p_jti_hash, p_grant_id, v_grant.tenant_id, v_grant.user_id, p_client_id,
                p_audience, p_scopes, 'access_token', p_issued_at, p_not_before, p_expires_at
            );
            RETURN QUERY SELECT v_grant.tenant_id, v_grant.user_id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_consumer_revoke_grant(p_grant_id uuid, p_client_id text, p_now timestamptz)
        RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            WITH matching AS (
                SELECT g.id FROM consumer_grant AS g WHERE g.id = p_grant_id AND g.client_id = p_client_id
            ), tokens AS (
                UPDATE consumer_access_token AS t SET revoked_at = COALESCE(t.revoked_at, p_now)
                 WHERE t.grant_id IN (SELECT id FROM matching)
            ), changed AS (
                UPDATE consumer_grant AS g SET
                    status = CASE WHEN g.status = 'superseded' THEN 'superseded' ELSE 'revoked' END,
                    revoked_at = COALESCE(g.revoked_at, p_now)
                 WHERE g.id IN (SELECT id FROM matching)
                RETURNING g.id
            )
            SELECT EXISTS (SELECT 1 FROM matching);
        $$;""",

        """CREATE FUNCTION icuhub_consumer_revoke_token(p_jti_hash text, p_client_id text, p_now timestamptz)
        RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            WITH changed AS (
                UPDATE consumer_access_token AS t SET revoked_at = COALESCE(t.revoked_at, p_now)
                 WHERE t.jti_hash = p_jti_hash AND t.client_id = p_client_id
                RETURNING t.jti_hash
            ) SELECT EXISTS (SELECT 1 FROM changed);
        $$;""",

        """CREATE FUNCTION icuhub_consumer_consume_token(
            p_jti_hash text, p_grant_id uuid, p_user_id uuid, p_client_id text,
            p_audience text, p_scopes text[], p_now timestamptz
        ) RETURNS TABLE(
            tenant_id uuid, user_id uuid, grant_id uuid, client_id text,
            scopes text[], roles text[], groups text[], connection_ids uuid[]
        ) LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            UPDATE consumer_access_token AS t SET consumed_at = p_now
             WHERE t.jti_hash = p_jti_hash AND t.grant_id = p_grant_id AND t.user_id = p_user_id
               AND t.client_id = p_client_id AND t.audience = p_audience AND t.scopes = p_scopes
               AND t.token_use = 'access_token' AND t.consumed_at IS NULL AND t.revoked_at IS NULL
               AND t.not_before <= p_now AND t.expires_at > p_now
               AND EXISTS (
                   SELECT 1 FROM consumer_grant AS g
                    JOIN end_user AS u ON u.id = g.user_id AND u.disabled_at IS NULL
                    JOIN consumer_client AS c ON c.id = g.client_id AND c.disabled_at IS NULL
                    WHERE g.id = t.grant_id AND g.tenant_id = t.tenant_id AND g.user_id = t.user_id
                      AND g.client_id = t.client_id AND g.status = 'active' AND g.expires_at > p_now
                      AND t.scopes <@ g.scopes AND t.scopes <@ c.allowed_scopes
               )
            RETURNING t.tenant_id, t.user_id, t.grant_id, t.client_id::text, t.scopes,
                (SELECT u.roles FROM end_user AS u WHERE u.id = t.user_id),
                (SELECT u.groups FROM end_user AS u WHERE u.id = t.user_id),
                (SELECT array_agg(gc.connection_id) FROM consumer_grant_connection AS gc WHERE gc.grant_id = t.grant_id);
        $$;""",

        """CREATE FUNCTION icuhub_consumer_user_disabled()
        RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        BEGIN
            UPDATE consumer_access_token AS t SET revoked_at = NEW.disabled_at
             WHERE t.revoked_at IS NULL AND t.user_id = NEW.id;
            UPDATE consumer_grant AS g SET status = 'revoked', revoked_at = NEW.disabled_at
             WHERE g.user_id = NEW.id AND g.status = 'active';
            RETURN NEW;
        END
        $$;""",

        """CREATE TRIGGER consumer_user_disabled_revokes_grants
        AFTER UPDATE OF disabled_at ON end_user FOR EACH ROW
        WHEN (NEW.disabled_at IS NOT NULL AND OLD.disabled_at IS NULL)
        EXECUTE FUNCTION icuhub_consumer_user_disabled();""",

        """CREATE FUNCTION icuhub_consumer_client_disabled()
        RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        BEGIN
            UPDATE consumer_access_token AS t SET revoked_at = NEW.disabled_at
             WHERE t.revoked_at IS NULL AND t.client_id = NEW.id;
            UPDATE consumer_grant AS g SET status = 'revoked', revoked_at = NEW.disabled_at
             WHERE g.client_id = NEW.id AND g.status = 'active';
            RETURN NEW;
        END
        $$;""",

        """CREATE TRIGGER consumer_client_disabled_revokes_grants
        AFTER UPDATE OF disabled_at ON consumer_client FOR EACH ROW
        WHEN (NEW.disabled_at IS NOT NULL AND OLD.disabled_at IS NULL)
        EXECUTE FUNCTION icuhub_consumer_client_disabled();""",
    ):
        op.execute(statement)
    for signature in _FUNCTIONS:
        op.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC")
    op.execute("REVOKE EXECUTE ON FUNCTION icuhub_consumer_user_disabled() FROM PUBLIC")
    op.execute("REVOKE EXECUTE ON FUNCTION icuhub_consumer_client_disabled() FROM PUBLIC")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                REVOKE ALL ON consumer_client, consumer_authorization_request, consumer_grant,
                    consumer_grant_connection, consumer_access_token FROM icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_client_lookup(text) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_client_register(text, text, text, text[], text[]) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_client_disable(text) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_authorization_create(uuid, text, text, text[], text, text, text, text, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_authorization_for_user(uuid, uuid) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_authorization_by_code(text, text) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_authorization_approve(uuid, uuid, text, text, text, uuid[], timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_authorization_deny(uuid, uuid, text, text, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_exchange_code(text, text, text, text, uuid, timestamptz, text, text, text[], timestamptz, timestamptz, timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_grant_for_client(uuid, text) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_issue_token(uuid, text, text, text, text[], timestamptz, timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_revoke_grant(uuid, text, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_revoke_token(text, text, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_consumer_consume_token(text, uuid, uuid, text, text, text[], timestamptz) TO icuhub_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS consumer_client_disabled_revokes_grants ON consumer_client")
    op.execute("DROP TRIGGER IF EXISTS consumer_user_disabled_revokes_grants ON end_user")
    op.execute("DROP FUNCTION IF EXISTS icuhub_consumer_client_disabled()")
    op.execute("DROP FUNCTION IF EXISTS icuhub_consumer_user_disabled()")
    for signature in reversed(_FUNCTIONS):
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    for table in _TABLES:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
