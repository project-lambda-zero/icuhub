"""Contract personal ownership, deny-on-missing-user RLS, human auth, and emergency administration."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "0008_personal_identity_contract"
down_revision: str | None = "0007_personal_identity_backfill"
branch_labels: str | None = None
depends_on: str | None = None

_TENANT = "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid"
_PERSONAL = (
    "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid "
    "AND owner_user_id = nullif(current_setting('app.user_id', true), '')::uuid "
    "AND quarantine_reason IS NULL AND icuhub_personal_user_active(owner_user_id)"
)
_USER_FUNCTIONS = (
    "icuhub_personal_user_active(uuid)",
    "icuhub_end_user_by_identity(text, text)",
    "icuhub_bootstrap_end_user(text, text, text)",
    "icuhub_disable_end_user(uuid, uuid)",
    "icuhub_delete_end_user(uuid, uuid)",
    "icuhub_admin_disable_connection(uuid, uuid)",
    "icuhub_admin_delete_connection(uuid, uuid)",
)


def _grant_functions() -> None:
    signatures = _USER_FUNCTIONS + (
        "icuhub_due_stream_states(timestamptz, integer)",
        "icuhub_webhook_endpoint_lookup(text)",
    )
    for signature in signatures:
        op.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                GRANT EXECUTE ON FUNCTION icuhub_personal_user_active(uuid) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_end_user_by_identity(text, text) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_bootstrap_end_user(text, text, text) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_disable_end_user(uuid, uuid) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_delete_end_user(uuid, uuid) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_admin_disable_connection(uuid, uuid) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_admin_delete_connection(uuid, uuid) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_due_stream_states(timestamptz, integer) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_webhook_endpoint_lookup(text) TO icuhub_app;
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
            ) THEN
                RAISE EXCEPTION 'personal identity functions require a superuser or BYPASSRLS migration owner';
            END IF;
        END
        $$;
        """
    )
    op.create_check_constraint(
        "ck_connection_personal_or_quarantined",
        "connection",
        "(owner_user_id IS NOT NULL AND quarantine_reason IS NULL) "
        "OR (quarantine_reason IS NOT NULL AND status = 'disabled')",
    )
    op.create_check_constraint(
        "ck_credential_personal_or_quarantined",
        "credential",
        "(owner_user_id IS NOT NULL AND connection_id IS NOT NULL AND field_name IS NOT NULL "
        "AND aad_version = 2 AND quarantine_reason IS NULL) OR quarantine_reason IS NOT NULL",
    )
    op.alter_column("credential", "aad_version", nullable=False)

    op.execute(
        """
        CREATE FUNCTION icuhub_personal_user_active(p_user_id uuid)
        RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT EXISTS (SELECT 1 FROM end_user WHERE id = p_user_id AND disabled_at IS NULL);
        $$;
        """
    )
    for table in ("connection", "credential"):
        op.execute(f"DROP POLICY tenant_isolation ON {table}")
        op.execute(
            f"CREATE POLICY personal_owner_isolation ON {table} USING ({_PERSONAL}) WITH CHECK ({_PERSONAL})"
        )

    op.execute(
        """
        CREATE FUNCTION icuhub_connection_owner_immutable()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id THEN
                RAISE EXCEPTION 'connection ownership is immutable';
            END IF;
            RETURN NEW;
        END
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER connection_owner_immutable
        BEFORE UPDATE OF owner_user_id ON connection
        FOR EACH ROW EXECUTE FUNCTION icuhub_connection_owner_immutable();
        """
    )
    op.execute(
        """
        CREATE FUNCTION icuhub_credential_binding_immutable()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id
               OR NEW.connection_id IS DISTINCT FROM OLD.connection_id
               OR NEW.field_name IS DISTINCT FROM OLD.field_name THEN
                RAISE EXCEPTION 'credential owner, connection, and field binding are immutable';
            END IF;
            RETURN NEW;
        END
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER credential_binding_immutable
        BEFORE UPDATE OF owner_user_id, connection_id, field_name ON credential
        FOR EACH ROW EXECUTE FUNCTION icuhub_credential_binding_immutable();
        """
    )

    op.execute(
        """
        CREATE FUNCTION icuhub_end_user_by_identity(p_issuer text, p_subject text)
        RETURNS TABLE (id uuid, tenant_id uuid, display_name text, roles text[], groups text[],
                       disabled_at timestamptz)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT u.id, u.tenant_id, u.display_name::text, u.roles, u.groups, u.disabled_at
              FROM user_identity AS i JOIN end_user AS u ON u.id = i.user_id
             WHERE i.oidc_issuer = p_issuer AND i.oidc_subject = p_subject;
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION icuhub_bootstrap_end_user(p_issuer text, p_subject text, p_display_name text)
        RETURNS TABLE (id uuid, tenant_id uuid, display_name text, roles text[], groups text[],
                       disabled_at timestamptz)
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_tenant_id uuid;
            v_user_id uuid;
        BEGIN
            IF nullif(btrim(p_issuer), '') IS NULL OR nullif(btrim(p_subject), '') IS NULL
               OR nullif(btrim(p_display_name), '') IS NULL OR length(p_display_name) > 200 THEN
                RAISE EXCEPTION 'verified issuer, subject, and a bounded display name are required';
            END IF;
            PERFORM 1 FROM user_identity WHERE oidc_issuer = p_issuer AND oidc_subject = p_subject;
            IF FOUND THEN
                RAISE EXCEPTION 'end-user identity is already bootstrapped';
            END IF;
            v_tenant_id := gen_random_uuid();
            v_user_id := gen_random_uuid();
            INSERT INTO tenant (id, slug, display_name)
            VALUES (v_tenant_id, 'personal-' || v_tenant_id::text, 'Personal connections');
            INSERT INTO end_user (id, tenant_id, display_name, roles, groups)
            VALUES (v_user_id, v_tenant_id, btrim(p_display_name), ARRAY['user', 'operator'], ARRAY[]::text[]);
            INSERT INTO user_identity (id, user_id, oidc_issuer, oidc_subject)
            VALUES (gen_random_uuid(), v_user_id, p_issuer, p_subject);
            RETURN QUERY
                SELECT u.id, u.tenant_id, u.display_name::text, u.roles, u.groups, u.disabled_at
                  FROM end_user AS u WHERE u.id = v_user_id;
        END
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION icuhub_disable_end_user(p_tenant_id uuid, p_user_id uuid)
        RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            WITH target AS (
                UPDATE end_user SET disabled_at = now()
                 WHERE id = p_user_id AND tenant_id = p_tenant_id AND disabled_at IS NULL
                RETURNING id
            ), disabled_connections AS (
                UPDATE connection SET status = 'disabled' WHERE owner_user_id IN (SELECT id FROM target)
            )
            SELECT EXISTS (SELECT 1 FROM target);
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION icuhub_delete_end_user(p_tenant_id uuid, p_user_id uuid)
        RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            WITH target AS (
                DELETE FROM end_user WHERE id = p_user_id AND tenant_id = p_tenant_id RETURNING id
            )
            SELECT EXISTS (SELECT 1 FROM target);
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION icuhub_admin_disable_connection(p_tenant_id uuid, p_connection_id uuid)
        RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            WITH target AS (
                UPDATE connection SET status = 'disabled'
                 WHERE id = p_connection_id AND tenant_id = p_tenant_id RETURNING id
            )
            SELECT EXISTS (SELECT 1 FROM target);
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION icuhub_admin_delete_connection(p_tenant_id uuid, p_connection_id uuid)
        RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            WITH target AS (
                DELETE FROM connection WHERE id = p_connection_id AND tenant_id = p_tenant_id RETURNING id
            )
            SELECT EXISTS (SELECT 1 FROM target);
        $$;
        """
    )

    op.execute("DROP FUNCTION icuhub_due_stream_states(timestamptz, integer)")
    op.execute(
        """
        CREATE FUNCTION icuhub_due_stream_states(p_now timestamptz, p_limit integer)
        RETURNS TABLE (id uuid, tenant_id uuid, owner_user_id uuid, connection_id uuid, target_id uuid,
                       stream text, partition_key text)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            SELECT s.id, s.tenant_id, c.owner_user_id, s.connection_id, s.target_id, s.stream::text, s.partition::text
              FROM stream_state AS s
              JOIN connection AS c ON c.id = s.connection_id
              JOIN end_user AS u ON u.id = c.owner_user_id AND u.disabled_at IS NULL
             WHERE s.enabled AND c.status IN ('active', 'degraded') AND c.quarantine_reason IS NULL
               AND s.next_run_at IS NOT NULL AND s.next_run_at <= p_now
               AND (s.lease_expires_at IS NULL OR s.lease_expires_at <= p_now)
             ORDER BY s.next_run_at, s.id
             LIMIT p_limit;
        $$;
        """
    )
    op.execute("DROP FUNCTION icuhub_webhook_endpoint_lookup(text)")
    op.execute(
        """
        CREATE FUNCTION icuhub_webhook_endpoint_lookup(p_id text)
        RETURNS TABLE (tenant_id uuid, owner_user_id uuid, connection_id uuid, secret_ref text,
                       previous_secret_ref text, previous_valid_until timestamptz,
                       disabled_at timestamptz)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            SELECT e.tenant_id, c.owner_user_id, e.connection_id, e.secret_ref::text,
                   e.previous_secret_ref::text, e.previous_valid_until, e.disabled_at
              FROM webhook_endpoint AS e
              JOIN connection AS c ON c.id = e.connection_id
              JOIN end_user AS u ON u.id = c.owner_user_id AND u.disabled_at IS NULL
             WHERE e.id = p_id AND c.status IN ('active', 'degraded') AND c.quarantine_reason IS NULL;
        $$;
        """
    )
    op.execute("DROP FUNCTION icuhub_service_account_by_subject(text, text)")
    op.drop_column("service_account", "oidc_issuer")
    op.drop_column("service_account", "oidc_subject")
    _grant_functions()


def downgrade() -> None:
    op.add_column("service_account", sa.Column("oidc_subject", sa.Text(), nullable=True))
    op.add_column("service_account", sa.Column("oidc_issuer", sa.Text(), nullable=True))
    op.execute(
        """
        CREATE FUNCTION icuhub_service_account_by_subject(p_issuer text, p_subject text)
        RETURNS TABLE (id uuid, tenant_id uuid, name text, key_hash text,
                       roles text[], groups text[], disabled_at timestamptz)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            SELECT a.id, a.tenant_id, a.name::text, a.key_hash::text, a.roles, a.groups, a.disabled_at
              FROM service_account AS a WHERE a.oidc_issuer = p_issuer AND a.oidc_subject = p_subject;
        $$;
        """
    )
    op.execute("REVOKE EXECUTE ON FUNCTION icuhub_service_account_by_subject(text, text) FROM PUBLIC")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                GRANT EXECUTE ON FUNCTION icuhub_service_account_by_subject(text, text) TO icuhub_app;
            END IF;
        END
        $$;
        """
    )
    op.execute("DROP FUNCTION icuhub_webhook_endpoint_lookup(text)")
    op.execute(
        """
        CREATE FUNCTION icuhub_webhook_endpoint_lookup(p_id text)
        RETURNS TABLE (tenant_id uuid, connection_id uuid, secret_ref text,
                       previous_secret_ref text, previous_valid_until timestamptz,
                       disabled_at timestamptz)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            SELECT e.tenant_id, e.connection_id, e.secret_ref::text,
                   e.previous_secret_ref::text, e.previous_valid_until, e.disabled_at
              FROM webhook_endpoint AS e WHERE e.id = p_id;
        $$;
        """
    )
    op.execute("DROP FUNCTION icuhub_due_stream_states(timestamptz, integer)")
    op.execute(
        """
        CREATE FUNCTION icuhub_due_stream_states(p_now timestamptz, p_limit integer)
        RETURNS TABLE (id uuid, tenant_id uuid, connection_id uuid, target_id uuid,
                       stream text, partition_key text)
        LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            SELECT s.id, s.tenant_id, s.connection_id, s.target_id, s.stream::text, s.partition::text
              FROM stream_state AS s JOIN connection AS c ON c.id = s.connection_id
             WHERE s.enabled AND NOT c.status = 'disabled' AND s.next_run_at IS NOT NULL
               AND s.next_run_at <= p_now AND (s.lease_expires_at IS NULL OR s.lease_expires_at <= p_now)
             ORDER BY s.next_run_at, s.id LIMIT p_limit;
        $$;
        """
    )
    op.execute("REVOKE EXECUTE ON FUNCTION icuhub_due_stream_states(timestamptz, integer) FROM PUBLIC")
    op.execute("REVOKE EXECUTE ON FUNCTION icuhub_webhook_endpoint_lookup(text) FROM PUBLIC")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                GRANT EXECUTE ON FUNCTION icuhub_due_stream_states(timestamptz, integer) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_webhook_endpoint_lookup(text) TO icuhub_app;
            END IF;
        END
        $$;
        """
    )
    for table in ("credential", "connection"):
        op.execute(f"DROP POLICY personal_owner_isolation ON {table}")
    for signature in reversed(_USER_FUNCTIONS):
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    op.execute("DROP TRIGGER credential_binding_immutable ON credential")
    op.execute("DROP FUNCTION icuhub_credential_binding_immutable()")
    op.execute("DROP TRIGGER connection_owner_immutable ON connection")
    op.execute("DROP FUNCTION icuhub_connection_owner_immutable()")
    for table in ("credential", "connection"):
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} USING ({_TENANT}) WITH CHECK ({_TENANT})"
        )
    op.alter_column("credential", "aad_version", nullable=True)
    op.drop_constraint("ck_credential_personal_or_quarantined", "credential", type_="check")
    op.drop_constraint("ck_connection_personal_or_quarantined", "connection", type_="check")
