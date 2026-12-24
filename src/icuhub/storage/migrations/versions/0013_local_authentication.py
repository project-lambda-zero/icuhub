"""Local accounts, single-use email capabilities, browser sessions, and shared throttles.

Account mutations lock ``local_account`` before ``local_auth_token``. Consumers first
read a token without a lock to discover its account, then lock the account and
lock/revalidate the token. End-user disablement pre-locks the local account so its
AFTER trigger cannot invert that order.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013_local_authentication"
down_revision: str | None = "0012_raw_batch_retention"
branch_labels: str | None = None
depends_on: str | None = None

_TABLES = ("local_account", "local_auth_token", "local_browser_session", "local_auth_throttle")
_FUNCTIONS = (
    "icuhub_local_account_by_email(text)",
    "icuhub_local_signup(text, text, text, text, timestamptz, timestamptz)",
    "icuhub_local_verification_resend(text, text, timestamptz, timestamptz)",
    "icuhub_local_verification_consume(text, timestamptz)",
    "icuhub_local_recovery_request(text, text, timestamptz, timestamptz)",
    "icuhub_local_recovery_consume(text, text, timestamptz)",
    "icuhub_local_account_disable(uuid, timestamptz)",
    "icuhub_local_browser_session_create(uuid, text, text, timestamptz, timestamptz, timestamptz)",
    "icuhub_local_browser_session_lookup(text, timestamptz, timestamptz)",
    "icuhub_local_browser_session_rotate(text, text, text, timestamptz, timestamptz, timestamptz)",
    "icuhub_local_browser_session_revoke(text, timestamptz)",
    "icuhub_local_throttle_acquire(text[], integer, integer, integer, timestamptz)",
    "icuhub_local_throttle_clear(text[])",
)

_PRINCIPAL_COLUMNS = """
    account_id uuid, user_id uuid, tenant_id uuid, email text, display_name text,
    roles text[], groups text[]
"""
_SESSION_COLUMNS = """
    session_id uuid, account_id uuid, user_id uuid, tenant_id uuid, email text, display_name text,
    roles text[], groups text[], csrf_hash text, created_at timestamptz, last_seen_at timestamptz,
    expires_at timestamptz, idle_expires_at timestamptz
"""


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
            ) THEN
                RAISE EXCEPTION 'local identity functions require a superuser or BYPASSRLS migration owner';
            END IF;
        END
        $$;
        """
    )
    op.create_table(
        "local_account",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("display_name", sa.String(length=200), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_local_account"),
        sa.ForeignKeyConstraint(
            ["user_id"], ["end_user.id"], name="fk_local_account_user", ondelete="CASCADE"
        ),
        sa.UniqueConstraint("email", name="uq_local_account_email"),
        sa.UniqueConstraint("user_id", name="uq_local_account_user_id"),
        sa.CheckConstraint("email = lower(btrim(email))", name="ck_local_account_email_normalized"),
        sa.CheckConstraint(
            "(user_id IS NULL AND verified_at IS NULL) OR (user_id IS NOT NULL AND verified_at IS NOT NULL)",
            name="ck_local_account_verification",
        ),
        sa.CheckConstraint("password_hash LIKE '$argon2id$%'", name="ck_local_account_argon2id"),
    )
    op.create_table(
        "local_auth_token",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("account_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_local_auth_token"),
        sa.ForeignKeyConstraint(
            ["account_id"], ["local_account.id"], name="fk_local_auth_token_account", ondelete="CASCADE"
        ),
        sa.UniqueConstraint("token_hash", name="uq_local_auth_token_hash"),
        sa.CheckConstraint("purpose IN ('verification', 'recovery')", name="ck_local_auth_token_purpose"),
        sa.CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name="ck_local_auth_token_hash"),
    )
    op.create_index("ix_local_auth_token_account_id", "local_auth_token", ["account_id"])
    op.create_index("ix_local_auth_token_expires_at", "local_auth_token", ["expires_at"])
    op.create_index(
        "uq_local_auth_token_live",
        "local_auth_token",
        ["account_id", "purpose"],
        unique=True,
        postgresql_where=sa.text("consumed_at IS NULL"),
    )
    op.create_table(
        "local_browser_session",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("account_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_local_browser_session"),
        sa.ForeignKeyConstraint(
            ["account_id"], ["local_account.id"], name="fk_local_browser_session_account", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["end_user.id"], name="fk_local_browser_session_user", ondelete="CASCADE"
        ),
        sa.UniqueConstraint("token_hash", name="uq_local_browser_session_token_hash"),
        sa.CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name="ck_local_browser_session_token_hash"),
        sa.CheckConstraint("csrf_hash ~ '^[0-9a-f]{64}$'", name="ck_local_browser_session_csrf_hash"),
    )
    op.create_index("ix_local_browser_session_account_id", "local_browser_session", ["account_id"])
    op.create_index("ix_local_browser_session_user_id", "local_browser_session", ["user_id"])
    op.create_index("ix_local_browser_session_expires_at", "local_browser_session", ["expires_at"])
    op.create_table(
        "local_auth_throttle",
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("blocked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key_hash", name="pk_local_auth_throttle"),
        sa.CheckConstraint("key_hash ~ '^[0-9a-f]{64}$'", name="ck_local_auth_throttle_key_hash"),
        sa.CheckConstraint("attempt_count >= 0", name="ck_local_auth_throttle_attempts"),
    )

    statements = (
        """CREATE FUNCTION icuhub_local_account_by_email(p_email text)
        RETURNS TABLE(
            account_id uuid, email text, display_name text, password_hash text,
            user_id uuid, tenant_id uuid, verified_at timestamptz, disabled_at timestamptz,
            end_user_disabled_at timestamptz, roles text[], groups text[]
        ) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT a.id, a.email::text, a.display_name::text, a.password_hash,
                   a.user_id, u.tenant_id, a.verified_at, a.disabled_at,
                   u.disabled_at, u.roles, u.groups
              FROM local_account AS a
              LEFT JOIN end_user AS u ON u.id = a.user_id
             WHERE a.email = p_email;
        $$;""",

        """CREATE FUNCTION icuhub_local_signup(
            p_email text, p_display_name text, p_password_hash text,
            p_verification_hash text, p_now timestamptz, p_expires_at timestamptz
        ) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_account_id uuid;
        BEGIN
            IF p_email IS DISTINCT FROM lower(btrim(p_email))
               OR nullif(btrim(p_display_name), '') IS NULL OR length(p_display_name) > 200
               OR p_password_hash NOT LIKE '$argon2id$%' OR p_expires_at <= p_now THEN
                RAISE EXCEPTION 'invalid normalized local signup';
            END IF;
            INSERT INTO local_account (
                id, email, display_name, password_hash, password_changed_at
            ) VALUES (
                gen_random_uuid(), p_email, btrim(p_display_name), p_password_hash, p_now
            ) ON CONFLICT (email) DO NOTHING RETURNING id INTO v_account_id;
            IF v_account_id IS NULL THEN RETURN NULL; END IF;
            INSERT INTO local_auth_token (
                id, account_id, purpose, token_hash, expires_at
            ) VALUES (
                gen_random_uuid(), v_account_id, 'verification', p_verification_hash, p_expires_at
            );
            RETURN v_account_id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_local_verification_resend(
            p_email text, p_verification_hash text, p_now timestamptz, p_expires_at timestamptz
        ) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_account local_account%ROWTYPE;
        BEGIN
            SELECT a.* INTO v_account FROM local_account AS a
             WHERE a.email = p_email AND a.user_id IS NULL AND a.disabled_at IS NULL
             FOR UPDATE;
            IF NOT FOUND OR p_expires_at <= p_now THEN RETURN false; END IF;
            UPDATE local_auth_token SET consumed_at = p_now
             WHERE account_id = v_account.id AND purpose = 'verification' AND consumed_at IS NULL;
            INSERT INTO local_auth_token (id, account_id, purpose, token_hash, expires_at)
            VALUES (gen_random_uuid(), v_account.id, 'verification', p_verification_hash, p_expires_at);
            RETURN true;
        END
        $$;""",

        f"""CREATE FUNCTION icuhub_local_verification_consume(p_token_hash text, p_now timestamptz)
        RETURNS TABLE({_PRINCIPAL_COLUMNS}) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_token local_auth_token%ROWTYPE;
            v_account local_account%ROWTYPE;
            v_user_id uuid;
            v_tenant_id uuid;
        BEGIN
            SELECT t.* INTO v_token FROM local_auth_token AS t
             WHERE t.token_hash = p_token_hash AND t.purpose = 'verification';
            IF NOT FOUND THEN RETURN; END IF;
            SELECT a.* INTO v_account FROM local_account AS a WHERE a.id = v_token.account_id FOR UPDATE;
            IF NOT FOUND THEN RETURN; END IF;
            SELECT t.* INTO v_token FROM local_auth_token AS t
             WHERE t.id = v_token.id AND t.account_id = v_account.id AND t.purpose = 'verification'
             FOR UPDATE;
            IF NOT FOUND OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= p_now THEN RETURN; END IF;
            IF v_account.user_id IS NOT NULL OR v_account.verified_at IS NOT NULL
               OR v_account.disabled_at IS NOT NULL THEN RETURN; END IF;

            SELECT b.id, b.tenant_id INTO v_user_id, v_tenant_id
              FROM icuhub_bootstrap_end_user('local', v_account.id::text, v_account.display_name) AS b;
            UPDATE local_account SET user_id = v_user_id, verified_at = p_now
             WHERE id = v_account.id;
            UPDATE local_auth_token AS t SET consumed_at = p_now
             WHERE t.account_id = v_account.id AND t.consumed_at IS NULL;
            RETURN QUERY
                SELECT a.id, u.id, u.tenant_id, a.email::text, u.display_name::text, u.roles, u.groups
                  FROM local_account AS a JOIN end_user AS u ON u.id = a.user_id
                 WHERE a.id = v_account.id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_local_recovery_request(
            p_email text, p_recovery_hash text, p_now timestamptz, p_expires_at timestamptz
        ) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_account local_account%ROWTYPE;
        BEGIN
            SELECT a.* INTO v_account FROM local_account AS a
              JOIN end_user AS u ON u.id = a.user_id AND u.disabled_at IS NULL
             WHERE a.email = p_email AND a.user_id IS NOT NULL AND a.disabled_at IS NULL
             FOR UPDATE OF a;
            IF NOT FOUND OR p_expires_at <= p_now THEN RETURN false; END IF;
            UPDATE local_auth_token SET consumed_at = p_now
             WHERE account_id = v_account.id AND purpose = 'recovery' AND consumed_at IS NULL;
            INSERT INTO local_auth_token (id, account_id, purpose, token_hash, expires_at)
            VALUES (gen_random_uuid(), v_account.id, 'recovery', p_recovery_hash, p_expires_at);
            RETURN true;
        END
        $$;""",

        f"""CREATE FUNCTION icuhub_local_recovery_consume(
            p_token_hash text, p_password_hash text, p_now timestamptz
        ) RETURNS TABLE({_PRINCIPAL_COLUMNS}) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_token local_auth_token%ROWTYPE;
            v_account local_account%ROWTYPE;
        BEGIN
            IF p_password_hash NOT LIKE '$argon2id$%' THEN RETURN; END IF;
            SELECT t.* INTO v_token FROM local_auth_token AS t
             WHERE t.token_hash = p_token_hash AND t.purpose = 'recovery';
            IF NOT FOUND THEN RETURN; END IF;
            SELECT a.* INTO v_account FROM local_account AS a WHERE a.id = v_token.account_id FOR UPDATE;
            IF NOT FOUND THEN RETURN; END IF;
            SELECT t.* INTO v_token FROM local_auth_token AS t
             WHERE t.id = v_token.id AND t.account_id = v_account.id AND t.purpose = 'recovery'
             FOR UPDATE;
            IF NOT FOUND OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= p_now THEN RETURN; END IF;
            IF v_account.user_id IS NULL OR v_account.disabled_at IS NOT NULL THEN RETURN; END IF;
            IF NOT EXISTS (
                SELECT 1 FROM end_user AS u WHERE u.id = v_account.user_id AND u.disabled_at IS NULL
            ) THEN RETURN; END IF;

            UPDATE local_account SET password_hash = p_password_hash, password_changed_at = p_now
             WHERE id = v_account.id;
            UPDATE local_auth_token AS t SET consumed_at = p_now
             WHERE t.account_id = v_account.id AND t.consumed_at IS NULL;
            UPDATE local_browser_session AS s SET revoked_at = COALESCE(s.revoked_at, p_now)
             WHERE s.account_id = v_account.id;
            UPDATE consumer_authorization_request AS r SET denied_at = p_now
             WHERE r.user_id = v_account.user_id AND r.consumed_at IS NULL AND r.denied_at IS NULL;
            UPDATE consumer_access_token AS t SET revoked_at = COALESCE(t.revoked_at, p_now)
             WHERE t.user_id = v_account.user_id;
            UPDATE consumer_grant AS g SET status = 'revoked', revoked_at = COALESCE(g.revoked_at, p_now)
             WHERE g.user_id = v_account.user_id AND g.status = 'active';
            RETURN QUERY
                SELECT a.id, u.id, u.tenant_id, a.email::text, u.display_name::text, u.roles, u.groups
                  FROM local_account AS a JOIN end_user AS u ON u.id = a.user_id
                 WHERE a.id = v_account.id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_local_account_disable(p_account_id uuid, p_now timestamptz)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_account local_account%ROWTYPE;
            v_tenant_id uuid;
        BEGIN
            SELECT a.* INTO v_account FROM local_account AS a WHERE a.id = p_account_id FOR UPDATE;
            IF NOT FOUND OR v_account.disabled_at IS NOT NULL THEN RETURN false; END IF;
            UPDATE local_account SET disabled_at = p_now WHERE id = v_account.id;
            UPDATE local_auth_token AS t SET consumed_at = p_now
             WHERE t.account_id = v_account.id AND t.consumed_at IS NULL;
            UPDATE local_browser_session AS s SET revoked_at = COALESCE(s.revoked_at, p_now)
             WHERE s.account_id = v_account.id;
            IF v_account.user_id IS NOT NULL THEN
                SELECT u.tenant_id INTO v_tenant_id FROM end_user AS u WHERE u.id = v_account.user_id;
                PERFORM icuhub_disable_end_user(v_tenant_id, v_account.user_id);
            END IF;
            RETURN true;
        END
        $$;""",

        f"""CREATE FUNCTION icuhub_local_browser_session_create(
            p_account_id uuid, p_token_hash text, p_csrf_hash text,
            p_now timestamptz, p_expires_at timestamptz, p_idle_expires_at timestamptz
        ) RETURNS TABLE({_SESSION_COLUMNS}) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_account local_account%ROWTYPE;
            v_session_id uuid;
        BEGIN
            IF p_expires_at <= p_now OR p_idle_expires_at <= p_now OR p_idle_expires_at > p_expires_at THEN
                RAISE EXCEPTION 'invalid browser session expiry';
            END IF;
            SELECT a.* INTO v_account FROM local_account AS a
              JOIN end_user AS u ON u.id = a.user_id AND u.disabled_at IS NULL
             WHERE a.id = p_account_id AND a.user_id IS NOT NULL AND a.disabled_at IS NULL
             FOR UPDATE OF a;
            IF NOT FOUND THEN RETURN; END IF;
            INSERT INTO local_browser_session (
                id, account_id, user_id, token_hash, csrf_hash,
                last_seen_at, expires_at, idle_expires_at
            ) VALUES (
                gen_random_uuid(), v_account.id, v_account.user_id, p_token_hash, p_csrf_hash,
                p_now, p_expires_at, p_idle_expires_at
            ) RETURNING id INTO v_session_id;
            RETURN QUERY
                SELECT s.id, s.account_id, s.user_id, u.tenant_id,
                       a.email::text, u.display_name::text, u.roles, u.groups, s.csrf_hash,
                       s.created_at, s.last_seen_at, s.expires_at, s.idle_expires_at
                  FROM local_browser_session AS s
                  JOIN end_user AS u ON u.id = s.user_id
                  JOIN local_account AS a ON a.id = s.account_id
                 WHERE s.id = v_session_id;
        END
        $$;""",

        f"""CREATE FUNCTION icuhub_local_browser_session_lookup(
            p_token_hash text, p_now timestamptz, p_idle_expires_at timestamptz
        ) RETURNS TABLE({_SESSION_COLUMNS}) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_session local_browser_session%ROWTYPE;
        BEGIN
            SELECT s.* INTO v_session FROM local_browser_session AS s
             WHERE s.token_hash = p_token_hash FOR UPDATE;
            IF NOT FOUND OR v_session.revoked_at IS NOT NULL OR v_session.expires_at <= p_now
               OR v_session.idle_expires_at <= p_now THEN RETURN; END IF;
            IF NOT EXISTS (
                SELECT 1 FROM local_account AS a JOIN end_user AS u ON u.id = a.user_id
                 WHERE a.id = v_session.account_id AND a.user_id = v_session.user_id
                   AND a.disabled_at IS NULL AND u.disabled_at IS NULL
            ) THEN RETURN; END IF;
            UPDATE local_browser_session AS s SET last_seen_at = p_now,
                idle_expires_at = LEAST(p_idle_expires_at, s.expires_at)
             WHERE s.id = v_session.id;
            RETURN QUERY
                SELECT s.id, s.account_id, s.user_id, u.tenant_id,
                       a.email::text, u.display_name::text, u.roles, u.groups, s.csrf_hash,
                       s.created_at, p_now, s.expires_at, LEAST(p_idle_expires_at, s.expires_at)
                  FROM local_browser_session AS s
                  JOIN end_user AS u ON u.id = s.user_id
                  JOIN local_account AS a ON a.id = s.account_id
                 WHERE s.id = v_session.id;
        END
        $$;""",

        f"""CREATE FUNCTION icuhub_local_browser_session_rotate(
            p_old_token_hash text, p_new_token_hash text, p_csrf_hash text,
            p_now timestamptz, p_expires_at timestamptz, p_idle_expires_at timestamptz
        ) RETURNS TABLE({_SESSION_COLUMNS}) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_old local_browser_session%ROWTYPE;
            v_session_id uuid;
            v_expires_at timestamptz;
        BEGIN
            SELECT s.* INTO v_old FROM local_browser_session AS s
             WHERE s.token_hash = p_old_token_hash FOR UPDATE;
            IF NOT FOUND OR v_old.revoked_at IS NOT NULL OR v_old.expires_at <= p_now
               OR v_old.idle_expires_at <= p_now THEN RETURN; END IF;
            IF NOT EXISTS (
                SELECT 1 FROM local_account AS a JOIN end_user AS u ON u.id = a.user_id
                 WHERE a.id = v_old.account_id AND a.user_id = v_old.user_id
                   AND a.disabled_at IS NULL AND u.disabled_at IS NULL
            ) THEN RETURN; END IF;
            v_expires_at := LEAST(p_expires_at, v_old.expires_at);
            IF v_expires_at <= p_now OR p_idle_expires_at <= p_now THEN RETURN; END IF;
            UPDATE local_browser_session SET revoked_at = p_now WHERE id = v_old.id;
            INSERT INTO local_browser_session (
                id, account_id, user_id, token_hash, csrf_hash,
                last_seen_at, expires_at, idle_expires_at
            ) VALUES (
                gen_random_uuid(), v_old.account_id, v_old.user_id, p_new_token_hash, p_csrf_hash,
                p_now, v_expires_at, LEAST(p_idle_expires_at, v_expires_at)
            ) RETURNING id INTO v_session_id;
            RETURN QUERY
                SELECT s.id, s.account_id, s.user_id, u.tenant_id,
                       a.email::text, u.display_name::text, u.roles, u.groups, s.csrf_hash,
                       s.created_at, s.last_seen_at, s.expires_at, s.idle_expires_at
                  FROM local_browser_session AS s
                  JOIN end_user AS u ON u.id = s.user_id
                  JOIN local_account AS a ON a.id = s.account_id
                 WHERE s.id = v_session_id;
        END
        $$;""",

        """CREATE FUNCTION icuhub_local_browser_session_revoke(p_token_hash text, p_now timestamptz)
        RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            WITH changed AS (
                UPDATE local_browser_session SET revoked_at = COALESCE(revoked_at, p_now)
                 WHERE token_hash = p_token_hash AND revoked_at IS NULL RETURNING id
            ) SELECT EXISTS (SELECT 1 FROM changed);
        $$;""",

        """CREATE FUNCTION icuhub_local_throttle_acquire(
            p_keys text[], p_limit integer, p_window_seconds integer,
            p_block_seconds integer, p_now timestamptz
        ) RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_key text;
            v_state local_auth_throttle%ROWTYPE;
            v_blocked_until timestamptz;
        BEGIN
            IF p_keys IS NULL OR cardinality(p_keys) < 1 OR cardinality(p_keys) > 8
               OR p_limit < 1 OR p_limit > 1000
               OR p_window_seconds < 1 OR p_window_seconds > 86400
               OR p_block_seconds < 1 OR p_block_seconds > 86400
               OR p_now IS NULL OR EXISTS (
                   SELECT 1 FROM unnest(p_keys) AS k(value)
                    WHERE value IS NULL OR value !~ '^[0-9a-f]{64}$'
               ) THEN
                RAISE EXCEPTION 'invalid local throttle parameters';
            END IF;
            FOR v_key IN SELECT DISTINCT k.value FROM unnest(p_keys) AS k(value) ORDER BY k.value LOOP
                INSERT INTO local_auth_throttle (
                    key_hash, window_started_at, attempt_count, updated_at
                ) VALUES (v_key, p_now, 0, p_now)
                ON CONFLICT (key_hash) DO UPDATE SET updated_at = local_auth_throttle.updated_at
                RETURNING * INTO v_state;
                IF v_state.blocked_until IS NOT NULL AND v_state.blocked_until > p_now THEN
                    v_blocked_until := GREATEST(v_blocked_until, v_state.blocked_until);
                ELSIF (v_state.blocked_until IS NOT NULL AND v_state.blocked_until <= p_now)
                   OR v_state.window_started_at + make_interval(secs => p_window_seconds) <= p_now THEN
                    UPDATE local_auth_throttle SET window_started_at = p_now,
                        attempt_count = 0, blocked_until = NULL, updated_at = p_now
                     WHERE key_hash = v_key;
                END IF;
            END LOOP;
            IF v_blocked_until IS NOT NULL THEN RETURN v_blocked_until; END IF;
            FOR v_key IN SELECT DISTINCT k.value FROM unnest(p_keys) AS k(value) ORDER BY k.value LOOP
                UPDATE local_auth_throttle SET attempt_count = attempt_count + 1,
                    blocked_until = CASE WHEN attempt_count + 1 >= p_limit
                        THEN p_now + make_interval(secs => p_block_seconds) ELSE NULL END,
                    updated_at = p_now
                 WHERE key_hash = v_key;
            END LOOP;
            RETURN NULL;
        END
        $$;""",

        """CREATE FUNCTION icuhub_local_throttle_clear(p_keys text[])
        RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
            DELETE FROM local_auth_throttle WHERE key_hash = ANY(p_keys);
        $$;""",

        """CREATE FUNCTION icuhub_local_user_disabled()
        RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        BEGIN
            UPDATE local_account SET disabled_at = NEW.disabled_at
             WHERE user_id = NEW.id AND disabled_at IS NULL;
            UPDATE local_auth_token AS t SET consumed_at = NEW.disabled_at
              FROM local_account AS a
             WHERE a.id = t.account_id AND a.user_id = NEW.id AND t.consumed_at IS NULL;
            UPDATE local_browser_session SET revoked_at = COALESCE(revoked_at, NEW.disabled_at)
             WHERE user_id = NEW.id;
            RETURN NEW;
        END
        $$;""",
    )
    for statement in statements:
        op.execute(statement)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION icuhub_disable_end_user(p_tenant_id uuid, p_user_id uuid)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
        DECLARE
            v_changed boolean;
        BEGIN
            -- Local account is always the first lock; the AFTER trigger then reuses this lock.
            PERFORM a.id FROM local_account AS a WHERE a.user_id = p_user_id FOR UPDATE;
            WITH target AS (
                UPDATE end_user SET disabled_at = now()
                 WHERE id = p_user_id AND tenant_id = p_tenant_id AND disabled_at IS NULL
                RETURNING id
            ), disabled_connections AS (
                UPDATE connection SET status = 'disabled' WHERE owner_user_id IN (SELECT id FROM target)
            )
            SELECT EXISTS (SELECT 1 FROM target) INTO v_changed;
            RETURN v_changed;
        END
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER local_user_disabled_revokes_access
        AFTER UPDATE OF disabled_at ON end_user FOR EACH ROW
        WHEN (NEW.disabled_at IS NOT NULL AND OLD.disabled_at IS NULL)
        EXECUTE FUNCTION icuhub_local_user_disabled();
        """
    )

    for table in _TABLES:
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
    for signature in _FUNCTIONS:
        op.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC")
    op.execute("REVOKE EXECUTE ON FUNCTION icuhub_local_user_disabled() FROM PUBLIC")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'icuhub_app') THEN
                REVOKE ALL ON local_account, local_auth_token, local_browser_session, local_auth_throttle
                    FROM icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_account_by_email(text) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_signup(text, text, text, text, timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_verification_resend(text, text, timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_verification_consume(text, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_recovery_request(text, text, timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_recovery_consume(text, text, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_account_disable(uuid, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_browser_session_create(uuid, text, text, timestamptz, timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_browser_session_lookup(text, timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_browser_session_rotate(text, text, text, timestamptz, timestamptz, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_browser_session_revoke(text, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_throttle_acquire(text[], integer, integer, integer, timestamptz) TO icuhub_app;
                GRANT EXECUTE ON FUNCTION icuhub_local_throttle_clear(text[]) TO icuhub_app;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS local_user_disabled_revokes_access ON end_user")
    op.execute("DROP FUNCTION IF EXISTS icuhub_local_user_disabled()")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION icuhub_disable_end_user(p_tenant_id uuid, p_user_id uuid)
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
    for signature in reversed(_FUNCTIONS):
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    for table in reversed(_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
