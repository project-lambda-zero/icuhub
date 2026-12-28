"""Cast browser-session CSRF hashes to the functions' declared text result type."""

from __future__ import annotations

from alembic import op

revision: str = "0018_local_browser_session_csrf_contract"
down_revision: str | None = "0017_empty_full_grants"
branch_labels: str | None = None
depends_on: str | None = None

_SESSION_COLUMNS = """
    session_id uuid, account_id uuid, user_id uuid, tenant_id uuid, email text, display_name text,
    roles text[], groups text[], csrf_hash text, created_at timestamptz, last_seen_at timestamptz,
    expires_at timestamptz, idle_expires_at timestamptz
"""
_SIGNATURES = (
    "icuhub_local_browser_session_create(uuid, text, text, timestamptz, timestamptz, timestamptz)",
    "icuhub_local_browser_session_lookup(text, timestamptz, timestamptz)",
    "icuhub_local_browser_session_rotate(text, text, text, timestamptz, timestamptz, timestamptz)",
)


def _create_functions(*, cast_csrf_hash: bool) -> None:
    csrf_hash = "s.csrf_hash::text" if cast_csrf_hash else "s.csrf_hash"
    statements = (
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
                       a.email::text, u.display_name::text, u.roles, u.groups, {csrf_hash},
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
                       a.email::text, u.display_name::text, u.roles, u.groups, {csrf_hash},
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
                       a.email::text, u.display_name::text, u.roles, u.groups, {csrf_hash},
                       s.created_at, s.last_seen_at, s.expires_at, s.idle_expires_at
                  FROM local_browser_session AS s
                  JOIN end_user AS u ON u.id = s.user_id
                  JOIN local_account AS a ON a.id = s.account_id
                 WHERE s.id = v_session_id;
        END
        $$;""",
    )
    for statement in statements:
        op.execute(statement)


def _replace_functions(*, cast_csrf_hash: bool) -> None:
    for signature in _SIGNATURES:
        op.execute(f"DROP FUNCTION {signature}")
    _create_functions(cast_csrf_hash=cast_csrf_hash)
    for signature in _SIGNATURES:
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
    _replace_functions(cast_csrf_hash=True)


def downgrade() -> None:
    _replace_functions(cast_csrf_hash=False)
