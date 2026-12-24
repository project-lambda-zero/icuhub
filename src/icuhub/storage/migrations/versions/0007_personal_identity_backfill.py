"""Backfill explicit personal owner mappings, quarantine legacy ambiguity, and rewrap bound credentials."""

from __future__ import annotations

import uuid
from typing import Any

import sqlalchemy as sa
from alembic import op

from icuhub.storage._personal_migration import LegacyCredentialMaterial, rewrap_legacy_credentials

revision: str = "0007_personal_identity_backfill"
down_revision: str | None = "0006_personal_identity_expand"
branch_labels: str | None = None
depends_on: str | None = None

_UNMAPPED_OWNER = "unmapped_legacy_owner"
_UNMAPPED_CREDENTIAL = "unmapped_legacy_credential"
_AMBIGUOUS_CREDENTIAL = "ambiguous_legacy_credential"


def _rows(bind: sa.Connection, sql: str, **params: Any) -> list[dict[str, Any]]:
    return [dict(row) for row in bind.execute(sa.text(sql), params).mappings().all()]


def _referenced_credentials(connection: dict[str, Any]) -> list[tuple[uuid.UUID, str]]:
    config = connection["config_json"] or {}
    refs: list[tuple[uuid.UUID, str]] = []
    for field_name, value in config.items():
        if not isinstance(value, dict) or set(value) != {"ref"}:
            continue
        raw = value.get("ref")
        if not isinstance(raw, str) or not raw.startswith("cred:"):
            raise ValueError("malformed legacy credential reference")
        refs.append((uuid.UUID(raw.removeprefix("cred:")), field_name))
    return refs


def upgrade() -> None:
    bind = op.get_bind()
    connections = _rows(
        bind,
        "SELECT id, tenant_id, slug, config_json, status FROM connection",
    )
    invalid_owner = _rows(
        bind,
        """
        SELECT m.connection_id
          FROM personal_connection_owner_map AS m
          JOIN connection AS c ON c.id = m.connection_id
          LEFT JOIN end_user AS u ON u.id = m.owner_user_id
         WHERE u.id IS NULL
            OR u.disabled_at IS NOT NULL
            OR u.tenant_id <> c.tenant_id
            OR NOT EXISTS (
                SELECT 1 FROM user_identity AS i WHERE i.user_id = u.id
            )
         LIMIT 1
        """,
    )
    if invalid_owner:
        raise RuntimeError("personal owner mappings require active issuer/subject users in the connection tenant")
    mapped_rows = _rows(
        bind,
        """
        SELECT c.id, m.owner_user_id
          FROM connection AS c
          JOIN personal_connection_owner_map AS m ON m.connection_id = c.id
          JOIN end_user AS u ON u.id = m.owner_user_id
         WHERE u.tenant_id = c.tenant_id AND u.disabled_at IS NULL
        """,
    )
    owners = {row["id"]: row["owner_user_id"] for row in mapped_rows}
    credentials = {
        row["id"]: row
        for row in _rows(
            bind,
            "SELECT id, tenant_id, kek_id, dek_wrapped, nonce, ciphertext FROM credential",
        )
    }

    claims: dict[uuid.UUID, list[tuple[dict[str, Any], str]]] = {}
    ambiguous: set[uuid.UUID] = set()
    for connection in connections:
        try:
            refs = _referenced_credentials(connection)
        except (ValueError, TypeError):
            ambiguous.add(connection["id"])
            continue
        for credential_id, field_name in refs:
            claims.setdefault(credential_id, []).append((connection, field_name))

    for claimants in claims.values():
        bindings = {(claimant["id"], field_name) for claimant, field_name in claimants}
        if len(bindings) != 1 or len(claimants) != 1:
            ambiguous.update(claimant["id"] for claimant, _field_name in claimants)

    for credential_id, claimants in claims.items():
        credential = credentials.get(credential_id)
        for claimant, _field_name in claimants:
            if credential is None or credential["tenant_id"] != claimant["tenant_id"]:
                ambiguous.add(claimant["id"])

    rewrap: list[LegacyCredentialMaterial] = []
    for credential_id, claimants in claims.items():
        if len(claimants) != 1:
            continue
        connection, field_name = claimants[0]
        credential = credentials.get(credential_id)
        owner_user_id = owners.get(connection["id"])
        if (
            credential is None
            or owner_user_id is None
            or connection["id"] in ambiguous
            or credential["tenant_id"] != connection["tenant_id"]
        ):
            continue
        rewrap.append(
            LegacyCredentialMaterial(
                id=credential_id,
                tenant_id=connection["tenant_id"],
                owner_user_id=owner_user_id,
                connection_id=connection["id"],
                field_name=field_name,
                kek_id=credential["kek_id"],
                dek_wrapped=credential["dek_wrapped"],
                nonce=credential["nonce"],
                ciphertext=credential["ciphertext"],
            )
        )
    rewrapped = rewrap_legacy_credentials(rewrap)

    for connection in connections:
        connection_id = connection["id"]
        owner_user_id = owners.get(connection_id)
        if owner_user_id is None:
            bind.execute(
                sa.text(
                    "UPDATE connection SET owner_user_id = NULL, status = 'disabled', "
                    "quarantine_reason = :reason WHERE id = :id"
                ),
                {"reason": _UNMAPPED_OWNER, "id": connection_id},
            )
        elif connection_id in ambiguous:
            bind.execute(
                sa.text(
                    "UPDATE connection SET owner_user_id = :owner, status = 'disabled', "
                    "quarantine_reason = :reason WHERE id = :id"
                ),
                {"owner": owner_user_id, "reason": _AMBIGUOUS_CREDENTIAL, "id": connection_id},
            )
        else:
            bind.execute(
                sa.text(
                    "UPDATE connection SET owner_user_id = :owner, quarantine_reason = NULL WHERE id = :id"
                ),
                {"owner": owner_user_id, "id": connection_id},
            )

    for credential_id, credential in credentials.items():
        claimants = claims.get(credential_id, [])
        if not claimants:
            bind.execute(
                sa.text(
                    "UPDATE credential SET owner_user_id = NULL, connection_id = NULL, field_name = NULL, "
                    "quarantine_reason = :reason, aad_version = 1 WHERE id = :id"
                ),
                {"reason": _UNMAPPED_CREDENTIAL, "id": credential_id},
            )
            continue
        if len(claimants) != 1:
            bind.execute(
                sa.text(
                    "UPDATE credential SET owner_user_id = NULL, connection_id = NULL, field_name = NULL, "
                    "quarantine_reason = :reason, aad_version = 1 WHERE id = :id"
                ),
                {"reason": _AMBIGUOUS_CREDENTIAL, "id": credential_id},
            )
            continue
        connection, field_name = claimants[0]
        owner_user_id = owners.get(connection["id"])
        reason = None
        if credential_id not in rewrapped:
            reason = _AMBIGUOUS_CREDENTIAL if connection["id"] in ambiguous else _UNMAPPED_OWNER
        material = rewrapped.get(credential_id)
        params = {
            "id": credential_id,
            "owner": owner_user_id if material is not None else None,
            "connection_id": connection["id"],
            "field_name": field_name,
            "reason": reason,
            "aad_version": 2 if material is not None else 1,
        }
        sql = """
            UPDATE credential
               SET owner_user_id = :owner, connection_id = :connection_id, field_name = :field_name,
                   quarantine_reason = :reason, aad_version = :aad_version
        """
        if material is not None:
            sql += ", dek_wrapped = :dek_wrapped, nonce = :nonce, ciphertext = :ciphertext"
            params.update(
                dek_wrapped=material.dek_wrapped,
                nonce=material.nonce,
                ciphertext=material.ciphertext,
            )
        sql += " WHERE id = :id"
        bind.execute(sa.text(sql), params)

    for table in ("action_request", "file_import", "webhook_delivery"):
        bind.execute(
            sa.text(
                f"UPDATE {table} AS record SET owner_user_id = c.owner_user_id "
                "FROM connection AS c WHERE c.id = record.connection_id"
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    migrated = bind.execute(sa.text("SELECT 1 FROM credential WHERE aad_version = 2 LIMIT 1")).first()
    if migrated is not None:
        raise RuntimeError("personal credential rewrap is one-way; restore a pre-migration backup for populated downgrade")
    for table in ("action_request", "file_import", "webhook_delivery", "connection", "credential"):
        bind.execute(sa.text(f"UPDATE {table} SET owner_user_id = NULL"))
    bind.execute(sa.text("UPDATE connection SET quarantine_reason = NULL"))
    bind.execute(
        sa.text(
            "UPDATE credential SET connection_id = NULL, field_name = NULL, quarantine_reason = NULL, "
            "aad_version = NULL"
        )
    )
