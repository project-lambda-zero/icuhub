"""Explicit, non-secret owner bootstrap for the staged 0006 to 0007 migration."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from icuhub.settings import get_settings
from icuhub.storage.db import create_engine

__all__ = ["OwnerMapError", "bootstrap_owner_mappings"]

_STAGE_REVISION = "0006_personal_identity_expand"


class OwnerMapError(RuntimeError):
    """The staged owner map is invalid or cannot be applied safely."""


class OwnerMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connection_id: uuid.UUID
    oidc_issuer: str = Field(min_length=1, max_length=2048)
    oidc_subject: str = Field(min_length=1, max_length=1024)
    display_name: str = Field(min_length=1, max_length=200)

    @field_validator("oidc_issuer", "oidc_subject", "display_name")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("value must not be blank")
        return value


class OwnerMapFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    mappings: list[OwnerMapping] = Field(min_length=1, max_length=10000)


def _load(path: Path) -> OwnerMapFile:
    try:
        return OwnerMapFile.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValidationError) as exc:
        raise OwnerMapError(f"unable to load owner map: {type(exc).__name__}") from exc


async def _validate_active_mapped_users(connection: AsyncConnection) -> None:
    invalid = (
        await connection.execute(
            text(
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
                """
            )
        )
    ).first()
    if invalid is not None:
        raise OwnerMapError("every mapped owner must be an active issuer/subject user in the connection tenant")


async def _apply(connection: AsyncConnection, owner_map: OwnerMapFile) -> int:
    versions = list((await connection.execute(text("SELECT version_num FROM alembic_version"))).scalars())
    if versions != [_STAGE_REVISION]:
        raise OwnerMapError(f"owner mapping requires database revision {_STAGE_REVISION}")

    seen: set[uuid.UUID] = set()
    applied = 0
    for mapping in owner_map.mappings:
        if mapping.connection_id in seen:
            raise OwnerMapError("a connection may appear only once in the owner map")
        seen.add(mapping.connection_id)

        row = (
            await connection.execute(
                text("SELECT tenant_id FROM connection WHERE id = :id FOR UPDATE"),
                {"id": mapping.connection_id},
            )
        ).first()
        if row is None:
            raise OwnerMapError("owner map references a connection that does not exist")
        tenant_id = row.tenant_id

        identity = (
            await connection.execute(
                text(
                    """
                    SELECT u.id, u.tenant_id, u.disabled_at
                      FROM user_identity AS i
                      JOIN end_user AS u ON u.id = i.user_id
                     WHERE i.oidc_issuer = :issuer AND i.oidc_subject = :subject
                     FOR UPDATE OF u
                    """
                ),
                {"issuer": mapping.oidc_issuer, "subject": mapping.oidc_subject},
            )
        ).first()
        if identity is None:
            owner_id = uuid.uuid4()
            await connection.execute(
                text(
                    """
                    INSERT INTO end_user (id, tenant_id, display_name, roles, groups, disabled_at)
                    VALUES (
                        :id, :tenant_id, :display_name,
                        ARRAY['user', 'operator']::text[], '{}'::text[], NULL
                    )
                    """
                ),
                {
                    "id": owner_id,
                    "tenant_id": tenant_id,
                    "display_name": mapping.display_name.strip(),
                },
            )
            await connection.execute(
                text(
                    """
                    INSERT INTO user_identity (id, user_id, oidc_issuer, oidc_subject)
                    VALUES (:id, :user_id, :issuer, :subject)
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "user_id": owner_id,
                    "issuer": mapping.oidc_issuer,
                    "subject": mapping.oidc_subject,
                },
            )
        else:
            if identity.disabled_at is not None or identity.tenant_id != tenant_id:
                raise OwnerMapError("mapped issuer/subject must identify an active user in the connection tenant")
            owner_id = identity.id

        existing = (
            await connection.execute(
                text("SELECT owner_user_id FROM personal_connection_owner_map WHERE connection_id = :id FOR UPDATE"),
                {"id": mapping.connection_id},
            )
        ).scalar_one_or_none()
        if existing is not None and existing != owner_id:
            raise OwnerMapError("an existing connection owner mapping cannot be changed")
        if existing is None:
            await connection.execute(
                text(
                    """
                    INSERT INTO personal_connection_owner_map (connection_id, owner_user_id)
                    VALUES (:connection_id, :owner_user_id)
                    """
                ),
                {"connection_id": mapping.connection_id, "owner_user_id": owner_id},
            )
        applied += 1

    await _validate_active_mapped_users(connection)
    return applied


async def bootstrap_owner_mappings(path: str | Path, *, database_url: str | None = None) -> int:
    """Create or validate active OIDC users and atomically map legacy connections at revision 0006."""
    owner_map = _load(Path(path))
    selected_url = database_url or get_settings().database_url
    if not selected_url:
        raise OwnerMapError("ICUHUB_DATABASE_URL is required for owner mapping")
    engine = create_engine(selected_url)
    try:
        async with engine.begin() as connection:
            return await _apply(connection, owner_map)
    finally:
        await engine.dispose()
