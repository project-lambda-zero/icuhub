"""Migration 0001 upgrade, downgrade, and re-upgrade on a freshly reset database."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import text

from icuhub.__main__ import main
from icuhub.core.credentials import CredentialBroker, FileKek, _legacy_credential_associated_data
from icuhub.kit.types import SecretRef
from icuhub.settings import get_settings
from icuhub.storage.db import create_engine, session_scope

_APPLICATION_TABLE_COUNT = 43


async def _public_tables(url: str) -> list[str]:
    engine = create_engine(url)
    try:
        async with engine.connect() as connection:
            result = await connection.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename")
            )
            return list(result.scalars())
    finally:
        await engine.dispose()


async def _version_state(url: str) -> tuple[int, list[str]]:
    engine = create_engine(url)
    try:
        async with engine.connect() as connection:
            width = (
                await connection.execute(
                    text(
                        "SELECT character_maximum_length FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = 'alembic_version' "
                        "AND column_name = 'version_num'"
                    )
                )
            ).scalar_one()
            versions = list((await connection.execute(text("SELECT version_num FROM alembic_version"))).scalars())
            return int(width), versions
    finally:
        await engine.dispose()


def test_0015_widens_revision_column_before_runtime_grant(monkeypatch: pytest.MonkeyPatch) -> None:
    migration = importlib.import_module(
        "icuhub.storage.migrations.versions.0015_personal_owner_map_runtime_insert"
    )
    operations: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def alter_column(*args: Any, **kwargs: Any) -> None:
        operations.append(("alter_column", args, kwargs))

    def execute(statement: str) -> None:
        operations.append(("execute", (statement,), {}))

    monkeypatch.setattr(migration.op, "alter_column", alter_column)
    monkeypatch.setattr(migration.op, "execute", execute)
    migration.upgrade()

    assert [operation[0] for operation in operations] == ["alter_column", "execute"]
    _, args, kwargs = operations[0]
    assert args == ("alembic_version", "version_num")
    assert kwargs["existing_type"].length == 32
    assert kwargs["type_"].length == 128
    assert kwargs["nullable"] is False
    assert "GRANT INSERT ON personal_connection_owner_map" in operations[1][1][0]

    operations.clear()
    migration.downgrade()
    assert [operation[0] for operation in operations] == ["execute"]
    assert "REVOKE INSERT ON personal_connection_owner_map" in operations[0][1][0]


def test_0015_upgrade_from_0013_stores_long_revision_without_narrowing_on_downgrade(
    owner_database_url: str,
    alembic_config: Config,
    reset_schema: Callable[[str], None],
) -> None:
    reset_schema(owner_database_url)
    command.upgrade(alembic_config, "0013_local_authentication")
    assert asyncio.run(_version_state(owner_database_url)) == (32, ["0013_local_authentication"])

    command.upgrade(alembic_config, "0015_personal_owner_map_runtime_insert")
    assert asyncio.run(_version_state(owner_database_url)) == (128, ["0015_personal_owner_map_runtime_insert"])

    command.downgrade(alembic_config, "0014_consumer_browser_onboarding")
    assert asyncio.run(_version_state(owner_database_url)) == (128, ["0014_consumer_browser_onboarding"])


def test_upgrade_downgrade_upgrade_round_trip(
    owner_database_url: str,
    alembic_config: Config,
    reset_schema: Callable[[str], None],
) -> None:
    reset_schema(owner_database_url)

    command.upgrade(alembic_config, "head")
    upgraded = asyncio.run(_public_tables(owner_database_url))
    assert len(upgraded) == _APPLICATION_TABLE_COUNT + 1  # application tables plus alembic_version

    command.downgrade(alembic_config, "base")
    assert asyncio.run(_public_tables(owner_database_url)) == ["alembic_version"]

    command.upgrade(alembic_config, "head")
    assert asyncio.run(_public_tables(owner_database_url)) == upgraded


def test_personal_backfill_quarantines_unmapped_legacy_rows(
    owner_database_url: str,
    alembic_config: Config,
    reset_schema: Callable[[str], None],
) -> None:
    reset_schema(owner_database_url)
    command.upgrade(alembic_config, "0005_action_natural_key")
    tenant_id, connection_id, credential_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    async def seed_legacy_rows() -> None:
        engine = create_engine(owner_database_url)
        try:
            async with engine.begin() as connection:
                await connection.execute(
                    text("INSERT INTO tenant (id, slug, display_name) VALUES (:id, :slug, :display_name)"),
                    {"id": tenant_id, "slug": f"legacy-{tenant_id.hex[:8]}", "display_name": "Legacy"},
                )
                await connection.execute(
                    text(
                        "INSERT INTO connection (id, tenant_id, kind, slug, display_name, config_json) "
                        "VALUES (:id, :tenant_id, 'sample', 'legacy', 'Legacy', '{}'::jsonb)"
                    ),
                    {"id": connection_id, "tenant_id": tenant_id},
                )
                await connection.execute(
                    text(
                        "INSERT INTO credential (id, tenant_id, name, kek_id, dek_wrapped, nonce, ciphertext) "
                        "VALUES (:id, :tenant_id, 'legacy-token', 'legacy-kek', :dek, :nonce, :ciphertext)"
                    ),
                    {
                        "id": credential_id,
                        "tenant_id": tenant_id,
                        "dek": b"legacy-wrapped-dek",
                        "nonce": b"legacy-nonce",
                        "ciphertext": b"legacy-ciphertext",
                    },
                )
        finally:
            await engine.dispose()

    asyncio.run(seed_legacy_rows())
    command.upgrade(alembic_config, "head")

    async def migrated_rows() -> tuple[dict[str, Any], dict[str, Any]]:
        engine = create_engine(owner_database_url)
        try:
            async with engine.connect() as connection:
                migrated_connection = dict(
                    (
                        await connection.execute(
                            text(
                                "SELECT status, quarantine_reason, owner_user_id FROM connection "
                                "WHERE id = :id"
                            ),
                            {"id": connection_id},
                        )
                    )
                    .mappings()
                    .one()
                )
                migrated_credential = dict(
                    (
                        await connection.execute(
                            text(
                                "SELECT owner_user_id, connection_id, field_name, quarantine_reason, aad_version "
                                "FROM credential WHERE id = :id"
                            ),
                            {"id": credential_id},
                        )
                    )
                    .mappings()
                    .one()
                )
                return migrated_connection, migrated_credential
        finally:
            await engine.dispose()

    connection_row, credential_row = asyncio.run(migrated_rows())
    assert connection_row["status"] == "disabled"
    assert connection_row["quarantine_reason"] is not None
    assert connection_row["owner_user_id"] is None
    assert credential_row["owner_user_id"] is None
    assert credential_row["connection_id"] is None
    assert credential_row["field_name"] is None
    assert credential_row["quarantine_reason"] is not None
    assert credential_row["aad_version"] == 1


def test_staged_owner_mapping_rewraps_and_preserves_legacy_credential_access(
    owner_database_url: str,
    app_database_url: str,
    alembic_config: Config,
    reset_schema: Callable[[str], None],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_schema(owner_database_url)
    command.upgrade(alembic_config, "0005_action_natural_key")
    tenant_id, connection_id, credential_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    key_path = tmp_path / "migration-kek"
    key_path.write_bytes(os.urandom(32))
    key_path.chmod(0o600)
    issuer, subject = "https://issuer.example.test", "legacy-owner-subject"

    async def seed_legacy_credential() -> None:
        kek = FileKek(key_path)
        kek_id = kek.kek_id(tenant_id)
        old_aad = _legacy_credential_associated_data(tenant_id, credential_id, kek_id)
        old_dek = os.urandom(32)
        wrapped = await kek.wrap(old_dek, tenant_id=tenant_id, aad=old_aad)
        nonce = os.urandom(12)
        ciphertext = AESGCM(old_dek).encrypt(nonce, b"legacy-secret", old_aad)
        engine = create_engine(owner_database_url)
        try:
            async with engine.begin() as connection:
                await connection.execute(
                    text("INSERT INTO tenant (id, slug, display_name) VALUES (:id, :slug, 'Legacy')"),
                    {"id": tenant_id, "slug": f"mapped-{tenant_id.hex[:8]}"},
                )
                await connection.execute(
                    text(
                        "INSERT INTO connection (id, tenant_id, kind, slug, display_name, config_json) "
                        "VALUES (:id, :tenant_id, 'sample', 'mapped', 'Mapped', CAST(:config AS jsonb))"
                    ),
                    {
                        "id": connection_id,
                        "tenant_id": tenant_id,
                        "config": json.dumps({"api_token": {"ref": f"cred:{credential_id}"}}),
                    },
                )
                await connection.execute(
                    text(
                        "INSERT INTO credential (id, tenant_id, name, kek_id, dek_wrapped, nonce, ciphertext) "
                        "VALUES (:id, :tenant_id, 'legacy-token', :kek_id, :dek, :nonce, :ciphertext)"
                    ),
                    {
                        "id": credential_id,
                        "tenant_id": tenant_id,
                        "kek_id": kek_id,
                        "dek": wrapped,
                        "nonce": nonce,
                        "ciphertext": ciphertext,
                    },
                )
        finally:
            await engine.dispose()

    asyncio.run(seed_legacy_credential())
    monkeypatch.setenv("ICUHUB_DATABASE_URL", owner_database_url)
    monkeypatch.setenv("ICUHUB_KEK_PROVIDER", "file")
    monkeypatch.setenv("ICUHUB_KEK_FILE_PATH", str(key_path))
    get_settings.cache_clear()
    try:
        assert main(["migrate", "--to", "0006_personal_identity_expand"]) == 0
        owner_map = tmp_path / "owners.json"
        owner_map.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "mappings": [
                        {
                            "connection_id": str(connection_id),
                            "oidc_issuer": issuer,
                            "oidc_subject": subject,
                            "display_name": "Legacy Owner",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        assert main(["migrate", "--owner-map", str(owner_map)]) == 0

        async def set_user_disabled(disabled: bool) -> None:
            engine = create_engine(owner_database_url)
            try:
                async with engine.begin() as connection:
                    await connection.execute(
                        text("UPDATE end_user SET disabled_at = CASE WHEN :disabled THEN now() ELSE NULL END"),
                        {"disabled": disabled},
                    )
            finally:
                await engine.dispose()

        asyncio.run(set_user_disabled(True))
        with pytest.raises(RuntimeError, match="active issuer/subject users"):
            main(["migrate", "--to", "0007_personal_identity_backfill"])
        asyncio.run(set_user_disabled(False))
        assert main(["migrate", "--to", "head"]) == 0

        async def resolve_migrated_credential() -> tuple[bytes, str, int]:
            owner_engine = create_engine(owner_database_url)
            try:
                async with owner_engine.connect() as connection:
                    row = (
                        await connection.execute(
                            text(
                                "SELECT c.owner_user_id, c.status, c.quarantine_reason, r.aad_version "
                                "FROM connection AS c JOIN credential AS r ON r.connection_id = c.id "
                                "WHERE c.id = :id"
                            ),
                            {"id": connection_id},
                        )
                    ).one()
                    owner_id = row.owner_user_id
                    assert row.status == "active"
                    assert row.quarantine_reason is None
                    aad_version = row.aad_version
            finally:
                await owner_engine.dispose()

            app_engine = create_engine(app_database_url)
            try:
                broker = CredentialBroker(FileKek(key_path), engine=app_engine)
                async with session_scope(tenant_id, user_id=owner_id, engine=app_engine) as session:
                    secret = await broker.resolve(
                        tenant_id,
                        SecretRef(ref=f"cred:{credential_id}"),
                        owner_user_id=owner_id,
                        connection_id=connection_id,
                        field_name="api_token",
                        session=session,
                    )
                return secret, str(owner_id), aad_version
            finally:
                await app_engine.dispose()

        secret, owner_id, aad_version = asyncio.run(resolve_migrated_credential())
        assert secret == b"legacy-secret"
        assert uuid.UUID(owner_id) != uuid.UUID(int=0)
        assert aad_version == 2
    finally:
        get_settings.cache_clear()
