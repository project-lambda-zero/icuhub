"""Non-database coverage for credential catalog creation and source-to-target copying."""

from __future__ import annotations

import asyncio
import os
import uuid
from pathlib import Path
from typing import Any, ClassVar

import pytest

import icuhub.core.connections as connections
from icuhub.core.auth_types import Caller
from icuhub.core.connections import create_connection
from icuhub.core.credentials import CredentialBroker, FileKek
from icuhub.kit.connector import Connector
from icuhub.kit.errors import ConfigError
from icuhub.kit.types import ConnectorConfig, SecretRef
from icuhub.storage.models import Connection, Credential


class _UnitConfig(ConnectorConfig):
    api_token: SecretRef


class _UnitConnector(Connector):
    kind: ClassVar[str] = "unit"
    version: ClassVar[str] = "0.1.0"
    display_name: ClassVar[str] = "Unit"
    config_model: ClassVar[type[ConnectorConfig]] = _UnitConfig
    auth_modes: ClassVar[tuple[str, ...]] = ()
    capabilities: ClassVar[tuple[str, ...]] = ()
    flows: ClassVar[tuple[str, ...]] = ()


class _Result:
    def __init__(self, row: Credential | None) -> None:
        self._row = row

    def scalar_one_or_none(self) -> Credential | None:
        return self._row


class _Session:
    def __init__(self) -> None:
        self.connections: list[Connection] = []
        self.credentials: dict[uuid.UUID, Credential] = {}
        self.owner_maps: list[tuple[uuid.UUID, uuid.UUID]] = []
        self.query_result: Credential | None = None

    def add(self, row: Connection | Credential) -> None:
        if isinstance(row, Connection):
            self.connections.append(row)
        else:
            self.credentials[row.id] = row

    async def flush(self) -> None:
        return None

    async def execute(self, statement: Any, params: dict[str, Any] | None = None) -> _Result:
        normalized_sql = " ".join(str(statement).split())
        if normalized_sql.startswith("INSERT INTO personal_connection_owner_map"):
            assert params is not None
            self.owner_maps.append((params["connection_id"], params["owner_user_id"]))
            return _Result(None)
        return _Result(self.query_result)


async def _create(
    session: _Session,
    broker: CredentialBroker,
    caller: Caller,
    slug: str,
    **overrides: Any,
) -> Connection:
    kwargs: dict[str, Any] = {
        "kind": "unit",
        "slug": slug,
        "display_name": slug,
        "config": {"base_url": "https://unit.example.test"},
        "secrets": {"api_token": "unit-secret"},
        "registry": {"unit": _UnitConnector},
        "broker": broker,
    }
    kwargs.update(overrides)
    return await create_connection(session, caller, **kwargs)  # type: ignore[arg-type]


def test_reuse_decrypts_source_and_encrypts_a_distinct_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake_audit(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(connections, "audit_append", fake_audit)

    async def scenario() -> None:
        session = _Session()
        key_path = tmp_path / "kek"
        key_path.write_bytes(os.urandom(32))
        if os.name == "posix":
            key_path.chmod(0o600)
        broker = CredentialBroker(FileKek(key_path))
        tenant_id = uuid.uuid4()
        owner_user_id = uuid.uuid4()
        caller = Caller(id="unit-owner", tenant_id=tenant_id, user_id=owner_user_id, roles=frozenset({"admin"}))

        source_connection = await _create(session, broker, caller, "source")
        source = next(row for row in session.credentials.values() if row.connection_id == source_connection.id)
        assert source.name == "unit.api_token"
        source_snapshot = (source.kek_id, source.dek_wrapped, source.nonce, source.ciphertext)

        session.query_result = source
        target_connection = await _create(
            session,
            broker,
            caller,
            "target",
            secrets={},
            credential_ids={"api_token": source.id},
            secret_names={"api_token": "Target rename must not win"},
        )
        target = next(row for row in session.credentials.values() if row.connection_id == target_connection.id)
        assert target.id != source.id
        assert target_connection.config_json["api_token"] == {"ref": f"cred:{target.id}"}
        assert target.name == source.name
        assert target.connection_id == target_connection.id
        assert target.field_name == "api_token"
        assert target.aad_version == 2
        assert (source.kek_id, source.dek_wrapped, source.nonce, source.ciphertext) == source_snapshot

        session.query_result = target
        target_secret = await broker.resolve(
            tenant_id,
            SecretRef(ref=f"cred:{target.id}"),
            owner_user_id=owner_user_id,
            connection_id=target_connection.id,
            field_name="api_token",
            session=session,  # type: ignore[arg-type]
        )
        session.query_result = source
        source_secret = await broker.resolve(
            tenant_id,
            SecretRef(ref=f"cred:{source.id}"),
            owner_user_id=owner_user_id,
            connection_id=source_connection.id,
            field_name="api_token",
            session=session,  # type: ignore[arg-type]
        )
        assert target_secret == source_secret == b"unit-secret"

        named_connection = await _create(
            session,
            broker,
            caller,
            "named",
            secret_names={"api_token": "Human-readable token"},
        )
        named = next(row for row in session.credentials.values() if row.connection_id == named_connection.id)
        assert named.name == "Human-readable token"

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "overrides",
    [
        {"secrets": {}, "credential_ids": {"unknown": uuid.uuid4()}},
        {"credential_ids": {"api_token": uuid.uuid4()}},
        {"config": {"base_url": "https://unit.example.test", "api_token": {"ref": "cred:injected"}}},
    ],
    ids=("unknown-field", "raw-existing-conflict", "config-injection"),
)
def test_create_rejects_ambiguous_or_injected_secrets_before_insert(
    tmp_path: Path, overrides: dict[str, Any]
) -> None:
    async def scenario() -> None:
        session = _Session()
        key_path = tmp_path / "kek"
        key_path.write_bytes(os.urandom(32))
        if os.name == "posix":
            key_path.chmod(0o600)
        broker = CredentialBroker(FileKek(key_path))
        caller = Caller(
            id="unit-owner",
            tenant_id=uuid.uuid4(),
            user_id=uuid.uuid4(),
            roles=frozenset({"admin"}),
        )
        with pytest.raises(ConfigError):
            await _create(session, broker, caller, "invalid", **overrides)
        assert session.connections == []
        assert session.credentials == {}
        assert session.owner_maps == []

    asyncio.run(scenario())
