"""Non-database unit coverage for the personal connection owner-map write."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, ClassVar, cast

import pytest

import icuhub.core.connections as connections
from icuhub.core.auth_types import Caller
from icuhub.core.credentials import CredentialBroker
from icuhub.kit.connector import Connector
from icuhub.kit.types import ConnectorConfig
from icuhub.storage.models import Connection


class _UnitConnector(Connector):
    kind: ClassVar[str] = "unit"
    version: ClassVar[str] = "0.1.0"
    display_name: ClassVar[str] = "Unit"
    config_model: ClassVar[type[ConnectorConfig]] = ConnectorConfig
    auth_modes: ClassVar[tuple[str, ...]] = ()
    capabilities: ClassVar[tuple[str, ...]] = ()
    flows: ClassVar[tuple[str, ...]] = ()


class _RecordingSession:
    def __init__(self, owner_map_failure: RuntimeError | None = None) -> None:
        self.connection: Connection | None = None
        self.flushed_connection_ids: list[uuid.UUID] = []
        self.owner_map_calls: list[tuple[uuid.UUID, dict[str, Any]]] = []
        self.owner_map_failure = owner_map_failure
        self.commits = 0

    def add(self, row: Connection) -> None:
        assert self.connection is None
        self.connection = row

    async def flush(self) -> None:
        assert self.connection is not None
        self.flushed_connection_ids.append(self.connection.id)

    async def execute(self, statement: Any, params: dict[str, Any]) -> None:
        normalized_sql = " ".join(str(statement).split())
        assert normalized_sql == (
            "INSERT INTO personal_connection_owner_map (connection_id, owner_user_id) "
            "VALUES (:connection_id, :owner_user_id)"
        )
        assert self.flushed_connection_ids
        self.owner_map_calls.append((self.flushed_connection_ids[-1], params))
        if self.owner_map_failure is not None:
            raise self.owner_map_failure

    async def commit(self) -> None:
        self.commits += 1


def test_owner_map_uses_flushed_connection_and_failure_precedes_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_audit(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(connections, "audit_append", fake_audit)

    async def scenario() -> None:
        tenant_id = uuid.uuid4()
        owner_user_id = uuid.uuid4()
        caller = Caller(id="unit-owner", tenant_id=tenant_id, user_id=owner_user_id, roles=frozenset({"admin"}))

        async def create(session: Any) -> Connection:
            return await connections.create_connection(
                session,
                caller,
                kind="unit",
                slug="unit-connection",
                display_name="Unit connection",
                config={"base_url": "https://unit.example.test"},
                secrets={},
                registry={"unit": _UnitConnector},
                broker=cast(CredentialBroker, object()),
            )

        successful = _RecordingSession()
        connection = await create(successful)
        expected_params = {"connection_id": connection.id, "owner_user_id": owner_user_id}
        assert successful.connection is connection
        assert successful.owner_map_calls == [(connection.id, expected_params)]
        assert successful.flushed_connection_ids == [connection.id, connection.id]
        await successful.commit()
        assert successful.commits == 1

        failure = RuntimeError("forced unit owner-map failure")
        failing = _RecordingSession(failure)
        with pytest.raises(RuntimeError, match="forced unit owner-map failure") as caught:
            await create(failing)
            await failing.commit()
        assert caught.value is failure
        failed_connection = failing.connection
        assert failed_connection is not None
        failed_params = {"connection_id": failed_connection.id, "owner_user_id": owner_user_id}
        assert failing.owner_map_calls == [(failed_connection.id, failed_params)]
        assert failing.flushed_connection_ids == [failed_connection.id]
        assert failing.commits == 0

    asyncio.run(scenario())
