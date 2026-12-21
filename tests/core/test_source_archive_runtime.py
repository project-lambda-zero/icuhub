"""Tenant, allowed-operation, and policy checks for binary source materialization."""

from __future__ import annotations

import asyncio
import importlib
import io
import uuid
import zipfile
from typing import Any, cast

import pytest

from icuhub.api.problems import map_exception
from icuhub.connectors.bitbucket_cloud import BitbucketCloud
from icuhub.connectors.generic_git import GenericGit
from icuhub.core.auth_types import Caller
from icuhub.core.runtime import ConnectorRuntime
from icuhub.kit.connector import operation
from icuhub.kit.errors import BudgetExhausted, ConfigError, PermissionDenied
from icuhub.kit.source import (
    SOURCE_ARCHIVE_OPERATION,
    SourceArchive,
    SourceArchiveMetadata,
    SourceArchiveRequest,
    build_source_archive,
)
from icuhub.kit.testing import RouteTransport
from icuhub.storage.models import Connection, PolicyRule

SHA = "e" * 40
URL = "https://scm.example/group/project.git"


def _zip() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("README.md", "source\n")
    return output.getvalue()


ZIP = _zip()


class _ArchiveConnector(GenericGit):
    kind = "archive_test"

    @operation(
        SOURCE_ARCHIVE_OPERATION,
        input_model=SourceArchiveRequest,
        output_model=SourceArchiveMetadata,
        capability="SourceControl",
        binary=True,
    )
    async def source_archive(self, args: SourceArchiveRequest) -> SourceArchive:
        return build_source_archive(ZIP, resolved_ref=SHA, repository=URL)


class _Runtime(ConnectorRuntime):
    def __init__(
        self,
        connection: Connection,
        rules: list[PolicyRule],
        *,
        connector_class: Any = _ArchiveConnector,
        transport: Any = None,
        broker: Any = None,
    ) -> None:
        super().__init__(
            broker=cast(Any, object()) if broker is None else broker,
            settings=None,
            registry={connector_class.kind: connector_class},
            transport=transport,
        )
        self._row = connection
        self._policy_rules = rules

    async def _connection(self, session: Any, caller: Caller, connection_id: uuid.UUID) -> Connection:
        del session
        if (
            caller.tenant_id != self._row.tenant_id
            or caller.user_id != self._row.owner_user_id
            or connection_id != self._row.id
            or not caller.allows_connection(connection_id)
        ):
            raise ConfigError("connection not found")
        return self._row

    async def _rules(self, session: Any, tenant_id: uuid.UUID) -> list[PolicyRule]:
        del session
        assert tenant_id == self._row.tenant_id
        return self._policy_rules


def _connection(tenant_id: uuid.UUID, allowed_operations: list[str] | None = None) -> Connection:
    return Connection(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        owner_user_id=uuid.uuid4(),
        kind=_ArchiveConnector.kind,
        slug="archive",
        display_name="Archive",
        config_json={"base_url": URL},
        egress_class="vendor_tenant",
        allowed_operations=allowed_operations,
        status="active",
        quarantine_reason=None,
    )


def _caller(connection: Connection, *, tenant_id: uuid.UUID | None = None) -> Caller:
    return Caller(
        id="caller",
        tenant_id=tenant_id or connection.tenant_id,
        user_id=connection.owner_user_id,
        roles=frozenset({"operator"}),
    )


@pytest.fixture
def audit_stubs(monkeypatch: pytest.MonkeyPatch) -> tuple[list[dict[str, Any]], list[Any]]:
    audits: list[dict[str, Any]] = []
    events: list[Any] = []

    async def audit(session: Any, tenant_id: uuid.UUID, **kwargs: Any) -> None:
        del session, tenant_id
        audits.append(kwargs)

    async def event(session: Any, tenant_id: uuid.UUID, value: Any) -> None:
        del session, tenant_id
        events.append(value)

    module = importlib.import_module("icuhub.core.runtime")
    monkeypatch.setattr(module, "audit_append", audit)
    monkeypatch.setattr(module, "add_event", event)
    return audits, events


def test_materialize_source_succeeds_through_runtime(audit_stubs: tuple[list[Any], list[Any]]) -> None:
    tenant_id = uuid.uuid4()
    connection = _connection(tenant_id, [SOURCE_ARCHIVE_OPERATION])
    runtime = _Runtime(connection, [])
    caller = _caller(connection)

    archive = asyncio.run(
        runtime.materialize_source(cast(Any, object()), caller, connection.id, SourceArchiveRequest())
    )

    assert archive.content == ZIP
    audits, events = audit_stubs
    assert audits[0]["operation"] == SOURCE_ARCHIVE_OPERATION
    assert audits[0]["status"] == "succeeded"
    assert len(events) == 1


def test_materialize_source_enforces_allowed_operations() -> None:
    tenant_id = uuid.uuid4()
    connection = _connection(tenant_id, [])
    runtime = _Runtime(connection, [])

    with pytest.raises(PermissionDenied, match="not enabled"):
        asyncio.run(
            runtime.materialize_source(cast(Any, object()), _caller(connection), connection.id, SourceArchiveRequest())
        )


def test_materialize_source_enforces_policy_and_audits_denial(
    audit_stubs: tuple[list[dict[str, Any]], list[Any]],
) -> None:
    tenant_id = uuid.uuid4()
    connection = _connection(tenant_id)
    rule = PolicyRule(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        priority=1,
        name="deny archives",
        match_json={"operations": [SOURCE_ARCHIVE_OPERATION]},
        decision="deny",
        auto_execute_enabled=False,
        approval_ttl_s=86400,
    )
    runtime = _Runtime(connection, [rule])

    with pytest.raises(PermissionDenied, match="denied by policy"):
        asyncio.run(
            runtime.materialize_source(cast(Any, object()), _caller(connection), connection.id, SourceArchiveRequest())
        )
    audits, events = audit_stubs
    assert audits[0]["status"] == "denied"
    assert events == []


def test_materialize_source_rejects_cross_tenant_connection() -> None:
    connection = _connection(uuid.uuid4())
    runtime = _Runtime(connection, [])

    with pytest.raises(ConfigError, match="connection not found"):
        asyncio.run(
            runtime.materialize_source(
                cast(Any, object()), _caller(connection, tenant_id=uuid.uuid4()), connection.id, SourceArchiveRequest()
            )
        )


def test_archive_failures_have_typed_problem_mappings() -> None:
    assert map_exception(PermissionDenied("denied")).status == 403
    assert map_exception(BudgetExhausted("archive cap")).status == 503


def test_bitbucket_archive_uses_public_runtime_and_consumer_connection_selection(
    audit_stubs: tuple[list[dict[str, Any]], list[Any]],
) -> None:
    class Broker:
        async def resolve(self, *args: Any, **kwargs: Any) -> bytes:
            return b"runtime-bitbucket-token"

    connection = _connection(uuid.uuid4(), [SOURCE_ARCHIVE_OPERATION])
    connection.kind = BitbucketCloud.kind
    connection.config_json = {
        "base_url": "https://api.bitbucket.org/2.0",
        "access_token": {"ref": "vault:bitbucket"},
    }
    transport = RouteTransport({
        ("GET", "/2.0/repositories/acme/widgets/commit/main"): {"status": 200, "json": {"hash": SHA}},
        ("GET", f"/acme/widgets/get/{SHA}.zip"): {"status": 200, "content": ZIP},
    })
    runtime = _Runtime(
        connection,
        [],
        connector_class=BitbucketCloud,
        transport=transport,
        broker=Broker(),
    )

    def consumer(selected: bool) -> Caller:
        return Caller(
            id="consumer",
            tenant_id=connection.tenant_id,
            user_id=connection.owner_user_id,
            roles=frozenset({"operator"}),
            kind="consumer",
            audience="icuhub-api",
            scopes=frozenset({"operations:execute"}),
            connection_ids=(connection.id,) if selected else (),
        )

    archive = asyncio.run(
        runtime.materialize_source(
            cast(Any, object()),
            consumer(True),
            connection.id,
            SourceArchiveRequest(repository="acme/widgets", ref="main"),
        )
    )

    assert archive.content == ZIP
    assert archive.repository == "acme/widgets"
    assert archive.resolved_ref == SHA
    assert len(transport.requests) == 2
    audits, events = audit_stubs
    assert audits[0]["operation"] == SOURCE_ARCHIVE_OPERATION
    assert audits[0]["status"] == "succeeded"
    assert len(events) == 1

    with pytest.raises(ConfigError, match="connection not found"):
        asyncio.run(
            runtime.materialize_source(
                cast(Any, object()),
                consumer(False),
                connection.id,
                SourceArchiveRequest(repository="acme/widgets", ref="main"),
            )
        )
    assert len(transport.requests) == 2
