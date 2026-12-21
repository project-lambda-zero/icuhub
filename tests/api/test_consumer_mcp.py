"""Focused MCP authorization tests for consumer grants and selected connections."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import pytest
from mcp import types
from starlette.requests import Request

import icuhub.api.mcp as mcp_api
from icuhub.api.auth import MCP_CALLER_SCOPE_KEY
from icuhub.api.mcp import CONSUMER_READ_SCOPE, CONSUMER_WRITE_SCOPE, _call_tool, _list_tools
from icuhub.api.problems import AuthenticationError
from icuhub.connectors import CONNECTORS
from icuhub.connectors.bitbucket_cloud import BitbucketCloud
from icuhub.core.auth_types import Caller
from icuhub.storage.db import session_scope
from icuhub.storage.models import Connection
from icuhub.storage.system import bootstrap_end_user
from tests.core.sample.connector import SampleTracker


@dataclass
class McpConsumerFixture:
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    alpha_id: uuid.UUID
    beta_id: uuid.UUID

    def caller(self, scopes: set[str], connection_ids: tuple[uuid.UUID, ...]) -> Caller:
        return Caller(
            id=str(self.user_id),
            tenant_id=self.tenant_id,
            user_id=self.user_id,
            roles=frozenset({"user", "operator"}),
            kind="consumer",
            client_id="aila-test",
            grant_id=uuid.uuid4(),
            audience="icuhub-mcp",
            scopes=frozenset(scopes),
            connection_ids=connection_ids,
        )


def _ctx(caller: Caller | None) -> SimpleNamespace:
    scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": [],
        "state": {},
    }
    if caller is not None:
        scope[MCP_CALLER_SCOPE_KEY] = caller
    return SimpleNamespace(request=Request(scope))


def _tool_names(caller: Caller) -> list[str]:
    result = asyncio.run(_list_tools(_ctx(caller), None))
    return sorted(tool.name for tool in result.tools)


def _call(caller: Caller, name: str) -> types.CallToolResult:
    return asyncio.run(_call_tool(_ctx(caller), types.CallToolRequestParams(name=name, arguments={})))


def _message(result: types.CallToolResult) -> str:
    return "\n".join(content.text for content in result.content if isinstance(content, types.TextContent))


def _is_error(result: types.CallToolResult) -> bool:
    return bool(getattr(result, "is_error", False))


@pytest.fixture
def mcp_consumer(clean_database: None, monkeypatch: pytest.MonkeyPatch) -> Iterator[McpConsumerFixture]:
    assert clean_database is None
    monkeypatch.setitem(CONNECTORS, "sample_tracker_core", SampleTracker)
    monkeypatch.setattr(
        mcp_api,
        "get_services",
        lambda: SimpleNamespace(settings=SimpleNamespace(automation_enabled=False)),
    )

    async def seed() -> McpConsumerFixture:
        user = await bootstrap_end_user("https://idp.example.test", "consumer-mcp-user", "MCP User")
        alpha_id = uuid.uuid4()
        beta_id = uuid.uuid4()
        async with session_scope(user.tenant_id, user_id=user.id) as session:
            for connection_id, slug in ((alpha_id, "alpha"), (beta_id, "beta")):
                session.add(
                    Connection(
                        id=connection_id,
                        tenant_id=user.tenant_id,
                        owner_user_id=user.id,
                        kind="sample_tracker_core",
                        slug=slug,
                        display_name=f"Sample {slug}",
                        config_json={"api_token": {"ref": f"vault:sample/{slug}"}},
                        egress_class="vendor_tenant",
                        allowed_operations=["ping", "create_issue"],
                        status="active",
                        quarantine_reason=None,
                        last_health_at=None,
                        last_health_json=None,
                    )
                )
        return McpConsumerFixture(user.tenant_id, user.id, alpha_id, beta_id)

    yield asyncio.run(seed())


def test_mcp_list_tools_read_scope_excludes_actions_and_unselected_connections(
    mcp_consumer: McpConsumerFixture,
) -> None:
    caller = mcp_consumer.caller({CONSUMER_READ_SCOPE}, (mcp_consumer.alpha_id,))

    assert _tool_names(caller) == ["alpha.ping"]


def test_mcp_list_tools_write_scope_excludes_reads(mcp_consumer: McpConsumerFixture) -> None:
    caller = mcp_consumer.caller({CONSUMER_WRITE_SCOPE}, (mcp_consumer.alpha_id,))

    assert _tool_names(caller) == ["alpha.create_issue"]


def test_mcp_list_tools_full_consumer_scope_lists_allowed_operations(mcp_consumer: McpConsumerFixture) -> None:
    caller = mcp_consumer.caller({CONSUMER_READ_SCOPE, CONSUMER_WRITE_SCOPE}, (mcp_consumer.alpha_id,))

    assert _tool_names(caller) == ["alpha.create_issue", "alpha.ping"]


def test_mcp_empty_connection_selection_denies_every_connection(mcp_consumer: McpConsumerFixture) -> None:
    caller = mcp_consumer.caller({CONSUMER_READ_SCOPE, CONSUMER_WRITE_SCOPE}, ())

    assert _tool_names(caller) == []
    denied = _call(caller, "alpha.ping")
    assert _is_error(denied) is True
    assert "unknown or inactive connection" in _message(denied)


def test_mcp_cannot_call_unselected_connection(mcp_consumer: McpConsumerFixture) -> None:
    caller = mcp_consumer.caller({CONSUMER_READ_SCOPE}, (mcp_consumer.alpha_id,))

    denied = _call(caller, "beta.ping")
    assert _is_error(denied) is True
    assert "unknown or inactive connection" in _message(denied)


def test_mcp_per_call_scope_denies_wrong_operation_class(mcp_consumer: McpConsumerFixture) -> None:
    write_only = mcp_consumer.caller({CONSUMER_WRITE_SCOPE}, (mcp_consumer.alpha_id,))
    read_only = mcp_consumer.caller({CONSUMER_READ_SCOPE}, (mcp_consumer.alpha_id,))

    read_denied = _call(write_only, "alpha.ping")
    assert _is_error(read_denied) is True
    assert "connections:read" in _message(read_denied)

    action_denied = _call(read_only, "alpha.create_issue")
    assert _is_error(action_denied) is True
    assert "actions:execute" in _message(action_denied)


def test_mcp_rejects_missing_request_scoped_consumer_caller() -> None:
    with pytest.raises(AuthenticationError, match="fresh icuhub-mcp consumer token"):
        asyncio.run(_list_tools(_ctx(None), None))


def test_mcp_bitbucket_json_catalog_excludes_binary_archive() -> None:
    operations = mcp_api._json_operations(BitbucketCloud)

    assert set(operations) == {name for name, spec in BitbucketCloud.operations().items() if not spec.binary}
    assert "source_archive" not in operations
    assert BitbucketCloud.actions() == {}


def test_mcp_bitbucket_reads_require_grant_selection_and_exclude_binary_archive(
    mcp_consumer: McpConsumerFixture,
) -> None:
    connection_id = uuid.uuid4()

    async def seed() -> None:
        async with session_scope(mcp_consumer.tenant_id, user_id=mcp_consumer.user_id) as session:
            session.add(
                Connection(
                    id=connection_id,
                    tenant_id=mcp_consumer.tenant_id,
                    owner_user_id=mcp_consumer.user_id,
                    kind=BitbucketCloud.kind,
                    slug="bitbucket",
                    display_name="Personal Bitbucket",
                    config_json={"base_url": "https://api.bitbucket.org/2.0", "access_token": {"ref": "vault:bb"}},
                    egress_class="vendor_tenant",
                    allowed_operations=None,
                    status="active",
                    quarantine_reason=None,
                    last_health_at=None,
                    last_health_json=None,
                )
            )

    asyncio.run(seed())
    caller = mcp_consumer.caller({CONSUMER_READ_SCOPE}, (connection_id,))
    expected = [f"bitbucket.{name}" for name, spec in BitbucketCloud.operations().items() if not spec.binary]

    assert _tool_names(caller) == sorted(expected)
    assert "bitbucket.source_archive" not in _tool_names(caller)

    unselected = mcp_consumer.caller({CONSUMER_READ_SCOPE}, (mcp_consumer.alpha_id,))
    denied = _call(unselected, "bitbucket.get_repository")
    assert _is_error(denied) is True
    assert "unknown or inactive connection" in _message(denied)
