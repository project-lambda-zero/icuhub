"""Focused MCP authorization tests for consumer grants and selected connections."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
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
from icuhub.kit.types import ActionSubmission
from icuhub.storage.db import session_scope
from icuhub.storage.models import ActionPlanRow, ActionRequest, Connection, EndUser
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


def _call(caller: Caller, name: str, arguments: dict[str, Any] | None = None) -> types.CallToolResult:
    return asyncio.run(
        _call_tool(_ctx(caller), types.CallToolRequestParams(name=name, arguments=arguments or {}))
    )


def _message(result: types.CallToolResult) -> str:
    return "\n".join(content.text for content in result.content if isinstance(content, types.TextContent))


def _is_error(result: types.CallToolResult) -> bool:
    return bool(getattr(result, "is_error", False))


def _structured(result: types.CallToolResult) -> dict[str, Any]:
    assert _is_error(result) is False, _message(result)
    assert isinstance(result.structured_content, dict)
    return result.structured_content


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


def _seed_action_statuses(fixture: McpConsumerFixture) -> dict[str, uuid.UUID]:
    async def seed() -> dict[str, uuid.UUID]:
        ids = {label: uuid.uuid4() for label in ("older", "newer", "beta", "foreign")}
        foreign_connection_id = uuid.uuid4()
        foreign_user_id = uuid.uuid4()
        now = datetime.now(UTC)

        def request(label: str, connection_id: uuid.UUID, owner_id: uuid.UUID, created_at: datetime) -> ActionRequest:
            return ActionRequest(
                id=ids[label],
                tenant_id=fixture.tenant_id,
                owner_user_id=owner_id,
                connection_id=connection_id,
                action="create_issue",
                classification="write",
                args_json={"summary": "private arguments", "api_token": "secret-argument"},
                args_digest="sha256:" + "b" * 64,
                caller_id="seed",
                correlation_id=f"correlation-{label}",
                idempotency_key=f"key-{label}",
                natural_key=None,
                mode="live",
                state="failed" if label == "newer" else "succeeded",
                decision="allow",
                result_json={"status": "failed", "error": "vendor rejected"}
                if label == "newer"
                else {"status": "succeeded", "result": {"key": label}},
                error_class="VendorRejected" if label == "newer" else None,
                created_at=created_at,
                updated_at=created_at + timedelta(seconds=30),
            )

        async with session_scope(fixture.tenant_id, user_id=fixture.user_id) as session:
            session.add(
                EndUser(
                    id=foreign_user_id,
                    tenant_id=fixture.tenant_id,
                    display_name="Other User",
                    disabled_at=None,
                )
            )
            await session.flush()
            session.add(
                Connection(
                    id=foreign_connection_id,
                    tenant_id=fixture.tenant_id,
                    owner_user_id=foreign_user_id,
                    kind="sample_tracker_core",
                    slug="foreign",
                    display_name="Foreign Sample",
                    config_json={},
                    egress_class="vendor_tenant",
                    allowed_operations=["ping", "create_issue"],
                    status="active",
                    quarantine_reason=None,
                    last_health_at=None,
                    last_health_json=None,
                )
            )
            await session.flush()
            session.add(request("older", fixture.alpha_id, fixture.user_id, now - timedelta(minutes=2)))
            session.add(request("newer", fixture.alpha_id, fixture.user_id, now - timedelta(minutes=1)))
            session.add(request("beta", fixture.beta_id, fixture.user_id, now))
            session.add(request("foreign", foreign_connection_id, foreign_user_id, now))
            await session.flush()
            session.add(
                ActionPlanRow(
                    action_request_id=ids["newer"],
                    tenant_id=fixture.tenant_id,
                    target_ref="sample:issue:new",
                    diff_json={"summary": "safe summary"},
                    preconditions_json={"route_key": "safe-route"},
                    request_json={"authorization": "secret-vendor-request"},
                    idempotency_key="secret-plan-key",
                    plan_hash="a" * 64,
                    changed=True,
                    created_at=now,
                )
            )
        return {**ids, "foreign_connection": foreign_connection_id}

    return asyncio.run(seed())


def test_mcp_list_tools_read_scope_excludes_actions_and_unselected_connections(
    mcp_consumer: McpConsumerFixture,
) -> None:
    caller = mcp_consumer.caller({CONSUMER_READ_SCOPE}, (mcp_consumer.alpha_id,))

    assert _tool_names(caller) == ["alpha.ping"]


def test_mcp_list_tools_write_scope_excludes_reads(mcp_consumer: McpConsumerFixture) -> None:
    caller = mcp_consumer.caller({CONSUMER_WRITE_SCOPE}, (mcp_consumer.alpha_id,))

    assert _tool_names(caller) == ["alpha.create_issue", "alpha.get_action_status", "alpha.list_action_statuses"]


def test_mcp_list_tools_full_consumer_scope_lists_allowed_operations(mcp_consumer: McpConsumerFixture) -> None:
    caller = mcp_consumer.caller({CONSUMER_READ_SCOPE, CONSUMER_WRITE_SCOPE}, (mcp_consumer.alpha_id,))

    assert _tool_names(caller) == [
        "alpha.create_issue",
        "alpha.get_action_status",
        "alpha.list_action_statuses",
        "alpha.ping",
    ]


def test_mcp_tool_discovery_publishes_truthful_output_schemas(mcp_consumer: McpConsumerFixture) -> None:
    caller = mcp_consumer.caller({CONSUMER_READ_SCOPE, CONSUMER_WRITE_SCOPE}, (mcp_consumer.alpha_id,))
    tools = {tool.name: tool for tool in asyncio.run(_list_tools(_ctx(caller), None)).tools}

    ping = tools["alpha.ping"]
    operation_spec = SampleTracker.operations()["ping"]
    assert ping.output_schema == {
        "type": "object",
        "properties": {"result": operation_spec.output_model.model_json_schema()},
        "required": ["result"],
        "additionalProperties": False,
    }
    assert ping.description == "Run the read-only ping operation on alpha."

    create = tools["alpha.create_issue"]
    assert SampleTracker.actions()["create_issue"].output_model is ActionSubmission
    assert create.output_schema == ActionSubmission.model_json_schema()
    assert create.description == (
        "Submit create_issue on alpha through durable policy, approval, and execution gates."
    )

    get_status = tools["alpha.get_action_status"]
    list_statuses = tools["alpha.list_action_statuses"]
    for tool in (get_status, list_statuses):
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False
        assert tool.annotations.open_world_hint is False
        assert tool.description and "durable action" in tool.description
        assert tool.output_schema is not None
    assert set(get_status.output_schema["properties"]) >= {
        "state",
        "result",
        "error_class",
        "correlation_id",
        "created_at",
        "updated_at",
        "plan",
    }
    limit_schema = list_statuses.input_schema["properties"]["limit"]
    assert limit_schema["default"] == 50
    assert limit_schema["maximum"] == 100
    assert list_statuses.output_schema["properties"]["actions"]["maxItems"] == 100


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


def test_mcp_get_action_status_returns_nonsecret_durable_details(mcp_consumer: McpConsumerFixture) -> None:
    ids = _seed_action_statuses(mcp_consumer)
    caller = mcp_consumer.caller({CONSUMER_WRITE_SCOPE}, (mcp_consumer.alpha_id,))

    payload = _structured(_call(caller, "alpha.get_action_status", {"action_id": str(ids["newer"])}))

    assert payload == {
        "id": str(ids["newer"]),
        "connection_id": str(mcp_consumer.alpha_id),
        "action": "create_issue",
        "state": "failed",
        "classification": "write",
        "decision": "allow",
        "args_digest": "sha256:" + "b" * 64,
        "result": {"status": "failed", "error": "vendor rejected"},
        "error_class": "VendorRejected",
        "correlation_id": "correlation-newer",
        "created_at": payload["created_at"],
        "updated_at": payload["updated_at"],
        "plan": {
            "target_ref": "sample:issue:new",
            "diff": {"summary": "safe summary"},
            "preconditions": {"route_key": "safe-route"},
            "plan_hash": "a" * 64,
            "changed": True,
        },
    }
    datetime.fromisoformat(payload["created_at"])
    datetime.fromisoformat(payload["updated_at"])
    serialized = json.dumps(payload)
    assert "secret-argument" not in serialized
    assert "secret-vendor-request" not in serialized
    assert "secret-plan-key" not in serialized
    assert "private arguments" not in serialized


def test_mcp_list_action_statuses_is_bounded_ordered_and_connection_scoped(
    mcp_consumer: McpConsumerFixture,
) -> None:
    ids = _seed_action_statuses(mcp_consumer)
    caller = mcp_consumer.caller({CONSUMER_WRITE_SCOPE}, (mcp_consumer.alpha_id, mcp_consumer.beta_id))

    payload = _structured(_call(caller, "alpha.list_action_statuses"))
    assert [action["id"] for action in payload["actions"]] == [str(ids["newer"]), str(ids["older"])]
    assert payload["actions"][0]["plan"]["diff"] == {"summary": "safe summary"}
    assert payload["actions"][1]["plan"] is None

    bounded = _structured(_call(caller, "alpha.list_action_statuses", {"limit": 1}))
    assert [action["id"] for action in bounded["actions"]] == [str(ids["newer"])]
    for invalid in ({"limit": 0}, {"limit": 101}, {"limit": 1, "connection_id": str(mcp_consumer.beta_id)}):
        denied = _call(caller, "alpha.list_action_statuses", invalid)
        assert _is_error(denied) is True
        assert "invalid action status arguments" in _message(denied)


def test_mcp_action_status_requires_scope_selection_and_personal_ownership(
    mcp_consumer: McpConsumerFixture,
) -> None:
    ids = _seed_action_statuses(mcp_consumer)
    read_only = mcp_consumer.caller({CONSUMER_READ_SCOPE}, (mcp_consumer.alpha_id,))
    denied = _call(read_only, "alpha.get_action_status", {"action_id": str(ids["newer"])})
    assert _is_error(denied) is True
    assert "actions:execute" in _message(denied)

    beta_only = mcp_consumer.caller({CONSUMER_WRITE_SCOPE}, (mcp_consumer.beta_id,))
    hidden = _call(beta_only, "beta.get_action_status", {"action_id": str(ids["newer"])})
    assert _is_error(hidden) is True
    assert "action not found" in _message(hidden)
    beta_actions = _structured(_call(beta_only, "beta.list_action_statuses"))["actions"]
    assert [action["id"] for action in beta_actions] == [str(ids["beta"])]

    foreign = mcp_consumer.caller({CONSUMER_WRITE_SCOPE}, (ids["foreign_connection"],))
    assert _tool_names(foreign) == []
    foreign_denied = _call(foreign, "foreign.get_action_status", {"action_id": str(ids["foreign"])})
    assert _is_error(foreign_denied) is True
    assert "unknown or inactive connection" in _message(foreign_denied)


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
