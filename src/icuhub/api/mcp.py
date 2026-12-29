"""MCP surface at ``/mcp``: tools are connection operations and actions.

Tool names are ``<connection.slug>.<operation>``. Reads map to ``run_operation``; writes map
to ``submit_action`` and return ``pending_approval`` as a normal result, not an error.
Authentication consumes one consumer token at the HTTP ingress and the handler reuses
that request-scoped caller for the message (including the transport's visibility check).
"""

from __future__ import annotations

import inspect
import json
import uuid
from typing import Any

from mcp import types
from mcp.server.context import ServerRequestContext  # type: ignore[attr-defined]
from mcp.server.lowlevel.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.api.auth import MCP_CALLER_SCOPE_KEY
from icuhub.api.problems import AuthenticationError
from icuhub.connectors import CONNECTORS
from icuhub.core.actions import (
    ACTION_STATUS_LIMIT_MAX,
    ActionStatus,
    get_action_status,
    list_action_statuses,
    submit_action,
)
from icuhub.core.auth_types import Caller
from icuhub.core.connections import list_connections, owner_predicates, require_personal_owner
from icuhub.core.policy import PolicyInput, effective_outcome, evaluate
from icuhub.core.services import get_services
from icuhub.kit.connector import Connector
from icuhub.kit.errors import NotFound
from icuhub.kit.manifest import operation_input_schema, operation_output_schema
from icuhub.kit.types import ActionSubmission
from icuhub.storage.db import session_scope
from icuhub.storage.models import Connection, PolicyRule, Tenant

__all__ = ["build_session_manager"]

SERVER_NAME = "icuhub"
SERVER_VERSION = "0.1.0"
CONSUMER_READ_SCOPE = "connections:read"
CONSUMER_WRITE_SCOPE = "actions:execute"
_GET_ACTION_STATUS = "get_action_status"
_LIST_ACTION_STATUSES = "list_action_statuses"
_RESERVED_TOOLS = frozenset({_GET_ACTION_STATUS, _LIST_ACTION_STATUSES})


class _GetActionStatusInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: uuid.UUID


class _ListActionStatusesInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=50, ge=1, le=ACTION_STATUS_LIMIT_MAX)


class _ListActionStatusesOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actions: list[ActionStatus] = Field(max_length=ACTION_STATUS_LIMIT_MAX)


def build_session_manager() -> StreamableHTTPSessionManager:
    """A fresh session manager per app; ``run()`` may only be entered once per instance."""
    server: Server[Any] = Server(
        SERVER_NAME,
        version=SERVER_VERSION,
        on_list_tools=_list_tools,
        on_call_tool=_call_tool,
    )
    return StreamableHTTPSessionManager(app=server)


def _split_tool(name: str) -> tuple[str, str] | None:
    slug, sep, operation = name.partition(".")
    if not sep or not slug or not operation:
        return None
    return slug, operation


async def _caller(ctx: ServerRequestContext[Any]) -> Caller:
    """Reuse the caller consumed once by the MCP HTTP ingress for this request."""
    request = ctx.request
    caller = request.scope.get(MCP_CALLER_SCOPE_KEY) if request is not None else None
    if not isinstance(caller, Caller) or caller.kind != "consumer" or caller.audience != "icuhub-mcp":
        raise AuthenticationError("MCP requires a fresh icuhub-mcp consumer token")
    require_personal_owner(caller)
    return caller


async def _rules_and_switches(session: AsyncSession, caller: Caller) -> tuple[list[PolicyRule], bool, bool]:
    rules = list(
        (await session.execute(select(PolicyRule).where(PolicyRule.tenant_id == caller.tenant_id))).scalars().all()
    )
    tenant = await session.get(Tenant, caller.tenant_id)
    deployment = get_services().settings.automation_enabled
    tenant_on = bool(tenant and tenant.automation_enabled)
    return rules, deployment, tenant_on


def _tool_for(connection: Connection, cls: type[Connector], name: str, spec: Any, read: bool) -> types.Tool:
    destructive = not read and spec.classification == "destructive"
    function = spec.fn if read else spec.plan
    annotations = types.ToolAnnotations(
        title=f"{connection.slug}.{name}",
        read_only_hint=read,
        destructive_hint=destructive,
        idempotent_hint=read or spec.idempotency != "none",
        open_world_hint=True,
    )
    description = spec.description if read else None
    description = description or inspect.getdoc(function)
    if description is None:
        description = (
            f"Run the read-only {name} operation on {connection.slug}."
            if read
            else f"Submit {name} on {connection.slug} through durable policy, approval, and execution gates."
        )
    health = connection.last_health_json if isinstance(connection.last_health_json, dict) else {}
    health_status = health.get("status") if isinstance(health.get("status"), str) else connection.status
    metadata = None
    if read:
        metadata = {
            "icuhub": {
                "connection": {
                    "kind": connection.kind,
                    "slug": connection.slug,
                    "display_name": connection.display_name,
                    "manifest_version": cls.version,
                    "health_status": health_status,
                },
                "capability_tags": [spec.capability] if spec.capability is not None else [],
                "search_keywords": list(spec.search_keywords),
                "intent_examples": [example.intent for example in spec.examples],
            }
        }
    return types.Tool(
        name=f"{connection.slug}.{name}",
        description=description,
        input_schema=operation_input_schema(spec) if read else spec.input_model.model_json_schema(),
        output_schema=(
            {
                "type": "object",
                "properties": {"result": operation_output_schema(spec)},
                "required": ["result"],
                "additionalProperties": False,
            }
            if read
            else spec.output_model.model_json_schema()
        ),
        annotations=annotations,
        meta=metadata,
    )


def _status_tools(slug: str) -> list[types.Tool]:
    annotations = types.ToolAnnotations(
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
    return [
        types.Tool(
            name=f"{slug}.{_GET_ACTION_STATUS}",
            description=(
                "Read one durable action owned by this connection, including state, result, error class, "
                "correlation, timestamps, and its nonsecret approval-bound plan diff and preconditions."
            ),
            input_schema=_GetActionStatusInput.model_json_schema(),
            output_schema=ActionStatus.model_json_schema(),
            annotations=annotations,
        ),
        types.Tool(
            name=f"{slug}.{_LIST_ACTION_STATUSES}",
            description=(
                f"List the newest durable actions for this connection, bounded to at most "
                f"{ACTION_STATUS_LIMIT_MAX} nonsecret status records."
            ),
            input_schema=_ListActionStatusesInput.model_json_schema(),
            output_schema=_ListActionStatusesOutput.model_json_schema(),
            annotations=annotations,
        ),
    ]


def _json_operations(cls: type[Connector]) -> dict[str, Any]:
    """Only JSON-safe reads are MCP tools; binary archives remain dedicated REST operations."""
    return {
        name: spec
        for name, spec in cls.operations().items()
        if not spec.binary and name not in _RESERVED_TOOLS
    }


async def _list_tools(
    ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
) -> types.ListToolsResult:
    caller = await _caller(ctx)
    tools: list[types.Tool] = []
    async with session_scope(caller.tenant_id, user_id=caller.user_id) as session:
        rules, deployment, tenant_on = await _rules_and_switches(session, caller)
        connections = await list_connections(session, caller)
        for connection in connections:
            if connection.status != "active":
                continue
            if caller.has_scope(CONSUMER_WRITE_SCOPE):
                tools.extend(_status_tools(connection.slug))
            cls: type[Connector] | None = CONNECTORS.get(connection.kind)
            if cls is None:
                continue
            specs = [
                (n, s, True)
                for n, s in _json_operations(cls).items()
                if caller.kind != "consumer" or caller.has_scope(CONSUMER_READ_SCOPE)
            ]
            specs += [
                (n, s, False)
                for n, s in cls.actions().items()
                if n not in _RESERVED_TOOLS and (caller.kind != "consumer" or caller.has_scope(CONSUMER_WRITE_SCOPE))
            ]
            for name, spec, read in specs:
                if connection.allowed_operations is not None and name not in connection.allowed_operations:
                    continue
                req = PolicyInput(
                    caller=caller,
                    connection_id=connection.id,
                    connection_kind=connection.kind,
                    operation=name,
                    classification="read" if read else spec.classification,  # type: ignore[arg-type]
                    egress_class=connection.egress_class,
                    args={},
                )
                decision = evaluate(rules, req)
                outcome = effective_outcome(decision, req, deployment_switch=deployment, tenant_switch=tenant_on)
                if outcome != "denied":
                    tools.append(_tool_for(connection, cls, name, spec, read))
    return types.ListToolsResult(tools=tools)


def _error(message: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=message)], is_error=True)


def _ok(payload: dict[str, Any]) -> types.CallToolResult:
    text = json.dumps(payload, default=str, sort_keys=True)
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], structured_content=payload)


async def _call_tool(ctx: ServerRequestContext[Any], params: types.CallToolRequestParams) -> types.CallToolResult:
    caller = await _caller(ctx)
    split = _split_tool(params.name)
    if split is None:
        return _error("tool name must be <connection.slug>.<operation>")
    slug, name = split
    args = dict(params.arguments or {})
    request = ctx.request
    header_cid = request.headers.get("x-correlation-id") if request is not None else None
    meta = params.meta or {}
    idempotency_key = meta.get("idempotency_key") if isinstance(meta, dict) else None

    async with session_scope(caller.tenant_id, user_id=caller.user_id) as session:
        row = (
            await session.execute(
                select(Connection).where(Connection.slug == slug, *owner_predicates(caller))
            )
        ).scalar_one_or_none()
        if row is None or row.status != "active":
            return _error("unknown or inactive connection")
        if name in _RESERVED_TOOLS:
            if not caller.has_scope(CONSUMER_WRITE_SCOPE):
                return _error("consumer token lacks the actions:execute scope")
            try:
                if name == _GET_ACTION_STATUS:
                    parsed = _GetActionStatusInput.model_validate(args)
                    status = await get_action_status(
                        session, caller, parsed.action_id, connection_id=row.id
                    )
                    return _ok(status.model_dump(mode="json"))
                parsed_list = _ListActionStatusesInput.model_validate(args)
                statuses = await list_action_statuses(session, caller, row.id, limit=parsed_list.limit)
                output = _ListActionStatusesOutput(actions=statuses)
                return _ok(output.model_dump(mode="json"))
            except ValidationError:
                return _error("invalid action status arguments")
            except NotFound:
                return _error("action not found")
        cls: type[Connector] | None = CONNECTORS.get(row.kind)
        if cls is None:
            return _error("connector kind not registered")
        services = get_services()
        operations = _json_operations(cls)
        if name in operations:
            if caller.kind == "consumer" and not caller.has_scope(CONSUMER_READ_SCOPE):
                return _error("consumer token lacks the connections:read scope")
            result = await services.runtime.run_operation(session, caller, row.id, name, args)
            return _ok({"result": result})
        if name in cls.actions():
            if caller.kind == "consumer" and not caller.has_scope(CONSUMER_WRITE_SCOPE):
                return _error("consumer token lacks the actions:execute scope")
            if not idempotency_key:
                return _error("actions require meta.idempotency_key")
            cid = header_cid or str(uuid.uuid4())
            action = await submit_action(
                session,
                caller,
                row.id,
                name,
                args,
                idempotency_key=str(idempotency_key),
                correlation_id=cid,
            )
            output = ActionSubmission(action_id=action.id, state=action.state, correlation_id=cid)
            return _ok(output.model_dump(mode="json"))
    return _error("connection has no such operation or action")
