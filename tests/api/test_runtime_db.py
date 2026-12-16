"""DB-backed REST tests: real Postgres, real auth rows, recorded vendor transport."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from authlib.jose import JsonWebKey, jwt
from sqlalchemy import text
from starlette.requests import Request

import icuhub.api.auth as auth
from icuhub.api.app import create_app
from icuhub.api.auth import MCP_CALLER_SCOPE_KEY, api_key_hash
from icuhub.api.mcp import CONSUMER_READ_SCOPE, _list_tools
from icuhub.connectors import CONNECTORS
from icuhub.core.auth_types import Caller
from icuhub.core.sync import run_import_job
from icuhub.settings import get_settings
from icuhub.storage.db import admin_session, session_scope
from icuhub.storage.models import EndUser, ServiceAccount, UserIdentity
from icuhub.workers.main import run_once
from tests.core.helpers import REGISTRY, finding, make_services, vendor_transport

ADMIN_TOKEN = "icuhub_abcdefghi_adminsecret"
APPROVER_TOKEN = "icuhub_jklmnopqr_approversecret"
OIDC_ISSUER = "https://idp.example.test"
OIDC_AUDIENCE = "icuhub-api"
OIDC_JWKS = "https://idp.example.test/jwks.json"
OIDC_SUBJECT = "runtime-db-user"


def _json(data: Any) -> tuple[dict[str, str], bytes]:
    return {"content-type": "application/json"}, json.dumps(data).encode()


def _auth(token: str, **headers: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}", **headers}


def _account(tenant_id: uuid.UUID, name: str, token: str, roles: list[str]) -> ServiceAccount:
    return ServiceAccount(
        tenant_id=tenant_id,
        name=name,
        key_prefix=token[:16],
        key_hash=api_key_hash(token),
        roles=roles,
        groups=["secops"],
    )


def _oidc_token(private_key: Any, subject: str = OIDC_SUBJECT) -> str:
    now = int(time.time())
    claims = {
        "iss": OIDC_ISSUER,
        "aud": OIDC_AUDIENCE,
        "sub": subject,
        "iat": now,
        "exp": now + 300,
    }
    token = jwt.encode({"alg": "RS256"}, claims, private_key)
    return token.decode("ascii") if isinstance(token, bytes) else token


@pytest.fixture
def api_env(tmp_path: Any, clean_database: None, monkeypatch: Any, asgi: Any) -> Any:
    state: dict[str, Any] = {"issues": [], "findings": [finding("api-1")]}
    services = make_services(vendor_transport(state), tmp_path / "kek")
    for kind, cls in REGISTRY.items():
        monkeypatch.setitem(CONNECTORS, kind, cls)

    private_key = JsonWebKey.generate_key("RSA", 2048, is_private=True)
    jwks = {"keys": [private_key.as_dict(is_private=False)]}
    configured = get_settings().model_copy(
        update={"oidc_issuer": OIDC_ISSUER, "oidc_audience": OIDC_AUDIENCE, "oidc_jwks_url": OIDC_JWKS}
    )
    monkeypatch.setattr(auth, "get_settings", lambda: configured)

    async def fixed_jwks(_url: str) -> dict[str, Any]:
        return jwks

    monkeypatch.setattr(auth, "_jwks", fixed_jwks)
    app = create_app()
    call = asgi(app)
    user_token = _oidc_token(private_key)

    headers, payload = _json({"display_name": "Runtime API User"})
    status, _, body = call("POST", "/v1/users/bootstrap", _auth(user_token, **headers), payload)
    assert status == 201, body
    user = json.loads(body)["user"]
    tenant_id = uuid.UUID(user["tenant_id"])
    user_id = uuid.UUID(user["id"])

    async def seed_service_accounts() -> None:
        async with session_scope(tenant_id) as session:
            session.add(_account(tenant_id, "admin", ADMIN_TOKEN, ["admin"]))
            session.add(_account(tenant_id, "approver", APPROVER_TOKEN, ["approver"]))

    asyncio.run(seed_service_accounts())
    return {
        "services": services,
        "tenant_id": tenant_id,
        "user_id": user_id,
        "user_token": user_token,
        "private_key": private_key,
        "state": state,
        "app": app,
    }


def _connection_body(kind: str, slug: str) -> dict[str, Any]:
    return {
        "kind": kind,
        "slug": slug,
        "display_name": "Sample",
        "config": {"base_url": "http://127.0.0.1:9", "allow_plain_http_loopback": True},
        "secrets": {"api_token": "test-token"},
    }


def test_connection_create_list_delete_use_the_committed_owner_map(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    headers, payload = _json(_connection_body("sample_scanner", "owner-map-lifecycle"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    assert status == 201, body
    connection_id = uuid.UUID(json.loads(body)["id"])

    async def mapped_owners() -> list[uuid.UUID]:
        async with admin_session() as session:
            result = await session.execute(
                text(
                    "SELECT owner_user_id FROM personal_connection_owner_map "
                    "WHERE connection_id = :connection_id ORDER BY owner_user_id"
                ),
                {"connection_id": connection_id},
            )
            return list(result.scalars())

    assert asyncio.run(mapped_owners()) == [api_env["user_id"]]
    status, _, body = call("GET", "/v1/connections", _auth(user_token))
    assert status == 200, body
    assert [row["id"] for row in json.loads(body)] == [str(connection_id)]

    other_user_id = uuid.uuid4()
    other_subject = "runtime-db-other-owner"

    async def seed_other_owner() -> None:
        async with session_scope(api_env["tenant_id"]) as session:
            session.add(
                EndUser(
                    id=other_user_id,
                    tenant_id=api_env["tenant_id"],
                    display_name="Other Runtime API User",
                    roles=["user", "operator"],
                    groups=[],
                    disabled_at=None,
                )
            )
            session.add(
                UserIdentity(
                    id=uuid.uuid4(),
                    user_id=other_user_id,
                    oidc_issuer=OIDC_ISSUER,
                    oidc_subject=other_subject,
                )
            )

    asyncio.run(seed_other_owner())
    other_token = _oidc_token(api_env["private_key"], other_subject)
    status, _, body = call("GET", "/v1/connections", _auth(other_token))
    assert status == 200, body
    assert json.loads(body) == []
    status, _, body = call("DELETE", f"/v1/connections/{connection_id}", _auth(other_token))
    assert status == 404, body

    status, _, body = call("DELETE", f"/v1/connections/{connection_id}", _auth(user_token))
    assert status == 204, body
    status, _, body = call("GET", "/v1/connections", _auth(user_token))
    assert status == 200, body
    assert json.loads(body) == []
    assert asyncio.run(mapped_owners()) == []


def test_connection_action_approval_and_audit(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    headers, payload = _json(_connection_body("sample_tracker_core", "tracker-api"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    assert status == 201, body
    connection = json.loads(body)
    status, _, body = call("GET", "/v1/connections", _auth(user_token))
    assert status == 200 and len(json.loads(body)) == 1
    status, _, body = call("GET", "/v1/connectors", _auth(user_token))
    assert status == 200
    assert any(row["kind"] == "sample_tracker_core" for row in json.loads(body))
    status, _, body = call("GET", f"/v1/connections/{connection['id']}/operations", _auth(user_token))
    assert status == 200
    names = {row["name"] for row in json.loads(body)}
    assert "create_issue" in names and "ping" in names
    headers, payload = _json({"args": {"summary": "from api", "route_key": "api-rk"}})
    status, _, body = call(
        "POST",
        f"/v1/connections/{connection['id']}/operations/create_issue",
        _auth(user_token, **headers, **{"x-correlation-id": "corr-1", "idempotency-key": "api-key-1"}),
        payload,
    )
    assert status == 200, body
    action = json.loads(body)
    assert action["state"] == "pending_approval"
    status, _, body = call("GET", f"/v1/actions/{action['action_id']}", _auth(user_token))
    assert status == 200 and json.loads(body)["state"] == "pending_approval"
    status, _, body = call("GET", "/v1/approvals", _auth(APPROVER_TOKEN))
    approvals = json.loads(body)
    assert len(approvals) == 1
    approval_id = approvals[0]["id"]
    headers, payload = _json({"reason": "looks right"})
    status, _, body = call("POST", f"/v1/approvals/{approval_id}/approve", _auth(APPROVER_TOKEN, **headers), payload)
    assert status == 200, body
    assert json.loads(body)["state"] == "approved"
    assert asyncio.run(run_once(queues=("actions",), max_jobs=5)) == 1
    status, _, body = call("GET", f"/v1/actions/{action['action_id']}", _auth(user_token))
    assert json.loads(body)["state"] == "succeeded"
    assert api_env["state"]["issues"][0]["summary"] == "from api"
    status, _, body = call("GET", "/v1/audit/verify", _auth(ADMIN_TOKEN))
    assert status == 200 and json.loads(body)["ok"] is True


def test_sync_report_routes_policy_and_webhook_endpoints(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    headers, payload = _json(_connection_body("sample_scanner", "scanner-api"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    scanner = json.loads(body)
    headers, payload = _json({"stream": "findings", "mode": "incremental"})
    status, _, body = call(
        "POST", f"/v1/connections/{scanner['id']}/sync", _auth(user_token, **headers), payload
    )
    assert status == 202, body
    assert asyncio.run(run_once(queues=("sync",), max_jobs=5)) == 1
    status, _, body = call("GET", "/v1/findings", _auth(user_token))
    assert status == 200 and len(json.loads(body)) == 1
    report = json.dumps({"items": [finding("api-imp")]}).encode()
    path = f"/v1/connections/{scanner['id']}/reports?importer=sample_report&filename=r.json"
    status, _, body = call("POST", path, _auth(user_token), report)
    assert status == 202, body
    first = json.loads(body)
    status, _, body = call("POST", path, _auth(user_token), report)
    assert json.loads(body)["import_id"] == first["import_id"]
    parsed = asyncio.run(
        run_import_job(
            {
                "file_import_id": first["import_id"],
                "tenant_id": str(api_env["tenant_id"]),
                "user_id": str(api_env["user_id"]),
            }
        )
    )
    assert parsed["state"] == "done"
    headers, payload = _json(_connection_body("sample_tracker_core", "tracker-two"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    tracker = json.loads(body)
    headers, payload = _json(
        {"name": "route-api", "connection_id": tracker["id"], "action": "create_issue", "match": {"min_severity_id": 3}}
    )
    status, _, body = call("POST", "/v1/routes", _auth(user_token, **headers), payload)
    assert status == 201, body
    route = json.loads(body)
    headers, payload = _json({"enabled": False})
    status, _, body = call("PATCH", f"/v1/routes/{route['id']}", _auth(user_token, **headers), payload)
    assert status == 200 and json.loads(body)["enabled"] is False
    status, _, body = call("GET", "/v1/routes", _auth(user_token))
    assert len(json.loads(body)) == 1
    status, _, body = call("POST", f"/v1/connections/{tracker['id']}/webhooks", _auth(user_token))
    assert status == 201, body
    endpoint = json.loads(body)
    assert endpoint["secret"]
    status, _, body = call("POST", f"/v1/webhooks/{endpoint['endpoint_id']}/rotate", _auth(user_token))
    assert status == 200 and json.loads(body)["secret"] != endpoint["secret"]
    headers, payload = _json(
        {"priority": 5, "name": "deny-pings", "match_json": {"operations": ["ping"]}, "decision": "deny"}
    )
    status, _, body = call("POST", "/v1/policy/rules", _auth(ADMIN_TOKEN, **headers), payload)
    assert status == 201, body
    rule = json.loads(body)
    headers, payload = _json({"priority": 7})
    status, _, body = call("PATCH", f"/v1/policy/rules/{rule['id']}", _auth(ADMIN_TOKEN, **headers), payload)
    assert status == 200 and json.loads(body)["updated"] == ["priority"]
    status, _, body = call("GET", f"/v1/connections/{scanner['id']}/operations", _auth(user_token))
    assert all(row["name"] != "ping" for row in json.loads(body)), "denied operations are not offered"
    headers, payload = _json({"field": "api_token", "value": "rotated"})
    status, _, body = call(
        "PUT", f"/v1/connections/{scanner['id']}/credential", _auth(user_token, **headers), payload
    )
    assert status == 204, body


def test_mcp_lists_real_connector_tools_with_input_schemas(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    headers, payload = _json(_connection_body("sample_tracker_core", "tracker-mcp"))
    status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
    assert status == 201, body

    connection = json.loads(body)
    caller = Caller(
        id=str(api_env["user_id"]),
        tenant_id=api_env["tenant_id"],
        user_id=api_env["user_id"],
        roles=frozenset({"user", "operator"}),
        kind="consumer",
        client_id="runtime-test-consumer",
        grant_id=uuid.uuid4(),
        audience="icuhub-mcp",
        scopes=frozenset({CONSUMER_READ_SCOPE}),
        connection_ids=(uuid.UUID(connection["id"]),),
    )
    scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": [(b"authorization", f"Bearer {user_token}".encode("latin-1"))],
        "state": {},
    }
    scope[MCP_CALLER_SCOPE_KEY] = caller
    ctx = SimpleNamespace(request=Request(scope))
    result = asyncio.run(_list_tools(ctx, None))  # type: ignore[arg-type]

    tools = {tool.name: tool for tool in result.tools}
    assert "tracker-mcp.ping" in tools
    ping = tools["tracker-mcp.ping"]
    assert ping.annotations is not None and ping.annotations.read_only_hint is True
    assert ping.input_schema["type"] == "object"
    assert "summary" in ping.input_schema["properties"]
    assert ping.description


def _use_consumer(
    api_env: Any,
    scopes: set[str],
    connection_ids: tuple[uuid.UUID, ...],
    *,
    roles: set[str] | None = None,
) -> Caller:
    caller = Caller(
        id="delegated-rest-consumer",
        tenant_id=api_env["tenant_id"],
        user_id=api_env["user_id"],
        roles=frozenset(roles or ()),
        kind="consumer",
        client_id="runtime-rest-consumer",
        grant_id=uuid.uuid4(),
        audience="icuhub-api",
        scopes=frozenset(scopes),
        connection_ids=connection_ids,
    )
    api_env["app"].dependency_overrides[auth.current_caller] = lambda: caller
    return caller


def test_read_only_delegated_rest_caller_cannot_mutate(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    headers, payload = _json(_connection_body("sample_tracker_core", "tracker-read-only"))
    status, _, body = call("POST", "/v1/connections", _auth(api_env["user_token"], **headers), payload)
    assert status == 201, body
    connection_id = uuid.UUID(json.loads(body)["id"])
    _use_consumer(api_env, {"connections:read"}, (connection_id,))

    status, _, body = call("GET", "/v1/connections")
    assert status == 200, body
    headers, payload = _json({"field": "api_token", "value": "must-not-rotate"})
    status, _, body = call("PUT", f"/v1/connections/{connection_id}/credential", headers, payload)
    assert status == 403, body
    headers, payload = _json(_connection_body("sample_tracker_core", "must-not-create"))
    status, _, body = call("POST", "/v1/connections", headers, payload)
    assert status == 403, body
    headers, payload = _json({"args": {"summary": "must not write", "route_key": "read-only-denied"}})
    status, _, body = call(
        "POST",
        f"/v1/connections/{connection_id}/operations/create_issue",
        {**headers, "x-correlation-id": "read-only-denied", "idempotency-key": "read-only-denied"},
        payload,
    )
    assert status == 403, body
    assert api_env["state"]["issues"] == []


def test_action_status_follows_current_grant_connection_selection(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    user_token = api_env["user_token"]
    connection_ids: list[uuid.UUID] = []
    for slug in ("selection-old", "selection-new"):
        headers, payload = _json(_connection_body("sample_tracker_core", slug))
        status, _, body = call("POST", "/v1/connections", _auth(user_token, **headers), payload)
        assert status == 201, body
        connection_ids.append(uuid.UUID(json.loads(body)["id"]))
    headers, payload = _json({"args": {"summary": "selected action", "route_key": "selection-change"}})
    status, _, body = call(
        "POST",
        f"/v1/connections/{connection_ids[0]}/operations/create_issue",
        _auth(
            user_token,
            **headers,
            **{"x-correlation-id": "selection-change", "idempotency-key": "selection-change"},
        ),
        payload,
    )
    assert status == 200, body
    action_id = json.loads(body)["action_id"]

    _use_consumer(api_env, {"actions:execute"}, (connection_ids[0],))
    status, _, body = call("GET", f"/v1/actions/{action_id}")
    assert status == 200, body
    _use_consumer(api_env, {"actions:execute"}, (connection_ids[1],))
    status, _, body = call("GET", f"/v1/actions/{action_id}")
    assert status == 404, body
    status, _, body = call("GET", "/v1/approvals")
    assert status == 403, body


def test_delegated_roles_never_authorize_administration(asgi: Any, api_env: Any) -> None:
    call = asgi(api_env["app"])
    _use_consumer(
        api_env,
        {"connections:read", "connections:manage", "operations:execute", "actions:execute"},
        (),
        roles={"admin", "operator", "approver", "policy-admin", "auditor"},
    )
    for method, path in (
        ("POST", f"/v1/admin/users/{api_env['user_id']}/disable"),
        ("GET", "/v1/policy/rules"),
        ("GET", "/v1/approvals"),
        ("GET", "/v1/audit"),
        ("GET", f"/v1/cases/{uuid.uuid4()}/evidence-export"),
    ):
        status, _, body = call(method, path)
        assert status == 403, (path, body)
