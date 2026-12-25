"""Offline REST coverage for transactional test-and-save connection enrollment."""

# ruff: noqa: F401,F811 -- imported pytest fixtures are consumed by test argument name

from __future__ import annotations

import asyncio
import inspect
import json
import uuid
from typing import Any

import pytest
from sqlalchemy import select

import icuhub.api.auth as auth
from icuhub.connectors import CONNECTORS
from icuhub.core.auth_types import Caller
from icuhub.kit.connector import Connector
from icuhub.kit.testing import RouteTransport
from icuhub.kit.types import HealthReport
from icuhub.storage.db import admin_session
from icuhub.storage.models import Connection, Credential
from tests.api.test_runtime_db import api_env as runtime_api_env


def _json(data: Any) -> tuple[dict[str, str], bytes]:
    return {"content-type": "application/json"}, json.dumps(data).encode()


def _post_test(call: Any, token: str, body: dict[str, Any]) -> tuple[int, bytes]:
    headers, payload = _json(body)
    status, _, response = call(
        "POST",
        "/v1/connections/test",
        {"authorization": f"Bearer {token}", **headers},
        payload,
    )
    return status, response


def _sample_body(slug: str = "test-and-save-sample") -> dict[str, Any]:
    return {
        "kind": "sample_scanner",
        "slug": slug,
        "display_name": "Test and save sample",
        "config": {"base_url": "http://127.0.0.1:9", "allow_plain_http_loopback": True},
        "secrets": {"api_token": "test-token"},
    }


def _use_real_connector(
    runtime_api_env: Any,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    routes: dict[tuple[str, str], Any],
) -> RouteTransport:
    transport = RouteTransport(routes)
    monkeypatch.setitem(runtime_api_env["services"].runtime._registry, kind, CONNECTORS[kind])
    monkeypatch.setattr(runtime_api_env["services"].runtime, "_transport", transport)
    return transport


async def _stored_rows() -> tuple[list[Connection], list[Credential]]:
    async with admin_session() as session:
        connections = list((await session.execute(select(Connection))).scalars().all())
        credentials = list((await session.execute(select(Credential))).scalars().all())
    return connections, credentials


@pytest.mark.parametrize(("kind", "connector_type"), sorted(CONNECTORS.items()))
def test_registered_connector_has_concrete_health_check(kind: str, connector_type: type[Connector]) -> None:
    assert connector_type.kind == kind
    assert not inspect.isabstract(connector_type)
    assert connector_type.check is not Connector.check


def test_inline_credentials_are_attached_before_generic_health_probe(asgi: Any, runtime_api_env: Any) -> None:
    call = asgi(runtime_api_env["app"])

    status, response = _post_test(call, runtime_api_env["user_token"], _sample_body())

    assert status == 200, response
    result = json.loads(response)
    assert result["status"] == "healthy"
    assert result["saved"] is True
    assert result["health"]["status"] == "healthy"
    assert result["connection"]["kind"] == "sample_scanner"
    connections, credentials = asyncio.run(_stored_rows())
    assert len(connections) == len(credentials) == 1
    connection = connections[0]
    credential = credentials[0]
    assert result["connection"]["id"] == str(connection.id)
    assert connection.last_health_json is not None
    assert connection.last_health_json["status"] == "healthy"
    assert credential.connection_id == connection.id
    assert credential.owner_user_id == runtime_api_env["user_id"]
    assert credential.field_name == "api_token"
    assert connection.config_json["api_token"] == {"ref": f"cred:{credential.id}"}
    requests = runtime_api_env["services"].runtime._transport.requests
    assert [(request.method, request.url.path) for request in requests] == [("GET", "/api/ping")]
    assert requests[0].headers["authorization"] == "Bearer test-token"
    assert "test-token" not in response.decode()


_FOD_HEALTH_ROUTES = {
    ("POST", "/oauth/token"): {
        "status": 200,
        "json": {"access_token": "synthetic-fod-token", "expires_in": 3600},
    },
    ("GET", "/api/v3/tenants"): {"status": 200, "json": {"tenantId": 7, "tenantCode": "tenant-7"}},
    ("GET", "/api/v3/tenants/features"): {"status": 200, "json": [{"featureKey": "issues"}]},
    ("GET", "/api/v3/tenant-entitlements"): {"status": 200, "json": [{"entitlementId": 9}]},
    ("GET", "/api/v3/applications"): {
        "status": 200,
        "json": {"items": [], "offset": 0, "limit": 50, "totalCount": 0},
    },
}


def test_jira_dc_loopback_test_and_save_uses_bearer_pat_and_persists_health(
    asgi: Any, runtime_api_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    transport = _use_real_connector(
        runtime_api_env,
        monkeypatch,
        "jira_dc",
        {("GET", "/rest/api/2/myself"): {"status": 200, "json": {"accountId": "jira-local-service"}}},
    )
    call = asgi(runtime_api_env["app"])
    body = {
        "kind": "jira_dc",
        "slug": "test-and-save-jira-dc-loopback",
        "display_name": "Local Jira Data Center",
        "config": {"base_url": "http://127.0.0.1:9", "allow_plain_http_loopback": True},
        "secrets": {"personal_access_token": "synthetic-jira-pat"},
    }

    status, response = _post_test(call, runtime_api_env["user_token"], body)

    assert status == 200, response
    result = json.loads(response)
    assert result["status"] == "healthy"
    assert result["saved"] is True
    assert result["health"]["status"] == "healthy"
    connections, credentials = asyncio.run(_stored_rows())
    assert len(connections) == len(credentials) == 1
    connection = connections[0]
    assert connection.last_health_json is not None
    assert connection.last_health_json["status"] == "healthy"
    assert connection.config_json["base_url"] == "http://127.0.0.1:9"
    assert connection.config_json["allow_plain_http_loopback"] is True
    assert connection.config_json["personal_access_token"] == {"ref": f"cred:{credentials[0].id}"}
    assert credentials[0].field_name == "personal_access_token"
    assert [(request.method, request.url.path) for request in transport.requests] == [("GET", "/rest/api/2/myself")]
    assert transport.requests[0].headers["authorization"] == "Bearer synthetic-jira-pat"
    assert "synthetic-jira-pat" not in response.decode()


@pytest.mark.parametrize("allow_plain_http_loopback", [False, None], ids=["false", "absent"])
def test_jira_dc_loopback_opt_in_rejects_before_vendor_request(
    asgi: Any,
    runtime_api_env: Any,
    monkeypatch: pytest.MonkeyPatch,
    allow_plain_http_loopback: bool | None,
) -> None:
    transport = _use_real_connector(runtime_api_env, monkeypatch, "jira_dc", {})
    call = asgi(runtime_api_env["app"])
    config: dict[str, Any] = {"base_url": "http://127.0.0.1:9"}
    if allow_plain_http_loopback is not None:
        config["allow_plain_http_loopback"] = allow_plain_http_loopback
    body = {
        "kind": "jira_dc",
        "slug": f"test-and-save-jira-dc-rejected-{allow_plain_http_loopback}",
        "display_name": "Rejected local Jira Data Center",
        "config": config,
        "secrets": {"personal_access_token": "synthetic-jira-pat"},
    }

    status, response = _post_test(call, runtime_api_env["user_token"], body)

    assert status == 422, response
    problem = json.loads(response)
    assert problem["type"] == "https://icuhub/errors/invalid-config"
    assert transport.requests == []
    assert asyncio.run(_stored_rows()) == ([], [])
    assert "synthetic-jira-pat" not in response.decode()


@pytest.mark.parametrize(
    ("kind", "expected_status", "body", "routes"),
    [
        pytest.param(
            "fortify_fod",
            "healthy",
            {
                "kind": "fortify_fod",
                "slug": "test-and-save-fod",
                "display_name": "Fortify FoD",
                "config": {"base_url": "https://api.ams.fortify.com", "client_id": "client-1"},
                "secrets": {"client_secret": "synthetic-client-secret"},
            },
            _FOD_HEALTH_ROUTES,
            id="fortify-fod-healthy",
        ),
        pytest.param(
            "fortify_ssc",
            "degraded",
            {
                "kind": "fortify_ssc",
                "slug": "test-and-save-ssc",
                "display_name": "Fortify SSC",
                "config": {"base_url": "https://ssc.example.test/ssc"},
                "secrets": {"api_token": "synthetic-ssc-token"},
            },
            {
                ("POST", "/ssc/api/v1/userSession/info"): {
                    "status": 403,
                    "json": {"message": "forbidden"},
                }
            },
            id="fortify-ssc-degraded",
        ),
    ],
)
def test_real_connector_healthy_or_degraded_result_saves(
    asgi: Any,
    runtime_api_env: Any,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    expected_status: str,
    body: dict[str, Any],
    routes: dict[tuple[str, str], Any],
) -> None:
    transport = _use_real_connector(runtime_api_env, monkeypatch, kind, routes)
    call = asgi(runtime_api_env["app"])

    status, response = _post_test(call, runtime_api_env["user_token"], body)

    assert status == 200, response
    result = json.loads(response)
    assert result["status"] == expected_status
    assert result["saved"] is True
    assert result["health"]["status"] == expected_status
    assert result["connection"]["kind"] == kind
    connections, credentials = asyncio.run(_stored_rows())
    assert len(connections) == len(credentials) == 1
    assert connections[0].kind == kind
    assert connections[0].last_health_json is not None
    assert connections[0].last_health_json["status"] == expected_status
    assert credentials[0].connection_id == connections[0].id
    assert transport.requests, "the connector health check must use the mocked vendor transport"


def test_failing_real_connector_rolls_back_and_retry_has_no_duplicates(
    asgi: Any, runtime_api_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts = 0

    def rate_limit(_request: Any) -> dict[str, Any]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return {"status": 401, "json": {"message": "Bad credentials"}}
        return {"status": 200, "json": {"resources": {}, "rate": {}}}

    _use_real_connector(
        runtime_api_env,
        monkeypatch,
        "github",
        {
            ("GET", "/rate_limit"): rate_limit,
            ("GET", "/user"): {"status": 200, "json": {"id": 4242, "login": "example-user"}},
        },
    )
    call = asgi(runtime_api_env["app"])
    body = {
        "kind": "github",
        "slug": "test-and-save-github-retry",
        "display_name": "GitHub",
        "config": {"base_url": "https://api.github.com"},
        "secrets": {"personal_access_token": "synthetic-github-token"},
    }

    status, response = _post_test(call, runtime_api_env["user_token"], body)

    assert status == 200, response
    failed = json.loads(response)
    assert failed["status"] == "failing"
    assert failed["saved"] is False
    assert failed["connection"] is None
    assert failed["health"]["status"] == "failing"
    assert failed["health"]["capabilities"]["SourceControl"]["status"] == "failing"
    assert asyncio.run(_stored_rows()) == ([], [])

    status, response = _post_test(call, runtime_api_env["user_token"], body)

    assert status == 200, response
    saved = json.loads(response)
    assert saved["status"] == "healthy"
    assert saved["saved"] is True
    assert saved["connection"]["slug"] == body["slug"]
    connections, credentials = asyncio.run(_stored_rows())
    assert len(connections) == len(credentials) == 1
    assert connections[0].slug == body["slug"]
    assert connections[0].last_health_json is not None
    assert connections[0].last_health_json["status"] == "healthy"
    assert credentials[0].connection_id == connections[0].id


def test_not_evaluated_health_does_not_save_a_connection(
    asgi: Any, runtime_api_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def not_evaluated(_session: Any, _caller: Any, _connection_id: Any) -> HealthReport:
        return HealthReport(status="not_evaluated", capabilities={})

    monkeypatch.setattr(runtime_api_env["services"].runtime, "check_connection", not_evaluated)
    call = asgi(runtime_api_env["app"])

    status, response = _post_test(call, runtime_api_env["user_token"], _sample_body("not-evaluated"))

    assert status == 200, response
    result = json.loads(response)
    assert result["status"] == "not_evaluated"
    assert result["saved"] is False
    assert result["connection"] is None
    assert asyncio.run(_stored_rows()) == ([], [])


def test_consumer_health_caller_is_scoped_to_exact_new_connection(
    asgi: Any, runtime_api_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_grants = (uuid.uuid4(), uuid.uuid4())
    caller = Caller(
        id="delegated-connection-test",
        tenant_id=runtime_api_env["tenant_id"],
        user_id=runtime_api_env["user_id"],
        kind="consumer",
        client_id="connection-test-consumer",
        grant_id=uuid.uuid4(),
        audience="icuhub-api",
        scopes=frozenset({"connections:manage"}),
        connection_ids=original_grants,
    )
    runtime_api_env["app"].dependency_overrides[auth.current_caller] = lambda: caller
    original_check = runtime_api_env["services"].runtime.check_connection
    seen: list[tuple[Caller, uuid.UUID]] = []

    async def checked(session: Any, scoped_caller: Caller, connection_id: uuid.UUID) -> Any:
        seen.append((scoped_caller, connection_id))
        return await original_check(session, scoped_caller, connection_id)

    monkeypatch.setattr(runtime_api_env["services"].runtime, "check_connection", checked)
    call = asgi(runtime_api_env["app"])

    status, response = _post_test(call, "delegated-token-not-used", _sample_body("consumer-exact-new-grant"))

    assert status == 200, response
    result = json.loads(response)
    assert result["saved"] is True
    new_connection_id = uuid.UUID(result["connection"]["id"])
    assert len(seen) == 1
    scoped_caller, checked_connection_id = seen[0]
    assert checked_connection_id == new_connection_id
    assert scoped_caller is not caller
    assert scoped_caller.kind == "consumer"
    assert scoped_caller.connection_ids == (new_connection_id,)
    assert scoped_caller.grant_id == caller.grant_id
    assert scoped_caller.scopes == caller.scopes
    assert caller.connection_ids == original_grants


def test_unexpected_health_exception_propagates_and_rolls_back(
    asgi: Any, runtime_api_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def explode(_session: Any, _caller: Caller, _connection_id: uuid.UUID) -> Any:
        raise RuntimeError("synthetic probe crash")

    monkeypatch.setattr(runtime_api_env["services"].runtime, "check_connection", explode)
    call = asgi(runtime_api_env["app"])

    with pytest.raises(RuntimeError, match="synthetic probe crash"):
        _post_test(call, runtime_api_env["user_token"], _sample_body("unexpected-health-exception"))

    assert asyncio.run(_stored_rows()) == ([], [])
