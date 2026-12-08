"""Browser-facing vendor OAuth contract exposes only fixed non-secret markers."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI

from icuhub.api import auth as api_auth
from icuhub.api.problems import install_problem_handlers
from icuhub.api.rest import deps as rest_deps
from icuhub.api.rest import vendor_oauth
from icuhub.api.vendor_oauth_logging import VendorOAuthQueryRedactingMiddleware
from icuhub.core.auth_types import Caller
from icuhub.core.services import Services
from icuhub.kit.oauth import OAuthAuthorization, attempt_invalid
from icuhub.settings import Settings


class _CallbackService:
    def __init__(self, outcome: str, error: Exception | None = None) -> None:
        self.outcome = outcome
        self.error = error

    async def callback(self, **kwargs: Any) -> str:
        if self.error is not None:
            raise self.error
        return self.outcome


class _LifecycleService(_CallbackService):
    def __init__(self) -> None:
        super().__init__("authorized")
        self.calls: list[tuple[str, Caller]] = []

    async def authorize(
        self,
        session: Any,
        caller: Caller,
        connection_id: uuid.UUID,
        requested: dict[str, Any],
    ) -> OAuthAuthorization:
        self.calls.append(("authorize", caller))
        return OAuthAuthorization(
            "https://vendor.example.test/authorize?state=public-state",
            "00000000-0000-4000-8000-000000000010",
            datetime(2026, 12, 8, 1, tzinfo=UTC),
        )

    async def revoke(self, session: Any, caller: Caller, connection_id: uuid.UUID) -> None:
        self.calls.append(("revoke", caller))


def _route_app(
    caller: Caller | None,
    service: _LifecycleService,
    monkeypatch: pytest.MonkeyPatch,
) -> FastAPI:
    app = FastAPI()
    install_problem_handlers(app)
    app.include_router(vendor_oauth.router)
    services = SimpleNamespace(
        settings=Settings(public_base_url="https://hub.example.test", aila_origin="https://aila.example.test")
    )
    if caller is not None:
        app.dependency_overrides[api_auth.current_caller] = lambda: caller

    async def tenant_session() -> Any:
        yield None

    app.dependency_overrides[rest_deps.tenant_session] = tenant_session
    app.dependency_overrides[rest_deps._services] = lambda: services
    monkeypatch.setattr(vendor_oauth, "_service", lambda _services, session=None: service)
    return app


@pytest.mark.parametrize(
    ("method", "path", "operation", "success_status"),
    [
        (
            "POST",
            "/v1/connections/00000000-0000-4000-8000-000000000001/oauth/authorize",
            "authorize",
            200,
        ),
        (
            "POST",
            "/v1/connections/00000000-0000-4000-8000-000000000001/oauth/revoke",
            "revoke",
            204,
        ),
    ],
)
@pytest.mark.parametrize(
    ("kind", "scopes", "allowed"),
    [
        ("consumer", frozenset({"connections:read"}), False),
        ("consumer", frozenset({"connections:manage"}), True),
        ("oidc", frozenset(), True),
    ],
)
def test_oauth_credential_routes_require_delegated_manage_scope(
    monkeypatch: pytest.MonkeyPatch,
    asgi: Any,
    method: str,
    path: str,
    operation: str,
    success_status: int,
    kind: str,
    scopes: frozenset[str],
    allowed: bool,
) -> None:
    tenant_id = uuid.uuid4()
    caller = Caller(
        id=f"{kind}-caller",
        tenant_id=tenant_id,
        user_id=uuid.uuid4(),
        roles=frozenset({"admin"}) if kind == "consumer" else frozenset(),
        kind=cast(Any, kind),
        scopes=scopes,
    )
    service = _LifecycleService()
    app = _route_app(caller, service, monkeypatch)
    status, _, raw = asgi(app)(method, path, {"content-type": "application/json"}, b"{}" if operation == "authorize" else b"")

    assert status == (success_status if allowed else 403)
    if allowed:
        assert service.calls == [(operation, caller)]
    else:
        assert service.calls == []
        problem = json.loads(raw)
        assert problem["type"] == "https://icuhub/errors/policy-denied"
        assert "connections:manage" in problem["detail"]


def test_vendor_callback_remains_public(monkeypatch: pytest.MonkeyPatch, asgi: Any) -> None:
    service = _LifecycleService()
    app = _route_app(None, service, monkeypatch)
    status, headers, _ = asgi(app)("GET", "/v1/oauth/vendor/gitlab/callback?state=public-state&code=vendor-code")

    assert status == 303
    assert parse_qs(urlsplit(headers["location"]).query)["icuhub_oauth"] == ["authorized"]


@pytest.mark.parametrize("outcome", ["authorized", "failed", "cancelled"])
def test_callback_returns_exact_aila_settings_markers(monkeypatch: pytest.MonkeyPatch, outcome: str) -> None:
    services = SimpleNamespace(
        settings=Settings(public_base_url="https://hub.example.test", aila_origin="https://aila.example.test")
    )
    monkeypatch.setattr(vendor_oauth, "_service", lambda _: _CallbackService(outcome))

    async def scenario() -> None:
        response = await vendor_oauth.callback(
            kind="gitlab",
            state="owner-bound-state",
            code="secret-vendor-code",
            error="",
            services=cast(Services, services),
        )
        location = response.headers["location"]
        assert response.status_code == 303
        assert urlsplit(location).path == "/settings"
        assert parse_qs(urlsplit(location).query) == {"settings": ["icuhub"], "icuhub_oauth": [outcome]}
        assert "secret-vendor-code" not in location
        assert "owner-bound-state" not in location

    asyncio.run(scenario())


def test_callback_failure_does_not_echo_vendor_error_or_code(monkeypatch: pytest.MonkeyPatch) -> None:
    services = SimpleNamespace(
        settings=Settings(public_base_url="https://hub.example.test", aila_origin="https://aila.example.test")
    )
    monkeypatch.setattr(vendor_oauth, "_service", lambda _: _CallbackService("failed", attempt_invalid()))

    async def scenario() -> None:
        response = await vendor_oauth.callback(
            kind="jira_cloud",
            state="bad-state",
            code="secret-vendor-code",
            error="access_denied",
            services=cast(Services, services),
        )
        location = response.headers["location"]
        assert parse_qs(urlsplit(location).query) == {"settings": ["icuhub"], "icuhub_oauth": ["failed"]}
        assert "bad-state" not in location and "secret-vendor-code" not in location and "access_denied" not in location

    asyncio.run(scenario())


def test_authorize_response_has_no_secret_or_selection_fields() -> None:
    assert set(vendor_oauth.AuthorizeResponse.model_fields) == {"authorization_url", "attempt_id", "expires_at"}
    assert vendor_oauth.AuthorizeRequest.model_validate({}).model_dump() == {}


def test_callback_query_is_erased_before_access_logging() -> None:
    query = b"state=owner-bound-state&code=secret-vendor-code"
    scope = {
        "type": "http",
        "path": "/v1/oauth/vendor/gitlab/callback",
        "raw_path": b"/v1/oauth/vendor/gitlab/callback?state=owner-bound-state&code=secret-vendor-code",
        "query_string": query,
    }
    seen: list[bytes] = []

    async def app(inner_scope: dict[str, Any], receive: Any, send: Any) -> None:
        seen.append(inner_scope["query_string"])
        await send({"type": "http.response.start", "status": 303, "headers": []})

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            assert scope["query_string"] == b""
            assert scope["raw_path"] == b"/v1/oauth/vendor/gitlab/callback"

    async def scenario() -> None:
        await VendorOAuthQueryRedactingMiddleware(app)(scope, None, send)

    asyncio.run(scenario())
    assert seen == [query]
    assert scope["query_string"] == b""


def test_non_callback_access_log_scope_is_unchanged() -> None:
    scope = {"type": "http", "path": "/v1/connections", "query_string": b"page=2"}
    called = False

    async def app(inner_scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal called
        called = True

    async def scenario() -> None:
        await VendorOAuthQueryRedactingMiddleware(app)(scope, None, None)

    asyncio.run(scenario())
    assert called
    assert scope["query_string"] == b"page=2"
