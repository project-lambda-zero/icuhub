"""Browser-facing CORS and cache protections for the ASGI application."""

from __future__ import annotations

from typing import Any

import pytest

import icuhub.api.app as app_module
from icuhub.settings import get_settings

ALLOWED_ORIGIN = "https://console.example.test"
OTHER_ORIGIN = "https://evil.example.test"


@pytest.fixture
def browser_app(monkeypatch: pytest.MonkeyPatch) -> Any:
    configured = get_settings().model_copy(update={"aila_origin": ALLOWED_ORIGIN})
    monkeypatch.setattr(app_module, "get_settings", lambda: configured)
    return app_module.create_app()


def test_allowed_origin_get_and_json_options_receive_cors_headers(asgi: Any, browser_app: Any) -> None:
    call = asgi(browser_app)

    status, headers, _ = call("GET", "/healthz", {"Origin": ALLOWED_ORIGIN})
    assert status == 200
    assert headers["access-control-allow-origin"] == ALLOWED_ORIGIN
    assert headers["access-control-allow-credentials"] == "true"

    status, headers, _ = call(
        "OPTIONS",
        "/oauth/authorize",
        {
            "Origin": ALLOWED_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert status == 200
    assert headers["access-control-allow-origin"] == ALLOWED_ORIGIN
    assert headers["access-control-allow-credentials"] == "true"
    assert "POST" in headers["access-control-allow-methods"]
    assert "content-type" in headers["access-control-allow-headers"].lower()


def test_http_localhost_origin_receives_exact_credentialed_cors(
    monkeypatch: pytest.MonkeyPatch, asgi: Any
) -> None:
    origin = "http://localhost:3000"
    configured = get_settings().model_copy(update={"aila_origin": origin})
    monkeypatch.setattr(app_module, "get_settings", lambda: configured)
    call = asgi(app_module.create_app())

    status, headers, _ = call("GET", "/healthz", {"Origin": origin})
    assert status == 200
    assert headers["access-control-allow-origin"] == origin
    assert headers["access-control-allow-credentials"] == "true"

    status, headers, _ = call(
        "OPTIONS",
        "/auth/login",
        {
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert status == 200
    assert headers["access-control-allow-origin"] == origin
    assert headers["access-control-allow-credentials"] == "true"
    assert "POST" in headers["access-control-allow-methods"]

    status, headers, _ = call("GET", "/healthz", {"Origin": "http://localhost:3001"})
    assert status == 200
    assert "access-control-allow-origin" not in headers


def test_other_origin_and_normal_responses_are_not_cors_enabled(asgi: Any, browser_app: Any) -> None:
    call = asgi(browser_app)

    status, headers, _ = call("GET", "/healthz", {"Origin": OTHER_ORIGIN})
    assert status == 200
    assert "access-control-allow-origin" not in headers
    assert headers["cache-control"] == "no-store"
    assert headers["pragma"] == "no-cache"

    status, headers, _ = call("GET", "/healthz")
    assert status == 200
    assert "access-control-allow-origin" not in headers
    assert headers["cache-control"] == "no-store"
    assert headers["pragma"] == "no-cache"
