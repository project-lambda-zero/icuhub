"""Offline Forcepoint DLP connector factory with real kit HTTP plumbing."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from icuhub.connectors.forcepoint_dlp.connector import ForcepointDlp
from icuhub.kit.testing import RouteTransport as _RouteTransport
from icuhub.kit.testing import make_connector

BASE_URL = "https://forcepoint.example.test:9443"
BASE_CONFIG: dict[str, Any] = {
    "base_url": BASE_URL,
    "username": "application-admin",
    "password": {"ref": "vault:forcepoint-dlp-password"},
}
SECRETS = {"vault:forcepoint-dlp-password": b"fixture-password"}
REFRESH = ("POST", "/dlp/rest/v1/auth/refresh-token")
ACCESS = ("POST", "/dlp/rest/v1/auth/access-token")
INCIDENTS = ("POST", "/dlp/rest/v1/incidents")
INCIDENT_UPDATE = ("POST", "/dlp/rest/v1/incidents/update")
ENABLED_POLICIES = ("GET", "/dlp/rest/v1/policy/enabled-names")
POLICY_RULES = ("GET", "/dlp/rest/v1/policy/rules")
SEVERITY_ACTION = ("GET", "/dlp/rest/v1/policy/rules/severity-action")
SOURCE_DESTINATION = ("GET", "/dlp/rest/v1/policy/rules/source-destination")
ALL_EXCEPTIONS = ("GET", "/dlp/rest/v1/policy/rules/exceptions/all")
EXCEPTION_DETAILS = ("GET", "/dlp/rest/v1/policy/rules/exceptions")


def refresh_response(refresh_token: str = "refresh-1", access_token: str = "access-1") -> dict[str, Any]:
    # Deliberately use small numeric TTLs: the implementation must validate their
    # presence but use the documented one-day/15-minute workflow, not guessed units.
    return {
        "json": {
            "refresh_token": refresh_token,
            "refresh_expires_in": 1,
            "access_token": access_token,
            "access_expires_in": 1,
            "token_type": "JWT",
        }
    }


def access_response(access_token: str = "access-2") -> dict[str, Any]:
    return {"json": {"access_token": access_token, "access_expires_in": 1, "token_type": "JWT"}}


def _with_default_status(routes: Mapping[Any, Any]) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    for key, value in routes.items():
        if isinstance(value, Mapping):
            out[key] = {"status": 200, **value}
        elif callable(value):

            def respond(request: Any, handler: Any = value) -> Any:
                result = handler(request)
                if isinstance(result, Mapping):
                    return {"status": 200, **result}
                return result

            out[key] = respond
        else:
            out[key] = value
    return out


def RouteTransport(routes: Mapping[Any, Any]) -> _RouteTransport:  # noqa: N802 - mirrors the kit helper
    defaults = {REFRESH: refresh_response(), ACCESS: access_response()}
    return _RouteTransport(_with_default_status({**defaults, **routes}))


def make_forcepoint(
    transport: Any,
    *,
    config_overrides: Mapping[str, Any] | None = None,
    secrets: Mapping[str, bytes] | None = None,
) -> ForcepointDlp:
    if isinstance(transport, Mapping):
        transport = RouteTransport(transport)
    config = {**BASE_CONFIG, **(config_overrides or {})}
    return make_connector(ForcepointDlp, config, transport, secrets or SECRETS)  # type: ignore[return-value]
