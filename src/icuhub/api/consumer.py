"""Consumer web OAuth, offline-grant, token-renewal, revocation, and JWKS routes."""

from __future__ import annotations

import base64
import binascii
import html
import uuid
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from string import Template
from typing import Any, Literal, cast
from urllib.parse import parse_qsl, unquote_plus, urlencode

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from icuhub.api.auth import current_caller
from icuhub.api.consumer_auth import get_consumer_oauth_service
from icuhub.connectors import CONNECTORS
from icuhub.core.auth_types import Caller
from icuhub.core.consumer_oauth import (
    ConsumerAuthorizationParameters,
    ConsumerConsent,
    ConsumerOAuthError,
    ConsumerOAuthService,
    ConsumerTokenResult,
)
from icuhub.core.consumer_tokens import ConsumerOAuthConfigurationError
from icuhub.kit.manifest import build_manifest
from icuhub.storage.consumer import ConsumerClientRow, ConsumerConnectionMetadata, ConsumerGrantMetadata

__all__ = ["register_consumer_routes", "router"]

router = APIRouter(tags=["consumer-oauth"])
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_FORM_LIMIT = 16_384
_AUTHORIZE_FIELDS = {
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
}
_CONSENT_FIELDS = _AUTHORIZE_FIELDS | {
    "request_id",
    "consent_token",
    "consent",
    "connection_id",
}


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    return {**_NO_STORE, **(extra or {})}


def _json(status: int, payload: dict[str, Any], headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(status_code=status, content=payload, headers=_headers(headers))


def _error(exc: ConsumerOAuthError) -> JSONResponse:
    return _json(
        exc.status,
        {"error": exc.error, "error_description": exc.description},
        exc.headers,
    )


def _pairs(raw: str, *, allowed: set[str], repeated: set[str] | None = None) -> dict[str, str | list[str]]:
    try:
        pairs = parse_qsl(
            raw,
            keep_blank_values=True,
            strict_parsing=False,
            encoding="utf-8",
            errors="strict",
            max_num_fields=64,
        )
    except (ValueError, UnicodeError) as exc:
        raise ConsumerOAuthError("invalid_request", "malformed protocol parameters") from exc
    repeated = repeated or set()
    values: dict[str, str | list[str]] = {}
    for key, value in pairs:
        if key not in allowed:
            raise ConsumerOAuthError("invalid_request", "unsupported protocol parameter")
        if key in repeated:
            values.setdefault(key, [])
            cast = values[key]
            assert isinstance(cast, list)
            cast.append(value)
        elif key in values:
            raise ConsumerOAuthError("invalid_request", "duplicate protocol parameter")
        else:
            values[key] = value
    return values


def _required(values: dict[str, str | list[str]], name: str) -> str:
    value = values.get(name)
    if not isinstance(value, str) or not value:
        raise ConsumerOAuthError("invalid_request", "required protocol parameter is missing")
    return value


def _optional(values: dict[str, str | list[str]], name: str) -> str | None:
    value = values.get(name)
    if not isinstance(value, (str, type(None))):
        raise ConsumerOAuthError("invalid_request", "invalid protocol parameter")
    return value or None


def _uuid(value: str, *, grant: bool = False) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        if grant:
            raise ConsumerOAuthError("invalid_grant", "offline grant not found", status=404) from exc
        raise ConsumerOAuthError("invalid_request", "invalid resource identifier") from exc


def _parameters(values: dict[str, str | list[str]]) -> ConsumerAuthorizationParameters:
    if _required(values, "response_type") != "code":
        raise ConsumerOAuthError("unsupported_response_type", "only the authorization code flow is supported")
    if _required(values, "code_challenge_method") != "S256":
        raise ConsumerOAuthError("invalid_request", "S256 PKCE is required")
    return ConsumerAuthorizationParameters.of(
        client_id=_required(values, "client_id"),
        redirect_uri=_required(values, "redirect_uri"),
        scope=_required(values, "scope"),
        state=_required(values, "state"),
        nonce=_required(values, "nonce"),
        code_challenge=_required(values, "code_challenge"),
    )


def _redirect(uri: str, values: dict[str, str]) -> RedirectResponse:
    separator = "&" if "?" in uri else "?"
    return RedirectResponse(uri + separator + urlencode(values), status_code=302, headers=_headers())


def _hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{html.escape(name, quote=True)}" value="{html.escape(value, quote=True)}">'


@lru_cache(maxsize=1)
def _consent_template() -> Template:
    return Template(
        Path(__file__).with_name("templates").joinpath("consumer_consent.html").read_text(encoding="utf-8")
    )


def _render_consent(consent: ConsumerConsent) -> HTMLResponse:
    parameters = consent.parameters
    hidden = [
        _hidden("response_type", "code"),
        _hidden("client_id", parameters.client_id),
        _hidden("redirect_uri", parameters.redirect_uri),
        _hidden("scope", " ".join(parameters.scopes)),
        _hidden("state", parameters.state),
        _hidden("nonce", parameters.nonce),
        _hidden("code_challenge", parameters.code_challenge),
        _hidden("code_challenge_method", "S256"),
        _hidden("request_id", str(consent.request_id)),
        _hidden("consent_token", consent.consent_token),
    ]
    connections: list[str] = []
    for connection in consent.connections:
        identifier = html.escape(str(connection.id), quote=True)
        label = html.escape(f"{connection.display_name} ({connection.kind} / {connection.slug})")
        connections.append(
            f'<label><input type="checkbox" name="connection_id" value="{identifier}"> {label}</label>'
        )
    if not connections:
        connections.append("<p>No active personal connections are available. Create one before approving.</p>")
    content = _consent_template().substitute(
        client_name=html.escape(consent.client_display_name),
        user_name=html.escape(consent.user_display_name),
        scope_items="".join(f"<li>{html.escape(scope)}</li>" for scope in parameters.scopes),
        hidden_fields="\n".join(hidden),
        connection_fields="\n".join(connections),
        expires_at=html.escape(consent.expires_at.isoformat()),
        approve_disabled="" if consent.connections else "disabled",
    )
    return HTMLResponse(
        content,
        headers=_headers(
            {
                "Content-Security-Policy": (
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                    "base-uri 'none'; frame-ancestors 'none'"
                ),
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
            }
        ),
    )


async def _form(
    request: Request, *, allowed: set[str], repeated: set[str] | None = None
) -> dict[str, str | list[str]]:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise ConsumerOAuthError("invalid_request", "form-encoded request body is required")
    length = request.headers.get("content-length")
    if length is not None:
        try:
            if int(length) > _FORM_LIMIT:
                raise ConsumerOAuthError("invalid_request", "request body is too large")
        except ValueError as exc:
            raise ConsumerOAuthError("invalid_request", "invalid content length") from exc
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > _FORM_LIMIT:
            raise ConsumerOAuthError("invalid_request", "request body is too large")
        chunks.append(chunk)
    try:
        raw = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConsumerOAuthError("invalid_request", "request body must be UTF-8") from exc
    return _pairs(raw, allowed=allowed, repeated=repeated)


async def _client(request: Request, service: ConsumerOAuthService) -> ConsumerClientRow:
    scheme, _, encoded = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "basic" or not encoded:
        raise ConsumerOAuthError(
            "invalid_client",
            "consumer client authentication failed",
            status=401,
            headers={"WWW-Authenticate": 'Basic realm="icuhub-consumer", charset="UTF-8"'},
        )
    try:
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
        if len(decoded) > 2048:
            raise ValueError("client credentials are too long")
        client_id, separator, secret = decoded.partition(":")
        if not separator:
            raise ValueError("missing client secret")
        # RFC 6749 section 2.3.1 form-urlencodes each Basic credential component.
        client_id = unquote_plus(client_id)
        secret = unquote_plus(secret)
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise ConsumerOAuthError(
            "invalid_client",
            "consumer client authentication failed",
            status=401,
            headers={"WWW-Authenticate": 'Basic realm="icuhub-consumer", charset="UTF-8"'},
        ) from exc
    return await service.authenticate_client(client_id, secret)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


@lru_cache(maxsize=128)
def _manifest(kind: str, egress_class: str) -> dict[str, Any]:
    cls = CONNECTORS.get(kind)
    manifest = build_manifest(cls) if cls is not None else {"kind": kind}
    return {**manifest, "egress_class": egress_class}


def _connection(connection: ConsumerConnectionMetadata) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "connection_id": str(connection.id),
        "kind": connection.kind,
        "slug": connection.slug,
        "display_name": connection.display_name,
        "status": connection.status,
        "allowed_operations": (
            list(connection.allowed_operations) if connection.allowed_operations is not None else None
        ),
        "manifest": _manifest(connection.kind, connection.egress_class),
    }
    if connection.last_health_at is not None or connection.health is not None:
        health = connection.health or {}
        payload["health"] = {
            "last_health_at": _iso(connection.last_health_at),
            "status": health.get("status"),
            "capabilities": health.get("capabilities", {}),
            "vendor_version": health.get("vendor_version"),
        }
    return payload


def _grant(grant: ConsumerGrantMetadata) -> dict[str, Any]:
    return {
        "grant_id": str(grant.id),
        "sub": str(grant.user_id),
        "client_id": grant.client_id,
        "status": grant.status,
        "scope": " ".join(grant.scopes),
        "expires_at": _iso(grant.expires_at),
        "account_label": grant.user_display_name,
        "connections": [_connection(connection) for connection in grant.connections],
    }


def _token(result: ConsumerTokenResult) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "access_token": result.issued.value,
        "token_type": "Bearer",
        "expires_in": int((result.issued.expires_at - result.issued.issued_at).total_seconds()),
        "audience": result.audience,
        "grant_id": str(result.grant.id),
        "sub": str(result.grant.user_id),
        "tenant_id": str(result.grant.tenant_id),
        "connection_ids": [str(connection.id) for connection in result.grant.connections],
        "scope": " ".join(result.scopes),
    }
    # Deliberately no refresh_token or id_token: grant_id plus client auth is the renewal path.
    return payload


@router.get("/oauth/authorize", response_class=HTMLResponse)
async def authorize(
    request: Request,
    caller: Caller = Depends(current_caller),
    service: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    try:
        values = _pairs(request.url.query, allowed=_AUTHORIZE_FIELDS)
        consent = await service.begin_authorization(caller, _parameters(values))
        return _render_consent(consent)
    except ConsumerOAuthError as exc:
        return _error(exc)


@router.post("/oauth/authorize")
async def authorize_decision(
    request: Request,
    caller: Caller = Depends(current_caller),
    service: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    try:
        values = await _form(request, allowed=_CONSENT_FIELDS, repeated={"connection_id"})
        parameters = _parameters(values)
        request_id = _uuid(_required(values, "request_id"))
        consent_token = _required(values, "consent_token")
        decision = _required(values, "consent")
        if decision not in {"approve", "deny"}:
            raise ConsumerOAuthError("invalid_request", "explicit consent decision is required")
        raw_connections = values.get("connection_id", [])
        if not isinstance(raw_connections, list):
            raise ConsumerOAuthError("invalid_request", "invalid connection selection")
        connection_ids = tuple(_uuid(value) for value in raw_connections)
        decided = await service.decide_authorization(
            caller,
            request_id=request_id,
            consent_token=consent_token,
            parameters=parameters,
            decision=cast(Literal["approve", "deny"], decision),
            connection_ids=connection_ids,
        )
        if decided.code is None:
            return _redirect(decided.redirect_uri, {"error": "access_denied", "state": decided.state})
        return _redirect(decided.redirect_uri, {"code": decided.code, "state": decided.state})
    except ConsumerOAuthError as exc:
        return _error(exc)


@router.post("/oauth/token")
async def token(
    request: Request, service: ConsumerOAuthService = Depends(get_consumer_oauth_service)
) -> Response:
    try:
        client = await _client(request, service)
        values = await _form(
            request,
            allowed={"grant_type", "code", "redirect_uri", "code_verifier", "audience", "scope"},
        )
        if _required(values, "grant_type") != "authorization_code":
            raise ConsumerOAuthError("unsupported_grant_type", "only authorization_code is supported")
        result = await service.exchange_authorization_code(
            client,
            code=_required(values, "code"),
            redirect_uri=_required(values, "redirect_uri"),
            code_verifier=_required(values, "code_verifier"),
            audience=_required(values, "audience"),
            scope=_optional(values, "scope"),
        )
        return _json(200, _token(result))
    except ConsumerOAuthError as exc:
        return _error(exc)


@router.post("/v1/consumer/token")
async def renew(
    request: Request, service: ConsumerOAuthService = Depends(get_consumer_oauth_service)
) -> Response:
    try:
        client = await _client(request, service)
        values = await _form(request, allowed={"grant_id", "audience", "scope"})
        result = await service.renew_token(
            client,
            grant_id=_uuid(_required(values, "grant_id"), grant=True),
            audience=_required(values, "audience"),
            scope=_optional(values, "scope"),
        )
        return _json(200, _token(result))
    except ConsumerOAuthError as exc:
        return _error(exc)


@router.get("/v1/consumer/grants/{grant_id}")
async def read_grant(
    grant_id: str,
    request: Request,
    service: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    try:
        client = await _client(request, service)
        grant = await service.get_grant(client, _uuid(grant_id, grant=True))
        return _json(200, _grant(grant))
    except ConsumerOAuthError as exc:
        return _error(exc)


@router.delete("/v1/consumer/grants/{grant_id}", status_code=204)
async def delete_grant(
    grant_id: str,
    request: Request,
    service: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    try:
        client = await _client(request, service)
        await service.revoke_grant(client, _uuid(grant_id, grant=True))
        return Response(status_code=204, headers=_headers())
    except ConsumerOAuthError as exc:
        return _error(exc)


@router.post("/oauth/revoke")
async def revoke(
    request: Request, service: ConsumerOAuthService = Depends(get_consumer_oauth_service)
) -> Response:
    try:
        client = await _client(request, service)
        values = await _form(request, allowed={"token", "token_type_hint"})
        hint = _optional(values, "token_type_hint")
        if hint not in {None, "access_token"}:
            raise ConsumerOAuthError("unsupported_token_type", "only access tokens can be revoked")
        await service.revoke_access_token(client, _required(values, "token"))
        return _json(200, {})
    except ConsumerOAuthError as exc:
        return _error(exc)


@router.get("/.well-known/jwks.json")
async def jwks(service: ConsumerOAuthService = Depends(get_consumer_oauth_service)) -> Response:
    try:
        return _json(200, service.tokens.jwks())
    except ConsumerOAuthConfigurationError:
        return _json(503, {"error": "temporarily_unavailable", "error_description": "consumer signing is unavailable"})


def register_consumer_routes(app: FastAPI) -> None:
    """Explicit integration hook; keeps application assembly owned by the integrator."""
    app.include_router(router)
