"""Consumer web OAuth, offline-grant, token-renewal, revocation, and JWKS routes."""

from __future__ import annotations

import base64
import binascii
import hmac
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
from icuhub.api.browser import (
    BROWSER_CSRF_COOKIE_NAME,
    ENTERPRISE_BROWSER_COOKIE_NAME,
    browser_cookie_policy,
    browser_headers,
    get_local_auth_service,
    json_requested,
    local_auth_capabilities,
    local_caller,
    optional_local_session,
    parse_json_object,
    require_enterprise_origin,
)
from icuhub.api.consumer_auth import get_consumer_oauth_service
from icuhub.api.problems import AuthenticationError
from icuhub.connectors import CONNECTORS
from icuhub.core.auth_types import Caller
from icuhub.core.consumer_oauth import (
    ConsumerAuthorizationDecision,
    ConsumerAuthorizationParameters,
    ConsumerAuthorizationStart,
    ConsumerConsent,
    ConsumerOAuthError,
    ConsumerOAuthService,
    ConsumerTokenResult,
)
from icuhub.core.consumer_tokens import ConsumerOAuthConfigurationError
from icuhub.core.local_auth import LocalAuthError, LocalAuthService, LocalCsrfError
from icuhub.kit.manifest import build_manifest
from icuhub.settings import get_settings
from icuhub.storage.consumer import ConsumerClientRow, ConsumerConnectionMetadata, ConsumerGrantMetadata

__all__ = ["register_consumer_routes", "router"]

router = APIRouter(tags=["consumer-oauth"])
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
    "authorization_mode",
}
_CONSENT_FIELDS = {
    "request_id",
    "consent_token",
    "consent",
    "connection_id",
    "csrf_token",
}


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    return browser_headers(extra)


def _json(status: int, payload: dict[str, Any], headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(status_code=status, content=payload, headers=_headers(headers))


def _error(exc: ConsumerOAuthError) -> JSONResponse:
    return _json(
        exc.status,
        {"error": exc.error, "error_description": exc.description},
        exc.headers,
    )


def _browser_error(exc: ConsumerOAuthError, *, as_json: bool) -> JSONResponse:
    if as_json:
        return _json(exc.status, {"error": exc.error, "message": exc.description}, exc.headers)
    return _error(exc)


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
        authorization_mode=_optional(values, "authorization_mode") or "full",
    )


def _with_query(uri: str, values: dict[str, str]) -> str:
    separator = "&" if "?" in uri else "?"
    return uri + separator + urlencode(values)


def _redirect(uri: str, values: dict[str, str]) -> RedirectResponse:
    return RedirectResponse(_with_query(uri, values), status_code=302, headers=_headers())


def _decision_parameters(decided: ConsumerAuthorizationDecision) -> dict[str, str]:
    if decided.code is None:
        return {"error": "access_denied", "state": decided.state}
    return {"code": decided.code, "state": decided.state}


def _hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{html.escape(name, quote=True)}" value="{html.escape(value, quote=True)}">'


@lru_cache(maxsize=1)
def _consent_template() -> Template:
    return Template(
        Path(__file__).with_name("templates").joinpath("consumer_consent.html").read_text(encoding="utf-8")
    )


def _render_consent(consent: ConsumerConsent, *, csrf_token: str | None = None) -> HTMLResponse:
    parameters = consent.parameters
    hidden = [
        _hidden("request_id", str(consent.request_id)),
        _hidden("consent_token", consent.consent_token),
    ]
    if csrf_token is not None:
        hidden.append(_hidden("csrf_token", csrf_token))
    bootstrap = parameters.authorization_mode == "bootstrap"
    connections: list[str] = []
    for connection in consent.connections:
        identifier = html.escape(str(connection.id), quote=True)
        label = html.escape(f"{connection.display_name} ({connection.kind} / {connection.slug})")
        connections.append(
            f'<label><input type="checkbox" name="connection_id" value="{identifier}"> {label}</label>'
        )
    if not connections:
        message = (
            "No personal connection exists yet. You may approve this bootstrap request, create your first connection, "
            "and then explicitly authorize it."
            if bootstrap
            else "No personal connection exists yet. Approving grants no existing connection access and enables "
            "first-connection creation. Authorize the new connection explicitly after creating it."
        )
        connections.append(f"<p>{message}</p>")
    content = _consent_template().substitute(
        client_name=html.escape(consent.client_display_name),
        user_name=html.escape(consent.user_display_name),
        scope_items="".join(f"<li>{html.escape(scope)}</li>" for scope in parameters.scopes),
        hidden_fields="\n".join(hidden),
        connection_fields="\n".join(connections),
        expires_at=html.escape(consent.expires_at.isoformat()),
        selection_help=(
            "Optionally select existing personal connections. Bootstrap permits an empty selection; "
            "a later full authorization is required before execution."
            if bootstrap
            else "Select the personal connections this grant may use. Connections created later are not included."
        ),
    )
    return HTMLResponse(content, headers=_headers())


def _consent_response(consent: ConsumerConsent, *, csrf_token: str | None, as_json: bool) -> Response:
    if not as_json:
        return _render_consent(consent, csrf_token=csrf_token)
    parameters = consent.parameters
    return _json(
        200,
        {
            "status": "consent_required",
            "request_id": str(consent.request_id),
            "client_name": consent.client_display_name,
            "user_name": consent.user_display_name,
            "scopes": list(parameters.scopes),
            "authorization_mode": parameters.authorization_mode,
            "connections": [
                {
                    "connection_id": str(connection.id),
                    "kind": connection.kind,
                    "slug": connection.slug,
                    "display_name": connection.display_name,
                    "status": connection.status,
                }
                for connection in consent.connections
            ],
            "consent_token": consent.consent_token,
            "csrf_token": csrf_token,
            "expires_at": consent.expires_at.isoformat(),
        },
    )


async def _form(
    request: Request, *, allowed: set[str], repeated: set[str] | None = None, allow_json: bool = False
) -> dict[str, str | list[str]]:
    as_json = allow_json and json_requested(request)
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    expected_content_type = "application/json" if as_json else "application/x-www-form-urlencoded"
    if content_type != expected_content_type:
        description = "JSON object request body is required" if as_json else "form-encoded request body is required"
        raise ConsumerOAuthError("invalid_request", description)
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
        if as_json:
            parsed = parse_json_object(raw)
            repeated_fields = repeated or set()
            values: dict[str, str | list[str]] = {}
            field_count = 0
            for key, value in parsed.items():
                if key not in allowed:
                    raise ConsumerOAuthError("invalid_request", "unsupported protocol parameter")
                if key in repeated_fields:
                    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                        raise ConsumerOAuthError("invalid_request", "repeated protocol parameters must be string arrays")
                    values[key] = cast(list[str], value)
                    field_count += len(value)
                else:
                    if not isinstance(value, str):
                        raise ConsumerOAuthError("invalid_request", "protocol parameters must be strings")
                    values[key] = value
                    field_count += 1
            if field_count > 64:
                raise ConsumerOAuthError("invalid_request", "too many protocol parameters")
            return values
    except UnicodeDecodeError as exc:
        if as_json:
            raise ConsumerOAuthError("invalid_request", "malformed protocol parameters") from exc
        raise ConsumerOAuthError("invalid_request", "request body must be UTF-8") from exc
    except ValueError as exc:
        raise ConsumerOAuthError("invalid_request", "malformed protocol parameters") from exc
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


async def _optional_direct_caller(request: Request) -> Caller | None:
    if not request.headers.get("authorization"):
        return None
    try:
        return await current_caller(request)
    except AuthenticationError as exc:
        raise ConsumerOAuthError("access_denied", "direct end-user authentication failed", status=401) from exc


def _require_browser_authentication() -> None:
    settings = get_settings()
    if not (settings.local_auth_enabled or settings.signup_enabled or settings.oidc_browser_client_id):
        raise ConsumerOAuthError(
            "temporarily_unavailable", "consumer browser authentication is not configured", status=503
        )


def _authentication_required(started: ConsumerAuthorizationStart) -> JSONResponse:
    _require_browser_authentication()
    return _json(
        200,
        {
            "status": "authentication_required",
            "request_id": str(started.request_id),
            "expires_at": started.expires_at.isoformat(),
            "capabilities": local_auth_capabilities(started.request_id),
        },
    )


def _login_redirect(request_id: uuid.UUID) -> Response:
    _require_browser_authentication()
    return _redirect("/auth/login", {"request_id": str(request_id)})


def _local_csrf(request: Request) -> str | None:
    return request.cookies.get(browser_cookie_policy(request).name(BROWSER_CSRF_COOKIE_NAME))


@router.get("/oauth/authorize", response_class=HTMLResponse)
async def authorize(
    request: Request,
    direct_caller: Caller | None = Depends(_optional_direct_caller),
    local: LocalAuthService = Depends(get_local_auth_service),
    service: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    as_json = json_requested(request)
    try:
        values = _pairs(request.url.query, allowed=_AUTHORIZE_FIELDS | {"request_id"})
        if "request_id" in values:
            if set(values) != {"request_id"}:
                raise ConsumerOAuthError("invalid_request", "continuation accepts only the authorization request id")
            request_id = _uuid(_required(values, "request_id"))
            if direct_caller is not None:
                consent = await service.continue_authorization(direct_caller, request_id)
                return _consent_response(consent, csrf_token=None, as_json=as_json)
            local_session = await optional_local_session(request, local, require_csrf=True)
            if local_session is not None:
                consent = await service.continue_authorization(
                    local_caller(local_session),
                    request_id,
                    user_display_name=local_session.principal.display_name,
                )
                return _consent_response(consent, csrf_token=_local_csrf(request), as_json=as_json)
            enterprise_token = request.cookies.get(browser_cookie_policy(request).name(ENTERPRISE_BROWSER_COOKIE_NAME))
            if enterprise_token is not None:
                consent = await service.continue_enterprise_authorization(request_id, enterprise_token)
                return _consent_response(consent, csrf_token=None, as_json=as_json)
            if as_json:
                return _authentication_required(await service.get_authorization(request_id))
            return _login_redirect(request_id)

        parameters = _parameters(values)
        started = await service.start_authorization(
            parameters,
            source_key=request.client.host if request.client is not None else "unknown",
            throttle=direct_caller is None,
        )
        if direct_caller is not None:
            consent = await service.continue_authorization(direct_caller, started.request_id)
            return _consent_response(consent, csrf_token=None, as_json=as_json)
        local_session = await optional_local_session(request, local, require_csrf=True)
        if local_session is not None:
            consent = await service.continue_authorization(
                local_caller(local_session),
                started.request_id,
                user_display_name=local_session.principal.display_name,
            )
            return _consent_response(consent, csrf_token=_local_csrf(request), as_json=as_json)
        if as_json:
            return _authentication_required(started)
        return _login_redirect(started.request_id)
    except ConsumerOAuthError as exc:
        return _browser_error(exc, as_json=as_json)


@router.post("/oauth/authorize")
async def authorize_decision(
    request: Request,
    direct_caller: Caller | None = Depends(_optional_direct_caller),
    local: LocalAuthService = Depends(get_local_auth_service),
    service: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> Response:
    as_json = json_requested(request)
    try:
        if as_json:
            local.require_aila_origin(request.headers.get("origin"))
        values = await _form(request, allowed=_CONSENT_FIELDS, repeated={"connection_id"}, allow_json=True)
        request_id = _uuid(_required(values, "request_id"))
        consent_token = _required(values, "consent_token")
        decision = _required(values, "consent")
        if decision not in {"approve", "deny"}:
            raise ConsumerOAuthError("invalid_request", "explicit consent decision is required")
        raw_connections = values.get("connection_id", [])
        if not isinstance(raw_connections, list):
            raise ConsumerOAuthError("invalid_request", "invalid connection selection")
        connection_ids = tuple(_uuid(value) for value in raw_connections)
        local_session = await optional_local_session(request, local, require_csrf=True)
        if direct_caller is None and local_session is not None:
            if not as_json:
                local.require_exact_origin(request.headers.get("origin"))
            supplied_csrf = _required(values, "csrf_token")
            cookie_csrf = request.cookies.get(browser_cookie_policy(request).name(BROWSER_CSRF_COOKIE_NAME), "")
            if not hmac.compare_digest(supplied_csrf, cookie_csrf) or not local_session.csrf_matches(supplied_csrf):
                raise ConsumerOAuthError("invalid_request", "browser request CSRF validation failed")
            decided = await service.decide_authorization(
                local_caller(local_session),
                request_id=request_id,
                consent_token=consent_token,
                decision=cast(Literal["approve", "deny"], decision),
                connection_ids=connection_ids,
            )
        elif direct_caller is not None:
            decided = await service.decide_authorization(
                direct_caller,
                request_id=request_id,
                consent_token=consent_token,
                decision=cast(Literal["approve", "deny"], decision),
                connection_ids=connection_ids,
            )
        else:
            enterprise_token = request.cookies.get(browser_cookie_policy(request).name(ENTERPRISE_BROWSER_COOKIE_NAME))
            if enterprise_token is None:
                raise ConsumerOAuthError("access_denied", "browser authentication is required", status=401)
            if not as_json:
                require_enterprise_origin(request)
            decided = await service.decide_enterprise_authorization(
                request_id,
                enterprise_token,
                consent_token=consent_token,
                decision=cast(Literal["approve", "deny"], decision),
                connection_ids=connection_ids,
            )
        callback_values = _decision_parameters(decided)
        if as_json:
            return _json(
                200,
                {
                    "status": "approved" if decided.code is not None else "denied",
                    "redirect_uri": _with_query(decided.redirect_uri, callback_values),
                },
            )
        return _redirect(decided.redirect_uri, callback_values)
    except (ConsumerOAuthError, LocalAuthError) as exc:
        if isinstance(exc, ConsumerOAuthError):
            return _browser_error(exc, as_json=as_json)
        if as_json and isinstance(exc, LocalCsrfError):
            return _json(403, {"error": "invalid_origin", "message": "browser request validation failed"})
        if as_json:
            return _json(400, {"error": "invalid_request", "message": "browser request validation failed"})
        return _json(400, {"error": "invalid_request", "error_description": "browser request validation failed"})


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
