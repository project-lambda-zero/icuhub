"""Caller authentication for the ICUHUB API.

Requests carry ``Authorization: Bearer <credential>``. Two credential forms are
accepted and both resolve to a :class:`~icuhub.core.auth_types.Caller`.

Service-account API key
    Format ``icuhub_<prefix>_<secret>`` where ``<prefix>`` is 9 characters
    drawn from the URL-safe alphabet and ``<secret>`` is the remainder. The
    first 16 characters of the full key (``icuhub_<prefix>``) are the stored
    ``key_prefix`` and are used for lookup. ``key_hash`` is the SHA-256 hex
    digest of the full key. The digest is compared with
    :func:`hmac.compare_digest`. Disabled accounts are rejected.

OIDC access token
    A JWT signed with RS256 or ES256 (HS* and ``none`` are never accepted)
    whose issuer equals ``oidc_issuer`` and whose audience includes
    ``oidc_audience``. The signing key comes from the JWKS at ``oidc_jwks_url``
    (cached for five minutes). The verified issuer and subject map to a
    :class:`~icuhub.storage.models.UserIdentity` and its active end user. An
    unmapped identity receives an unbootstrapped caller that can only create or
    inspect its own bootstrap state. Tenant and roles come from the end-user
    row, never from token claims. An ``icuhub_tenant`` claim, if present, must
    match the mapped user's tenant.

Every failure raises :class:`AuthenticationError` with one generic message, so
callers cannot distinguish an unknown key from a disabled one. mTLS identity is
not implemented in this slice.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import JoseError
from fastapi import Depends, Request

from icuhub.api.consumer_auth import authenticate_consumer, consumer_caller
from icuhub.api.problems import AuthenticationError, AuthorizationError
from icuhub.core.auth_types import Caller, require_direct_caller, require_scope
from icuhub.core.consumer_tokens import CONSUMER_AUDIENCES
from icuhub.settings import get_settings
from icuhub.storage.system import ServiceAccountRow, end_user_by_identity, service_account_by_prefix

__all__ = [
    "API_KEY_PREFIX",
    "MCP_CALLER_SCOPE_KEY",
    "api_key_hash",
    "authenticate",
    "authenticate_mcp",
    "current_caller",
    "require_direct",
    "require_roles",
    "require_scopes",
]

API_KEY_PREFIX = "icuhub_"
MCP_CALLER_SCOPE_KEY = "icuhub.consumer_caller"
_KEY_PREFIX_LEN = 16  # "icuhub_" + 9 characters
_ALLOWED_ALGORITHMS = ("RS256", "ES256")
_JWKS_TTL_S = 300.0
_JWKS_TIMEOUT_S = 5.0
_GENERIC = "invalid credentials"

_jwks_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_jwt = JsonWebToken(list(_ALLOWED_ALGORITHMS))


def api_key_hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _bearer(headers: Mapping[str, str]) -> str:
    raw = headers.get("authorization", "")
    scheme, _, token = raw.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthenticationError("bearer credential required")
    return token.strip()


async def _authenticate_api_key(token: str) -> Caller:
    if len(token) <= _KEY_PREFIX_LEN or token[_KEY_PREFIX_LEN] != "_" or not token.startswith(API_KEY_PREFIX):
        raise AuthenticationError(_GENERIC)
    row = await service_account_by_prefix(token[:_KEY_PREFIX_LEN])
    if row is None or row.key_hash is None:
        raise AuthenticationError(_GENERIC)
    if not hmac.compare_digest(api_key_hash(token), row.key_hash):
        raise AuthenticationError(_GENERIC)
    return _caller_from_row(row)


async def _jwks(url: str) -> dict[str, Any]:
    now = time.monotonic()
    cached = _jwks_cache.get(url)
    if cached is not None and now - cached[0] < _JWKS_TTL_S:
        return cached[1]

    def _fetch() -> dict[str, Any]:
        with urllib.request.urlopen(url, timeout=_JWKS_TIMEOUT_S) as response:  # noqa: S310 -- operator-configured HTTPS URL
            data: dict[str, Any] = json.loads(response.read())
        return data

    keys = await asyncio.to_thread(_fetch)
    _jwks_cache[url] = (now, keys)
    return keys


async def _authenticate_oidc(token: str) -> Caller:
    settings = get_settings()
    if settings.oidc_issuer is None or settings.oidc_audience is None or settings.oidc_jwks_url is None:
        raise AuthenticationError("OIDC authentication is not configured")
    key_set = JsonWebKey.import_key_set(await _jwks(settings.oidc_jwks_url))
    try:
        claims = _jwt.decode(
            token,
            key_set,
            claims_options={
                "iss": {"essential": True, "value": settings.oidc_issuer},
                "aud": {"essential": True, "value": settings.oidc_audience},
                "exp": {"essential": True},
                "sub": {"essential": True},
            },
        )
        claims.validate(leeway=60)
    except JoseError as exc:
        raise AuthenticationError(_GENERIC) from exc
    subject = str(claims["sub"])
    row = await end_user_by_identity(settings.oidc_issuer, subject)
    if row is None:
        return Caller(
            id="oidc:unbootstrapped",
            tenant_id=None,
            kind="oidc",
            oidc_issuer=settings.oidc_issuer,
            oidc_subject=subject,
        )
    if row.disabled_at is not None:
        raise AuthenticationError(_GENERIC)
    tenant_claim = claims.get("icuhub_tenant")
    if tenant_claim is not None and str(tenant_claim) != str(row.tenant_id):
        raise AuthenticationError(_GENERIC)
    return Caller(
        id=str(row.id),
        tenant_id=row.tenant_id,
        user_id=row.id,
        roles=frozenset(row.roles),
        groups=frozenset(row.groups),
        kind="oidc",
        oidc_issuer=settings.oidc_issuer,
        oidc_subject=subject,
    )


def _caller_from_row(row: ServiceAccountRow) -> Caller:
    if row.disabled_at is not None:
        raise AuthenticationError(_GENERIC)
    return Caller(
        id=str(row.id),
        tenant_id=row.tenant_id,
        roles=frozenset(row.roles),
        groups=frozenset(row.groups),
        kind="service_account",
    )


def _consumer_candidate(token: str) -> bool:
    """Choose an authentication parser only; all authority comes from strict signature verification."""
    if len(token) > 16_384 or token.count(".") != 2:
        return False
    try:
        segment = token.split(".", 2)[1]
        payload = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except (ValueError, UnicodeError, json.JSONDecodeError):
        return False
    if not isinstance(payload, dict):
        return False
    issuer = get_settings().consumer_oauth_issuer
    if issuer is not None and payload.get("iss") == issuer.rstrip("/"):
        return True
    return (
        payload.get("token_use") == "access_token"
        and isinstance(payload.get("aud"), str)
        and payload.get("aud") in CONSUMER_AUDIENCES
        and isinstance(payload.get("grant_id"), str)
        and isinstance(payload.get("client_id"), str)
    )


async def authenticate(headers: Mapping[str, str]) -> Caller:
    """Resolve REST credentials; locally issued delegated tokens never fall back to OIDC."""
    token = _bearer(headers)
    if token.startswith(API_KEY_PREFIX):
        return await _authenticate_api_key(token)
    if _consumer_candidate(token):
        identity = await authenticate_consumer(headers, audience="icuhub-api")
        return consumer_caller(identity)
    return await _authenticate_oidc(token)


async def authenticate_mcp(headers: Mapping[str, str]) -> Caller:
    """MCP accepts only a freshly consumed icuhub-mcp grant token."""
    identity = await authenticate_consumer(headers, audience="icuhub-mcp")
    return consumer_caller(identity)


async def current_caller(request: Request) -> Caller:
    cached = getattr(request.state, "icuhub_caller", None)
    if isinstance(cached, Caller):
        return cached
    caller = await authenticate(request.headers)
    request.state.icuhub_caller = caller
    return caller


def require_roles(*roles: str) -> Callable[..., Any]:
    """FastAPI dependency: direct callers must hold at least one of ``roles`` (admin satisfies any)."""

    async def _dependency(caller: Caller = Depends(current_caller)) -> Caller:
        require_direct_caller(caller)
        if not any(caller.has_role(role) for role in roles):
            raise AuthorizationError(f"requires one of roles: {', '.join(roles)}")
        return caller

    return _dependency


def require_direct() -> Callable[..., Any]:
    """FastAPI dependency excluding delegated callers from administration-only surfaces."""

    async def _dependency(caller: Caller = Depends(current_caller)) -> Caller:
        require_direct_caller(caller)
        return caller

    return _dependency


def require_scopes(*scopes: str) -> Callable[..., Any]:
    """FastAPI dependency enforcing every listed scope on delegated REST credentials."""

    async def _dependency(caller: Caller = Depends(current_caller)) -> Caller:
        for scope in scopes:
            require_scope(caller, scope)
        return caller

    return _dependency
