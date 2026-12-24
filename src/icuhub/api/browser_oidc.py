"""Optional enterprise OIDC first factor for an already-persisted consumer request."""

from __future__ import annotations

import base64
import os
import secrets
import ssl
import time
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote_plus, urlencode, urlsplit

import httpx2
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import JoseError
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.exc import SQLAlchemyError

from icuhub.api.browser import (
    ENTERPRISE_BROWSER_COOKIE_NAME,
    browser_cookie_policy,
    browser_headers,
)
from icuhub.api.consumer_auth import get_consumer_oauth_service
from icuhub.core.auth_types import Caller
from icuhub.core.consumer_oauth import ConsumerOAuthError, ConsumerOAuthService
from icuhub.core.consumer_tokens import digest_secret, pkce_challenge
from icuhub.settings import Settings, get_settings
from icuhub.storage.consumer import consume_enterprise_authorization, start_enterprise_authorization
from icuhub.storage.system import bootstrap_end_user, end_user_by_identity

__all__ = [
    "EnterpriseOidcBrowserService",
    "EnterpriseOidcError",
    "get_enterprise_oidc_service",
    "register_enterprise_browser_routes",
    "router",
]

router = APIRouter(tags=["enterprise-browser-oidc"], include_in_schema=False)
_JWKS_TTL_SECONDS = 300.0


def _tls_trust() -> ssl.SSLContext | bool:
    """Honor explicit Python CA settings while leaving proxy environment disabled."""
    cafile = os.environ.get("SSL_CERT_FILE")
    capath = os.environ.get("SSL_CERT_DIR")
    if cafile or capath:
        return ssl.create_default_context(cafile=cafile or None, capath=capath or None)
    return True


class EnterpriseOidcError(Exception):
    """Safe enterprise-browser failure; upstream bodies and protocol values are never exposed."""


class EnterpriseOidcBrowserService:
    def __init__(self, settings: Settings, *, consumer: ConsumerOAuthService, transport: Any = None) -> None:
        values = (
            settings.oidc_issuer,
            settings.oidc_jwks_url,
            settings.oidc_browser_authorization_url,
            settings.oidc_browser_token_url,
            settings.oidc_browser_client_id,
            settings.oidc_browser_client_secret_file,
            settings.oidc_browser_redirect_uri,
        )
        if not all(value is not None for value in values):
            raise EnterpriseOidcError("enterprise browser OIDC is not completely configured")
        self.settings = settings
        self.consumer = consumer
        self._transport = transport
        self._jwks_cache: tuple[float, dict[str, Any]] | None = None
        self._jwt = JsonWebToken(["RS256", "ES256"])

    def _required_settings(self) -> tuple[str, str, str, str, str, Path, str]:
        settings = self.settings
        assert settings.oidc_issuer is not None
        assert settings.oidc_jwks_url is not None
        assert settings.oidc_browser_authorization_url is not None
        assert settings.oidc_browser_token_url is not None
        assert settings.oidc_browser_client_id is not None
        assert settings.oidc_browser_client_secret_file is not None
        assert settings.oidc_browser_redirect_uri is not None
        return (
            settings.oidc_issuer,
            settings.oidc_jwks_url,
            settings.oidc_browser_authorization_url,
            settings.oidc_browser_token_url,
            settings.oidc_browser_client_id,
            settings.oidc_browser_client_secret_file,
            settings.oidc_browser_redirect_uri,
        )

    async def start(self, request_id: uuid.UUID) -> str:
        request = await self.consumer.get_authorization(request_id)
        _, _, authorization_url, _, client_id, _, redirect_uri = self._required_settings()
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        transaction_id = await start_enterprise_authorization(
            request_id,
            digest_secret(state),
            nonce,
            verifier,
            request.expires_at,
        )
        if transaction_id is None:
            raise EnterpriseOidcError("enterprise authorization transaction could not be created")
        separator = "&" if urlsplit(authorization_url).query else "?"
        return authorization_url + separator + urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": " ".join(self.settings.oidc_browser_scopes),
                "state": state,
                "nonce": nonce,
                "code_challenge": pkce_challenge(verifier),
                "code_challenge_method": "S256",
            }
        )

    async def _jwks(self) -> dict[str, Any]:
        cached = self._jwks_cache
        now = time.monotonic()
        if cached is not None and now - cached[0] < _JWKS_TTL_SECONDS:
            return cached[1]
        _, jwks_url, _, _, _, _, _ = self._required_settings()
        try:
            async with httpx2.AsyncClient(
                timeout=httpx2.Timeout(self.settings.oidc_browser_timeout_seconds),
                follow_redirects=False,
                verify=_tls_trust(),
                trust_env=False,
                transport=self._transport,
            ) as client:
                response = await client.get(jwks_url, headers={"Accept": "application/json"})
        except httpx2.HTTPError as exc:
            raise EnterpriseOidcError("enterprise signing keys are unavailable") from exc
        if response.status_code != 200 or len(response.content) > 1_000_000:
            raise EnterpriseOidcError("enterprise signing keys are unavailable")
        try:
            keys = response.json()
        except ValueError as exc:
            raise EnterpriseOidcError("enterprise signing keys are unavailable") from exc
        if not isinstance(keys, dict):
            raise EnterpriseOidcError("enterprise signing keys are unavailable")
        self._jwks_cache = (now, keys)
        return keys

    def _client_secret(self) -> str:
        secret_file = self._required_settings()[5]
        try:
            secret = secret_file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError) as exc:
            raise EnterpriseOidcError("enterprise client credentials are unavailable") from exc
        if not 8 <= len(secret) <= 2048:
            raise EnterpriseOidcError("enterprise client credentials are unavailable")
        return secret

    async def _exchange(self, *, code: str, verifier: str) -> Any:
        _, _, _, token_url, client_id, _, redirect_uri = self._required_settings()
        secret = self._client_secret()
        credential = f"{quote_plus(client_id)}:{quote_plus(secret)}".encode()
        authorization = "Basic " + base64.b64encode(credential).decode("ascii")
        try:
            async with httpx2.AsyncClient(
                timeout=httpx2.Timeout(self.settings.oidc_browser_timeout_seconds),
                follow_redirects=False,
                verify=_tls_trust(),
                trust_env=False,
                transport=self._transport,
            ) as client:
                response = await client.post(
                    token_url,
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": redirect_uri,
                        "code_verifier": verifier,
                    },
                    headers={"Authorization": authorization, "Accept": "application/json"},
                )
        except httpx2.HTTPError as exc:
            raise EnterpriseOidcError("enterprise code exchange failed") from exc
        if response.status_code != 200 or len(response.content) > 1_000_000:
            raise EnterpriseOidcError("enterprise code exchange failed")
        try:
            payload = response.json()
        except ValueError as exc:
            raise EnterpriseOidcError("enterprise code exchange failed") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("id_token"), str):
            raise EnterpriseOidcError("enterprise token response has no ID token")
        return payload["id_token"]

    async def complete(self, *, state: str, code: str | None) -> tuple[uuid.UUID, str, datetime]:
        if not state or len(state) > 512 or (code is not None and not 1 <= len(code) <= 2048):
            raise EnterpriseOidcError("invalid enterprise callback")
        transaction = await consume_enterprise_authorization(digest_secret(state), datetime.now(UTC))
        if transaction is None:
            raise EnterpriseOidcError("enterprise callback is expired or already consumed")
        request_id = transaction.authorization_request_id
        if code is None:
            raise EnterpriseOidcError("enterprise authorization was denied")
        id_token = await self._exchange(code=code, verifier=transaction.code_verifier)
        issuer, _, _, _, client_id, _, _ = self._required_settings()
        try:
            key_set = JsonWebKey.import_key_set(await self._jwks())
            claims = self._jwt.decode(
                id_token,
                key_set,
                claims_options={
                    "iss": {"essential": True, "value": issuer},
                    "aud": {"essential": True, "value": client_id},
                    "exp": {"essential": True},
                    "iat": {"essential": True},
                    "sub": {"essential": True},
                    "nonce": {"essential": True, "value": transaction.oidc_nonce},
                },
            )
            claims.validate(leeway=60)
        except (JoseError, ValueError, TypeError) as exc:
            raise EnterpriseOidcError("enterprise ID token validation failed") from exc
        subject = str(claims["sub"])
        if not 1 <= len(subject) <= 512 or any(ord(char) < 32 or ord(char) == 127 for char in subject):
            raise EnterpriseOidcError("enterprise subject is invalid")
        name = claims.get("name")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 200:
            name = subject if len(subject) <= 200 else "Enterprise user"
        try:
            row = await end_user_by_identity(issuer, subject)
            if row is None:
                row = await bootstrap_end_user(issuer, subject, name.strip())
        except (SQLAlchemyError, RuntimeError) as exc:
            # A concurrent first login may win the unique (issuer, subject) mapping.
            try:
                row = await end_user_by_identity(issuer, subject)
            except SQLAlchemyError:
                row = None
            if row is None:
                raise EnterpriseOidcError("enterprise identity provisioning must be retried") from exc
        if row.disabled_at is not None:
            raise EnterpriseOidcError("enterprise account is disabled")
        tenant_claim = claims.get("icuhub_tenant")
        if tenant_claim is not None and str(tenant_claim) != str(row.tenant_id):
            raise EnterpriseOidcError("enterprise tenant binding failed")
        caller = Caller(
            id=str(row.id),
            tenant_id=row.tenant_id,
            user_id=row.id,
            roles=frozenset(row.roles),
            groups=frozenset(row.groups),
            kind="oidc",
            oidc_issuer=issuer,
            oidc_subject=subject,
        )
        browser_token = await self.consumer.bind_enterprise_authorization(request_id, caller)
        request = await self.consumer.get_authorization(request_id)
        return request_id, browser_token, request.expires_at


@lru_cache(maxsize=1)
def get_enterprise_oidc_service(
    consumer: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> EnterpriseOidcBrowserService | None:
    if get_settings().oidc_browser_client_id is None:
        return None
    try:
        return EnterpriseOidcBrowserService(get_settings(), consumer=consumer)
    except EnterpriseOidcError:
        return None


def _query(request: Request, *, start: bool = False) -> dict[str, str]:
    try:
        pairs = parse_qsl(
            request.url.query, keep_blank_values=True, encoding="utf-8", errors="strict", max_num_fields=8
        )
    except (UnicodeError, ValueError) as exc:
        raise EnterpriseOidcError("malformed enterprise callback") from exc
    allowed = {"request_id"} if start else {"code", "state", "error"}
    values: dict[str, str] = {}
    for key, value in pairs:
        if key not in allowed or key in values:
            raise EnterpriseOidcError("unsupported enterprise callback parameter")
        values[key] = value
    return values


def _request_id(request: Request) -> uuid.UUID:
    values = _query(request, start=True)
    if set(values) != {"request_id"}:
        raise EnterpriseOidcError("only the consumer request id is accepted")
    try:
        return uuid.UUID(values["request_id"])
    except ValueError as exc:
        raise EnterpriseOidcError("invalid consumer request id") from exc


@router.get("/auth/oidc/start")
async def start(
    request: Request, service: EnterpriseOidcBrowserService | None = Depends(get_enterprise_oidc_service)
) -> Response:
    try:
        if service is None:
            return HTMLResponse("Enterprise sign-in is disabled", status_code=404, headers=browser_headers())
        request_id = _request_id(request)
        location = await service.start(request_id)
        return RedirectResponse(location, status_code=303, headers=browser_headers())
    except (EnterpriseOidcError, ConsumerOAuthError):
        return HTMLResponse("Enterprise sign-in is unavailable", status_code=400, headers=browser_headers())


@router.get("/auth/oidc/callback")
async def callback(
    request: Request, service: EnterpriseOidcBrowserService | None = Depends(get_enterprise_oidc_service)
) -> Response:
    try:
        if service is None:
            return HTMLResponse("Enterprise sign-in is disabled", status_code=404, headers=browser_headers())
        values = _query(request)
        state = values.get("state", "")
        code = values.get("code") if "error" not in values else None
        request_id, token, expires_at = await service.complete(state=state, code=code)
        response = RedirectResponse(
            f"/oauth/authorize?{urlencode({'request_id': str(request_id)})}",
            status_code=303,
            headers=browser_headers(),
        )
        policy = browser_cookie_policy(request)
        response.set_cookie(
            policy.name(ENTERPRISE_BROWSER_COOKIE_NAME),
            token,
            path="/",
            secure=policy.secure,
            httponly=True,
            samesite=policy.same_site.lower(),
            expires=expires_at,
        )
        return response
    except (EnterpriseOidcError, ConsumerOAuthError):
        return HTMLResponse("Enterprise sign-in failed", status_code=400, headers=browser_headers())


def register_enterprise_browser_routes(app: FastAPI) -> None:
    app.include_router(router)
