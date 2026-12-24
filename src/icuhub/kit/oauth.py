"""Vendor-owned OAuth 2.0 authorization-code primitives.

The connector supplies endpoints and scopes. ICUHUB generates and validates state,
PKCE, and nonce material, exchanges the code, and persists the resulting grant. The
authorization response never contains vendor tokens or verifier material.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import ssl
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol
from urllib.parse import urlencode, urlsplit, urlunsplit

import httpx2

from icuhub.kit._urls import normalize_base_url, origin_of
from icuhub.kit.auth import TokenHttp
from icuhub.kit.errors import (
    AuthFailed,
    ConfigError,
    ConnectorError,
    TransientVendorError,
    VendorContractError,
)
from icuhub.kit.types import ConnectorConfig

__all__ = [
    "OAuthAttemptError",
    "OAuthAuthorization",
    "OAuthClient",
    "OAuthCompletion",
    "OAuthError",
    "OAuthProvider",
    "OAuthState",
    "OAuthTokens",
    "VendorOAuthAdapter",
    "attempt_expired",
    "attempt_invalid",
    "authorization_url",
    "exact_callback_url",
    "hash_oauth_value",
    "new_nonce",
    "new_pkce_verifier",
    "parse_token_response",
    "pkce_challenge",
    "state_matches",
    "token_http_for_config",
]


class OAuthError(ConnectorError):
    """Safe vendor-enrollment failure with no vendor response or secret material."""

    def __init__(self, status: int, slug: str, title: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.slug = slug
        self.title = title
        self.detail = detail


class OAuthAttemptError(OAuthError):
    """A callback state is invalid, expired, or already consumed."""


class OAuthAuthorization:
    """Only the public values returned when enrollment starts."""

    def __init__(self, authorization_url: str, attempt_id: str, expires_at: datetime) -> None:
        self.authorization_url = authorization_url
        self.attempt_id = attempt_id
        self.expires_at = expires_at


def attempt_invalid() -> OAuthAttemptError:
    return OAuthAttemptError(400, "oauth-attempt-invalid", "OAuth attempt invalid", "vendor authorization state is invalid")


def attempt_expired() -> OAuthAttemptError:
    return OAuthAttemptError(410, "oauth-attempt-expired", "OAuth attempt expired", "vendor authorization has expired")


@dataclass(frozen=True)
class OAuthProvider:
    """Connector-registered authorization-server contract."""

    authorize_url: str
    token_url: str
    scopes: tuple[str, ...]
    revoke_url: str | None = None
    token_payload: str = "form"
    use_pkce: bool = False
    use_nonce: bool = False
    allow_plain_http_loopback: bool = False
    authorization_parameters: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.token_payload not in {"form", "json"}:
            raise ConfigError("OAuth token payload must be form or json")
        if not self.scopes or any(not scope or scope.isspace() for scope in self.scopes):
            raise ConfigError("OAuth scopes must be non-empty")
        _validate_endpoint(self.authorize_url, allow_loopback_http=self.allow_plain_http_loopback)
        _validate_endpoint(self.token_url, allow_loopback_http=self.allow_plain_http_loopback)
        if self.revoke_url is not None:
            _validate_endpoint(self.revoke_url, allow_loopback_http=self.allow_plain_http_loopback)


@dataclass(frozen=True)
class OAuthTokens:
    """Validated token material; repr intentionally omits all values."""

    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_at: datetime
    scope: str | None = None


@dataclass(frozen=True)
class OAuthCompletion:
    """Connector-specific configuration and non-secret resource metadata."""

    config_update: Mapping[str, Any] = field(default_factory=dict)
    resource: Mapping[str, Any] = field(default_factory=dict)


class VendorOAuthAdapter(Protocol):
    """Connector-owned enrollment behavior used by the core state machine."""

    def provider(self, config: ConnectorConfig) -> OAuthProvider: ...

    def selection(self, config: ConnectorConfig, requested: Mapping[str, Any]) -> Mapping[str, Any]: ...

    async def complete(
        self,
        client: OAuthClient,
        config: ConnectorConfig,
        selection: Mapping[str, Any],
        tokens: OAuthTokens,
    ) -> OAuthCompletion: ...

    async def revoke(
        self,
        client: OAuthClient,
        config: ConnectorConfig,
        tokens: OAuthTokens,
        *,
        client_id: str,
        client_secret: str,
    ) -> None: ...


@dataclass(frozen=True)
class OAuthState:
    """One-time state bound to an owner, connection attempt, and 256-bit secret."""

    tenant_id: str
    owner_user_id: str
    attempt_id: str
    secret: bytes = field(repr=False)

    @staticmethod
    def generate(tenant_id: Any, owner_user_id: Any, attempt_id: Any) -> tuple[str, OAuthState]:
        tenant = uuid.UUID(str(tenant_id))
        owner = uuid.UUID(str(owner_user_id))
        attempt = uuid.UUID(str(attempt_id))
        value = OAuthState(str(tenant), str(owner), str(attempt), secrets.token_bytes(32))
        raw = tenant.bytes + owner.bytes + attempt.bytes + value.secret
        return _b64url(raw), value

    @staticmethod
    def parse(value: str) -> OAuthState:
        try:
            raw = _b64decode(value)
            if len(raw) != 80:
                raise ValueError("wrong state length")
            tenant = uuid.UUID(bytes=raw[:16])
            owner = uuid.UUID(bytes=raw[16:32])
            attempt = uuid.UUID(bytes=raw[32:48])
        except (ValueError, TypeError) as exc:
            raise attempt_invalid() from exc
        return OAuthState(str(tenant), str(owner), str(attempt), raw[48:])


def hash_oauth_value(value: str | bytes) -> str:
    raw = value.encode("ascii") if isinstance(value, str) else value
    return hashlib.sha256(raw).hexdigest()


def state_matches(state: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_oauth_value(state), expected_hash)


def new_pkce_verifier() -> str:
    # 64 random bytes produce an 86-character RFC 7636 verifier.
    return _b64url(secrets.token_bytes(64))


def pkce_challenge(verifier: str) -> str:
    return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def new_nonce() -> str:
    return _b64url(secrets.token_bytes(32))


def authorization_url(
    provider: OAuthProvider,
    *,
    client_id: str,
    callback_url: str,
    state: str,
    nonce: str | None,
    verifier: str | None,
) -> str:
    if not client_id:
        raise ConfigError("OAuth client_id is required")
    _validate_endpoint(callback_url, allow_loopback_http=True)
    query: dict[str, str] = {
        "client_id": client_id,
        "redirect_uri": callback_url,
        "response_type": "code",
        "scope": " ".join(provider.scopes),
        "state": state,
        **dict(provider.authorization_parameters),
    }
    if provider.use_pkce:
        if verifier is None:
            raise ConfigError("PKCE verifier is required by this connector")
        query["code_challenge"] = pkce_challenge(verifier)
        query["code_challenge_method"] = "S256"
    if provider.use_nonce:
        if nonce is None:
            raise ConfigError("OAuth nonce is required by this connector")
        query["nonce"] = nonce
    parts = urlsplit(provider.authorize_url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def parse_token_response(body: Mapping[str, Any], *, now: datetime, require_refresh: bool = True) -> OAuthTokens:
    access = body.get("access_token")
    refresh = body.get("refresh_token")
    expires_in = body.get("expires_in")
    if not isinstance(access, str) or not access:
        raise VendorContractError("token response has no access_token")
    if require_refresh and (not isinstance(refresh, str) or not refresh):
        raise VendorContractError("token response has no refresh_token")
    if refresh is not None and (not isinstance(refresh, str) or not refresh):
        raise VendorContractError("token response has an invalid refresh_token")
    if isinstance(expires_in, bool) or not isinstance(expires_in, int | float) or expires_in <= 0:
        raise VendorContractError("token response has no positive expires_in")
    scope = body.get("scope")
    if scope is not None and not isinstance(scope, str):
        raise VendorContractError("token response has an invalid scope")
    return OAuthTokens(access, refresh or "", now + timedelta(seconds=float(expires_in)), scope)


class OAuthClient:
    """Redirect-free vendor OAuth HTTP client with status-only error messages."""

    def __init__(self, bound: TokenHttp, *, allow_plain_http_loopback: bool = False) -> None:
        self._bound = bound
        self._allow_loopback = allow_plain_http_loopback

    async def exchange(
        self,
        provider: OAuthProvider,
        *,
        client_id: str,
        client_secret: str,
        code: str,
        callback_url: str,
        verifier: str | None,
        now: datetime,
    ) -> OAuthTokens:
        payload = {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "redirect_uri": callback_url,
        }
        if provider.use_pkce:
            if verifier is None:
                raise ConfigError("PKCE verifier is missing from the enrollment attempt")
            payload["code_verifier"] = verifier
        body = await self._post(provider.token_url, provider, payload)
        return parse_token_response(body, now=now)

    async def refresh(
        self,
        provider: OAuthProvider,
        *,
        client_id: str,
        client_secret: str,
        refresh_token: str,
        callback_url: str,
        now: datetime,
    ) -> OAuthTokens:
        payload = {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "redirect_uri": callback_url,
        }
        body = await self._post(provider.token_url, provider, payload)
        tokens = parse_token_response(body, now=now, require_refresh=False)
        return OAuthTokens(tokens.access_token, tokens.refresh_token or refresh_token, tokens.expires_at, tokens.scope)

    async def get_json(self, url: str, tokens: OAuthTokens) -> Any:
        return await self._request("GET", url, headers={"Authorization": f"Bearer {tokens.access_token}", "Accept": "application/json"})

    async def revoke(self, provider: OAuthProvider, *, client_id: str, client_secret: str, token: str) -> None:
        if provider.revoke_url is None:
            return
        await self._post(
            provider.revoke_url,
            provider,
            {"client_id": client_id, "client_secret": client_secret, "token": token},
            expected=(200,),
            payload_kind="form",
        )

    async def _post(
        self,
        url: str,
        provider: OAuthProvider,
        payload: Mapping[str, str],
        *,
        expected: tuple[int, ...] = (200,),
        payload_kind: str | None = None,
    ) -> dict[str, Any]:
        kind = payload_kind or provider.token_payload
        kwargs: dict[str, Any] = {"json": dict(payload)} if kind == "json" else {"data": dict(payload)}
        body = await self._request("POST", url, expected=expected, **kwargs)
        if not isinstance(body, dict):
            raise VendorContractError("token endpoint returned a non-object JSON body")
        return body

    async def _request(self, method: str, url: str, *, expected: tuple[int, ...] = (200,), **kwargs: Any) -> Any:
        _validate_endpoint(url, allow_loopback_http=self._allow_loopback)
        transport = self._bound.transport
        if transport is None:
            from icuhub.kit.http import EgressPolicy, create_egress_transport  # noqa: PLC0415

            transport = create_egress_transport(
                verify=self._bound.verify,
                proxy=self._bound.proxy,
                policy=EgressPolicy.for_base_url(
                    url,
                    allow_plain_http_loopback=self._allow_loopback,
                ),
            )
        try:
            async with httpx2.AsyncClient(
                verify=self._bound.verify,
                transport=transport,
                proxy=self._bound.proxy,
                timeout=httpx2.Timeout(self._bound.timeout_s),
                follow_redirects=False,
                trust_env=False,
            ) as client:
                response = await client.request(method, url, **kwargs)
        except httpx2.TransportError as exc:
            raise TransientVendorError("vendor OAuth endpoint transport failure") from exc
        if response.status_code not in expected:
            if response.status_code in (400, 401, 403):
                raise AuthFailed(f"vendor OAuth endpoint rejected the request with status {response.status_code}")
            if response.status_code == 429 or response.status_code >= 500:
                raise TransientVendorError(f"vendor OAuth endpoint returned status {response.status_code}")
            raise VendorContractError(f"vendor OAuth endpoint returned unexpected status {response.status_code}")
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise VendorContractError("vendor OAuth endpoint returned a non-JSON body") from exc


def token_http_for_config(config: ConnectorConfig, *, transport: httpx2.AsyncBaseTransport | None) -> TokenHttp:
    try:
        verify = ssl.create_default_context(cadata=config.ca_bundle_pem) if config.ca_bundle_pem else ssl.create_default_context()
    except (ssl.SSLError, ValueError) as exc:
        raise ConfigError("ca_bundle_pem is not a valid PEM certificate bundle") from exc
    return TokenHttp(
        verify=verify,
        proxy=config.proxy_url,
        timeout_s=config.timeout_s,
        allow_plain_http_loopback=config.allow_plain_http_loopback,
        transport=transport,
    )


def exact_callback_url(public_base_url: str, kind: str) -> str:
    if not kind or any(char not in "abcdefghijklmnopqrstuvwxyz0123456789_" for char in kind):
        raise ConfigError("invalid OAuth connector kind")
    base = public_base_url.rstrip("/") + "/"
    normalized = normalize_base_url(base, allow_plain_http_loopback=True)
    parts = urlsplit(normalized)
    if parts.path not in {"", "/"}:
        raise ConfigError("ICUHUB public_base_url must be an origin without a path")
    return f"{normalized.rstrip('/')}/v1/oauth/vendor/{kind}/callback"


def _validate_endpoint(url: str, *, allow_loopback_http: bool) -> None:
    parts = urlsplit(url)
    if parts.query or parts.fragment:
        raise ConfigError("OAuth endpoint must not contain a query or fragment")
    origin = origin_of(url)
    if origin.scheme == "http":
        host = origin.host.rstrip(".")
        if not allow_loopback_http or host not in {"localhost", "127.0.0.1", "::1"}:
            raise ConfigError("OAuth endpoints must use https outside loopback development")
    elif origin.scheme != "https":
        raise ConfigError("OAuth endpoints must use https")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    if not value or not value.isascii():
        raise ValueError("invalid base64url")
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
