"""Strict delegated-token authentication hooks for REST and MCP integration."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from fastapi import Depends, Request

from icuhub.api.problems import AuthenticationError, AuthorizationError
from icuhub.core.auth_types import Caller
from icuhub.core.consumer_oauth import ConsumerIdentity, ConsumerOAuthService
from icuhub.core.consumer_tokens import (
    ConsumerOAuthConfig,
    ConsumerOAuthConfigurationError,
    ConsumerTokenValidationError,
)
from icuhub.settings import get_settings

__all__ = [
    "authenticate_consumer",
    "consumer_caller",
    "current_consumer_api",
    "current_consumer_mcp",
    "get_consumer_oauth_service",
    "provision_consumer_client",
    "require_consumer_connection",
    "require_consumer_token",
]


@lru_cache(maxsize=1)
def get_consumer_oauth_service() -> ConsumerOAuthService:
    """Build the process service after the integrator adds the consumer settings fields."""
    return ConsumerOAuthService(ConsumerOAuthConfig.from_settings(get_settings()))


async def provision_consumer_client(service: ConsumerOAuthService | None = None) -> None:
    """Register or rotate the confidential AILA client from secret-file based settings.

    The integrator calls this once during application startup. Only the secret digest is
    passed to persistence; the file contents are never logged or returned.
    """
    settings = get_settings()
    client_id = getattr(settings, "consumer_oauth_client_id", None)
    display_name = getattr(settings, "consumer_oauth_client_display_name", None)
    secret_file = getattr(settings, "consumer_oauth_client_secret_file", None)
    redirects = getattr(settings, "consumer_oauth_client_redirect_uris", None)
    scopes = getattr(settings, "consumer_oauth_client_scopes", None)
    if not all((client_id, display_name, secret_file, redirects, scopes)):
        raise ConsumerOAuthConfigurationError("confidential consumer client settings are incomplete")
    try:
        secret = Path(secret_file).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as exc:
        raise ConsumerOAuthConfigurationError("unable to read the consumer client secret file") from exc
    resolved = service or get_consumer_oauth_service()
    await resolved.provision_client(
        client_id=str(client_id),
        display_name=str(display_name),
        secret=secret,
        redirect_uris=tuple(str(value) for value in redirects),
        allowed_scopes=tuple(str(value) for value in scopes),
    )


def _bearer(headers: Mapping[str, str]) -> str:
    scheme, _, value = headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        raise AuthenticationError("consumer bearer token required")
    return value.strip()


async def authenticate_consumer(
    headers: Mapping[str, str],
    *,
    audience: str,
    required_scopes: tuple[str, ...] = (),
    service: ConsumerOAuthService | None = None,
) -> ConsumerIdentity:
    """Consume exactly one delegated token; there is deliberately no OIDC/API-key fallback."""
    token = _bearer(headers)
    resolved = service or get_consumer_oauth_service()
    try:
        return await resolved.consume_access_token(
            token, required_audience=audience, required_scopes=required_scopes
        )
    except ConsumerTokenValidationError as exc:
        raise AuthenticationError("invalid consumer credentials") from exc


def consumer_caller(identity: ConsumerIdentity) -> Caller:
    return Caller(
        id=identity.id,
        tenant_id=identity.tenant_id,
        user_id=identity.user_id,
        roles=frozenset(),
        groups=frozenset(),
        kind="consumer",
        client_id=identity.client_id,
        grant_id=identity.grant_id,
        audience=identity.audience,
        scopes=frozenset(identity.scopes),
        connection_ids=identity.connection_ids,
    )


async def current_consumer_api(
    request: Request, service: ConsumerOAuthService = Depends(get_consumer_oauth_service)
) -> ConsumerIdentity:
    return await authenticate_consumer(request.headers, audience="icuhub-api", service=service)


async def current_consumer_mcp(
    request: Request, service: ConsumerOAuthService = Depends(get_consumer_oauth_service)
) -> ConsumerIdentity:
    return await authenticate_consumer(request.headers, audience="icuhub-mcp", service=service)


def require_consumer_connection(identity: ConsumerIdentity, connection_id: uuid.UUID) -> None:
    """Prevent a delegated caller from using an owner's unselected present/future connection."""
    if not identity.allows_connection(connection_id):
        raise AuthorizationError("consumer grant does not include this connection")


def require_consumer_token(audience: str, *scopes: str):
    """Return a FastAPI dependency with a fixed audience and mandatory scope subset."""
    if audience not in {"icuhub-api", "icuhub-mcp"}:
        raise ValueError("invalid consumer audience")

    async def dependency(
        request: Request, service: ConsumerOAuthService = Depends(get_consumer_oauth_service)
    ) -> ConsumerIdentity:
        return await authenticate_consumer(
            request.headers, audience=audience, required_scopes=tuple(scopes), service=service
        )

    return dependency
