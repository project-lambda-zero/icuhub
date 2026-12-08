"""Owner-bound vendor OAuth enrollment routes."""

from __future__ import annotations

from datetime import datetime
from typing import cast
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from icuhub.api.auth import require_scopes
from icuhub.api.rest.deps import ServicesDep, TenantSession, connector_registry, parse_uuid
from icuhub.core.auth_types import Caller
from icuhub.core.credentials import CredentialError
from icuhub.core.services import Services
from icuhub.core.vendor_oauth import VendorOAuthService
from icuhub.kit.errors import ConfigError, ConnectorError
from icuhub.kit.oauth import OAuthError

__all__ = ["router"]

router = APIRouter(tags=["vendor-oauth"])


class AuthorizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuthorizeResponse(BaseModel):
    authorization_url: str
    attempt_id: str
    expires_at: datetime


def _service(services: Services, session: AsyncSession | None = None) -> VendorOAuthService:
    settings = services.settings
    return VendorOAuthService(
        services.broker,
        connector_registry(),
        public_base_url=settings.public_base_url or "",
        transport=services.runtime._transport,  # noqa: SLF001 - existing process transport injection seam
        engine=cast(AsyncEngine, session.get_bind()) if session is not None else None,
    )


def _require_aila(services: Services) -> str:
    origin = services.settings.aila_origin
    if origin is None:
        raise ConfigError("ICUHUB aila_origin is required for vendor OAuth enrollment")
    return origin


@router.post("/v1/connections/{connection_id}/oauth/authorize")
async def authorize(
    connection_id: str,
    body: AuthorizeRequest,
    caller: Caller = Depends(require_scopes("connections:manage")),
    session: AsyncSession = TenantSession,
    services: Services = ServicesDep,
) -> AuthorizeResponse:
    _require_aila(services)
    result = await _service(services, session).authorize(
        session,
        caller,
        parse_uuid(connection_id),
        body.model_dump(),
    )
    return AuthorizeResponse(
        authorization_url=result.authorization_url,
        attempt_id=result.attempt_id,
        expires_at=result.expires_at,
    )


@router.get("/v1/oauth/vendor/{kind}/callback", response_class=RedirectResponse)
async def callback(
    kind: str,
    state: str = "",
    code: str = "",
    error: str = "",
    services: Services = ServicesDep,
) -> RedirectResponse:
    outcome = "failed"
    try:
        outcome = await _service(services).callback(kind=kind, state=state, code=code, error=error)
    except (OAuthError, ConnectorError, CredentialError):
        # The browser receives only a fixed outcome marker. Vendor code, error text,
        # token responses, and exception details never enter the AILA return URL.
        outcome = "failed"
    query = urlencode({"settings": "icuhub", "icuhub_oauth": outcome})
    return RedirectResponse(f"{_require_aila(services)}/settings?{query}", status_code=303)


@router.post("/v1/connections/{connection_id}/oauth/revoke", status_code=204)
async def revoke(
    connection_id: str,
    caller: Caller = Depends(require_scopes("connections:manage")),
    session: AsyncSession = TenantSession,
    services: Services = ServicesDep,
) -> Response:
    await _service(services, session).revoke(session, caller, parse_uuid(connection_id))
    return Response(status_code=204)
