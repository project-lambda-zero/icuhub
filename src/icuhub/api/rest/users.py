"""Human bootstrap, current-user, and emergency administration routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from icuhub.api.auth import require_roles
from icuhub.api.consumer_auth import get_consumer_oauth_service
from icuhub.api.problems import AuthorizationError, ProblemError
from icuhub.api.rest.deps import CallerDep, parse_uuid
from icuhub.core.auth_types import Caller
from icuhub.core.consumer_oauth import ConsumerOAuthService
from icuhub.storage.system import (
    EndUserRow,
    admin_delete_connection,
    admin_disable_connection,
    bootstrap_end_user,
    delete_end_user,
    disable_end_user,
    end_user_by_identity,
)

__all__ = ["router"]

router = APIRouter(prefix="/v1", tags=["users"])


class BootstrapBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(min_length=1, max_length=200)


class UserOut(BaseModel):
    id: str
    tenant_id: str
    display_name: str
    roles: list[str]
    groups: list[str]


class MeOut(BaseModel):
    bootstrap_required: bool
    user: UserOut | None


def _user_out(row: EndUserRow) -> UserOut:
    return UserOut(
        id=str(row.id),
        tenant_id=str(row.tenant_id),
        display_name=row.display_name,
        roles=sorted(row.roles),
        groups=sorted(row.groups),
    )


def _identity(caller: Caller) -> tuple[str, str]:
    if caller.kind != "oidc" or caller.oidc_issuer is None or caller.oidc_subject is None:
        raise AuthorizationError("verified OIDC end-user identity is required")
    return caller.oidc_issuer, caller.oidc_subject


@router.get("/me")
async def me(caller: Caller = CallerDep) -> MeOut:
    issuer, subject = _identity(caller)
    row = await end_user_by_identity(issuer, subject)
    if row is None:
        return MeOut(bootstrap_required=True, user=None)
    return MeOut(bootstrap_required=False, user=_user_out(row))


@router.post("/users/bootstrap", status_code=201)
async def bootstrap(body: BootstrapBody, caller: Caller = CallerDep) -> MeOut:
    issuer, subject = _identity(caller)
    if caller.user_id is not None:
        raise ProblemError(409, "already-bootstrapped", "Already bootstrapped", "end user already exists")
    display_name = body.display_name.strip()
    if not display_name:
        raise ProblemError(422, "invalid-display-name", "Invalid display name", "display name cannot be blank")
    row = await bootstrap_end_user(issuer, subject, display_name)
    return MeOut(bootstrap_required=False, user=_user_out(row))


def _admin_tenant(caller: Caller) -> uuid.UUID:
    if caller.tenant_id is None:
        raise AuthorizationError("administrator tenant is required")
    return caller.tenant_id


@router.post("/admin/consumer/clients/{client_id}/disable", status_code=204)
async def disable_consumer_client(
    client_id: str,
    caller: Caller = Depends(require_roles("admin")),
    service: ConsumerOAuthService = Depends(get_consumer_oauth_service),
) -> None:
    changed = await service.disable_client(client_id, caller=caller)
    if not changed:
        raise ProblemError(404, "not-found", "Not found", "consumer client not found")


@router.post("/admin/users/{user_id}/disable", status_code=204)
async def emergency_disable_user(user_id: str, caller: Caller = Depends(require_roles("admin"))) -> None:
    changed = await disable_end_user(_admin_tenant(caller), parse_uuid(user_id))
    if not changed:
        raise ProblemError(404, "not-found", "Not found", "end user not found")


@router.delete("/admin/users/{user_id}", status_code=204)
async def emergency_delete_user(user_id: str, caller: Caller = Depends(require_roles("admin"))) -> None:
    changed = await delete_end_user(_admin_tenant(caller), parse_uuid(user_id))
    if not changed:
        raise ProblemError(404, "not-found", "Not found", "end user not found")


@router.post("/admin/connections/{connection_id}/disable", status_code=204)
async def emergency_disable_connection(
    connection_id: str, caller: Caller = Depends(require_roles("admin"))
) -> None:
    changed = await admin_disable_connection(_admin_tenant(caller), parse_uuid(connection_id))
    if not changed:
        raise ProblemError(404, "not-found", "Not found", "connection not found")


@router.delete("/admin/connections/{connection_id}", status_code=204)
async def emergency_delete_connection(
    connection_id: str, caller: Caller = Depends(require_roles("admin"))
) -> None:
    changed = await admin_delete_connection(_admin_tenant(caller), parse_uuid(connection_id))
    if not changed:
        raise ProblemError(404, "not-found", "Not found", "connection not found")
