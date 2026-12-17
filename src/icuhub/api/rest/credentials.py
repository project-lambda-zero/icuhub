"""Metadata-only credential catalog for reusable personal connection secrets."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.api.auth import require_scopes
from icuhub.api.rest.deps import TenantSession
from icuhub.core.auth_types import Caller
from icuhub.core.connections import list_credentials
from icuhub.storage.models import Connection, Credential

__all__ = ["router"]

router = APIRouter(prefix="/v1/credentials", tags=["credentials"])


class CredentialOut(BaseModel):
    id: str
    name: str
    field_name: str
    connection_id: str
    connection_name: str
    connection_kind: str
    created_at: datetime
    rotated_at: datetime | None

    @classmethod
    def of(cls, credential: Credential, connection: Connection) -> CredentialOut:
        if credential.field_name is None:
            raise ValueError("active reusable credential has no field binding")
        return cls(
            id=str(credential.id),
            name=credential.name,
            field_name=credential.field_name,
            connection_id=str(connection.id),
            connection_name=connection.display_name,
            connection_kind=connection.kind,
            created_at=credential.created_at,
            rotated_at=credential.rotated_at,
        )


@router.get("")
async def list_all(
    caller: Caller = Depends(require_scopes("connections:read")), session: AsyncSession = TenantSession
) -> list[CredentialOut]:
    rows = await list_credentials(session, caller)
    return [CredentialOut.of(credential, connection) for credential, connection in rows]
