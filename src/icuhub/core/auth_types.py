"""Caller identity shared by the REST API, MCP endpoint, and core services."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Literal

from icuhub.kit.errors import PermissionDenied

__all__ = ["Caller", "require_direct_caller", "require_scope"]


@dataclass(frozen=True)
class Caller:
    """An authenticated caller; personal execution additionally requires an active end-user id."""

    id: str
    tenant_id: uuid.UUID | None
    user_id: uuid.UUID | None = None
    roles: frozenset[str] = frozenset()
    groups: frozenset[str] = frozenset()
    kind: Literal["service_account", "oidc", "consumer"] = "service_account"
    oidc_issuer: str | None = None
    oidc_subject: str | None = None
    client_id: str | None = None
    grant_id: uuid.UUID | None = None
    audience: str | None = None
    scopes: frozenset[str] = frozenset()
    connection_ids: tuple[uuid.UUID, ...] = ()

    def has_role(self, role: str) -> bool:
        return role in self.roles or "admin" in self.roles

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def allows_connection(self, connection_id: uuid.UUID) -> bool:
        """Consumer grants are allowlists; an empty selection denies every connection."""
        return self.kind != "consumer" or connection_id in self.connection_ids


def require_scope(caller: Caller, scope: str) -> None:
    """Delegated credentials are scope-bound; direct callers retain their existing authority."""
    if caller.kind == "consumer" and not caller.has_scope(scope):
        raise PermissionDenied(f"consumer grant requires {scope}")


def require_direct_caller(caller: Caller) -> None:
    """Administrative and approval surfaces never accept delegated consumer authority."""
    if caller.kind == "consumer":
        raise PermissionDenied("direct human or service administration is required")
