"""Connection lifecycle: configuration validation, secret storage, audited mutations."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, get_args, get_origin

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.core.audit import append as audit_append
from icuhub.core.auth_types import Caller, require_scope
from icuhub.core.credentials import CredentialBroker
from icuhub.kit.connector import Connector
from icuhub.kit.errors import ConfigError, NotFound, PermissionDenied
from icuhub.kit.types import SecretRef
from icuhub.storage.models import Connection, Credential, Finding

__all__ = [
    "connection_execution_caller",
    "create_connection",
    "delete_connection",
    "execution_caller",
    "get_connection",
    "list_connections",
    "list_credentials",
    "owner_predicates",
    "require_personal_owner",
    "rotate_secret",
    "update_connection",
]


def _is_secret_annotation(annotation: Any) -> bool:
    if annotation is SecretRef:
        return True
    origin = get_origin(annotation)
    if origin is None:
        return False
    return any(_is_secret_annotation(arg) for arg in get_args(annotation))


def secret_fields(cls: type[Connector]) -> dict[str, Any]:
    """Return the config fields declared as secrets (declaration, not naming)."""
    return {
        name: field.annotation
        for name, field in cls.config_model.model_fields.items()
        if _is_secret_annotation(field.annotation)
    }


def _audit_operation(suffix: str) -> str:
    return f"connection.{suffix}"


def require_personal_owner(caller: Caller) -> uuid.UUID:
    """Return the active human owner or deny service, system, and unbootstrapped callers."""
    if caller.user_id is None or caller.tenant_id is None:
        raise PermissionDenied("personal connection access requires a bootstrapped end user")
    return caller.user_id


def execution_caller(payload: dict[str, Any], *, caller_id: str) -> Caller:
    """Reconstruct a worker caller; legacy payloads without a user never execute personal work."""
    try:
        tenant_id = uuid.UUID(str(payload["tenant_id"]))
        user_id = uuid.UUID(str(payload["user_id"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise PermissionDenied("personal execution payload requires tenant_id and user_id") from exc
    return Caller(id=caller_id, tenant_id=tenant_id, user_id=user_id, roles=frozenset({"system"}))


def connection_execution_caller(connection: Connection, *, caller_id: str) -> Caller:
    """Automatic continuations inherit the immutable owner stored on the connection."""
    if connection.owner_user_id is None:
        raise PermissionDenied("personal execution connection has no owner")
    return Caller(
        id=caller_id,
        tenant_id=connection.tenant_id,
        user_id=connection.owner_user_id,
        roles=frozenset({"system"}),
    )


def owner_predicates(caller: Caller) -> tuple[Any, ...]:
    """The shared tenant + immutable-owner + non-quarantine predicate for personal connections."""
    owner_user_id = require_personal_owner(caller)
    predicates: tuple[Any, ...] = (
        Connection.tenant_id == caller.tenant_id,
        Connection.owner_user_id == owner_user_id,
        Connection.quarantine_reason.is_(None),
    )
    if caller.kind == "consumer":
        # SQLAlchemy renders an empty IN as false: an empty grant never widens to all owned rows.
        predicates += (Connection.id.in_(caller.connection_ids),)
    return predicates


def _reject_secret_injection(
    cls: type[Connector],
    config: dict[str, Any],
    secrets: dict[str, str],
    credential_ids: dict[str, uuid.UUID] | None = None,
    secret_names: dict[str, str] | None = None,
) -> None:
    fields = secret_fields(cls)
    existing = credential_ids or {}
    names = secret_names or {}
    supplied = set(secrets) | set(existing) | set(names)
    unknown = supplied - set(fields)
    if unknown:
        raise ConfigError(f"secrets supplied for non-secret fields: {sorted(unknown)}")
    conflicts = set(secrets) & set(existing)
    if conflicts:
        raise ConfigError(f"raw secrets and existing credentials conflict for fields: {sorted(conflicts)}")
    if any(not names[field].strip() or len(names[field]) > 200 for field in secrets if field in names):
        raise ConfigError("credential names must contain between 1 and 200 characters")
    injected = set(config) & set(fields)
    if injected:
        raise ConfigError(f"secret fields must be supplied only through secrets or credential_ids: {sorted(injected)}")

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            if set(value) == {"ref"}:
                raise ConfigError("credential references are server-issued and cannot be injected in config")
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(config)


async def _store_secrets(
    session: AsyncSession,
    broker: CredentialBroker,
    connection: Connection,
    cls: type[Connector],
    config: dict[str, Any],
    secrets: dict[str, str],
    credential_ids: dict[str, uuid.UUID] | None = None,
    secret_names: dict[str, str] | None = None,
    allowed_source_connection_ids: tuple[uuid.UUID, ...] | None = None,
) -> dict[str, Any]:
    resolved = dict(config)
    owner_user_id = connection.owner_user_id
    if owner_user_id is None:
        raise PermissionDenied("personal connection owner is required")
    existing = credential_ids or {}
    names = secret_names or {}
    for name, value in secrets.items():
        ref = await broker.store(
            connection.tenant_id,
            names.get(name, f"{cls.kind}.{name}"),
            value.encode("utf-8"),
            owner_user_id=owner_user_id,
            connection_id=connection.id,
            field_name=name,
            session=session,
        )
        resolved[name] = {"ref": ref.ref}
    for name, credential_id in existing.items():
        ref = await broker.copy(
            connection.tenant_id,
            credential_id,
            owner_user_id=owner_user_id,
            connection_id=connection.id,
            field_name=name,
            allowed_source_connection_ids=allowed_source_connection_ids,
            session=session,
        )
        resolved[name] = {"ref": ref.ref}
    return resolved


async def create_connection(
    session: AsyncSession,
    caller: Caller,
    *,
    kind: str,
    slug: str,
    display_name: str,
    config: dict[str, Any],
    secrets: dict[str, str],
    registry: dict[str, type[Connector]],
    broker: CredentialBroker,
    credential_ids: dict[str, uuid.UUID] | None = None,
    secret_names: dict[str, str] | None = None,
    egress_class: str = "vendor_tenant",
    allowed_operations: list[str] | None = None,
) -> Connection:
    """Create a connection, its owner mapping, and all credentials atomically; ownership comes only from the caller."""
    require_scope(caller, "connections:manage")
    if kind not in registry:
        raise ConfigError(f"unknown connector kind {kind!r}")
    cls = registry[kind]
    _reject_secret_injection(cls, config, secrets, credential_ids, secret_names)
    owner_user_id = require_personal_owner(caller)
    connection = Connection(
        id=uuid.uuid4(),
        tenant_id=caller.tenant_id,
        owner_user_id=owner_user_id,
        kind=kind,
        slug=slug,
        display_name=display_name,
        config_json={},
        egress_class=egress_class,
        allowed_operations=allowed_operations,
        quarantine_reason=None,
    )
    session.add(connection)
    await session.flush()
    await session.execute(
        text(
            """
            INSERT INTO personal_connection_owner_map (connection_id, owner_user_id)
            VALUES (:connection_id, :owner_user_id)
            """
        ),
        {"connection_id": connection.id, "owner_user_id": owner_user_id},
    )
    allowed_source_connection_ids = caller.connection_ids if caller.kind == "consumer" else None
    resolved = await _store_secrets(
        session,
        broker,
        connection,
        cls,
        config,
        secrets,
        credential_ids,
        secret_names,
        allowed_source_connection_ids,
    )
    cls.config_model.model_validate(resolved)
    connection.config_json = resolved
    await session.flush()
    await audit_append(
        session,
        caller.tenant_id,
        ts=datetime.now(UTC),
        caller_id=caller.id,
        connection_id=connection.id,
        operation=_audit_operation("create"),
        status="succeeded",
        detail_json={"kind": kind, "slug": slug},
    )
    return connection


async def get_connection(
    session: AsyncSession, caller: Caller, connection_id: uuid.UUID, *, for_update: bool = False
) -> Connection:
    statement = select(Connection).where(Connection.id == connection_id, *owner_predicates(caller))
    if for_update:
        statement = statement.with_for_update()
    result = await session.execute(statement)
    connection = result.scalar_one_or_none()
    if connection is None:
        raise NotFound("connection not found")
    return connection


async def list_connections(session: AsyncSession, caller: Caller) -> list[Connection]:
    if caller.kind == "consumer" and caller.audience == "icuhub-mcp":
        if not (caller.has_scope("connections:read") or caller.has_scope("actions:execute")):
            raise PermissionDenied("consumer grant requires connections:read or actions:execute")
    else:
        require_scope(caller, "connections:read")
    result = await session.execute(select(Connection).where(*owner_predicates(caller)).order_by(Connection.slug))
    return list(result.scalars().all())


async def list_credentials(session: AsyncSession, caller: Caller) -> list[tuple[Credential, Connection]]:
    """List reusable credential metadata for active source connections owned by the caller."""
    require_scope(caller, "connections:read")
    result = await session.execute(
        select(Credential, Connection)
        .join(Connection, Connection.id == Credential.connection_id)
        .where(
            Credential.tenant_id == caller.tenant_id,
            Credential.owner_user_id == require_personal_owner(caller),
            Credential.quarantine_reason.is_(None),
            Credential.aad_version == 2,
            Connection.status == "active",
            *owner_predicates(caller),
        )
        .order_by(Connection.slug, Credential.field_name, Credential.created_at, Credential.id)
    )
    return [(credential, connection) for credential, connection in result.all()]


async def update_connection(
    session: AsyncSession,
    caller: Caller,
    connection_id: uuid.UUID,
    *,
    registry: dict[str, type[Connector]],
    broker: CredentialBroker,
    display_name: str | None = None,
    config: dict[str, Any] | None = None,
    secrets: dict[str, str] | None = None,
    allowed_operations: list[str] | None = None,
    status: str | None = None,
    write_enabled: bool | None = None,
) -> Connection:
    require_scope(caller, "connections:manage")
    connection = await get_connection(session, caller, connection_id, for_update=True)
    cls = registry[connection.kind]
    if config is not None or secrets or write_enabled is not None:
        supplied_secrets = secrets or {}
        _reject_secret_injection(cls, config or {}, supplied_secrets)
        merged = dict(connection.config_json)
        merged.update(config or {})
        if write_enabled is not None:
            merged["write_enabled"] = write_enabled
        merged = await _store_secrets(session, broker, connection, cls, merged, supplied_secrets)
        cls.config_model.model_validate(merged)
        connection.config_json = merged
    if display_name is not None:
        connection.display_name = display_name
    if allowed_operations is not None:
        connection.allowed_operations = allowed_operations
    if status is not None:
        if status not in ("active", "paused", "disabled"):
            raise ConfigError(f"invalid connection status {status!r}")
        connection.status = status
    connection.updated_at = datetime.now(UTC)
    await audit_append(
        session,
        caller.tenant_id,
        ts=datetime.now(UTC),
        caller_id=caller.id,
        connection_id=connection.id,
        operation=_audit_operation("update"),
        status="succeeded",
        detail_json={
            "fields": sorted(
                k
                for k, v in (
                    ("config", config),
                    ("display_name", display_name),
                    ("status", status),
                    ("write_enabled", write_enabled),
                )
                if v is not None
            )
        },
    )
    return connection


async def rotate_secret(
    session: AsyncSession,
    caller: Caller,
    connection_id: uuid.UUID,
    field: str,
    value: str,
    *,
    registry: dict[str, type[Connector]],
    broker: CredentialBroker,
) -> Connection:
    """Store a new credential for one secret field; the old credential row is kept for audit."""
    require_scope(caller, "connections:manage")
    connection = await get_connection(session, caller, connection_id, for_update=True)
    cls = registry[connection.kind]
    if field not in secret_fields(cls):
        raise ConfigError(f"{field!r} is not a declared secret field of {connection.kind}")
    if connection.owner_user_id is None:
        raise PermissionDenied("personal connection owner is required")
    ref = await broker.store(
        caller.tenant_id,
        f"{connection.kind}.{field}",
        value.encode("utf-8"),
        owner_user_id=connection.owner_user_id,
        connection_id=connection.id,
        field_name=field,
        session=session,
    )
    config = dict(connection.config_json)
    config[field] = {"ref": ref.ref}
    connection.config_json = config
    connection.updated_at = datetime.now(UTC)
    await audit_append(
        session,
        caller.tenant_id,
        ts=datetime.now(UTC),
        caller_id=caller.id,
        connection_id=connection.id,
        operation=_audit_operation("rotate_secret"),
        status="succeeded",
        detail_json={"field": field},
    )
    return connection


async def delete_connection(
    session: AsyncSession, caller: Caller, connection_id: uuid.UUID, *, force: bool = False
) -> None:
    require_scope(caller, "connections:manage")
    connection = await get_connection(session, caller, connection_id)
    findings = await session.scalar(select(func.count(Finding.id)).where(Finding.connection_id == connection.id))
    if findings and not force:
        raise ConfigError("connection has findings; pass force=True to delete")
    await audit_append(
        session,
        caller.tenant_id,
        ts=datetime.now(UTC),
        caller_id=caller.id,
        connection_id=connection.id,
        operation=_audit_operation("delete"),
        status="succeeded",
        detail_json={"slug": connection.slug, "forced": force},
    )
    await session.delete(connection)
