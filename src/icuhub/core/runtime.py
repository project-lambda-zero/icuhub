"""Connector construction and synchronous read operations with policy and audit."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from aiolimiter import AsyncLimiter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.connectors import CONNECTORS
from icuhub.core.audit import append as audit_append
from icuhub.core.auth_types import Caller, require_scope
from icuhub.core.connections import get_connection, secret_fields
from icuhub.core.credentials import CredentialBroker, CredentialNotFound
from icuhub.core.operation_snapshots import OperationSnapshots
from icuhub.core.outbox import add_event
from icuhub.core.policy import PolicyInput, evaluate
from icuhub.core.vendor_oauth import refresh_coordinator_for_session
from icuhub.kit.auth import RefreshCoordinator
from icuhub.kit.connector import Connector, build_context
from icuhub.kit.errors import ConfigError, NotFound, PermissionDenied
from icuhub.kit.http import EgressPolicy, build_http
from icuhub.kit.source import SOURCE_ARCHIVE_OPERATION, SourceArchive, SourceArchiveRequest
from icuhub.kit.types import HealthReport, SecretRef, Target
from icuhub.storage.models import Connection, PolicyRule
from icuhub.storage.models import Target as TargetRow

__all__ = ["ConnectorRuntime"]


class _BrokerSecrets:
    def __init__(
        self,
        broker: CredentialBroker,
        connection: Connection,
        cls: type[Connector],
        session: AsyncSession,
    ) -> None:
        self._broker = broker
        self._connection = connection
        self._session = session
        self._fields_by_ref: dict[str, set[str]] = {}
        for field_name in secret_fields(cls):
            value = connection.config_json.get(field_name)
            if isinstance(value, dict) and isinstance(value.get("ref"), str):
                self._fields_by_ref.setdefault(value["ref"], set()).add(field_name)

    def _field(self, ref: SecretRef) -> str | None:
        fields = self._fields_by_ref.get(ref.ref, set())
        if not fields:
            return None
        if len(fields) != 1:
            raise CredentialNotFound("Credential not found")
        return next(iter(fields))

    async def resolve(self, ref: SecretRef) -> bytes:
        connection = self._connection
        if connection.owner_user_id is None:
            raise CredentialNotFound("Credential not found")
        return await self._broker.resolve(
            connection.tenant_id,
            ref,
            owner_user_id=connection.owner_user_id,
            connection_id=connection.id,
            field_name=self._field(ref),
            session=self._session,
        )

    def oauth_refresh_coordinator(self) -> RefreshCoordinator:
        return refresh_coordinator_for_session(self._broker, self._connection, self._session)

    async def rotate(self, ref: SecretRef, secret: bytes) -> None:
        connection = self._connection
        if connection.owner_user_id is None:
            raise CredentialNotFound("Credential not found")
        field_name = self._field(ref)
        if field_name is None:
            raise CredentialNotFound("Credential not found")
        await self._broker.rotate(
            connection.tenant_id,
            ref,
            secret,
            owner_user_id=connection.owner_user_id,
            connection_id=connection.id,
            field_name=field_name,
            session=self._session,
        )


class ConnectorRuntime:
    """Opens connectors from stored connections; every vendor read passes policy and audit."""

    def __init__(
        self,
        broker: CredentialBroker,
        settings: Any,
        registry: dict[str, type[Connector]] | None = None,
        *,
        transport: Any = None,
    ) -> None:
        self._broker = broker
        self._settings = settings
        self._registry = registry if registry is not None else CONNECTORS
        self._transport = transport
        self._limiters: dict[uuid.UUID, dict[str, AsyncLimiter]] = {}

    def _class(self, connection: Connection) -> type[Connector]:
        try:
            return self._registry[connection.kind]
        except KeyError as exc:
            raise ConfigError(f"unknown connector kind {connection.kind!r}") from exc

    async def _connection(self, session: AsyncSession, caller: Caller, connection_id: uuid.UUID) -> Connection:
        try:
            return await get_connection(session, caller, connection_id)
        except NotFound as exc:
            raise ConfigError("connection not found") from exc

    def _limiter_for(self, connection: Connection, cls: type[Connector]) -> dict[str, AsyncLimiter] | None:
        if not cls.rate_limits:
            return None
        if connection.id not in self._limiters:
            self._limiters[connection.id] = {
                pool: AsyncLimiter(rate, period) for pool, (rate, period) in cls.rate_limits.items()
            }
        return self._limiters[connection.id]

    async def open(self, session: AsyncSession, caller: Caller, connection_id: uuid.UUID) -> Connector:
        """Build a connector only for the caller's active personal connection."""
        connection = await self._connection(session, caller, connection_id)
        if connection.status not in {"active", "degraded"}:
            raise PermissionDenied("connection is not active")
        cls = self._class(connection)
        config = cls.config_model.model_validate(connection.config_json)
        secrets = _BrokerSecrets(self._broker, connection, cls, session)

        def clock() -> datetime:
            return datetime.now(UTC)

        ctx = build_context(
            secrets=secrets,
            clock=clock,
            connection_id=str(connection.id),
            tenant_id=str(connection.tenant_id),
            snapshots=OperationSnapshots(session, caller, connection, self._broker, clock=clock),
        )
        connector = cls(config, ctx)
        auth = await connector.build_auth()
        cert_pem = key_pem = None
        if getattr(config, "client_cert", None) is not None:
            cert_pem = await secrets.resolve(config.client_cert)
        if getattr(config, "client_key", None) is not None:
            key_pem = await secrets.resolve(config.client_key)
        if cls.uses_http:
            ctx.http = build_http(
                config,
                auth,
                transport=self._transport,
                limiter=self._limiter_for(connection, cls),
                egress_policy=EgressPolicy(private_hosts=getattr(config, "private_hosts", ())),
                extra_hosts=tuple(getattr(config, "extra_hosts", ()) or ()),
                client_cert_pem=cert_pem,
                client_key_pem=key_pem,
            )
        return connector

    async def _rules(self, session: AsyncSession, tenant_id: uuid.UUID) -> list[PolicyRule]:
        result = await session.execute(select(PolicyRule).where(PolicyRule.tenant_id == tenant_id))
        return list(result.scalars().all())

    async def run_operation(
        self, session: AsyncSession, caller: Caller, connection_id: uuid.UUID, operation: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        """Execute a read operation through policy, audit, and the outbox."""
        scope = "connections:read" if caller.audience == "icuhub-mcp" else "operations:execute"
        require_scope(caller, scope)
        connection = await self._connection(session, caller, connection_id)
        cls = self._class(connection)
        spec = cls.operations().get(operation)
        if spec is None:
            raise ConfigError(f"{connection.kind} has no operation {operation!r}")
        if spec.binary:
            raise ConfigError(f"operation {operation!r} requires its dedicated binary REST endpoint")
        if connection.allowed_operations is not None and operation not in connection.allowed_operations:
            raise PermissionDenied(f"operation {operation!r} is not enabled on this connection")
        req = PolicyInput(
            caller=caller,
            connection_id=connection.id,
            connection_kind=connection.kind,
            operation=operation,
            classification=spec.classification,
            egress_class=spec.egress_class,
            args=args,
        )
        decision = evaluate(await self._rules(session, caller.tenant_id), req)
        now = datetime.now(UTC)
        if decision.decision == "deny":
            await audit_append(
                session, caller.tenant_id, ts=now, caller_id=caller.id, connection_id=connection.id,
                operation=operation, classification=spec.classification, decision="deny",
                status="denied", detail_json={"reason": decision.reason},
            )
            raise PermissionDenied(f"operation denied by policy: {decision.reason}")
        connector = await self.open(session, caller, connection_id)
        parsed = spec.input_model.model_validate(args)
        status = "succeeded"
        error: str | None = None
        try:
            result = await spec.fn(connector, parsed)
        except Exception as exc:
            status = "failed"
            error = type(exc).__name__
            raise
        finally:
            await audit_append(
                session, caller.tenant_id, ts=datetime.now(UTC), caller_id=caller.id, connection_id=connection.id,
                operation=operation, classification=spec.classification, decision=decision.decision,
                status=status, detail_json={"error": error} if error else {"result": "ok"},
            )
        output = result.model_dump(mode="json")
        from icuhub_schemas.events import CloudEvent  # noqa: PLC0415

        await add_event(
            session,
            caller.tenant_id,
            CloudEvent(
                id=f"op-{uuid.uuid4()}",
                source=f"icuhub://connections/{connection.id}",
                type="icuhub.operation.executed",
                subject=operation,
                time=datetime.now(UTC),
                data={"connection_id": str(connection.id), "operation": operation, "caller": caller.id},
            ),
        )
        return output

    async def materialize_source(
        self,
        session: AsyncSession,
        caller: Caller,
        connection_id: uuid.UUID,
        args: SourceArchiveRequest,
    ) -> SourceArchive:
        """Execute source_archive with the same tenant, policy, audit, and outbox controls as JSON reads."""
        require_scope(caller, "operations:execute")
        operation = SOURCE_ARCHIVE_OPERATION
        connection = await self._connection(session, caller, connection_id)
        cls = self._class(connection)
        spec = cls.operations().get(operation)
        if spec is None or not spec.binary:
            raise ConfigError(f"{connection.kind} has no binary operation {operation!r}")
        if connection.allowed_operations is not None and operation not in connection.allowed_operations:
            raise PermissionDenied(f"operation {operation!r} is not enabled on this connection")
        raw_args = args.model_dump(mode="json")
        req = PolicyInput(
            caller=caller,
            connection_id=connection.id,
            connection_kind=connection.kind,
            operation=operation,
            classification=spec.classification,
            egress_class=spec.egress_class,
            args=raw_args,
        )
        decision = evaluate(await self._rules(session, caller.tenant_id), req)
        if decision.decision == "deny":
            await audit_append(
                session,
                caller.tenant_id,
                ts=datetime.now(UTC),
                caller_id=caller.id,
                connection_id=connection.id,
                operation=operation,
                classification=spec.classification,
                decision="deny",
                status="denied",
                detail_json={"reason": decision.reason},
            )
            raise PermissionDenied(f"operation denied by policy: {decision.reason}")
        connector = await self.open(session, caller, connection_id)
        parsed = spec.input_model.model_validate(raw_args)
        status = "succeeded"
        error: str | None = None
        try:
            result = await spec.fn(connector, parsed)
            if not isinstance(result, SourceArchive):
                raise TypeError("binary source_archive operation did not return SourceArchive")
        except Exception as exc:
            status = "failed"
            error = type(exc).__name__
            raise
        finally:
            await audit_append(
                session,
                caller.tenant_id,
                ts=datetime.now(UTC),
                caller_id=caller.id,
                connection_id=connection.id,
                operation=operation,
                classification=spec.classification,
                decision=decision.decision,
                status=status,
                detail_json={"error": error} if error else {"result": "ok"},
            )
        from icuhub_schemas.events import CloudEvent  # noqa: PLC0415

        await add_event(
            session,
            caller.tenant_id,
            CloudEvent(
                id=f"op-{uuid.uuid4()}",
                source=f"icuhub://connections/{connection.id}",
                type="icuhub.operation.executed",
                subject=operation,
                time=datetime.now(UTC),
                data={"connection_id": str(connection.id), "operation": operation, "caller": caller.id},
            ),
        )
        return result

    async def check_connection(self, session: AsyncSession, caller: Caller, connection_id: uuid.UUID) -> HealthReport:
        if caller.kind == "consumer" and not (
            caller.has_scope("connections:read") or caller.has_scope("connections:manage")
        ):
            raise PermissionDenied("consumer grant requires connections:read or connections:manage")
        connection = await self._connection(session, caller, connection_id)
        connector = await self.open(session, caller, connection_id)
        report = await connector.check()
        connection.last_health_at = datetime.now(UTC)
        connection.last_health_json = report.model_dump(mode="json")
        if report.status == "failing":
            connection.status = "degraded"
        elif report.status == "healthy" and connection.status == "degraded":
            connection.status = "active"
        from icuhub_schemas.events import CloudEvent  # noqa: PLC0415

        await add_event(
            session,
            caller.tenant_id,
            CloudEvent(
                id=f"health-{connection.id}-{uuid.uuid4()}",
                source=f"icuhub://connections/{connection.id}",
                type="icuhub.connection.health",
                subject=connection.slug,
                time=datetime.now(UTC),
                data={"status": report.status},
            ),
        )
        return report

    async def discover_targets(self, session: AsyncSession, caller: Caller, connection_id: uuid.UUID) -> list[TargetRow]:
        """Upsert discovered targets and age missing ones; a failed discovery changes nothing."""
        connection = await self._connection(session, caller, connection_id)
        connector = await self.open(session, caller, connection_id)
        now = datetime.now(UTC)
        existing = {
            row.source_uid: row
            for row in (await session.execute(select(TargetRow).where(TargetRow.connection_id == connection.id)))
            .scalars()
            .all()
        }
        seen: set[str] = set()
        async for record in connector.discover():
            seen.add(record.source_uid)
            row = existing.get(record.source_uid)
            if row is None:
                row = TargetRow(
                    tenant_id=caller.tenant_id,
                    connection_id=connection.id,
                    source_uid=record.source_uid,
                    kind=record.kind,
                    display_name=record.display_name,
                )
                session.add(row)
            row.display_name = record.display_name
            row.attributes_json = record.attributes
            row.last_seen_at = now
            row.missing_since = None
        for uid, row in existing.items():
            if uid not in seen and row.missing_since is None:
                row.missing_since = now
        result = await session.execute(select(TargetRow).where(TargetRow.connection_id == connection.id))
        return list(result.scalars().all())

    def target_for(self, row: TargetRow) -> Target:
        return Target(
            id=str(row.id),
            source_uid=row.source_uid,
            kind=row.kind,
            display_name=row.display_name,
            attributes=row.attributes_json or {},
        )
