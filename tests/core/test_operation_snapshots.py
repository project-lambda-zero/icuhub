"""Database-backed encryption, expiry, and exact snapshot authorization tests."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select

from icuhub.core.auth_types import Caller
from icuhub.core.operation_snapshots import OperationSnapshots
from icuhub.core.retention import collect_expired_raw_batches
from icuhub.kit.errors import BudgetExhausted, NotFound, PermissionDenied
from icuhub.kit.testing import RouteTransport
from icuhub.storage.consumer_models import ConsumerClient, ConsumerGrant, ConsumerGrantConnection
from icuhub.storage.db import admin_session, session_scope
from icuhub.storage.models import Connection, EndUser, RawBatch, RawBatchTombstone
from icuhub.storage.models import OperationSnapshot as OperationSnapshotRow
from icuhub.storage.system import bootstrap_end_user
from tests.core.helpers import make_services


def _consumer_caller(env: Any, grant_id: uuid.UUID | None = None, client_id: str = "aila-test") -> Caller:
    return Caller(
        id=str(env.user.id),
        tenant_id=env.user.tenant_id,
        user_id=env.user.id,
        roles=frozenset({"user", "operator"}),
        kind="consumer",
        client_id=client_id,
        grant_id=grant_id or env.grant_id,
        audience="icuhub-mcp",
        scopes=frozenset({"connections:read"}),
        connection_ids=(env.connection_id,),
    )


def _direct_caller(env: Any, user_id: uuid.UUID | None = None) -> Caller:
    return Caller(
        id="direct-user",
        tenant_id=env.user.tenant_id,
        user_id=user_id or env.user.id,
        roles=frozenset({"user", "operator"}),
        kind="oidc",
    )


@pytest.fixture
def snapshot_env(clean_database: None, tmp_path: Any) -> Any:
    services = make_services(RouteTransport({}), tmp_path / "kek")
    user = asyncio.run(bootstrap_end_user("https://idp.example.test", "snapshot-user", "Snapshot User"))
    connection_id = uuid.uuid4()
    grant_id = uuid.uuid4()
    now = datetime.now(UTC)

    async def seed() -> None:
        async with session_scope(user.tenant_id, user_id=user.id) as session:
            session.add(
                Connection(
                    id=connection_id,
                    tenant_id=user.tenant_id,
                    owner_user_id=user.id,
                    kind="forcepoint_dlp",
                    slug="dlp-snapshots",
                    display_name="DLP Snapshots",
                    config_json={},
                    egress_class="vendor_tenant",
                    allowed_operations=None,
                    status="active",
                    quarantine_reason=None,
                    last_health_at=None,
                    last_health_json=None,
                )
            )
            await session.flush()
            session.add(
                ConsumerClient(
                    id="aila-test",
                    display_name="AILA Test",
                    secret_hash="a" * 64,
                    redirect_uris=["https://consumer.example.test/callback"],
                    allowed_scopes=["connections:read"],
                    disabled_at=None,
                )
            )
            session.add(
                ConsumerGrant(
                    id=grant_id,
                    tenant_id=user.tenant_id,
                    user_id=user.id,
                    client_id="aila-test",
                    scopes=["connections:read"],
                    status="active",
                    expires_at=now + timedelta(days=1),
                    revoked_at=None,
                    superseded_at=None,
                )
            )
            session.add(
                ConsumerGrantConnection(
                    grant_id=grant_id,
                    connection_id=connection_id,
                    tenant_id=user.tenant_id,
                    user_id=user.id,
                )
            )

    asyncio.run(seed())
    return SimpleNamespace(
        services=services,
        user=user,
        connection_id=connection_id,
        grant_id=grant_id,
        now=now,
    )


async def _connection(session: Any, env: Any) -> Connection:
    connection = await session.get(Connection, env.connection_id)
    assert connection is not None
    return connection


def _store(session: Any, env: Any, caller: Caller) -> OperationSnapshots:
    def clock() -> datetime:
        return env.now

    return OperationSnapshots(session, caller, env.connection, env.services.broker, clock=clock)


def _payload(marker: str = "synthetic-private-incident") -> dict[str, Any]:
    return {"kind": "icuhub.forcepoint.incident_snapshot.v1", "incidents": [{"id": 1, "details": marker}]}


def test_snapshot_ciphertext_stable_reads_and_byte_cap(snapshot_env: Any) -> None:
    async def scenario() -> None:
        env = snapshot_env
        async with session_scope(env.user.tenant_id, user_id=env.user.id) as session:
            env.connection = await _connection(session, env)
            store = _store(session, env, _direct_caller(env))
            metadata = await store.create(
                kind="icuhub.forcepoint.incident_snapshot.v1",
                query_hash="a" * 64,
                complete=True,
                record_count=1,
                payload=_payload(),
                ttl_minutes=30,
                max_bytes=1_024,
            )
            raw = await session.get(RawBatch, (await session.get(OperationSnapshotRow, metadata.snapshot_id)).raw_batch_id)
            assert raw is not None
            assert b"synthetic-private-incident" not in raw.payload_enc
            assert raw.origin == "operation"
            assert raw.expires_at == metadata.expires_at

            first = await store.read(metadata.snapshot_id)
            second = await store.read(metadata.snapshot_id)
            assert first.payload == second.payload == _payload()
            assert first.metadata.query_hash == "a" * 64

            with pytest.raises(BudgetExhausted):
                await store.create(
                    kind="icuhub.forcepoint.incident_snapshot.v1",
                    query_hash="b" * 64,
                    complete=True,
                    record_count=1,
                    payload=_payload("x" * 2_000),
                    ttl_minutes=30,
                    max_bytes=1_024,
                )

    asyncio.run(scenario())


def test_snapshot_owner_connection_and_exact_grant_binding(snapshot_env: Any) -> None:
    async def scenario() -> None:
        env = snapshot_env
        async with session_scope(env.user.tenant_id, user_id=env.user.id) as session:
            env.connection = await _connection(session, env)
            consumer_store = _store(session, env, _consumer_caller(env))
            metadata = await consumer_store.create(
                kind="icuhub.forcepoint.incident_snapshot.v1",
                query_hash="c" * 64,
                complete=True,
                record_count=1,
                payload=_payload(),
                ttl_minutes=30,
                max_bytes=1_024,
            )
            with pytest.raises(NotFound):
                await _store(session, env, _direct_caller(env)).read(metadata.snapshot_id)

            other_user = EndUser(
                id=uuid.uuid4(), tenant_id=env.user.tenant_id, display_name="Other User", disabled_at=None
            )
            session.add(other_user)
            await session.flush()
            with pytest.raises(NotFound):
                await _store(session, env, _direct_caller(env, other_user.id)).read(metadata.snapshot_id)

            session.add(
                ConsumerClient(
                    id="replacement-client",
                    display_name="Replacement Client",
                    secret_hash="b" * 64,
                    redirect_uris=["https://replacement.example.test/callback"],
                    allowed_scopes=["connections:read"],
                    disabled_at=None,
                )
            )
            replacement_id = uuid.uuid4()
            session.add(
                ConsumerGrant(
                    id=replacement_id,
                    tenant_id=env.user.tenant_id,
                    user_id=env.user.id,
                    client_id="replacement-client",
                    scopes=["connections:read"],
                    status="active",
                    expires_at=env.now + timedelta(days=1),
                    revoked_at=None,
                    superseded_at=None,
                )
            )
            session.add(
                ConsumerGrantConnection(
                    grant_id=replacement_id,
                    connection_id=env.connection_id,
                    tenant_id=env.user.tenant_id,
                    user_id=env.user.id,
                )
            )
            await session.flush()
            replacement = _consumer_caller(env, replacement_id, "replacement-client")
            with pytest.raises(NotFound):
                await _store(session, env, replacement).read(metadata.snapshot_id)

            grant = await session.get(ConsumerGrant, env.grant_id)
            assert grant is not None
            grant.status = "revoked"
            grant.revoked_at = env.now
            await session.flush()
            with pytest.raises(PermissionDenied):
                await consumer_store.read(metadata.snapshot_id)

    asyncio.run(scenario())


def test_snapshot_expiry_and_inactive_connection_fail_closed(snapshot_env: Any) -> None:
    async def scenario() -> None:
        env = snapshot_env
        async with session_scope(env.user.tenant_id, user_id=env.user.id) as session:
            env.connection = await _connection(session, env)
            store = _store(session, env, _direct_caller(env))
            metadata = await store.create(
                kind="icuhub.forcepoint.incident_snapshot.v1",
                query_hash="d" * 64,
                complete=True,
                record_count=1,
                payload=_payload(),
                ttl_minutes=30,
                max_bytes=1_024,
            )
            env.now += timedelta(minutes=31)
            with pytest.raises(NotFound):
                await store.read(metadata.snapshot_id)

            other = await store.create(
                kind="icuhub.forcepoint.incident_snapshot.v1",
                query_hash="e" * 64,
                complete=True,
                record_count=1,
                payload=_payload(),
                ttl_minutes=60,
                max_bytes=1_024,
            )
            env.connection.status = "disabled"
            await session.flush()
            with pytest.raises(PermissionDenied):
                await store.read(other.snapshot_id)

    asyncio.run(scenario())


def test_raw_retention_removes_expired_snapshot_metadata_and_ciphertext(snapshot_env: Any) -> None:
    async def scenario() -> uuid.UUID:
        env = snapshot_env
        async with session_scope(env.user.tenant_id, user_id=env.user.id) as session:
            env.connection = await _connection(session, env)
            store = _store(session, env, _direct_caller(env))
            metadata = await store.create(
                kind="icuhub.forcepoint.incident_snapshot.v1",
                query_hash="f" * 64,
                complete=True,
                record_count=1,
                payload=_payload(),
                ttl_minutes=30,
                max_bytes=1_024,
            )
            row = await session.get(OperationSnapshotRow, metadata.snapshot_id)
            assert row is not None
            row.created_at = env.now - timedelta(hours=2)
            row.expires_at = env.now - timedelta(hours=1)
            raw = await session.get(RawBatch, row.raw_batch_id)
            assert raw is not None
            raw.expires_at = env.now - timedelta(hours=1)
            return metadata.snapshot_id

    snapshot_id = asyncio.run(scenario())
    assert asyncio.run(collect_expired_raw_batches(limit=10)) == 1

    async def assert_removed() -> None:
        async with admin_session() as session:
            assert await session.get(OperationSnapshotRow, snapshot_id) is None
            tombstones = (await session.execute(select(RawBatchTombstone))).scalars().all()
            assert len(tombstones) == 1
            assert tombstones[0].origin == "operation"

    asyncio.run(assert_removed())
