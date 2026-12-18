"""Personal ownership behavior: isolation, lifecycle, runtime opening, and app-role RLS."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from icuhub.core.auth_types import Caller
from icuhub.core.connections import (
    create_connection,
    delete_connection,
    get_connection,
    list_connections,
    rotate_secret,
    update_connection,
)
from icuhub.kit.errors import ConfigError, NotFound, PermissionDenied
from icuhub.kit.types import SecretRef
from icuhub.storage.db import admin_session, create_engine, session_scope
from icuhub.storage.models import Connection, Credential, EndUser, Tenant
from tests.core.helpers import (
    REGISTRY,
    caller_for,
    ensure_end_user,
    make_services,
    new_connection,
    user_id_for,
    vendor_transport,
)

pytestmark = pytest.mark.usefixtures("clean_database")


def test_two_users_have_isolated_connections_and_runtime_access(tmp_path: Any) -> None:
    async def scenario() -> None:
        state: dict[str, Any] = {"issues": [], "findings": []}
        services = make_services(vendor_transport(state), tmp_path / "kek")
        tenant_id = uuid.uuid4()

        async with session_scope(tenant_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="Shared"))
            await session.flush()
            connection_a = await _owned_connection(session, services, tenant_id, "owner-a", slug="scanner")
            connection_b = await _owned_connection(session, services, tenant_id, "owner-b", slug="scanner")
            caller_a = caller_for(tenant_id, "owner-a-caller", user="owner-a")
            caller_b = caller_for(tenant_id, "owner-b-caller", user="owner-b")

            assert [row.id for row in await list_connections(session, caller_a)] == [connection_a.id]
            assert [row.id for row in await list_connections(session, caller_b)] == [connection_b.id]
            with pytest.raises(NotFound):
                await get_connection(session, caller_b, connection_a.id)
            with pytest.raises(NotFound):
                await get_connection(session, caller_a, connection_b.id)
            with pytest.raises(ConfigError, match="connection not found"):
                await services.runtime.open(session, caller_b, connection_a.id)
            with pytest.raises(ConfigError, match="connection not found"):
                await services.runtime.open(session, caller_a, connection_b.id)

            connector = await services.runtime.open(session, caller_a, connection_a.id)
            report = await connector.check()
            assert report.status == "healthy"

    asyncio.run(scenario())


async def _owned_connection(session: Any, services: Any, tenant_id: uuid.UUID, user: str, *, slug: str) -> Connection:
    await ensure_end_user(session, tenant_id, user=user)
    return await create_connection(
        session,
        caller_for(tenant_id, f"{user}-caller", user=user),
        kind="sample_scanner",
        slug=slug,
        display_name="Owned scanner",
        config={"base_url": "http://127.0.0.1:9", "allow_plain_http_loopback": True},
        secrets={"api_token": f"{user}-token"},
        registry=REGISTRY,
        broker=services.broker,
    )


def test_owner_can_crud_open_and_rebind_runtime_connection(tmp_path: Any) -> None:
    async def scenario() -> None:
        state: dict[str, Any] = {"issues": [], "findings": []}
        services = make_services(vendor_transport(state), tmp_path / "kek")
        tenant_id = uuid.uuid4()
        caller = caller_for(tenant_id)

        async with session_scope(tenant_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="Owner"))
            await session.flush()
            connection = await new_connection(session, services, tenant_id, slug="scanner")

            updated = await update_connection(
                session,
                caller,
                connection.id,
                registry=REGISTRY,
                broker=services.broker,
                display_name="Owned scanner",
            )
            assert updated.display_name == "Owned scanner"

            connector = await services.runtime.open(session, caller, connection.id)
            report = await connector.check()
            assert report.status == "healthy"

            rotated = await rotate_secret(
                session,
                caller,
                connection.id,
                "api_token",
                "rotated-token",
                registry=REGISTRY,
                broker=services.broker,
            )
            secret = await services.broker.resolve(
                tenant_id,
                SecretRef(ref=rotated.config_json["api_token"]["ref"]),
                owner_user_id=connection.owner_user_id,
                connection_id=connection.id,
                field_name="api_token",
                session=session,
            )
            assert secret == b"rotated-token"
            assert connection.owner_user_id is not None
            with pytest.raises(ConfigError, match="not a declared secret field"):
                await rotate_secret(
                    session,
                    caller,
                    connection.id,
                    "wrong_field",
                    "nope",
                    registry=REGISTRY,
                    broker=services.broker,
                )

            await delete_connection(session, caller, connection.id)
            assert await list_connections(session, caller) == []

    asyncio.run(scenario())


def test_concurrent_different_field_rotation_and_update_preserve_both_refs(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        services = make_services(vendor_transport({"issues": [], "findings": []}), tmp_path / "kek")
        tenant_id = uuid.uuid4()
        caller = caller_for(tenant_id)
        assert caller.user_id is not None
        async with session_scope(tenant_id, user_id=caller.user_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="Concurrent secrets"))
            await ensure_end_user(session, tenant_id)
            connection = await create_connection(
                session,
                caller,
                kind="smtp",
                slug="concurrent-secrets",
                display_name="Concurrent secrets",
                config={"host": "smtp.example.test", "from_address": "sender@example.test"},
                secrets={"username": "old-username", "password": "old-password"},
                registry=REGISTRY,
                broker=services.broker,
            )
            connection_id = connection.id
            initial_refs = {field: connection.config_json[field]["ref"] for field in ("username", "password")}

        username_started = asyncio.Event()
        password_started = asyncio.Event()
        release_username = asyncio.Event()
        original_store = services.broker.store

        async def controlled_store(tenant: uuid.UUID, name: str, secret: bytes, **kwargs: Any) -> SecretRef:
            if secret == b"new-username":
                username_started.set()
                await release_username.wait()
            elif secret == b"new-password":
                password_started.set()
            return await original_store(tenant, name, secret, **kwargs)

        monkeypatch.setattr(services.broker, "store", controlled_store)

        async def rotate_username() -> None:
            async with session_scope(tenant_id, user_id=caller.user_id) as session:
                await rotate_secret(
                    session,
                    caller,
                    connection_id,
                    "username",
                    "new-username",
                    registry=REGISTRY,
                    broker=services.broker,
                )

        async def update_password() -> None:
            async with session_scope(tenant_id, user_id=caller.user_id) as session:
                await update_connection(
                    session,
                    caller,
                    connection_id,
                    registry=REGISTRY,
                    broker=services.broker,
                    secrets={"password": "new-password"},
                )

        rotation_task = asyncio.create_task(rotate_username())
        await asyncio.wait_for(username_started.wait(), timeout=2)
        update_task = asyncio.create_task(update_password())
        password_entered_before_release = False
        try:
            await asyncio.wait_for(password_started.wait(), timeout=0.25)
            password_entered_before_release = True
        except TimeoutError:
            pass
        finally:
            release_username.set()
        await asyncio.wait_for(asyncio.gather(rotation_task, update_task), timeout=5)
        assert password_entered_before_release is False

        async with admin_session() as session:
            current = await session.get(Connection, connection_id)
            assert current is not None
            final_refs = {field: current.config_json[field]["ref"] for field in ("username", "password")}
            assert final_refs["username"] != initial_refs["username"]
            assert final_refs["password"] != initial_refs["password"]
            credential_ids = {uuid.UUID(ref.removeprefix("cred:")) for ref in final_refs.values()}
            rows = (await session.execute(select(Credential).where(Credential.id.in_(credential_ids)))).scalars().all()
            assert {row.field_name for row in rows} == {"username", "password"}
            assert all(row.connection_id == connection_id for row in rows)
            for field, expected in (("username", b"new-username"), ("password", b"new-password")):
                secret = await services.broker.resolve(
                    tenant_id,
                    SecretRef(ref=final_refs[field]),
                    owner_user_id=caller.user_id,
                    connection_id=connection_id,
                    field_name=field,
                    session=session,
                )
                assert secret == expected

    asyncio.run(scenario())


def test_owner_map_insert_failure_rolls_back_connection(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        state: dict[str, Any] = {"issues": [], "findings": []}
        services = make_services(vendor_transport(state), tmp_path / "kek")
        tenant_id = uuid.uuid4()

        async with session_scope(tenant_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="Rollback"))
            await ensure_end_user(session, tenant_id)

        original_execute = AsyncSession.execute

        async def fail_owner_map_insert(self: AsyncSession, statement: Any, *args: Any, **kwargs: Any) -> Any:
            if "INSERT INTO personal_connection_owner_map" in str(statement):
                raise RuntimeError("forced owner-map insert failure")
            return await original_execute(self, statement, *args, **kwargs)

        monkeypatch.setattr(AsyncSession, "execute", fail_owner_map_insert)
        with pytest.raises(RuntimeError, match="forced owner-map insert failure"):
            async with session_scope(tenant_id) as session:
                await new_connection(session, services, tenant_id, slug="rolled-back")

        async with admin_session() as session:
            assert await session.scalar(select(func.count(Connection.id))) == 0
            assert await session.scalar(text("SELECT count(*) FROM personal_connection_owner_map")) == 0

    asyncio.run(scenario())


def test_service_account_cannot_create_or_execute_personal_connection(tmp_path: Any) -> None:
    async def scenario() -> None:
        state: dict[str, Any] = {"issues": [], "findings": []}
        services = make_services(vendor_transport(state), tmp_path / "kek")
        tenant_id = uuid.uuid4()
        service_account = Caller(id="service", tenant_id=tenant_id, roles=frozenset({"admin"}))

        async with session_scope(tenant_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="Service"))
            await session.flush()
            with pytest.raises(PermissionDenied, match="bootstrapped end user"):
                await create_connection(
                    session,
                    service_account,
                    kind="sample_scanner",
                    slug="service",
                    display_name="Service",
                    config={"base_url": "http://127.0.0.1:9", "allow_plain_http_loopback": True},
                    secrets={"api_token": "token"},
                    registry=REGISTRY,
                    broker=services.broker,
                )

    asyncio.run(scenario())


def test_app_role_create_list_delete_and_owner_map_isolation(tmp_path: Any, app_database_url: str) -> None:
    async def scenario() -> None:
        state: dict[str, Any] = {"issues": [], "findings": []}
        services = make_services(vendor_transport(state), tmp_path / "kek")
        tenant_id = uuid.uuid4()
        owner_a = user_id_for(tenant_id, "owner-a")
        caller_a = caller_for(tenant_id, "owner-a-caller", user="owner-a")
        caller_b = caller_for(tenant_id, "owner-b-caller", user="owner-b")

        async with session_scope(tenant_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="App role"))
            await session.flush()
            await ensure_end_user(session, tenant_id, user="owner-a")
            await ensure_end_user(session, tenant_id, user="owner-b")

        engine = create_engine(app_database_url)
        try:
            async with session_scope(tenant_id, user_id=owner_a, engine=engine) as session:
                connection = await create_connection(
                    session,
                    caller_a,
                    kind="sample_scanner",
                    slug="app-role-create",
                    display_name="App role connection",
                    config={"base_url": "http://127.0.0.1:9", "allow_plain_http_loopback": True},
                    secrets={"api_token": "app-role-token"},
                    registry=REGISTRY,
                    broker=services.broker,
                )
                assert [row.id for row in await list_connections(session, caller_a)] == [connection.id]

            async with admin_session() as session:
                owners = await session.execute(
                    text("SELECT owner_user_id FROM personal_connection_owner_map WHERE connection_id = :id"),
                    {"id": connection.id},
                )
                assert list(owners.scalars()) == [owner_a]

            async with session_scope(tenant_id, user_id=caller_b.user_id, engine=engine) as session:
                assert await list_connections(session, caller_b) == []
                with pytest.raises(NotFound):
                    await delete_connection(session, caller_b, connection.id)

            async with session_scope(tenant_id, user_id=owner_a, engine=engine) as session:
                await delete_connection(session, caller_a, connection.id)
                assert await list_connections(session, caller_a) == []

            async with admin_session() as session:
                remaining = await session.scalar(
                    text("SELECT count(*) FROM personal_connection_owner_map WHERE connection_id = :id"),
                    {"id": connection.id},
                )
                assert remaining == 0
        finally:
            await engine.dispose()

    asyncio.run(scenario())


def test_app_role_rls_exposes_rows_only_to_the_active_owner(tmp_path: Any, app_database_url: str) -> None:
    async def scenario() -> None:
        state: dict[str, Any] = {"issues": [], "findings": []}
        services = make_services(vendor_transport(state), tmp_path / "kek")
        tenant_id = uuid.uuid4()
        owner_a, owner_b = user_id_for(tenant_id, "owner-a"), user_id_for(tenant_id, "owner-b")

        async with session_scope(tenant_id) as session:
            session.add(Tenant(id=tenant_id, slug=f"t-{tenant_id.hex[:8]}", display_name="Shared"))
            await session.flush()
            connection_a = await _owned_connection(session, services, tenant_id, "owner-a", slug="scanner-a")
            connection_b = await _owned_connection(session, services, tenant_id, "owner-b", slug="scanner-b")

        engine = create_engine(app_database_url)
        try:
            async with session_scope(tenant_id, user_id=owner_a, engine=engine) as session:
                assert (await session.execute(select(func.count(Connection.id)))).scalar_one() == 1
                assert (await session.execute(select(func.count(Credential.id)))).scalar_one() == 1
                assert list((await session.execute(select(Connection.id))).scalars()) == [connection_a.id]

            async with session_scope(tenant_id, user_id=owner_b, engine=engine) as session:
                assert (await session.execute(select(func.count(Connection.id)))).scalar_one() == 1
                assert (await session.execute(select(func.count(Credential.id)))).scalar_one() == 1
                assert list((await session.execute(select(Connection.id))).scalars()) == [connection_b.id]

            async with session_scope(tenant_id, engine=engine) as session:
                assert (await session.execute(select(func.count(Connection.id)))).scalar_one() == 0
                assert (await session.execute(select(func.count(Credential.id)))).scalar_one() == 0

            async with admin_session() as session:
                user = await session.get(EndUser, owner_a)
                assert user is not None
                user.disabled_at = datetime.now(UTC)

            async with session_scope(tenant_id, user_id=owner_a, engine=engine) as session:
                assert (await session.execute(select(func.count(Connection.id)))).scalar_one() == 0
                assert (await session.execute(select(func.count(Credential.id)))).scalar_one() == 0

            async with session_scope(tenant_id, user_id=owner_b, engine=engine) as session:
                assert (await session.execute(select(func.count(Connection.id)))).scalar_one() == 1
                assert (await session.execute(select(func.count(Credential.id)))).scalar_one() == 1

            async with admin_session() as session:
                user = await session.get(EndUser, owner_a)
                assert user is not None
                user.disabled_at = None

            async with session_scope(tenant_id, user_id=owner_a, engine=engine) as session:
                assert (await session.execute(select(func.count(Connection.id)))).scalar_one() == 1
                assert (await session.execute(select(func.count(Credential.id)))).scalar_one() == 1

            async with admin_session() as session:
                connection = await session.get(Connection, connection_a.id)
                assert connection is not None
                connection.status = "disabled"
                connection.quarantine_reason = "ambiguous_legacy_credential"
                credential = (
                    await session.execute(select(Credential).where(Credential.connection_id == connection_a.id))
                ).scalar_one()
                credential.quarantine_reason = "ambiguous_legacy_credential"

            async with session_scope(tenant_id, user_id=owner_a, engine=engine) as session:
                assert (await session.execute(select(func.count(Connection.id)))).scalar_one() == 0
                assert (await session.execute(select(func.count(Credential.id)))).scalar_one() == 0

            async with session_scope(tenant_id, user_id=owner_b, engine=engine) as session:
                assert (await session.execute(select(func.count(Connection.id)))).scalar_one() == 1
                assert (await session.execute(select(func.count(Credential.id)))).scalar_one() == 1
        finally:
            await engine.dispose()

    asyncio.run(scenario())
