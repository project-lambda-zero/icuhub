"""Dedicated source-archive REST contract tests without network or database access."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import uuid
import zipfile
from types import SimpleNamespace
from typing import Any

from icuhub.api.app import create_app
from icuhub.api.auth import current_caller
from icuhub.api.rest.deps import _services, tenant_session
from icuhub.connectors.bitbucket_cloud import BitbucketCloud
from icuhub.core.auth_types import Caller
from icuhub.core.connections import create_connection
from icuhub.kit.source import SOURCE_ARCHIVE_OPERATION, SourceArchiveRequest, build_source_archive
from icuhub.kit.testing import RouteTransport
from icuhub.storage.db import session_scope
from icuhub.storage.system import bootstrap_end_user
from tests.core.helpers import REGISTRY, ensure_end_user, make_services, user_id_for

SHA = "d" * 40


def _zip() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("repo/README.md", "source\n")
    return output.getvalue()


ZIP = _zip()


class _Runtime:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, Caller, uuid.UUID, SourceArchiveRequest]] = []

    async def materialize_source(
        self,
        session: Any,
        caller: Caller,
        connection_id: uuid.UUID,
        args: SourceArchiveRequest,
    ) -> Any:
        self.calls.append((session, caller, connection_id, args))
        return build_source_archive(ZIP, resolved_ref=SHA, repository="group/project")


def _app(runtime: _Runtime, caller: Caller, session: Any) -> Any:
    app = create_app()
    app.dependency_overrides[current_caller] = lambda: caller
    app.dependency_overrides[_services] = lambda: SimpleNamespace(runtime=runtime)

    async def override_session() -> Any:
        yield session

    app.dependency_overrides[tenant_session] = override_session
    return app


def test_source_archive_route_returns_zip_bytes_and_safe_metadata(asgi: Any) -> None:
    runtime = _Runtime()
    caller = Caller(id="caller", tenant_id=uuid.uuid4(), roles=frozenset({"admin"}))
    session = object()
    app = _app(runtime, caller, session)
    connection_id = uuid.uuid4()
    operations = app.openapi()["paths"]["/v1/connections/{connection_id}/source-archive"]
    assert "post" in operations

    status, headers, body = asgi(app)(
        "POST",
        f"/v1/connections/{connection_id}/source-archive",
        {"content-type": "application/json"},
        json.dumps({"repository": "group/project", "ref": "main"}).encode(),
    )

    assert status == 200, body
    assert body == ZIP
    assert headers["content-type"] == "application/zip"
    assert headers["x-icuhub-resolved-ref"] == SHA
    assert headers["x-icuhub-sha256"] == hashlib.sha256(ZIP).hexdigest()
    assert headers["x-icuhub-repository"] == "group/project"
    assert headers["content-disposition"] == f'attachment; filename="group-project-{SHA[:12]}.zip"'
    assert len(runtime.calls) == 1
    called_session, called_caller, called_id, args = runtime.calls[0]
    assert called_session is session
    assert called_caller == caller
    assert called_id == connection_id
    assert args == SourceArchiveRequest(repository="group/project", ref="main")


def test_source_archive_validation_does_not_echo_invalid_input(asgi: Any) -> None:
    runtime = _Runtime()
    app = _app(runtime, Caller(id="caller", tenant_id=uuid.uuid4()), object())

    status, headers, body = asgi(app)(
        "POST",
        f"/v1/connections/{uuid.uuid4()}/source-archive",
        {"content-type": "application/json"},
        b'{"repository":"group/project","ref":"bad secret ref"}',
    )

    assert status == 422
    assert headers["content-type"] == "application/problem+json"
    assert b"bad secret ref" not in body
    assert runtime.calls == []


def test_bitbucket_archive_rest_enforces_production_consumer_owner_authorization(
    clean_database: None,
    tmp_path: Any,
    asgi: Any,
) -> None:
    """Exercise the real route, tenant session, credential broker, runtime, and owner predicates."""
    assert clean_database is None
    transport = RouteTransport({
        ("GET", "/2.0/repositories/acme/widgets/commit/main"): {"status": 200, "json": {"hash": SHA}},
        ("GET", f"/acme/widgets/get/{SHA}.zip"): {"status": 200, "content": ZIP},
    })
    services = make_services(transport, tmp_path / "bitbucket-archive-kek")

    async def seed() -> tuple[Any, uuid.UUID]:
        owner = await bootstrap_end_user("https://idp.example.test", "bitbucket-archive-owner", "Archive Owner")
        caller = Caller(
            id="archive-owner",
            tenant_id=owner.tenant_id,
            user_id=owner.id,
            roles=frozenset({"admin", "operator"}),
        )
        async with session_scope(owner.tenant_id, user_id=owner.id) as session:
            connection = await create_connection(
                session,
                caller,
                kind=BitbucketCloud.kind,
                slug="bitbucket-archive",
                display_name="Bitbucket Archive",
                config={"base_url": "https://api.bitbucket.org/2.0"},
                secrets={"access_token": "synthetic-bitbucket-secret"},
                registry=REGISTRY,
                broker=services.broker,
                allowed_operations=[SOURCE_ARCHIVE_OPERATION],
            )
            await ensure_end_user(session, owner.tenant_id, user="other")
            return owner, connection.id

    owner, connection_id = asyncio.run(seed())
    app = create_app()
    app.dependency_overrides[_services] = lambda: services
    active: dict[str, Caller] = {}
    app.dependency_overrides[current_caller] = lambda: active["caller"]
    call = asgi(app)
    payload = json.dumps({"repository": "acme/widgets", "ref": "main"}).encode()
    headers = {"content-type": "application/json"}

    def consumer(user_id: uuid.UUID, selected: tuple[uuid.UUID, ...]) -> Caller:
        return Caller(
            id="bitbucket-archive-consumer",
            tenant_id=owner.tenant_id,
            user_id=user_id,
            roles=frozenset({"operator"}),
            kind="consumer",
            client_id="aila-archive-test",
            grant_id=uuid.uuid4(),
            audience="icuhub-api",
            scopes=frozenset({"operations:execute"}),
            connection_ids=selected,
        )

    active["caller"] = consumer(owner.id, ())
    status, _, body = call("POST", f"/v1/connections/{connection_id}/source-archive", headers, payload)
    assert status == 422, body
    assert transport.requests == []

    active["caller"] = consumer(user_id_for(owner.tenant_id, "other"), (connection_id,))
    status, _, body = call("POST", f"/v1/connections/{connection_id}/source-archive", headers, payload)
    assert status == 422, body
    assert transport.requests == []

    active["caller"] = consumer(owner.id, (connection_id,))
    status, response_headers, body = call(
        "POST",
        f"/v1/connections/{connection_id}/source-archive",
        headers,
        payload,
    )
    assert status == 200, body
    assert body == ZIP
    assert response_headers["x-icuhub-resolved-ref"] == SHA
    assert response_headers["x-icuhub-sha256"] == hashlib.sha256(ZIP).hexdigest()
    assert response_headers["x-icuhub-repository"] == "acme/widgets"
    assert len(transport.requests) == 2
