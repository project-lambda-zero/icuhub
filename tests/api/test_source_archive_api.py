"""Dedicated source-archive REST contract tests without network or database access."""

from __future__ import annotations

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
from icuhub.core.auth_types import Caller
from icuhub.kit.source import SourceArchiveRequest, build_source_archive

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
