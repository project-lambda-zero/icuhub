"""Offline native source-archive and authentication tests for GitLab editions."""

from __future__ import annotations

import asyncio
import io
import zipfile
from typing import Any

import pytest

from icuhub.connectors.gitlab import GitLab
from icuhub.connectors.gitlab_self_managed import GitLabSelfManaged
from icuhub.kit.errors import BudgetExhausted
from icuhub.kit.source import SourceArchiveRequest
from icuhub.kit.testing import RouteTransport, make_connector

SHA = "b" * 40
TOKEN = "gitlab-source-token"


def _zip() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("project-main/README.md", "source\n")
    return output.getvalue()


ZIP = _zip()


def _routes() -> dict[tuple[str, str], Any]:
    return {
        ("GET", "/api/v4/projects/group/project/repository/commits"): {
            "status": 200,
            "json": [{"id": SHA}],
        },
        ("GET", "/api/v4/projects/group/project/repository/archive.zip"): {
            "status": 200,
            "content": ZIP,
        },
    }


@pytest.mark.parametrize(
    ("auth_method", "principal_kind", "header", "expected"),
    [
        ("private_token", "personal", "private-token", TOKEN),
        ("oauth_bearer", "oauth", "authorization", f"Bearer {TOKEN}"),
        ("job_token", "ci_job", "job-token", TOKEN),
    ],
)
def test_gitlab_archive_supports_each_token_mode(
    auth_method: str, principal_kind: str, header: str, expected: str
) -> None:
    transport = RouteTransport(_routes())
    connector = make_connector(
        GitLab,
        {
            "base_url": "https://gitlab.com/api/v4",
            "auth_method": auth_method,
            "principal_kind": principal_kind,
            "access_token": {"ref": "token"},
        },
        transport,
        {"token": TOKEN.encode()},
    )
    assert isinstance(connector, GitLab)

    archive = asyncio.run(connector.source_archive(SourceArchiveRequest(repository="group/project", ref="main")))

    assert archive.content == ZIP
    assert transport.requests[0].url.params["ref_name"] == "main"
    assert transport.requests[1].url.params["sha"] == SHA
    assert all(request.headers[header] == expected for request in transport.requests)
    assert b"group%2Fproject" in transport.requests[0].url.raw_path


def test_self_managed_gitlab_uses_instance_api_root() -> None:
    transport = RouteTransport(_routes())
    connector = make_connector(
        GitLabSelfManaged,
        {
            "base_url": "https://gitlab.internal/api/v4",
            "access_token": {"ref": "token"},
        },
        transport,
        {"token": TOKEN.encode()},
    )
    assert isinstance(connector, GitLabSelfManaged)

    archive = asyncio.run(connector.source_archive(SourceArchiveRequest(repository="group/project")))

    assert archive.content == ZIP
    assert all(request.url.host == "gitlab.internal" for request in transport.requests)
    assert "ref_name" not in transport.requests[0].url.params


def test_gitlab_archive_enforces_download_cap() -> None:
    transport = RouteTransport(_routes())
    connector = make_connector(
        GitLab,
        {
            "base_url": "https://gitlab.com/api/v4",
            "access_token": {"ref": "token"},
            "max_export_bytes": 8,
        },
        transport,
        {"token": TOKEN.encode()},
    )
    assert isinstance(connector, GitLab)

    with pytest.raises(BudgetExhausted):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository="group/project")))
