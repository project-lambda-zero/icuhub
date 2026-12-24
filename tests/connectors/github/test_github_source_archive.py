"""Offline source-archive tests for GitHub.com and GHES."""

from __future__ import annotations

import asyncio
import hashlib
import io
import zipfile
from typing import Any, cast

import pytest

from icuhub.connectors.github import GitHub
from icuhub.connectors.github_enterprise_server import GitHubEnterpriseServer
from icuhub.kit.errors import BudgetExhausted, ConfigError, VendorContractError
from icuhub.kit.source import SourceArchiveRequest
from icuhub.kit.testing import RouteTransport, make_connector

SHA = "a" * 40
PAT = "synthetic-source-token"


def _zip() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("repo-main/README.md", "source\n")
    return output.getvalue()


ZIP = _zip()


def _github(routes: dict[tuple[str, str], Any], **config: Any) -> tuple[GitHub, RouteTransport]:
    transport = RouteTransport(routes)
    connector = make_connector(
        GitHub,
        {
            "base_url": "https://api.github.com",
            "personal_access_token": {"ref": "pat"},
            **config,
        },
        transport,
        {"pat": PAT.encode()},
    )
    return cast(GitHub, connector), transport


def test_github_archive_resolves_commit_and_strips_auth_on_codeload_redirect() -> None:
    connector, transport = _github(
        {
            ("GET", "/repos/acme/widgets/commits/main"): {"status": 200, "json": {"sha": SHA}},
            ("GET", f"/repos/acme/widgets/zipball/{SHA}"): {
                "status": 302,
                "headers": {"location": f"https://codeload.github.com/acme/widgets/legacy.zip/{SHA}"},
            },
            ("GET", f"/acme/widgets/legacy.zip/{SHA}"): {"status": 200, "content": ZIP},
        }
    )

    archive = asyncio.run(connector.source_archive(SourceArchiveRequest(repository="acme/widgets", ref="main")))

    assert archive.content == ZIP
    assert archive.resolved_ref == SHA
    assert archive.sha256 == hashlib.sha256(ZIP).hexdigest()
    assert transport.requests[0].headers["authorization"] == f"Bearer {PAT}"
    assert transport.requests[1].headers["authorization"] == f"Bearer {PAT}"
    assert "authorization" not in transport.requests[2].headers
    assert transport.requests[2].url.host == "codeload.github.com"


def test_ghes_archive_uses_configured_api_root_and_native_bytes() -> None:
    transport = RouteTransport(
        {
            ("GET", "/api/v3/repos/acme/widgets/commits/HEAD"): {"status": 200, "json": {"sha": SHA}},
            ("GET", f"/api/v3/repos/acme/widgets/zipball/{SHA}"): {"status": 200, "content": ZIP},
        }
    )
    connector = cast(
        GitHubEnterpriseServer,
        make_connector(
            GitHubEnterpriseServer,
            {"base_url": "https://ghes.example/api/v3", "personal_access_token": {"ref": "pat"}},
            transport,
            {"pat": PAT.encode()},
        ),
    )

    archive = asyncio.run(connector.source_archive(SourceArchiveRequest(repository="acme/widgets")))

    assert archive.content == ZIP
    assert [request.url.path for request in transport.requests] == [
        "/api/v3/repos/acme/widgets/commits/HEAD",
        f"/api/v3/repos/acme/widgets/zipball/{SHA}",
    ]


def test_github_rejects_cross_host_redirect_before_sending_credentials() -> None:
    connector, transport = _github(
        {
            ("GET", "/repos/acme/widgets/commits/main"): {"status": 200, "json": {"sha": SHA}},
            ("GET", f"/repos/acme/widgets/zipball/{SHA}"): {
                "status": 302,
                "headers": {"location": "https://evil.example/acme/widgets/archive.zip"},
            },
        }
    )

    with pytest.raises(VendorContractError, match="untrusted origin"):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository="acme/widgets", ref="main")))
    assert len(transport.requests) == 2


def test_github_archive_enforces_download_cap() -> None:
    connector, _ = _github(
        {
            ("GET", "/repos/acme/widgets/commits/main"): {"status": 200, "json": {"sha": SHA}},
            ("GET", f"/repos/acme/widgets/zipball/{SHA}"): {"status": 200, "content": ZIP},
        },
        max_download_bytes=8,
    )

    with pytest.raises(BudgetExhausted):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository="acme/widgets", ref="main")))


@pytest.mark.parametrize("repository", [None, "owner", "owner/repo/extra", "../repo", "owner/repo?x=1"])
def test_github_repository_validation(repository: str | None) -> None:
    connector, _ = _github({})
    with pytest.raises(ConfigError):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository=repository)))
