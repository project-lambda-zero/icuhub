"""Offline HTTP and manifest tests for the native Bitbucket Cloud connector."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import zipfile
from typing import Any, cast

import pytest
from pydantic import ValidationError

from icuhub.connectors import CONNECTORS
from icuhub.connectors.bitbucket_cloud import BitbucketCloud, BitbucketCloudConfig
from icuhub.kit.errors import BudgetExhausted, ConfigError, PaginationLoop, UnsafeUrl, VendorContractError
from icuhub.kit.manifest import check_manifest, manifest_path
from icuhub.kit.source import SOURCE_ARCHIVE_OPERATION, SourceArchiveRequest
from icuhub.kit.testing import RouteTransport, make_connector

BASE = "https://api.bitbucket.org/2.0"
REPOSITORY = "acme/widgets"
REPO_PATH = "/2.0/repositories/acme/widgets"
SHA = "a" * 40
TOKEN = "synthetic-bitbucket-token"
APP_PASSWORD = "synthetic-app-password"
TOKEN_REF = "bitbucket-token"
PASSWORD_REF = "bitbucket-app-password"
SECRETS = {TOKEN_REF: TOKEN.encode(), PASSWORD_REF: APP_PASSWORD.encode()}
JSON_OPERATIONS = {
    "list_repositories",
    "get_repository",
    "list_branches",
    "get_branch",
    "get_commit",
    "get_file_content",
    "list_pull_requests",
    "get_pull_request",
    "list_pull_request_comments",
    "get_pull_request_comment",
}


def _zip() -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("widgets-main/README.md", "native bitbucket source\n")
    return output.getvalue()


ZIP = _zip()


def _config(auth: str = "bearer", **extra: Any) -> dict[str, Any]:
    credentials: dict[str, Any]
    if auth == "bearer":
        credentials = {"access_token": {"ref": TOKEN_REF}}
    else:
        credentials = {"username": "personal-user", "app_password": {"ref": PASSWORD_REF}}
    return {"base_url": BASE, **credentials, **extra}


def _connector(
    routes: dict[tuple[str, str], Any],
    *,
    auth: str = "bearer",
    secrets: dict[str, bytes] | None = None,
    **config: Any,
) -> tuple[BitbucketCloud, RouteTransport]:
    transport = RouteTransport(routes)
    connector = make_connector(
        BitbucketCloud,
        _config(auth, **config),
        transport,
        SECRETS if secrets is None else secrets,
    )
    return cast(BitbucketCloud, connector), transport


def _run(connector: BitbucketCloud, name: str, arguments: dict[str, Any]) -> Any:
    spec = connector.operations()[name]
    args = spec.input_model.model_validate(arguments)
    return asyncio.run(spec.fn(connector, args))


def _page(*values: dict[str, Any], next_url: str | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"values": list(values), "pagelen": 100, "page": 1}
    if next_url is not None:
        body["next"] = next_url
    return body


def _archive_routes() -> dict[tuple[str, str], Any]:
    return {
        ("GET", f"{REPO_PATH}/commit/main"): {"status": 200, "json": {"hash": SHA}},
        ("GET", f"/acme/widgets/get/{SHA}.zip"): {
            "status": 200,
            "headers": {"content-type": "application/zip"},
            "content": ZIP,
        },
    }


# --- authentication and pinned configuration -------------------------------


@pytest.mark.parametrize("auth", ["bearer", "basic"])
def test_personal_auth_modes_send_only_authorization_header(auth: str) -> None:
    connector, transport = _connector({("GET", REPO_PATH): {"status": 200, "json": {"slug": "widgets"}}}, auth=auth)

    result = _run(connector, "get_repository", {"workspace": "acme", "repo_slug": "widgets"})

    assert result.data == {"slug": "widgets"}
    request = transport.requests[0]
    assert request.url.host == "api.bitbucket.org"
    assert TOKEN not in str(request.url) and APP_PASSWORD not in str(request.url)
    if auth == "bearer":
        expected = f"Bearer {TOKEN}"
    else:
        expected = "Basic " + base64.b64encode(f"personal-user:{APP_PASSWORD}".encode()).decode("ascii")
    assert request.headers["authorization"] == expected


@pytest.mark.parametrize(
    "config",
    [
        {"base_url": BASE},
        {"base_url": BASE, "username": "user"},
        {"base_url": BASE, "app_password": {"ref": PASSWORD_REF}},
        {"base_url": BASE, "access_token": {"ref": TOKEN_REF}, "username": "user", "app_password": {"ref": PASSWORD_REF}},
        {"base_url": "https://example.test/2.0", "access_token": {"ref": TOKEN_REF}},
        {"base_url": "http://api.bitbucket.org/2.0", "access_token": {"ref": TOKEN_REF}},
        {"base_url": "https://api.bitbucket.org/2.0?next=evil", "access_token": {"ref": TOKEN_REF}},
        {"base_url": "https://user@api.bitbucket.org/2.0", "access_token": {"ref": TOKEN_REF}},
    ],
)
def test_config_requires_explicit_single_auth_and_cloud_origin(config: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        BitbucketCloudConfig.model_validate(config)


@pytest.mark.parametrize("secret", [b"", b"has whitespace", b"has\nnewline", b"\xff\xfe"])
def test_bearer_secret_validation_is_explicit_and_does_not_echo_value(secret: bytes) -> None:
    with pytest.raises(ConfigError) as caught:
        make_connector(BitbucketCloud, _config(), RouteTransport({}), {TOKEN_REF: secret})
    assert repr(secret) not in str(caught.value)


def test_basic_app_password_validation_is_explicit() -> None:
    with pytest.raises(ConfigError, match="app password"):
        make_connector(BitbucketCloud, _config("basic"), RouteTransport({}), {PASSWORD_REF: b"bad password"})


# --- bounded operations and pagination -------------------------------------


def test_every_json_operation_executes_its_native_rest_read() -> None:
    routes = {
        ("GET", "/2.0/repositories/acme"): {"status": 200, "json": _page({"slug": "widgets"})},
        ("GET", REPO_PATH): {"status": 200, "json": {"slug": "widgets"}},
        ("GET", f"{REPO_PATH}/refs/branches"): {"status": 200, "json": _page({"name": "main"})},
        ("GET", f"{REPO_PATH}/refs/branches/main"): {"status": 200, "json": {"name": "main"}},
        ("GET", f"{REPO_PATH}/commit/{SHA}"): {"status": 200, "json": {"hash": SHA}},
        ("GET", f"{REPO_PATH}/src/main/README.md"): {"status": 200, "content": b"source\n"},
        ("GET", f"{REPO_PATH}/pullrequests"): {"status": 200, "json": _page({"id": 7})},
        ("GET", f"{REPO_PATH}/pullrequests/7"): {"status": 200, "json": {"id": 7}},
        ("GET", f"{REPO_PATH}/pullrequests/7/comments"): {"status": 200, "json": _page({"id": 9})},
        ("GET", f"{REPO_PATH}/pullrequests/7/comments/9"): {"status": 200, "json": {"id": 9}},
    }
    connector, transport = _connector(routes)
    repo = {"workspace": "acme", "repo_slug": "widgets"}
    pull = {**repo, "pull_request_id": 7}
    calls = [
        ("list_repositories", {"workspace": "acme"}, {"items": [{"slug": "widgets"}]}),
        ("get_repository", repo, {"slug": "widgets"}),
        ("list_branches", repo, {"items": [{"name": "main"}]}),
        ("get_branch", {**repo, "name": "main"}, {"name": "main"}),
        ("get_commit", {**repo, "commit": SHA}, {"hash": SHA}),
        ("get_file_content", {**repo, "ref": "main", "path": "README.md"}, {"path": "README.md", "ref": "main"}),
        ("list_pull_requests", {**repo, "state": "OPEN"}, {"items": [{"id": 7}]}),
        ("get_pull_request", pull, {"id": 7}),
        ("list_pull_request_comments", pull, {"items": [{"id": 9}]}),
        ("get_pull_request_comment", {**pull, "comment_id": 9}, {"id": 9}),
    ]

    for name, arguments, expected in calls:
        result = _run(connector, name, arguments)
        assert result.data == expected
        assert result.status_code == 200

    file_result = _run(connector, "get_file_content", {**repo, "ref": "main", "path": "README.md"})
    assert file_result.text == "source\n"
    assert all(request.method == "GET" for request in transport.requests)
    list_pr_request = next(request for request in transport.requests if request.url.path.endswith("/pullrequests"))
    assert list_pr_request.url.params["state"] == "OPEN"
    assert all(request.url.params.get("pagelen") == "100" for request in transport.requests if request.url.path.endswith(("repositories/acme", "branches", "pullrequests", "comments")))


def test_absolute_next_links_are_followed_on_the_pinned_api_origin() -> None:
    second = f"{BASE}/repositories/acme?pagelen=1&page=2"
    routes = {
        ("GET", "/2.0/repositories/acme"): [
            {"status": 200, "json": _page({"slug": "one"}, next_url=second)},
            {"status": 200, "json": _page({"slug": "two"})},
        ]
    }
    responses = iter(routes[("GET", "/2.0/repositories/acme")])
    transport = RouteTransport({("GET", "/2.0/repositories/acme"): lambda _request: next(responses)})
    connector = cast(BitbucketCloud, make_connector(BitbucketCloud, _config(page_size=1), transport, SECRETS))

    result = _run(connector, "list_repositories", {"workspace": "acme"})

    assert result.data == {"items": [{"slug": "one"}, {"slug": "two"}]}
    assert len(transport.requests) == 2
    assert transport.requests[0].url.params["pagelen"] == "1"
    assert transport.requests[1].url.params["page"] == "2"


def test_pagination_page_cap_is_enforced_before_another_request() -> None:
    next_url = f"{BASE}/repositories/acme?page=2"
    connector, transport = _connector({
        ("GET", "/2.0/repositories/acme"): {"status": 200, "json": _page({"slug": "one"}, next_url=next_url)}
    }, max_pages=1)

    with pytest.raises(BudgetExhausted):
        _run(connector, "list_repositories", {"workspace": "acme"})
    assert len(transport.requests) == 1


def test_pagination_rejects_repeated_and_cross_origin_next_links() -> None:
    repeated = f"{BASE}/repositories/acme?page=2"
    connector, _ = _connector({
        ("GET", "/2.0/repositories/acme"): {"status": 200, "json": _page({"slug": "one"}, next_url=repeated)}
    })
    with pytest.raises(PaginationLoop):
        _run(connector, "list_repositories", {"workspace": "acme"})

    connector, transport = _connector({
        ("GET", "/2.0/repositories/acme"): {
            "status": 200,
            "json": _page({"slug": "one"}, next_url="https://evil.test/collect"),
        }
    })
    with pytest.raises(UnsafeUrl):
        _run(connector, "list_repositories", {"workspace": "acme"})
    assert len(transport.requests) == 1


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("get_repository", {"workspace": "../acme", "repo_slug": "widgets"}),
        ("get_branch", {"workspace": "acme", "repo_slug": "widgets", "name": "bad ref"}),
        ("get_commit", {"workspace": "acme", "repo_slug": "widgets", "commit": "not-a-hash"}),
        ("get_file_content", {"workspace": "acme", "repo_slug": "widgets", "path": "../secret"}),
        ("get_file_content", {"workspace": "acme", "repo_slug": "widgets", "path": "a//b"}),
        ("get_pull_request", {"workspace": "acme", "repo_slug": "widgets", "pull_request_id": 0}),
    ],
)
def test_operation_input_validation_precedes_http(name: str, arguments: dict[str, Any]) -> None:
    connector, transport = _connector({})
    with pytest.raises(ValidationError):
        _run(connector, name, arguments)
    assert transport.requests == []


def test_file_content_has_an_independent_byte_cap() -> None:
    connector, _ = _connector({
        ("GET", f"{REPO_PATH}/src/main/README.md"): {"status": 200, "content": b"four"}
    }, max_file_bytes=3)
    with pytest.raises(BudgetExhausted):
        _run(
            connector,
            "get_file_content",
            {"workspace": "acme", "repo_slug": "widgets", "path": "README.md", "ref": "main"},
        )


# --- immutable, bounded, REST-only archives ---------------------------------


def test_source_archive_resolves_commit_authenticates_archive_host_and_returns_metadata() -> None:
    connector, transport = _connector(_archive_routes())

    archive = asyncio.run(connector.source_archive(SourceArchiveRequest(repository=REPOSITORY, ref="main")))

    assert archive.content == ZIP
    assert archive.repository == REPOSITORY
    assert archive.resolved_ref == SHA
    assert archive.sha256 == hashlib.sha256(ZIP).hexdigest()
    assert [request.url.host for request in transport.requests] == ["api.bitbucket.org", "bitbucket.org"]
    assert all(request.headers["authorization"] == f"Bearer {TOKEN}" for request in transport.requests)


def test_source_archive_follows_only_matching_safe_redirects() -> None:
    calls = 0

    def download(_request: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return {
                "status": 302,
                "headers": {"location": f"https://bitbucket.org/acme/widgets/get/{SHA}.zip?signature=signed"},
            }
        return {"status": 200, "content": ZIP}

    connector, transport = _connector({
        ("GET", f"{REPO_PATH}/commit/main"): {"status": 200, "json": {"hash": SHA}},
        ("GET", f"/acme/widgets/get/{SHA}.zip"): download,
    })

    archive = asyncio.run(connector.source_archive(SourceArchiveRequest(repository=REPOSITORY, ref="main")))

    assert archive.content == ZIP
    assert calls == 2
    assert len(transport.requests) == 3
    assert all(request.url.host != "evil.test" for request in transport.requests)


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.test/acme/widgets/get/" + SHA + ".zip",
        "https://bitbucket.org/other/widgets/get/" + SHA + ".zip",
        "https://bitbucket.org/acme/widgets/get/" + ("b" * 40) + ".zip",
        "https://user:password@bitbucket.org/acme/widgets/get/" + SHA + ".zip",
        "http://bitbucket.org/acme/widgets/get/" + SHA + ".zip",
    ],
)
def test_source_archive_rejects_unsafe_redirect_before_following(location: str) -> None:
    routes = _archive_routes()
    routes[("GET", f"/acme/widgets/get/{SHA}.zip")] = {"status": 302, "headers": {"location": location}}
    connector, transport = _connector(routes)

    with pytest.raises(VendorContractError) as caught:
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository=REPOSITORY, ref="main")))
    assert len(transport.requests) == 2
    assert TOKEN not in str(caught.value)
    assert APP_PASSWORD not in str(caught.value)


def test_source_archive_enforces_download_cap() -> None:
    routes = _archive_routes()
    routes[("GET", f"/acme/widgets/get/{SHA}.zip")] = {
        "status": 200,
        "headers": {"content-length": str(len(ZIP))},
        "content": ZIP,
    }
    connector, transport = _connector(routes, max_download_bytes=len(ZIP) - 1)

    with pytest.raises(BudgetExhausted):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository=REPOSITORY, ref="main")))
    assert len(transport.requests) == 2


@pytest.mark.parametrize(
    "repository",
    [None, "acme", "acme/widgets/extra", "../widgets", "acme/../widgets", "acme/widgets?x=1", "acme/%2e%2e"],
)
def test_source_archive_rejects_malformed_repository(repository: str | None) -> None:
    connector, transport = _connector({})
    with pytest.raises(ConfigError):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository=repository)))
    assert transport.requests == []


def test_source_archive_rejects_malformed_ref_before_http() -> None:
    with pytest.raises(ValidationError):
        SourceArchiveRequest(repository=REPOSITORY, ref="bad ref")


def test_source_archive_rejects_mutable_commit_response_and_invalid_zip() -> None:
    connector, transport = _connector({
        ("GET", f"{REPO_PATH}/commit/main"): {"status": 200, "json": {"hash": "main"}}
    })
    with pytest.raises(VendorContractError, match="full hexadecimal"):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository=REPOSITORY, ref="main")))
    assert len(transport.requests) == 1

    routes = _archive_routes()
    routes[("GET", f"/acme/widgets/get/{SHA}.zip")] = {"status": 200, "content": b"not a zip"}
    connector, _ = _connector(routes)
    with pytest.raises(VendorContractError, match="invalid ZIP"):
        asyncio.run(connector.source_archive(SourceArchiveRequest(repository=REPOSITORY, ref="main")))


# --- manifest, registration, and credential redaction -----------------------


def test_manifest_and_registry_expose_only_implemented_reads() -> None:
    assert CONNECTORS[BitbucketCloud.kind] is BitbucketCloud
    assert check_manifest(BitbucketCloud) == []
    manifest = json.loads(manifest_path(BitbucketCloud).read_text(encoding="utf-8"))
    assert manifest["kind"] == "bitbucket_cloud"
    assert manifest["auth"] == ["BearerToken", "BasicAuth"]
    assert {entry["name"] for entry in manifest["operations"]} == JSON_OPERATIONS | {SOURCE_ARCHIVE_OPERATION}
    assert all(entry["classification"] == "read" for entry in manifest["operations"])
    assert manifest["actions"] == []
    assert BitbucketCloud.operations()[SOURCE_ARCHIVE_OPERATION].binary is True
    assert set(BitbucketCloud.operations()) == JSON_OPERATIONS | {SOURCE_ARCHIVE_OPERATION}


@pytest.mark.parametrize("auth", ["bearer", "basic"])
def test_resolved_credentials_are_redacted_and_absent_from_manifest(
    auth: str, caplog: pytest.LogCaptureFixture
) -> None:
    connector, _ = _connector({}, auth=auth)
    secret = TOKEN if auth == "bearer" else APP_PASSWORD

    with caplog.at_level(logging.WARNING, logger="icuhub.connector"):
        connector.ctx.log.warning("credential was %s", secret)

    assert secret not in caplog.text
    assert "********" in caplog.text
    assert secret not in repr(connector.config)
    assert secret not in manifest_path(BitbucketCloud).read_text(encoding="utf-8")
