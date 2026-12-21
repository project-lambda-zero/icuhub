"""Bounded, read-only Bitbucket Cloud REST operation handlers."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from pydantic import BaseModel

from icuhub.connectors.bitbucket_cloud.models import (
    BranchRef,
    CommitRef,
    FileRef,
    ListPullRequestsArgs,
    ListRepositoriesArgs,
    PullRequestCommentRef,
    PullRequestRef,
    RepositoryRef,
    VendorResult,
)
from icuhub.kit.errors import ConfigError, VendorContractError
from icuhub.kit.http import HttpResult

if TYPE_CHECKING:
    from icuhub.connectors.bitbucket_cloud.connector import BitbucketCloud

__all__ = ["execute_operation"]

_Handler = Callable[["BitbucketCloud", Any], Awaitable[VendorResult]]


def _path(*segments: object) -> str:
    encoded: list[str] = []
    for segment in segments:
        text = str(segment)
        if text in (".", ".."):
            raise ConfigError("Bitbucket Cloud path segments may not be '.' or '..'")
        encoded.append(quote(text, safe=""))
    return "/" + "/".join(encoded)


def _repository_path(args: RepositoryRef, *suffix: object) -> str:
    return _path("repositories", args.workspace, args.repo_slug, *suffix)


def _file_path(path: str) -> str:
    return "/".join(quote(part, safe="") for part in path.split("/"))


def _object(response: HttpResult) -> VendorResult:
    body = response.json()
    if not isinstance(body, dict):
        raise VendorContractError("Bitbucket Cloud returned a non-object JSON body where an object was expected")
    return VendorResult(data=body, status_code=response.status)


async def _get(connector: BitbucketCloud, path: str, params: Mapping[str, Any] | None = None) -> VendorResult:
    return _object(await connector.request("GET", path, params=params))


async def _collect(
    connector: BitbucketCloud,
    path: str,
    params: Mapping[str, Any] | None = None,
) -> VendorResult:
    items: list[dict[str, Any]] = []
    status = 200
    async for page_items, response in connector.pages(path, params):
        items.extend(page_items)
        status = response.status
    return VendorResult(data={"items": items}, status_code=status)


async def _list_repositories(connector: BitbucketCloud, args: ListRepositoriesArgs) -> VendorResult:
    return await _collect(connector, _path("repositories", args.workspace))


async def _get_repository(connector: BitbucketCloud, args: RepositoryRef) -> VendorResult:
    return await _get(connector, _repository_path(args))


async def _list_branches(connector: BitbucketCloud, args: RepositoryRef) -> VendorResult:
    return await _collect(connector, _repository_path(args, "refs", "branches"))


async def _get_branch(connector: BitbucketCloud, args: BranchRef) -> VendorResult:
    return await _get(connector, _repository_path(args, "refs", "branches", args.name))


async def _get_commit(connector: BitbucketCloud, args: CommitRef) -> VendorResult:
    return await _get(connector, _repository_path(args, "commit", args.commit))


async def _get_file_content(connector: BitbucketCloud, args: FileRef) -> VendorResult:
    path = _repository_path(args, "src", args.ref) + "/" + _file_path(args.path)
    response = await connector.http.stream_download_result(
        "GET",
        connector.rest_url(path),
        max_bytes=connector.config.max_file_bytes,
        headers=connector.api_headers(),
    )
    try:
        text = response.content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VendorContractError("Bitbucket Cloud file content is not UTF-8 text") from exc
    return VendorResult(
        data={"path": args.path, "ref": args.ref},
        text=text,
        status_code=response.status,
    )


async def _list_pull_requests(connector: BitbucketCloud, args: ListPullRequestsArgs) -> VendorResult:
    params = {"state": args.state} if args.state is not None else None
    return await _collect(connector, _repository_path(args, "pullrequests"), params)


async def _get_pull_request(connector: BitbucketCloud, args: PullRequestRef) -> VendorResult:
    return await _get(connector, _repository_path(args, "pullrequests", args.pull_request_id))


async def _list_pull_request_comments(connector: BitbucketCloud, args: PullRequestRef) -> VendorResult:
    return await _collect(connector, _repository_path(args, "pullrequests", args.pull_request_id, "comments"))


async def _get_pull_request_comment(connector: BitbucketCloud, args: PullRequestCommentRef) -> VendorResult:
    return await _get(
        connector,
        _repository_path(args, "pullrequests", args.pull_request_id, "comments", args.comment_id),
    )


_OPERATIONS: dict[str, tuple[type[BaseModel], _Handler]] = {
    "list_repositories": (ListRepositoriesArgs, _list_repositories),
    "get_repository": (RepositoryRef, _get_repository),
    "list_branches": (RepositoryRef, _list_branches),
    "get_branch": (BranchRef, _get_branch),
    "get_commit": (CommitRef, _get_commit),
    "get_file_content": (FileRef, _get_file_content),
    "list_pull_requests": (ListPullRequestsArgs, _list_pull_requests),
    "get_pull_request": (PullRequestRef, _get_pull_request),
    "list_pull_request_comments": (PullRequestRef, _list_pull_request_comments),
    "get_pull_request_comment": (PullRequestCommentRef, _get_pull_request_comment),
}


async def execute_operation(connector: BitbucketCloud, name: str, args: BaseModel) -> VendorResult:
    """Run a named read after enforcing its typed input contract."""
    entry = _OPERATIONS.get(name)
    if entry is None:
        raise ConfigError(f"unknown Bitbucket Cloud operation {name!r}")
    input_model, handler = entry
    if not isinstance(args, input_model):
        raise ConfigError(f"Bitbucket Cloud operation {name!r} expects {input_model.__name__}")
    return await handler(connector, args)
