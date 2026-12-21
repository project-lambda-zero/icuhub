"""Configuration and typed inputs for the Bitbucket Cloud connector."""

from __future__ import annotations

from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from icuhub.kit.source import validate_source_ref
from icuhub.kit.types import ConnectorConfig, SecretRef

__all__ = [
    "BitbucketCloudConfig",
    "BranchRef",
    "CommitRef",
    "FileRef",
    "ListPullRequestsArgs",
    "ListRepositoriesArgs",
    "PullRequestCommentRef",
    "PullRequestRef",
    "RepositoryRef",
    "VendorResult",
]

_SLUG = r"^[^/\s?#%\\]+$"
_COMMIT = r"^[0-9a-fA-F]{7,64}$"


def _slug(value: str) -> str:
    if value in (".", "..") or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("must be a Bitbucket Cloud slug without dot or control-character components")
    return value


class BitbucketCloudConfig(ConnectorConfig):
    """Personal Bitbucket Cloud API token or username/app-password authentication."""

    base_url: str = "https://api.bitbucket.org/2.0"
    access_token: SecretRef | None = None
    username: str | None = Field(default=None, min_length=1, max_length=255)
    app_password: SecretRef | None = None
    page_size: int = Field(default=100, ge=1, le=100)
    max_pages: int = Field(default=100, ge=1, le=1000)
    max_file_bytes: int = Field(default=1024 * 1024, ge=1, le=16 * 1024 * 1024)
    max_download_bytes: int = Field(default=8 * 1024 * 1024, ge=1, le=64 * 1024 * 1024)

    @field_validator("username")
    @classmethod
    def _valid_username(cls, value: str | None) -> str | None:
        if value is not None and (
            value != value.strip() or ":" in value or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise ValueError("username must be trimmed, contain no colon, and contain no control characters")
        return value

    @model_validator(mode="after")
    def _cloud_origin_and_one_auth_mode(self) -> BitbucketCloudConfig:
        parts = urlsplit(self.base_url)
        try:
            port = parts.port
        except ValueError as exc:
            raise ValueError("base_url has an invalid port") from exc
        if (
            parts.scheme != "https"
            or (parts.hostname or "").rstrip(".").lower() != "api.bitbucket.org"
            or port not in (None, 443)
            or parts.path.rstrip("/") != "/2.0"
            or parts.query
            or parts.fragment
            or parts.username is not None
            or parts.password is not None
        ):
            raise ValueError("Bitbucket Cloud base_url must be the pinned https://api.bitbucket.org/2.0 API root")
        basic_values = (self.username, self.app_password)
        basic_complete = all(value is not None for value in basic_values)
        if any(value is not None for value in basic_values) and not basic_complete:
            raise ValueError("username and app_password must be configured together")
        if basic_complete == (self.access_token is not None):
            raise ValueError("configure exactly one of access_token or username with app_password")
        return self


class VendorResult(BaseModel):
    """A typed result retaining Bitbucket JSON or bounded text content."""

    model_config = ConfigDict(extra="forbid")

    data: dict[str, Any] = Field(default_factory=dict)
    text: str | None = None
    status_code: int


class ListRepositoriesArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace: str = Field(pattern=_SLUG, min_length=1, max_length=100)

    @field_validator("workspace")
    @classmethod
    def _valid_workspace(cls, value: str) -> str:
        return _slug(value)


class RepositoryRef(ListRepositoriesArgs):
    repo_slug: str = Field(pattern=_SLUG, min_length=1, max_length=255)

    @field_validator("repo_slug")
    @classmethod
    def _valid_repo_slug(cls, value: str) -> str:
        return _slug(value)


class BranchRef(RepositoryRef):
    name: str = Field(min_length=1, max_length=255)

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        return validate_source_ref(value)


class CommitRef(RepositoryRef):
    commit: str = Field(pattern=_COMMIT)


class FileRef(RepositoryRef):
    path: str = Field(min_length=1, max_length=4096)
    ref: str = "HEAD"

    @field_validator("path")
    @classmethod
    def _valid_path(cls, value: str) -> str:
        if not value.isascii() or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("path must be ASCII without control characters")
        if value.startswith("/") or any(part in ("", ".", "..") for part in value.split("/")):
            raise ValueError("path must be a normalized repository-relative path")
        if any(char in value for char in ("\\", "?", "#", "%")):
            raise ValueError("path must be unencoded and contain no URL delimiters")
        return value

    @field_validator("ref")
    @classmethod
    def _valid_ref(cls, value: str) -> str:
        return validate_source_ref(value)


class ListPullRequestsArgs(RepositoryRef):
    state: Literal["OPEN", "MERGED", "DECLINED", "SUPERSEDED"] | None = None


class PullRequestRef(RepositoryRef):
    pull_request_id: int = Field(ge=1)


class PullRequestCommentRef(PullRequestRef):
    comment_id: int = Field(ge=1)
