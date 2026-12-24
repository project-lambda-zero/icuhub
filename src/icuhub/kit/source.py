"""Binary source-archive contracts and validation shared by SCM connectors."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from icuhub.kit.errors import ConfigError, VendorContractError

__all__ = [
    "SOURCE_ARCHIVE_MEDIA_TYPE",
    "SOURCE_ARCHIVE_OPERATION",
    "ResolvedSourceRef",
    "SourceArchive",
    "SourceArchiveMetadata",
    "SourceArchiveRequest",
    "build_source_archive",
    "parse_repository",
    "validate_source_ref",
]

SOURCE_ARCHIVE_OPERATION = "source_archive"
SOURCE_ARCHIVE_MEDIA_TYPE = "application/zip"
_COMMIT_ID = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")


class SourceArchiveRequest(BaseModel):
    """Repository and optional branch, tag, or commit selected by an AILA caller."""

    model_config = ConfigDict(extra="forbid")

    repository: str | None = Field(default=None, min_length=1, max_length=1024)
    ref: str | None = Field(default=None, min_length=1, max_length=255)

    @field_validator("ref")
    @classmethod
    def _valid_ref(cls, value: str | None) -> str | None:
        if value is not None:
            validate_source_ref(value)
        return value


class SourceArchiveMetadata(BaseModel):
    """JSON-safe metadata for an archive; bytes are returned only by the dedicated REST route."""

    model_config = ConfigDict(extra="forbid")

    repository: str
    resolved_ref: str
    sha256: str


class ResolvedSourceRef(BaseModel):
    """A commit resolved without producing archive bytes, suitable for MCP discovery."""

    model_config = ConfigDict(extra="forbid")

    repository: str
    requested_ref: str
    resolved_ref: str


@dataclass(frozen=True, slots=True)
class SourceArchive:
    """A bounded ZIP body and its response metadata. ``repr`` never includes content."""

    content: bytes = field(repr=False)
    resolved_ref: str
    sha256: str
    repository: str


def validate_source_ref(value: str) -> str:
    """Validate a single branch, tag, symbolic ref, or commit ID without refspec syntax."""
    if not value or len(value) > 255 or not value.isascii():
        raise ValueError("ref must be a non-empty ASCII string of at most 255 characters")
    if value != value.strip() or any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in value):
        raise ValueError("ref must not contain whitespace or control characters")
    if value.startswith(("-", "/")) or value.endswith(("/", ".")) or "@" == value:
        raise ValueError("ref is not a valid Git ref")
    if any(token in value for token in ("\\", ":", "?", "*", "[", "~", "^", "..", "@{")):
        raise ValueError("ref contains forbidden Git ref or refspec syntax")
    parts = value.split("/")
    if any(not part or part.startswith(".") or part.lower().endswith(".lock") for part in parts):
        raise ValueError("ref contains an invalid path component")
    return value


def parse_repository(value: str | None, kind: Literal["github", "gitlab", "bitbucket_cloud"]) -> str:
    """Validate an unencoded owner/repo or group/project path for URL and header use."""
    if value is None:
        raise ConfigError(f"{kind} source_archive requires repository")
    if not value.isascii() or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigError("repository must be ASCII without control characters")
    if any(char in value for char in ("\\", "?", "#", "%")) or any(char.isspace() for char in value):
        raise ConfigError("repository must be an unencoded path without whitespace or URL delimiters")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ConfigError("repository contains an invalid path component")
    if kind == "github" and len(parts) != 2:
        raise ConfigError("GitHub repository must use owner/repo")
    if kind == "gitlab" and len(parts) < 2:
        raise ConfigError("GitLab repository must use group/project")
    if kind == "bitbucket_cloud" and len(parts) != 2:
        raise ConfigError("Bitbucket Cloud repository must use workspace/repo_slug")
    return value


def build_source_archive(content: bytes, *, resolved_ref: str, repository: str) -> SourceArchive:
    """Validate a completed ZIP and calculate its response metadata without expanding its members."""
    if _COMMIT_ID.fullmatch(resolved_ref) is None:
        raise VendorContractError("source host did not resolve a full hexadecimal commit id")
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            archive.infolist()
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise VendorContractError("source host returned an invalid ZIP archive") from exc
    return SourceArchive(
        content=content,
        resolved_ref=resolved_ref,
        sha256=hashlib.sha256(content).hexdigest(),
        repository=repository,
    )
