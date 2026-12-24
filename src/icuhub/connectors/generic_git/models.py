"""Configuration for arbitrary HTTPS Git source materialization."""

from __future__ import annotations

from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from icuhub.kit.source import validate_source_ref
from icuhub.kit.types import ConnectorConfig, SecretRef

__all__ = ["GenericGitConfig"]


class GenericGitConfig(ConnectorConfig):
    """A fixed HTTPS clone URL with optional Basic credentials and bounded archive output."""

    base_url: str = Field(min_length=1, max_length=2048)
    username: str | None = Field(default=None, max_length=512)
    access_token: SecretRef | None = None
    default_ref: str | None = Field(default=None, min_length=1, max_length=255)
    archive_max_bytes: int = Field(default=64 * 1024 * 1024, ge=1, le=128 * 1024 * 1024)

    @field_validator("default_ref")
    @classmethod
    def _valid_default_ref(cls, value: str | None) -> str | None:
        if value is not None:
            validate_source_ref(value)
        return value

    @field_validator("username")
    @classmethod
    def _safe_username(cls, value: str | None) -> str | None:
        if value is not None and (not value or any(char in "\r\n\x00" for char in value)):
            raise ValueError("username must be non-empty and contain no control characters")
        return value

    @model_validator(mode="after")
    def _https_clone_url(self) -> GenericGitConfig:
        if self.username is not None and self.access_token is None:
            raise ValueError("generic_git username requires access_token")
        if self.ca_bundle_pem is not None or self.proxy_url is not None:
            raise ValueError("generic_git does not support ca_bundle_pem or proxy_url")
        if self.client_cert is not None or self.client_key is not None:
            raise ValueError("generic_git does not support client certificate authentication")
        if not self.base_url.isascii() or any(
            char.isspace() or ord(char) < 32 or ord(char) == 127 for char in self.base_url
        ):
            raise ValueError("generic_git base_url must be ASCII without whitespace or control characters")
        try:
            parts = urlsplit(self.base_url)
            port = parts.port
        except ValueError as exc:
            raise ValueError("generic_git base_url is malformed") from exc
        del port
        if (
            parts.scheme.lower() != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or parts.path in ("", "/")
        ):
            raise ValueError("generic_git base_url must be an HTTPS clone URL without userinfo, query, or fragment")
        return self
