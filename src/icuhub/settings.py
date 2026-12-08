"""Process configuration.

This module is the only reader of ``ICUHUB_*`` environment variables. Secret
values are referenced by name through :class:`icuhub.kit.types.SecretRef`; the
secret material itself never lives in settings.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from icuhub.kit.types import SecretRef

__all__ = ["ENV_PREFIX", "Settings", "get_settings"]

ENV_PREFIX = "ICUHUB_"

_SECRET_REF_FIELDS = frozenset(
    {
        "kafka_sasl_username_ref",
        "kafka_sasl_password_ref",
        "smtp_username_ref",
        "smtp_password_ref",
    }
)
_JSON_FIELDS = frozenset({"consumer_oauth_client_redirect_uris", "consumer_oauth_client_scopes"})


class Settings(BaseModel):
    """Typed process configuration loaded from ``ICUHUB_<FIELD>`` variables."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    database_url: str | None = None
    automation_enabled: bool = False
    worker_concurrency: int = Field(default=4, ge=1)
    raw_retention_days: int = Field(default=30, ge=1)
    webhook_max_body_bytes: int = Field(default=10485760, ge=1)
    webhook_rotation_window_s: int = Field(default=300, ge=0)
    public_base_url: str | None = None
    aila_origin: str | None = None
    evidence_signing_key_file: Path | None = None
    evidence_verification_key_file: Path | None = None

    kek_provider: Literal["file", "openbao"] = "file"
    kek_file_path: Path | None = None
    openbao_url: str | None = None
    openbao_token_file: Path | None = None
    openbao_transit_key: str | None = None

    kafka_bootstrap: str | None = None
    kafka_topic_prefix: str = "icuhub"
    kafka_security: Literal["plaintext", "ssl", "sasl_ssl"] = "plaintext"
    kafka_ca_file: Path | None = None
    kafka_sasl_mechanism: str | None = None
    kafka_sasl_username_ref: SecretRef | None = None
    kafka_sasl_password_ref: SecretRef | None = None
    relay_batch_size: int = Field(default=100, ge=1)

    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_url: str | None = None

    consumer_oauth_enabled: bool = False
    consumer_oauth_issuer: str | None = None
    consumer_oauth_signing_key_file: Path | None = None
    consumer_oauth_token_ttl_seconds: int = Field(default=300, ge=1, le=300)
    consumer_oauth_grant_ttl_seconds: int = Field(default=2592000, ge=300)
    consumer_oauth_authorization_ttl_seconds: int = Field(default=600, ge=1)
    consumer_oauth_code_ttl_seconds: int = Field(default=300, ge=1, le=300)
    consumer_oauth_client_id: str | None = None
    consumer_oauth_client_display_name: str | None = None
    consumer_oauth_client_secret_file: Path | None = None
    consumer_oauth_client_redirect_uris: tuple[str, ...] = ()
    consumer_oauth_client_scopes: tuple[str, ...] = ()

    smtp_host: str | None = None
    smtp_port: int | None = None
    smtp_from: str | None = None
    smtp_username_ref: SecretRef | None = None
    smtp_password_ref: SecretRef | None = None

    @field_validator("aila_origin")
    @classmethod
    def _exact_aila_origin(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"https", "http"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("AILA origin must be an exact HTTP(S) origin without credentials, path, query, or fragment")
        if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("plain HTTP AILA origins are limited to loopback development hosts")
        return value.rstrip("/")


def _read_environment(environ: Mapping[str, str]) -> dict[str, object]:
    """Collect set ``ICUHUB_*`` variables; empty values fall back to field defaults."""
    values: dict[str, object] = {}
    for name in Settings.model_fields:
        raw = environ.get(f"{ENV_PREFIX}{name.upper()}")
        if not raw:
            continue
        if name in _JSON_FIELDS:
            try:
                values[name] = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"ICUHUB_{name.upper()} must be a JSON array") from exc
        else:
            values[name] = SecretRef(ref=raw) if name in _SECRET_REF_FIELDS else raw
    return values


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process settings, parsed once from the environment."""
    return Settings.model_validate(_read_environment(os.environ))
