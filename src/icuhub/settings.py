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

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from icuhub.kit._urls import is_loopback_host
from icuhub.kit.types import SecretRef

__all__ = ["ENV_PREFIX", "Settings", "get_settings"]

ENV_PREFIX = "ICUHUB_"
_DEFAULT_BROWSER_ORIGIN = "http://127.0.0.1:8000"

_SECRET_REF_FIELDS = frozenset(
    {
        "kafka_sasl_username_ref",
        "kafka_sasl_password_ref",
        "smtp_username_ref",
        "smtp_password_ref",
    }
)
_JSON_FIELDS = frozenset(
    {"consumer_oauth_client_redirect_uris", "consumer_oauth_client_scopes", "oidc_browser_scopes"}
)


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
    oidc_browser_authorization_url: str | None = None
    oidc_browser_token_url: str | None = None
    oidc_browser_client_id: str | None = None
    oidc_browser_client_secret_file: Path | None = None
    oidc_browser_redirect_uri: str | None = None
    oidc_browser_scopes: tuple[str, ...] = ("openid", "profile", "email")
    oidc_browser_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)

    local_auth_enabled: bool = True
    signup_enabled: bool = True
    recovery_enabled: bool = False
    local_auth_password_min_length: int = Field(default=15, ge=15, le=128)
    local_auth_password_max_length: int = Field(default=1024, ge=15, le=4096)
    local_auth_verification_ttl_seconds: int = Field(default=86400, ge=300, le=86400)
    local_auth_recovery_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    local_auth_browser_session_ttl_seconds: int = Field(default=43200, ge=300, le=86400)
    local_auth_browser_idle_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    local_auth_throttle_limit: int = Field(default=5, ge=3, le=100)
    local_auth_throttle_window_seconds: int = Field(default=300, ge=30, le=3600)
    local_auth_throttle_block_seconds: int = Field(default=900, ge=60, le=86400)
    local_auth_hibp_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)

    consumer_oauth_enabled: bool = False
    consumer_oauth_start_throttle_limit: int = Field(default=30, ge=1, le=1000)
    consumer_oauth_start_throttle_window_seconds: int = Field(default=300, ge=30, le=86400)
    consumer_oauth_start_throttle_block_seconds: int = Field(default=300, ge=60, le=86400)
    consumer_oauth_cleanup_interval_seconds: int = Field(default=60, ge=5, le=3600)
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
    smtp_port: int | None = Field(default=None, ge=1, le=65535)
    smtp_from: str | None = None
    smtp_security: Literal["starttls", "ssl"] = "starttls"
    smtp_timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    smtp_username_ref: SecretRef | None = None
    smtp_password_ref: SecretRef | None = None

    @property
    def smtp_delivery_configured(self) -> bool:
        return all((self.smtp_host, self.smtp_port, self.smtp_from))

    @property
    def browser_base_url(self) -> str:
        """Use an explicitly configured public browser origin, or safe loopback by default."""
        if self.public_base_url or self.consumer_oauth_issuer:
            return self.public_base_url or self.consumer_oauth_issuer or _DEFAULT_BROWSER_ORIGIN
        if self.oidc_browser_redirect_uri:
            redirect = urlsplit(self.oidc_browser_redirect_uri)
            return f"{redirect.scheme}://{redirect.netloc}"
        return _DEFAULT_BROWSER_ORIGIN

    @model_validator(mode="after")
    def _complete_selected_local_configuration(self) -> Settings:
        base = self.browser_base_url
        browser_flow = (
            self.local_auth_enabled
            or self.signup_enabled
            or self.recovery_enabled
            or self.consumer_oauth_enabled
            or self.oidc_browser_client_id is not None
        )
        if browser_flow and self.aila_origin is not None and base:
            hub = urlsplit(base)
            aila = urlsplit(self.aila_origin)
            same_site_loopback_http = (
                hub.scheme == "http"
                and aila.scheme == "http"
                and is_loopback_host(hub.hostname or "")
                and aila.hostname == hub.hostname
            )
            if hub.scheme == "http" and not same_site_loopback_http:
                raise ValueError(
                    "cross-site HTTP AILA browser flows require HTTPS or a same-origin/same-site reverse proxy"
                )
        browser_values = (
            self.oidc_browser_authorization_url,
            self.oidc_browser_token_url,
            self.oidc_browser_client_id,
            self.oidc_browser_client_secret_file,
            self.oidc_browser_redirect_uri,
        )
        if any(value is not None for value in browser_values):
            if not all(value is not None for value in browser_values) or not all(
                (self.oidc_issuer, self.oidc_audience, self.oidc_jwks_url)
            ):
                raise ValueError("enterprise browser OIDC requires its complete client and authority configuration")
            for endpoint in (
                self.oidc_browser_authorization_url,
                self.oidc_browser_token_url,
                self.oidc_browser_redirect_uri,
            ):
                parsed = urlsplit(endpoint or "")
                if (
                    parsed.scheme not in {"https", "http"}
                    or (parsed.scheme == "http" and not is_loopback_host(parsed.hostname or ""))
                    or not parsed.hostname
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.fragment
                ):
                    raise ValueError(
                        "enterprise browser OIDC endpoints must be exact HTTPS URLs or loopback HTTP URLs"
                    )
            if (
                not self.oidc_browser_scopes
                or len(set(self.oidc_browser_scopes)) != len(self.oidc_browser_scopes)
                or any(not scope or any(char.isspace() for char in scope) for scope in self.oidc_browser_scopes)
            ):
                raise ValueError("enterprise browser OIDC scopes must be unique and nonempty")
        if self.local_auth_password_max_length < self.local_auth_password_min_length:
            raise ValueError("local authentication maximum password length must not be below its minimum")
        if self.local_auth_browser_idle_ttl_seconds > self.local_auth_browser_session_ttl_seconds:
            raise ValueError("local browser idle TTL must not exceed absolute session TTL")
        if (self.smtp_username_ref is None) != (self.smtp_password_ref is None):
            raise ValueError("SMTP username and password references must be configured together")
        if self.local_auth_enabled or self.signup_enabled or self.recovery_enabled:
            smtp_values = (self.smtp_host, self.smtp_port, self.smtp_from)
            if any(value is not None for value in smtp_values) and not self.smtp_delivery_configured:
                raise ValueError("deployment SMTP host, port, and sender must be configured together")
            if self.recovery_enabled and not self.smtp_delivery_configured:
                raise ValueError("password recovery requires deployment SMTP")
            if (
                self.smtp_delivery_configured
                and (self.signup_enabled or self.recovery_enabled)
                and not self.public_base_url
            ):
                raise ValueError("email verification and recovery require an explicit ICUHUB public base URL")
            parsed = urlsplit(base)
            if (
                parsed.scheme not in {"https", "http"}
                or (parsed.scheme == "http" and not is_loopback_host(parsed.hostname or ""))
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError(
                    "local authentication requires an exact HTTPS ICUHUB public base URL or loopback HTTP origin"
                )
        return self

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
        if parsed.scheme == "http" and not is_loopback_host(parsed.hostname or ""):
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
