"""GitLab authorization-code + PKCE enrollment and refresh-token revocation."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar
from urllib.parse import urlsplit, urlunsplit

from icuhub.kit.errors import ConfigError
from icuhub.kit.oauth import OAuthClient, OAuthCompletion, OAuthProvider, OAuthTokens
from icuhub.kit.types import ConnectorConfig

__all__ = ["GITLAB_OAUTH_SCOPES", "GitLabOAuthAdapter"]

GITLAB_OAUTH_SCOPES = ("api",)


class GitLabOAuthAdapter:
    """GitLab instance-aware OAuth with PKCE and rotating refresh credentials."""

    scopes: ClassVar[tuple[str, ...]] = GITLAB_OAUTH_SCOPES

    def provider(self, config: ConnectorConfig) -> OAuthProvider:
        prefix, origin = self._origin(config)
        return OAuthProvider(
            authorize_url=f"{origin}{prefix}/oauth/authorize",
            token_url=f"{origin}{prefix}/oauth/token",
            revoke_url=f"{origin}{prefix}/oauth/revoke",
            scopes=GITLAB_OAUTH_SCOPES,
            token_payload="form",
            use_pkce=True,
            use_nonce=False,
            allow_plain_http_loopback=config.allow_plain_http_loopback,
        )

    def selection(self, config: ConnectorConfig, requested: Mapping[str, Any]) -> Mapping[str, Any]:
        if requested:
            raise ConfigError("GitLab OAuth authorization does not accept resource overrides")
        _, origin = self._origin(config)
        return {"instance": origin}

    async def complete(
        self,
        client: OAuthClient,
        config: ConnectorConfig,
        selection: Mapping[str, Any],
        tokens: OAuthTokens,
    ) -> OAuthCompletion:
        return OAuthCompletion(resource={"instance": selection["instance"]})

    async def revoke(
        self,
        client: OAuthClient,
        config: ConnectorConfig,
        tokens: OAuthTokens,
        *,
        client_id: str,
        client_secret: str,
    ) -> None:
        await client.revoke(
            self.provider(config),
            client_id=client_id,
            client_secret=client_secret,
            token=tokens.refresh_token,
        )

    @staticmethod
    def _origin(config: ConnectorConfig) -> tuple[str, str]:
        parts = urlsplit(config.base_url)
        path = parts.path.rstrip("/")
        if not path.endswith("/api/v4"):
            raise ConfigError("GitLab base_url must end in /api/v4")
        prefix = path[: -len("/api/v4")]
        if prefix and not prefix.startswith("/"):
            raise ConfigError("GitLab base_url path is invalid")
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        return prefix, origin
