"""Jira Cloud OAuth 2.0 (3LO) enrollment and accessible-resource selection."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, ClassVar
from urllib.parse import urlsplit

from icuhub.kit.errors import ConfigError, VendorContractError
from icuhub.kit.oauth import OAuthClient, OAuthCompletion, OAuthProvider, OAuthTokens
from icuhub.kit.types import ConnectorConfig

__all__ = ["JiraOAuthAdapter", "JIRA_OAUTH_SCOPES"]

JIRA_OAUTH_SCOPES = (
    "read:jira-work",
    "write:jira-work",
    "manage:jira-webhook",
    "offline_access",
)
_CLOUD_ID = re.compile(r"^[A-Za-z0-9-]{1,128}$")


class JiraOAuthAdapter:
    """Atlassian authorization-code grant with rotating offline refresh credentials."""

    scopes: ClassVar[tuple[str, ...]] = JIRA_OAUTH_SCOPES

    def provider(self, config: ConnectorConfig) -> OAuthProvider:
        return OAuthProvider(
            authorize_url="https://auth.atlassian.com/authorize",
            token_url="https://auth.atlassian.com/oauth/token",
            revoke_url=None,
            scopes=JIRA_OAUTH_SCOPES,
            token_payload="json",
            use_pkce=False,
            use_nonce=False,
            authorization_parameters={"audience": "api.atlassian.com", "prompt": "consent"},
        )

    def selection(self, config: ConnectorConfig, requested: Mapping[str, Any]) -> Mapping[str, Any]:
        if requested:
            raise ConfigError("Jira OAuth selection is read from the connection's explicit cloud_id")
        cloud_id = getattr(config, "cloud_id", None)
        if not isinstance(cloud_id, str) or not _CLOUD_ID.fullmatch(cloud_id):
            raise ConfigError("Jira OAuth requires an explicit valid cloud_id before authorization")
        return {"cloud_id": cloud_id}

    async def complete(
        self,
        client: OAuthClient,
        config: ConnectorConfig,
        selection: Mapping[str, Any],
        tokens: OAuthTokens,
    ) -> OAuthCompletion:
        body = await client.get_json("https://api.atlassian.com/oauth/token/accessible-resources", tokens)
        if not isinstance(body, list):
            raise VendorContractError("Jira accessible-resources response is not an array")
        selected = selection.get("cloud_id")
        matches = [item for item in body if isinstance(item, dict) and item.get("id") == selected]
        if len(matches) != 1:
            raise VendorContractError("the explicitly selected Jira cloud_id is not accessible to this grant")
        resource = matches[0]
        url = resource.get("url")
        if not isinstance(url, str):
            raise VendorContractError("Jira accessible resource has no site URL")
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            raise VendorContractError("Jira accessible resource URL is not an exact HTTPS site URL")
        if parts.path not in {"", "/"}:
            raise VendorContractError("Jira accessible resource URL must not contain a path")
        name = resource.get("name")
        scopes = resource.get("scopes", [])
        metadata = {
            "cloud_id": selected,
            "url": url.rstrip("/"),
            "name": name if isinstance(name, str) else None,
            "scopes": [scope for scope in scopes if isinstance(scope, str)] if isinstance(scopes, list) else [],
        }
        return OAuthCompletion(
            config_update={
                "cloud_id": selected,
                "base_url": f"https://api.atlassian.com/ex/jira/{selected}",
            },
            resource=metadata,
        )

    async def revoke(
        self,
        client: OAuthClient,
        config: ConnectorConfig,
        tokens: OAuthTokens,
        *,
        client_id: str,
        client_secret: str,
    ) -> None:
        # Atlassian 3LO exposes consent revocation to the user, not a token-revocation
        # endpoint to the client. The core still revokes and erases the local grant.
        return None
