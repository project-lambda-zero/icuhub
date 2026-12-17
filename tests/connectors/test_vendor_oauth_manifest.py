"""Only real vendor OAuth implementations advertise interactive enrollment."""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path

import pytest

from icuhub.api.rest.runtime import connector_manifest
from icuhub.connectors._gitlab.models import GitLabConfig
from icuhub.connectors._jira.models import JiraCloudConfig
from icuhub.connectors.gitlab import GitLab
from icuhub.connectors.gitlab_self_managed import GitLabSelfManaged
from icuhub.connectors.jira_cloud import JiraCloud
from icuhub.core.auth_types import Caller
from icuhub.core.connections import secret_fields
from icuhub.kit.manifest import build_manifest
from icuhub.kit.types import SecretRef

ROOT = Path(__file__).resolve().parents[2] / "src" / "icuhub" / "connectors"


def _manifest(kind: str) -> dict:
    return json.loads((ROOT / kind / "manifest.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("kind", "scopes"),
    [
        ("jira_cloud", ["read:jira-work", "write:jira-work", "manage:jira-webhook", "offline_access"]),
        ("gitlab", ["api"]),
        ("gitlab_self_managed", ["api"]),
    ],
)
def test_vendor_manifest_exposes_real_oauth_enrollment(kind: str, scopes: list[str]) -> None:
    manifest = _manifest(kind)
    assert manifest["enrollment"]["oauth"]["supported"] is True
    assert manifest["enrollment"]["oauth"]["scopes"] == scopes


def test_jira_refresh_token_is_not_generic_enrollment_input() -> None:
    schema = _manifest("jira_cloud")["config_schema"]
    assert "refresh_token" not in schema["properties"]
    assert "refresh_token" not in secret_fields(JiraCloud)
    config = JiraCloudConfig(
        auth_method="oauth2_3lo",
        cloud_id="cloud-1",
        client_id="client-id",
        client_secret=SecretRef(ref="cred:client"),
    )
    assert config.base_url == "https://api.atlassian.com"


def test_jira_conditional_secrets_are_described_on_outer_fields() -> None:
    expected = {
        "api_token": {"field": "auth_method", "equals": "basic"},
        "access_token": {"field": "auth_method", "equals": "bearer"},
        "client_secret": {"field": "auth_method", "equals": "oauth2_3lo"},
    }
    schemas = [
        _manifest("jira_cloud")["config_schema"],
        JiraCloudConfig.model_json_schema(),
    ]
    for schema in schemas:
        properties = schema["properties"]
        assert {name for name, field in properties.items() if "x-required-when" in field} == set(expected)
        for name, condition in expected.items():
            field_schema = properties[name]
            assert field_schema["x-required-when"] == condition
            assert "title" not in field_schema
            assert "description" not in field_schema


def test_gitlab_static_bearer_is_not_interactive_enrollment() -> None:
    schema = _manifest("gitlab")["config_schema"]
    assert "oauth2_authorization_code" in schema["properties"]["auth_method"]["enum"]
    assert "refresh_token" not in schema["properties"]
    assert "OAuth2RefreshToken" in _manifest("gitlab")["auth"]
    config = GitLabConfig(
        auth_method="oauth2_authorization_code",
        principal_kind="oauth",
        client_id="client-id",
        client_secret=SecretRef(ref="cred:client"),
    )
    assert config.access_token is None
    with pytest.raises(ValueError, match="requires access_token"):
        GitLabConfig(auth_method="oauth_bearer", principal_kind="oauth")


def test_other_connector_manifests_do_not_advertise_vendor_oauth() -> None:
    implemented = {"jira_cloud", "gitlab", "gitlab_self_managed"}
    for path in ROOT.glob("*/manifest.json"):
        if path.parent.name in implemented:
            continue
        enrollment = json.loads(path.read_text(encoding="utf-8")).get("enrollment", {})
        assert enrollment.get("oauth", {}).get("supported") is not True


def test_connector_classes_register_their_owned_adapters() -> None:
    assert JiraCloud.vendor_oauth.provider(JiraCloudConfig(
        auth_method="oauth2_3lo",
        cloud_id="cloud-1",
        client_id="client-id",
        client_secret=SecretRef(ref="cred:client"),
    )).use_pkce is False
    config = GitLabConfig(
        auth_method="oauth2_authorization_code",
        principal_kind="oauth",
        client_id="client-id",
        client_secret=SecretRef(ref="cred:client"),
    )
    assert GitLab.vendor_oauth.provider(config).use_pkce is True
    assert GitLabSelfManaged.vendor_oauth.provider(config).revoke_url == "https://gitlab.com/oauth/revoke"


@pytest.mark.parametrize("connector", [JiraCloud, GitLab, GitLabSelfManaged])
def test_generated_manifest_preserves_vendor_oauth(connector: type[JiraCloud | GitLab | GitLabSelfManaged]) -> None:
    manifest = build_manifest(connector)
    assert manifest["enrollment"]["oauth"] == {
        "supported": True,
        "scopes": list(connector.vendor_oauth.scopes),
    }


def test_runtime_manifest_merges_without_erasing_vendor_oauth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("icuhub.api.rest.runtime.connector_registry", lambda: {"jira_cloud": JiraCloud})
    caller = Caller(id="test", tenant_id=uuid.uuid4(), user_id=uuid.uuid4())
    manifest = asyncio.run(connector_manifest("jira_cloud", caller))
    assert manifest["enrollment"]["ownership"] == "personal"
    assert manifest["enrollment"]["oauth"] == {
        "supported": True,
        "scopes": list(JiraCloud.vendor_oauth.scopes),
    }
