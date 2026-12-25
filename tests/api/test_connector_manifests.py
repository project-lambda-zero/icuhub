"""Connector manifest REST behavior for every registered connector kind."""

from __future__ import annotations

import json
from typing import Any

from icuhub.api.app import create_app
from icuhub.connectors import CONNECTORS
from icuhub.core.connections import secret_fields
from icuhub.kit.manifest import build_manifest, manifest_path


def test_catalog_is_anonymously_readable(asgi: Any) -> None:
    status, headers, body = asgi(create_app())("GET", "/v1/connectors")

    assert status == 200, body
    assert headers["content-type"] == "application/json"
    catalog = json.loads(body)
    assert [row["kind"] for row in catalog] == sorted(CONNECTORS)
    assert all(
        set(row) == {"kind", "capabilities", "streams", "operations", "actions", "importers", "webhooks"}
        for row in catalog
    )


def test_manifests_describe_personal_enrollment_for_every_connector(asgi: Any) -> None:
    call = asgi(create_app())

    for kind, cls in sorted(CONNECTORS.items()):
        status, headers, body = call("GET", f"/v1/connectors/{kind}/manifest")
        assert status == 200, body
        assert headers["content-type"] == "application/json"
        manifest = json.loads(body)
        assert manifest["kind"] == kind
        assert manifest["display_name"] == cls.display_name
        assert manifest["enrollment"]["ownership"] == "personal"
        assert manifest["enrollment"]["config_submission"] == "nonsecret fields only"
        assert manifest["enrollment"]["secret_submission"] == "secrets object keyed by writeOnly config field"
        assert manifest["enrollment"]["secret_fields"] == sorted(secret_fields(cls))
        assert manifest["enrollment"]["auth_modes"] == list(cls.auth_modes)
        properties = manifest["config_schema"]["properties"]
        assert manifest["config_schema"] == build_manifest(cls)["config_schema"]
        for field_name in secret_fields(cls):
            assert properties[field_name]["writeOnly"] is True


def test_public_fod_manifest_preserves_client_credential_requirements(asgi: Any) -> None:
    status, _, body = asgi(create_app())("GET", "/v1/connectors/fortify_fod/manifest")

    assert status == 200, body
    manifest = json.loads(body)
    schema = manifest["config_schema"]
    properties = schema["properties"]
    assert properties["client_id"]["minLength"] == 1
    assert properties["client_secret"] == {
        "$ref": "#/$defs/SecretRef",
        "writeOnly": True,
    }
    assert {"base_url", "client_id", "client_secret"} <= set(schema["required"])
    secret_ref = schema["$defs"]["SecretRef"]
    assert secret_ref["required"] == ["ref"]
    assert secret_ref["properties"]["ref"]["writeOnly"] is True
    assert "default" not in properties["client_secret"]


def test_self_hosted_manifests_require_explicit_base_url(asgi: Any) -> None:
    call = asgi(create_app())

    for kind in ("github_enterprise_server", "gitlab_self_managed"):
        status, _, body = call("GET", f"/v1/connectors/{kind}/manifest")
        assert status == 200, body
        generated_schema = json.loads(body)["config_schema"]
        committed = json.loads(manifest_path(CONNECTORS[kind]).read_text(encoding="utf-8"))
        schema = committed["config_schema"]
        assert schema == generated_schema
        assert "base_url" in schema["required"]
        assert "default" not in schema["properties"]["base_url"]


def test_public_catalog_requires_no_credentials(asgi: Any) -> None:
    status, headers, body = asgi(create_app())("GET", "/v1/connectors")

    assert status == 200, body
    assert headers["content-type"] == "application/json"
    catalog = json.loads(body)
    assert {row["kind"] for row in catalog} == set(CONNECTORS)
    assert all("config_schema" not in row and "credentials" not in row for row in catalog)


def test_unknown_connector_manifest_is_not_found(asgi: Any) -> None:
    status, headers, body = asgi(create_app())("GET", "/v1/connectors/not-a-kind/manifest")

    assert status == 404
    assert headers["content-type"] == "application/problem+json"
    problem = json.loads(body)
    assert problem["status"] == 404
    assert problem["detail"] == "unknown connector kind"
