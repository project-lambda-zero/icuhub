"""Connector manifest REST behavior for every registered connector kind."""

from __future__ import annotations

import json
import uuid
from typing import Any

from icuhub.api.app import create_app
from icuhub.api.auth import current_caller
from icuhub.connectors import CONNECTORS
from icuhub.core.connections import secret_fields
from tests.core.helpers import caller_for


def test_manifests_describe_personal_enrollment_for_every_connector(asgi: Any) -> None:
    app = create_app()
    app.dependency_overrides[current_caller] = lambda: caller_for(uuid.uuid4())
    call = asgi(app)

    for kind, cls in sorted(CONNECTORS.items()):
        status, headers, body = call("GET", f"/v1/connectors/{kind}/manifest", {"authorization": "Bearer unused"})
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
        for field_name in secret_fields(cls):
            assert properties[field_name]["writeOnly"] is True


def test_unknown_connector_manifest_is_not_found(asgi: Any) -> None:
    app = create_app()
    caller = caller_for(uuid.uuid4())
    app.dependency_overrides[current_caller] = lambda: caller

    status, headers, body = asgi(app)("GET", "/v1/connectors/not-a-kind/manifest", {"authorization": "Bearer unused"})

    assert status == 404
    assert headers["content-type"] == "application/problem+json"
    problem = json.loads(body)
    assert problem["status"] == 404
    assert problem["detail"] == "unknown connector kind"
