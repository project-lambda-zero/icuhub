"""Forcepoint MCP schema, examples, and namespaced metadata contracts."""

from __future__ import annotations

import json
import uuid

from jsonschema import Draft202012Validator

from icuhub.api.mcp import _tool_for
from icuhub.connectors.forcepoint_dlp import ForcepointDlp
from icuhub.kit.manifest import check_manifest
from icuhub.storage.models import Connection


def _connection() -> Connection:
    return Connection(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        owner_user_id=uuid.uuid4(),
        kind="forcepoint_dlp",
        slug="dlp-prod",
        display_name="Production DLP",
        config_json={"username": "not-published"},
        egress_class="vendor_tenant",
        allowed_operations=None,
        status="active",
        quarantine_reason=None,
        last_health_at=None,
        last_health_json={"status": "healthy", "credential": "not-published"},
    )


def test_forcepoint_manifest_and_live_tool_metadata_are_rich_and_nonsecret() -> None:
    assert check_manifest(ForcepointDlp) == []
    specs = ForcepointDlp.operations()
    assert {
        "get_incidents",
        "prepare_incident_query",
        "investigate_incidents",
        "summarize_incidents",
        "read_incident_page",
    } <= set(specs)

    tools = {name: _tool_for(_connection(), ForcepointDlp, name, spec, True) for name, spec in specs.items()}
    for name, spec in specs.items():
        validator = Draft202012Validator(tools[name].input_schema)
        for example in spec.examples:
            assert not list(validator.iter_errors(example.arguments)), (name, example.intent)

    raw = tools["get_incidents"]
    assert raw.description is not None and "no continuation" in raw.description
    assert raw.input_schema["oneOf"]
    assert raw.input_schema["examples"]
    assert raw.output_schema["properties"]["result"]["title"] == "IncidentListResult"

    prepare = tools["prepare_incident_query"]
    assert prepare.description is not None and "without making an incident request" in prepare.description
    assert prepare.input_schema["examples"]
    metadata = prepare.model_dump(by_alias=True)["_meta"]["icuhub"]
    assert metadata == {
        "connection": {
            "kind": "forcepoint_dlp",
            "slug": "dlp-prod",
            "display_name": "Production DLP",
            "manifest_version": "0.1.1",
            "health_status": "healthy",
        },
        "capability_tags": ["TelemetrySearch"],
        "search_keywords": list(specs["prepare_incident_query"].search_keywords),
        "intent_examples": [example.intent for example in specs["prepare_incident_query"].examples],
    }
    encoded = json.dumps(metadata)
    assert "tenant" not in encoded
    assert "owner" not in encoded
    assert "grant" not in encoded
    assert "not-published" not in encoded


def test_derived_operation_schemas_expose_snapshot_coverage_and_pages() -> None:
    specs = ForcepointDlp.operations()
    investigate = _tool_for(_connection(), ForcepointDlp, "investigate_incidents", specs["investigate_incidents"], True)
    result_schema = investigate.output_schema["properties"]["result"]
    assert result_schema["properties"]["coverage"]["$ref"] == "#/$defs/IncidentCoverage"
    assert result_schema["properties"]["snapshot_id"]["format"] == "uuid"
    assert result_schema["properties"]["page"]["$ref"] == "#/$defs/IncidentPage"

    page = _tool_for(_connection(), ForcepointDlp, "read_incident_page", specs["read_incident_page"], True)
    assert page.input_schema["properties"]["offset"]["default"] == 0
    assert page.input_schema["properties"]["limit"]["maximum"] == 200
    assert "without another vendor request" in (page.description or "")
    assert "semantic" not in (page.description or "").lower()
