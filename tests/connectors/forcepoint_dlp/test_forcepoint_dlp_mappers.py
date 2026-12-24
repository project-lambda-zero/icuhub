"""Forcepoint incident model behavior and fixture-proven OCSF mapping (offline)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from icuhub.connectors.forcepoint_dlp.mappers import map_incident
from icuhub.connectors.forcepoint_dlp.models import (
    ForcepointDlpConfig,
    ForcepointIncident,
    ForcepointIncidentCursor,
    ForcepointIncidentSource,
    GetIncidentsArgs,
    IncidentKey,
    IncidentListResult,
    UpdateIncidentsArgs,
)
from icuhub.kit.errors import VendorContractError
from icuhub.kit.types import MapContext, SecretRef
from icuhub_schemas.ocsf import DataSecurityFinding

FIXTURES = Path(__file__).parents[2] / "fixtures" / "forcepoint_dlp"
RECEIVED_AT = datetime.fromtimestamp(1_700_000_000, UTC)
FROM_DATE = "01/08/2021 16:00:00"
TO_DATE = "12/08/2021 20:00:00"


def _fixture(name: str) -> Any:
    return json.loads(FIXTURES.joinpath(name).read_text(encoding="utf-8"))


def _ctx() -> MapContext:
    return MapContext(
        connection_id="forcepoint-test",
        tenant_id="tenant-test",
        connector_kind="forcepoint_dlp",
        received_at=RECEIVED_AT,
    )


def _mapped(**changes: Any) -> DataSecurityFinding:
    raw = _fixture("incident.json")
    raw.update(changes)
    return map_incident(raw, _ctx())


def _config(**changes: Any) -> ForcepointDlpConfig:
    values: dict[str, Any] = {
        "base_url": "https://dlp.example.test",
        "username": "application-admin",
        "password": SecretRef(ref="forcepoint/test/password"),
    }
    values.update(changes)
    return ForcepointDlpConfig(**values)


def _get_args(**changes: Any) -> GetIncidentsArgs:
    values: dict[str, Any] = {"type": "INCIDENTS", "from_date": FROM_DATE, "to_date": TO_DATE}
    values.update(changes)
    return GetIncidentsArgs(**values)


def _update_args(**changes: Any) -> UpdateIncidentsArgs:
    values: dict[str, Any] = {
        "type": "INCIDENTS",
        "action_type": "STATUS",
        "value": "NEW",
        "incident_keys": [IncidentKey(incident_id=2719662, partition_index=20210831)],
    }
    values.update(changes)
    return UpdateIncidentsArgs(**values)


def test_incident_fixture_replays_to_expected_ocsf_and_preserves_unmapped_fields() -> None:
    finding = map_incident(_fixture("incident.json"), _ctx())

    assert finding.to_ocsf() == _fixture("incident.expected.ocsf.json")
    assert finding.class_uid == 2006
    assert finding.type_uid == 200601
    assert finding.finding_info.uid == "forcepoint_dlp:incident:373623"
    assert finding.finding_info.title is None
    assert finding.finding_info.desc == "Sensitive test data detected in an outbound file."
    assert finding.finding_info.types == ["Credit Cards", "PCI"]
    assert finding.metadata.product.name == "Forcepoint DLP"
    assert finding.metadata.product.vendor_name == "Forcepoint"
    assert finding.file is not None
    assert finding.file.name == "visa.txt - 1.09 KB"
    assert finding.src_endpoint is not None
    assert finding.src_endpoint.hostname == "WORKSTATION-EXAMPLE"
    assert finding.src_endpoint.ip == "192.0.2.10"
    assert finding.unmapped is not None
    preserved = finding.unmapped["forcepoint_dlp"]
    assert preserved["vendor_extension"] == {"tracking": "sanitized-extra-field"}
    assert preserved["source"]["manager"] == "Example Manager"
    assert preserved["history"][0]["comments"] == "Sanitized review complete"


@pytest.mark.parametrize(
    ("label", "expected_id", "expected_caption"),
    [
        ("HIGH", 4, "High"),
        ("MEDIUM", 3, "Medium"),
        ("LOW", 2, "Low"),
        ("high", 4, "High"),
        ("NOTICE", 0, "Unknown"),
        ("", 0, "Unknown"),
        (None, 0, "Unknown"),
    ],
)
def test_severity_mapping_normalizes_caption_and_uses_unknown_for_unlisted_values(
    label: str | None, expected_id: int, expected_caption: str
) -> None:
    finding = _mapped(severity=label)

    assert finding.severity_id == expected_id
    assert finding.severity == expected_caption
    assert finding.unmapped["forcepoint_dlp"]["severity"] == label


@pytest.mark.parametrize(
    ("label", "expected_id", "expected_status"),
    [
        ("NEW", 1, "New"),
        ("IN_PROCESS", 2, "In Progress"),
        ("CLOSE", 4, "Resolved"),
        ("Closed", 4, "Resolved"),
        ("FALSE_POSITIVE", 3, "Suppressed"),
        ("ESCALATED", 2, "In Progress"),
        ("Custom reviewer state", 0, "Unknown"),
        (None, 0, "Unknown"),
    ],
)
def test_status_mapping_includes_display_closed_and_retains_original_label(
    label: str | None, expected_id: int, expected_status: str
) -> None:
    finding = _mapped(status=label)

    assert finding.status_id == expected_id
    assert finding.status == expected_status
    assert finding.status_detail == label


def test_vendor_date_strings_do_not_change_ocsf_observation_time() -> None:
    finding = _mapped(event_time="01/01/1970 00:00:00", incident_time="31/12/1999 23:59:59")

    assert finding.time == 1_700_000_000_000
    assert finding.finding_info.created_time is None
    assert finding.finding_info.modified_time is None
    assert finding.unmapped is not None
    assert finding.unmapped["forcepoint_dlp"]["event_time"] == "01/01/1970 00:00:00"
    assert finding.unmapped["forcepoint_dlp"]["incident_time"] == "31/12/1999 23:59:59"


def test_plural_sources_shape_maps_source_host_and_ip() -> None:
    raw = _fixture("incident.json")
    del raw["source"]
    raw["sources"] = [{"host_name": "DISCOVERY-EXAMPLE", "ip_address": "198.51.100.20"}]

    finding = map_incident(raw, _ctx())

    assert finding.src_endpoint is not None
    assert finding.src_endpoint.hostname == "DISCOVERY-EXAMPLE"
    assert finding.src_endpoint.ip == "198.51.100.20"
    assert finding.unmapped is not None
    assert "source" not in finding.unmapped["forcepoint_dlp"]
    assert finding.unmapped["forcepoint_dlp"]["sources"][0]["host_name"] == "DISCOVERY-EXAMPLE"


def test_discovery_file_path_supplies_file_name_without_inventing_metadata() -> None:
    raw = _fixture("incident.json")
    del raw["file_name"]
    raw["file_path"] = r"C:\sanitized\discovery\report.csv"

    finding = map_incident(raw, _ctx())

    assert finding.file is not None
    assert finding.file.name == "report.csv"
    assert finding.file.path == r"C:\sanitized\discovery\report.csv"
    assert finding.file.type_id == 0


def test_large_incident_id_is_not_coerced_through_float() -> None:
    incident_id = "900719925474099312345678901234567890"

    finding = _mapped(id=incident_id)

    assert finding.finding_info.uid == f"forcepoint_dlp:incident:{incident_id}"
    assert finding.unmapped is not None
    assert finding.unmapped["forcepoint_dlp"]["id"] == incident_id


def test_streamed_incident_family_qualifies_finding_uid() -> None:
    dlp = _mapped(id=7, incident_type="INCIDENTS")
    discovery = _mapped(id=7, incident_type="DISCOVERY")

    assert dlp.finding_info.uid == "forcepoint_dlp:incident:INCIDENTS:7"
    assert discovery.finding_info.uid == "forcepoint_dlp:incident:DISCOVERY:7"
    assert dlp.finding_info.uid != discovery.finding_info.uid


@pytest.mark.parametrize("incident_id", [None, "", "0", 0, -1, True, 1.0, 1.5, "not-an-id"])
def test_invalid_incident_id_raises_vendor_contract_error(incident_id: Any) -> None:
    with pytest.raises(VendorContractError, match="incident id"):
        _mapped(id=incident_id)


def test_absent_incident_id_raises_vendor_contract_error() -> None:
    raw = _fixture("incident.json")
    del raw["id"]

    with pytest.raises(VendorContractError, match="incident id"):
        map_incident(raw, _ctx())


def test_response_models_preserve_documented_shape_contradictions_and_extra_fields() -> None:
    result = IncidentListResult.model_validate(
        {
            "incidents": [
                {
                    "id": 1,
                    "event_id": "7728775614896485765",
                    "source": {"host_name": "singular-host", "source_extra": "kept"},
                    "sources": [{"host_name": "plural-host"}],
                    "violation_triggers": 2,
                    "incident_extra": {"value": 7},
                }
            ],
            "total_count": 1,
            "total_returned": 1,
            "not_found_ids": ["900719925474099312345"],
            "root_extra": "kept",
        }
    )

    incident = result.incidents[0]
    assert incident.event_id == "7728775614896485765"
    assert isinstance(incident.event_id, str)
    assert incident.source is not None
    assert incident.source.host_name == "singular-host"
    assert incident.source.model_extra == {"source_extra": "kept"}
    assert isinstance(incident.sources, list)
    assert incident.sources[0].host_name == "plural-host"
    assert incident.violation_triggers == 2
    assert incident.model_extra == {"incident_extra": {"value": 7}}
    assert result.not_found_ids == ["900719925474099312345"]
    assert result.model_extra == {"root_extra": "kept"}


def test_response_models_accept_array_triggers_and_singular_sources_object() -> None:
    incident = ForcepointIncident.model_validate(
        {
            "id": 1,
            "sources": {"host_name": "object-plural-field"},
            "violation_triggers": [
                {
                    "policy_name": "PCI",
                    "rule_name": "Rule",
                    "classifiers": [{"classifier_name": "Classifier", "number_matches": "13"}],
                }
            ],
        }
    )

    assert isinstance(incident.sources, ForcepointIncidentSource)
    assert incident.sources.host_name == "object-plural-field"
    assert isinstance(incident.violation_triggers, list)
    assert incident.violation_triggers[0].classifiers is not None
    assert incident.violation_triggers[0].classifiers[0].number_matches == "13"


def test_config_defaults_and_timezone_validation() -> None:
    config = _config()

    assert config.username == "application-admin"
    assert isinstance(config.password, SecretRef)
    assert not isinstance(config.password, SecretStr)
    assert config.incident_type == "INCIDENTS"
    assert config.manager_timezone == "UTC"
    assert config.write_enabled is False
    assert config.initial_lookback_days == 7
    assert config.overlap_s == 300

    with pytest.raises(ValidationError, match="manager_timezone"):
        _config(manager_timezone="Not/A_Real_Timezone")


def test_utc_config_does_not_require_host_tzdata(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_zoneinfo(name: str) -> None:
        raise AssertionError(f"UTC must not require ZoneInfo lookup: {name}")

    monkeypatch.setattr("icuhub.connectors.forcepoint_dlp.models.ZoneInfo", fail_zoneinfo)

    assert _config(manager_timezone="UTC").manager_timezone == "UTC"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("initial_lookback_days", 0),
        ("initial_lookback_days", 366),
        ("overlap_s", -1),
        ("overlap_s", 86_401),
    ],
)
def test_config_bounds(field: str, value: int) -> None:
    with pytest.raises(ValidationError):
        _config(**{field: value})


def test_get_incidents_serializes_every_documented_filter_without_generic_body() -> None:
    event_id = 912345678901234567890123456789
    args = _get_args(
        sort_by="INSERT_DATE",
        detected_by="Endpoint Agent",
        analyzed_by="Policy Engine Example",
        event_id=event_id,
        destination="Windows Portable Device (WPD)",
        policies="PCI",
        action="BLOCKED",
        source=r"WORKSTATION-EXAMPLE\example-user",
        status="Administrator defined status",
        severity="MEDIUM",
        endpoint_type="LAPTOP",
        channel="ENDPOINT_REMOVABLE_MEDIA",
        assigned_to="analyst",
        tag="review",
        remove_ignored_incidents=True,
    )

    assert args.model_dump(mode="json") == {
        "type": "INCIDENTS",
        "ids": None,
        "sort_by": "INSERT_DATE",
        "from_date": FROM_DATE,
        "to_date": TO_DATE,
        "detected_by": "Endpoint Agent",
        "analyzed_by": "Policy Engine Example",
        "event_id": event_id,
        "destination": "Windows Portable Device (WPD)",
        "policies": "PCI",
        "action": "BLOCKED",
        "source": r"WORKSTATION-EXAMPLE\example-user",
        "status": "Administrator defined status",
        "severity": "MEDIUM",
        "endpoint_type": "LAPTOP",
        "channel": "ENDPOINT_REMOVABLE_MEDIA",
        "assigned_to": "analyst",
        "tag": "review",
        "remove_ignored_incidents": True,
    }


def test_get_incidents_id_mode_has_defaults_but_rejects_explicit_filters() -> None:
    args = GetIncidentsArgs(type="INCIDENTS", ids=[262458, "900719925474099312345"])

    assert args.remove_ignored_incidents is False
    assert args.from_date is None
    assert args.to_date is None
    assert args.ids == [262458, "900719925474099312345"]

    with pytest.raises(ValidationError, match="not both"):
        GetIncidentsArgs(type="INCIDENTS", ids=[1], from_date=FROM_DATE)
    with pytest.raises(ValidationError, match="not both"):
        GetIncidentsArgs(type="INCIDENTS", ids=[1], remove_ignored_incidents=False)


@pytest.mark.parametrize("dates", [{}, {"from_date": FROM_DATE}, {"to_date": TO_DATE}])
def test_get_incidents_filter_mode_requires_both_dates(dates: dict[str, str]) -> None:
    with pytest.raises(ValidationError, match="from_date and to_date"):
        GetIncidentsArgs(type="INCIDENTS", **dates)


@pytest.mark.parametrize(
    "value",
    ["2021-08-01T16:00:00", "1/08/2021 16:00:00", "01/08/2021 16:00", "31/02/2021 16:00:00"],
)
def test_get_incidents_requires_exact_valid_vendor_dates(value: str) -> None:
    with pytest.raises(ValidationError, match="date"):
        _get_args(from_date=value)


def test_get_incidents_rejects_reversed_range_and_accepts_equal_boundary() -> None:
    with pytest.raises(ValidationError, match="earlier than or equal"):
        _get_args(from_date=TO_DATE, to_date=FROM_DATE)

    assert _get_args(from_date=FROM_DATE, to_date=FROM_DATE).from_date == FROM_DATE


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("destination", "recipient@example.test"),
        ("policies", "PCI"),
        ("action", "BLOCKED"),
        ("source", "WORKSTATION-EXAMPLE"),
        ("endpoint_type", "LAPTOP"),
        ("channel", "EMAIL"),
    ],
)
def test_discovery_rejects_incidents_only_get_filters(field: str, value: str) -> None:
    with pytest.raises(ValidationError, match="INCIDENTS-only"):
        GetIncidentsArgs.model_validate(
            {"type": "DISCOVERY", "from_date": FROM_DATE, "to_date": TO_DATE, field: value}
        )


def test_get_incidents_enforces_id_limit_and_exact_enums() -> None:
    with pytest.raises(ValidationError):
        GetIncidentsArgs(type="INCIDENTS", ids=list(range(1, 1_002)))
    with pytest.raises(ValidationError):
        GetIncidentsArgs(type="INCIDENTS", ids=[])
    with pytest.raises(ValidationError):
        _get_args(severity="CRITICAL")
    with pytest.raises(ValidationError):
        _get_args(sort_by="STATUS")


def test_update_requires_exactly_one_bounded_target_list() -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        UpdateIncidentsArgs(type="INCIDENTS", action_type="ADD_COMMENT", comment="review")
    with pytest.raises(ValidationError, match="exactly one"):
        _update_args(event_ids=[9315711207487646059])
    with pytest.raises(ValidationError):
        UpdateIncidentsArgs(
            type="INCIDENTS",
            action_type="TAG",
            value="review",
            event_ids=list(range(1, 1_002)),
        )


@pytest.mark.parametrize("action_type", ["STATUS", "SEVERITY", "ASSIGN_TO", "TAG", "FALSE_POSITIVE"])
def test_update_requires_value_for_documented_actions(action_type: str) -> None:
    with pytest.raises(ValidationError, match="value is required"):
        _update_args(action_type=action_type, value=None)


def test_update_add_comment_requires_comment_and_status_severity_reject_it() -> None:
    with pytest.raises(ValidationError, match="comment is required"):
        _update_args(action_type="ADD_COMMENT", value=None, comment=None)

    assert _update_args(action_type="ADD_COMMENT", value=None, comment="Reviewed").comment == "Reviewed"
    with pytest.raises(ValidationError, match="comment is not supported"):
        _update_args(comment="Not supported")
    with pytest.raises(ValidationError, match="comment is not supported"):
        _update_args(action_type="SEVERITY", value="HIGH", comment="Not supported")


def test_update_validates_severity_custom_status_and_tag_length() -> None:
    assert _update_args(value="Custom status").value == "Custom status"
    assert _update_args(action_type="SEVERITY", value="HIGH").value == "HIGH"
    with pytest.raises(ValidationError, match="SEVERITY value"):
        _update_args(action_type="SEVERITY", value="CRITICAL")

    assert _update_args(action_type="TAG", value="x" * 100).value == "x" * 100
    with pytest.raises(ValidationError, match="100"):
        _update_args(action_type="TAG", value="x" * 101)


@pytest.mark.parametrize("value", [0, 1, "0", "1"])
def test_false_positive_accepts_documented_undecided_numeric_or_string_representation(value: int | str) -> None:
    assert _update_args(action_type="FALSE_POSITIVE", value=value).value == value


@pytest.mark.parametrize("value", [True, 0.0, 1.0, 2, "2", "true", None])
def test_false_positive_rejects_values_other_than_zero_or_one(value: Any) -> None:
    with pytest.raises(ValidationError):
        _update_args(action_type="FALSE_POSITIVE", value=value)


def test_update_release_is_incidents_only() -> None:
    assert _update_args(action_type="RELEASE", value=None, comment="Approved release").action_type == "RELEASE"
    with pytest.raises(ValidationError, match="RELEASE"):
        _update_args(type="DISCOVERY", action_type="RELEASE", value=None)


def test_scan_partitions_defaults_to_safe_none_and_requires_every_partition_index() -> None:
    args = _update_args()
    assert args.scan_partitions == "NONE"

    with pytest.raises(ValidationError, match="partition_index is required"):
        _update_args(incident_keys=[IncidentKey(incident_id=1)])

    for scan in ("ALL", "LAST_ACTIVE"):
        args = _update_args(scan_partitions=scan, incident_keys=[IncidentKey(incident_id=1)])
        assert args.scan_partitions == scan


def test_scan_partitions_is_only_for_incidents_incident_key_mode() -> None:
    event_args = _update_args(incident_keys=None, event_ids=[9315711207487646059], action_type="TAG", value="review")
    assert event_args.scan_partitions is None

    with pytest.raises(ValidationError, match="scan_partitions"):
        _update_args(
            incident_keys=None,
            event_ids=[9315711207487646059],
            action_type="TAG",
            value="review",
            scan_partitions="NONE",
        )
    with pytest.raises(ValidationError, match="scan_partitions"):
        _update_args(type="DISCOVERY", incident_keys=[IncidentKey(incident_id=1)], scan_partitions="ALL")


def test_discovery_keys_reject_partition_index_and_default_scan_is_omitted() -> None:
    args = _update_args(type="DISCOVERY", incident_keys=[IncidentKey(incident_id=1)])
    assert args.scan_partitions is None

    with pytest.raises(ValidationError, match="partition_index"):
        _update_args(type="DISCOVERY", incident_keys=[IncidentKey(incident_id=1, partition_index=20210831)])


def test_forcepoint_cursor_tracks_high_water_and_duplicate_ids() -> None:
    cursor = ForcepointIncidentCursor(ts=None, overlap_s=300)
    timestamp = datetime(2026, 1, 20, 10, 0, tzinfo=UTC)
    advanced = cursor.advance(
        [{"id": "1", "ts": timestamp}, {"id": "2", "ts": timestamp}],
        ts_of=lambda record: record["ts"],
        id_of=lambda record: record["id"],
    )

    assert advanced.kind == "time_id"
    assert advanced.schema_version == 1
    assert advanced.ts == timestamp
    assert advanced.last_ids_at_ts == ["1", "2"]
    assert advanced.window_start() == timestamp - timedelta(seconds=300)
    assert advanced.is_duplicate(timestamp, "1")
    assert not advanced.is_duplicate(timestamp, "3")
