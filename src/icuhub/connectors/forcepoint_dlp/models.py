"""Forcepoint DLP 9.0 incident configuration, request, response, and cursor models.

The vendor guide does not define a formal response schema or response-field requiredness.
Response models therefore keep optional fields and allow extra properties. Request models are
strict and enforce the documented modes and action-specific constraints before any network call.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated, Literal, Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

from icuhub.kit.cursors import TimeIdCursor
from icuhub.kit.types import ConnectorConfig, SecretRef

__all__ = [
    "ForcepointClassifier",
    "ForcepointDlpConfig",
    "ForcepointIncident",
    "ForcepointIncidentCursor",
    "ForcepointIncidentHistory",
    "ForcepointIncidentSource",
    "ForcepointViolationTrigger",
    "GetIncidentsArgs",
    "IncidentAction",
    "IncidentChannel",
    "IncidentEndpointType",
    "IncidentKey",
    "IncidentListResult",
    "IncidentSeverity",
    "IncidentSort",
    "IncidentStatus",
    "IncidentType",
    "IncidentUpdateResult",
    "ScanPartitions",
    "UpdateActionType",
    "UpdateIncidentsArgs",
    "VendorId",
]

IncidentType = Literal["INCIDENTS", "DISCOVERY"]
IncidentSort = Literal["INSERT_DATE"]
IncidentStatus = Literal["NEW", "IN_PROCESS", "CLOSE", "FALSE_POSITIVE", "ESCALATED"]
IncidentSeverity = Literal["HIGH", "MEDIUM", "LOW"]
IncidentEndpointType = Literal["LAPTOP", "DESKTOP", "NA"]
IncidentAction = Literal[
    "AUDITED",
    "QUARANTINED",
    "BLOCKED",
    "ENCRYPTED",
    "RELEASED",
    "ESG_ACTION",
    "QUARANTINE_WITH_NOTE",
    "UNSHARE_EXTERNAL",
    "UNSHARE_ALL",
    "UNSHARE_INTERNAL",
]
IncidentChannel = Literal[
    "EMAIL",
    "ENDPOINT_EMAIL",
    "FTP",
    "HTTP",
    "HTTPS",
    "ENDPOINT_HTTP",
    "ENDPOINT_HTTPS",
    "ENDPOINT_PRINTING",
    "ENDPOINT_APPLICATION",
    "ENDPOINT_REMOVABLE_MEDIA",
    "ENDPOINT_LAN",
    "ENDPOINT_DISCOVERY",
    "CASB_REAL_TIME",
    "CASB_NEAR_REAL_TIME",
    "CASB_DISCOVERY",
]
UpdateActionType = Literal[
    "STATUS",
    "SEVERITY",
    "ASSIGN_TO",
    "ADD_COMMENT",
    "TAG",
    "RELEASE",
    "FALSE_POSITIVE",
]
ScanPartitions = Literal["ALL", "NONE", "LAST_ACTIVE"]

_VENDOR_DATE = re.compile(r"^[0-9]{2}/[0-9]{2}/[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}$")
_INCIDENTS_ONLY_FILTERS = ("destination", "policies", "action", "source", "endpoint_type", "channel")
_GET_FILTER_FIELDS = frozenset(
    {
        "sort_by",
        "from_date",
        "to_date",
        "detected_by",
        "analyzed_by",
        "event_id",
        "destination",
        "policies",
        "action",
        "source",
        "status",
        "severity",
        "endpoint_type",
        "channel",
        "assigned_to",
        "tag",
        "remove_ignored_incidents",
    }
)


def _vendor_id(value: object) -> object:
    """Keep integer precision and string representations without coercion."""
    if isinstance(value, bool):
        raise ValueError("incident and event IDs must be integers or decimal strings, not booleans")
    if isinstance(value, int):
        if value <= 0:
            raise ValueError("incident and event IDs must be positive")
        return value
    if not isinstance(value, str):
        raise ValueError("incident and event IDs must be integers or decimal strings")
    if not value or not value.isascii() or not value.isdigit() or not any(char != "0" for char in value):
        raise ValueError("incident and event IDs must be positive decimal strings")
    return value


VendorId = Annotated[int | str, BeforeValidator(_vendor_id)]


def _parse_vendor_date(value: str) -> datetime:
    if _VENDOR_DATE.fullmatch(value) is None:
        raise ValueError("date must use exact dd/MM/yyyy HH:mm:ss format")
    try:
        return datetime.strptime(value, "%d/%m/%Y %H:%M:%S")
    except ValueError as exc:
        raise ValueError("date must be a valid dd/MM/yyyy HH:mm:ss calendar timestamp") from exc


class _StrictArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _VendorResponse(BaseModel):
    """Response fields retain properties added by the vendor or omitted from the guide."""

    model_config = ConfigDict(extra="allow")


class ForcepointDlpConfig(ConnectorConfig):
    """Forcepoint DLP Manager credentials and bounded incremental-sync settings."""

    username: str = Field(min_length=1)
    password: SecretRef
    incident_type: IncidentType = "INCIDENTS"
    manager_timezone: str = "UTC"
    write_enabled: bool = False
    initial_lookback_days: int = Field(default=7, ge=1, le=365)
    overlap_s: int = Field(default=300, ge=0, le=86_400)
    query_max_vendor_calls: int = Field(
        default=32, ge=1, le=256, description="Maximum vendor calls for one adaptive incident investigation."
    )
    query_max_records: int = Field(
        default=50_000, ge=1, le=500_000, description="Maximum unique post-filtered records retained in one snapshot."
    )
    snapshot_ttl_minutes: int = Field(
        default=30, ge=1, le=1_440, description="Encrypted incident snapshot lifetime; page access fails after expiry."
    )
    snapshot_max_bytes: int = Field(
        default=26_214_400,
        ge=1_024,
        le=104_857_600,
        description="Maximum canonical JSON bytes encrypted into one incident snapshot.",
    )

    @field_validator("manager_timezone")
    @classmethod
    def _validate_manager_timezone(cls, value: str) -> str:
        if value == str(UTC):
            return value
        try:
            ZoneInfo(value)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError("manager_timezone must be a valid IANA timezone name") from exc
        return value


class GetIncidentsArgs(_StrictArgs):
    """Vendor-shaped POST /dlp/rest/v1/incidents arguments.

    Exactly one mode is accepted: positive decimal ``ids`` with no filters, or filter mode
    with both exact manager-local dates. DISCOVERY rejects destination, policies, action,
    source, endpoint_type, and channel. The vendor has no page or continuation argument.
    """

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "oneOf": [
                {
                    "title": "ID mode",
                    "description": "Supply ids and no filter, date, sort, or ignore flag fields.",
                    "required": ["type", "ids"],
                    "properties": {"ids": {"type": "array", "minItems": 1, "maxItems": 1000}},
                    "not": {
                        "anyOf": [
                            {"required": [name]}
                            for name in sorted(_GET_FILTER_FIELDS)
                        ]
                    },
                },
                {
                    "title": "Filter mode",
                    "description": "Supply both exact dates and no ids; all other filters are optional.",
                    "required": ["type", "from_date", "to_date"],
                    "properties": {
                        "from_date": {"type": "string", "pattern": r"^[0-9]{2}/[0-9]{2}/[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}$"},
                        "to_date": {"type": "string", "pattern": r"^[0-9]{2}/[0-9]{2}/[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}$"},
                    },
                    "not": {"required": ["ids"]},
                },
            ],
            "allOf": [
                {
                    "if": {"properties": {"type": {"const": "DISCOVERY"}}, "required": ["type"]},
                    "then": {
                        "not": {
                            "anyOf": [{"required": [name]} for name in _INCIDENTS_ONLY_FILTERS]
                        }
                    },
                }
            ],
            "examples": [
                {"type": "INCIDENTS", "ids": [373623, "373624"]},
                {
                    "type": "INCIDENTS",
                    "from_date": "30/11/2026 23:59:59",
                    "to_date": "02/12/2026 00:00:00",
                    "sort_by": "INSERT_DATE",
                    "severity": "HIGH",
                    "action": "BLOCKED",
                    "remove_ignored_incidents": False,
                },
                {
                    "type": "INCIDENTS",
                    "from_date": "01/12/2026 00:00:00",
                    "to_date": "01/12/2026 01:00:00",
                    "channel": "ENDPOINT_REMOVABLE_MEDIA",
                    "status": "CUSTOM_REVIEW",
                },
                {
                    "type": "DISCOVERY",
                    "from_date": "01/11/2026 00:00:00",
                    "to_date": "01/12/2026 00:00:00",
                    "severity": "HIGH",
                    "assigned_to": "analyst@example.test",
                },
            ],
        },
    )

    type: IncidentType = Field(description="INCIDENTS for DLP incidents or DISCOVERY for discovery incidents.")
    ids: list[VendorId] | None = Field(
        default=None,
        min_length=1,
        max_length=1_000,
        description="ID mode only: 1-1000 positive integer or decimal-string incident IDs; no filters permitted.",
    )
    sort_by: IncidentSort | None = Field(
        default=None, description="Filter mode only: INSERT_DATE is the vendor-supported incident ordering."
    )
    from_date: str | None = Field(
        default=None,
        pattern=r"^[0-9]{2}/[0-9]{2}/[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}$",
        description=(
            "Filter mode required exact dd/MM/yyyy HH:mm:ss manager-local timestamp. "
            "Use prepare_incident_query for server-resolved calendar, relative, or aware-datetime windows."
        ),
        examples=["01/12/2026 00:00:00"],
    )
    to_date: str | None = Field(
        default=None,
        pattern=r"^[0-9]{2}/[0-9]{2}/[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}$",
        description="Filter mode required exact dd/MM/yyyy HH:mm:ss manager-local end timestamp.",
        examples=["02/12/2026 00:00:00"],
    )
    detected_by: str | None = Field(default=None, min_length=1, max_length=512)
    analyzed_by: str | None = Field(default=None, min_length=1, max_length=512)
    event_id: VendorId | None = Field(default=None, description="Positive integer or decimal-string vendor event ID.")
    destination: str | None = Field(default=None, min_length=1, max_length=2048, description="INCIDENTS only.")
    policies: str | None = Field(default=None, min_length=1, max_length=2048, description="INCIDENTS only.")
    action: IncidentAction | None = Field(default=None, description="INCIDENTS only enforcement action.")
    source: str | None = Field(default=None, min_length=1, max_length=2048, description="INCIDENTS only.")
    status: str | None = Field(
        default=None,
        min_length=1,
        max_length=200,
        description="Documented status or an administrator-defined custom status string; custom values are passed through.",
    )
    severity: IncidentSeverity | None = None
    endpoint_type: IncidentEndpointType | None = Field(default=None, description="INCIDENTS only.")
    channel: IncidentChannel | None = Field(default=None, description="INCIDENTS only; rejected for DISCOVERY.")
    assigned_to: str | None = Field(default=None, min_length=1, max_length=512)
    tag: str | None = Field(default=None, min_length=1, max_length=100)
    remove_ignored_incidents: bool = Field(
        default=False, description="Filter mode only: ask the vendor to omit ignored incidents."
    )

    @field_validator("from_date", "to_date")
    @classmethod
    def _validate_vendor_date(cls, value: str | None) -> str | None:
        if value is not None:
            _parse_vendor_date(value)
        return value

    @model_validator(mode="after")
    def _validate_mode_and_type(self) -> Self:
        if self.type == "DISCOVERY":
            invalid = [name for name in _INCIDENTS_ONLY_FILTERS if getattr(self, name) is not None]
            if invalid:
                raise ValueError(f"DISCOVERY does not support INCIDENTS-only filters: {', '.join(invalid)}")

        if self.ids is not None:
            supplied_filters = sorted(_GET_FILTER_FIELDS.intersection(self.model_fields_set))
            if supplied_filters:
                raise ValueError(
                    "Get Incidents accepts either ids or filters, not both; supplied filters: "
                    + ", ".join(supplied_filters)
                )
            return self

        if self.from_date is None or self.to_date is None:
            raise ValueError("from_date and to_date are required when ids is not supplied")
        if _parse_vendor_date(self.from_date) > _parse_vendor_date(self.to_date):
            raise ValueError("from_date must be earlier than or equal to to_date")
        return self


class ForcepointClassifier(_VendorResponse):
    classifier_name: str | None = None
    # The guide gives no formal type; numeric and numeric-string forms are both retained.
    number_matches: int | str | None = None


class ForcepointViolationTrigger(_VendorResponse):
    policy_name: str | None = None
    rule_name: str | None = None
    classifiers: list[ForcepointClassifier] | None = None


class ForcepointIncidentHistory(_VendorResponse):
    task_name: str | None = None
    comments: str | None = None
    admin_name: str | None = None
    # Kept as text because the vendor does not document a format or timezone.
    update_time: str | None = None


class ForcepointIncidentSource(_VendorResponse):
    manager: str | None = None
    department: str | None = None
    ip_address: str | None = None
    login_name: str | None = None
    host_name: str | None = None
    email_address: str | None = None
    dn: str | None = None
    nt_domain: str | None = None
    risk_level: int | str | None = None
    business_unit: str | None = None


class ForcepointIncident(_VendorResponse):
    """One incident with every field in the guide's incident and child-object tables.

    ``source`` and ``sources`` are deliberately separate: the output table says ``sources`` while
    the example says ``source``. ``violation_triggers`` likewise accepts both the documented array
    and the numeric value in the guide's example. Neither contradiction is normalized away.
    """

    id: VendorId | None = None
    severity: str | None = None
    action: str | None = None
    tag: str | None = None
    status: str | None = None
    destination: str | None = None
    details: str | None = None
    released_incident: bool | None = None
    event_id: VendorId | None = None
    maximum_matches: int | None = None
    transaction_size: int | None = None
    assigned_to: str | None = None
    analyzed_by: str | None = None
    ignored_incidents: bool | None = None
    event_time: str | None = None
    incident_time: str | None = None
    channel: str | None = None
    policies: str | None = None
    partition_index: int | None = None
    detected_by: str | None = None
    endpoint_type: str | None = None
    violation_triggers: list[ForcepointViolationTrigger] | int | None = None
    file_name: str | None = None
    file_path: str | None = None
    history: list[ForcepointIncidentHistory] | None = None
    source: ForcepointIncidentSource | None = None
    sources: list[ForcepointIncidentSource] | ForcepointIncidentSource | None = None


class IncidentListResult(_VendorResponse):
    incidents: list[ForcepointIncident] = Field(default_factory=list)
    total_count: int | None = Field(default=None, ge=0)
    total_returned: int | None = Field(default=None, ge=0)
    not_found_ids: list[VendorId] = Field(default_factory=list)


class IncidentKey(_StrictArgs):
    incident_id: VendorId
    partition_index: int | None = None


class UpdateIncidentsArgs(_StrictArgs):
    """POST /dlp/rest/v1/incidents/update arguments with safe partition behavior."""

    type: IncidentType
    action_type: UpdateActionType
    value: str | int | None = None
    comment: str | None = None
    # This becomes None for modes where the parameter is not supported. For INCIDENTS keyed by
    # incident_keys, omitting it retains the vendor's documented NONE default.
    scan_partitions: ScanPartitions | None = "NONE"
    event_ids: list[VendorId] | None = Field(default=None, min_length=1, max_length=1_000)
    incident_keys: list[IncidentKey] | None = Field(default=None, min_length=1, max_length=1_000)

    @field_validator("value", mode="before")
    @classmethod
    def _validate_value_wire_type(cls, value: object) -> object:
        if isinstance(value, bool) or (value is not None and not isinstance(value, str | int)):
            raise ValueError("value must be a string or integer; booleans and other numbers are not accepted")
        return value

    @model_validator(mode="after")
    def _validate_action_targets_and_partitions(self) -> Self:
        if (self.event_ids is None) == (self.incident_keys is None):
            raise ValueError("exactly one of event_ids or incident_keys is required")

        if self.action_type == "RELEASE" and self.type == "DISCOVERY":
            raise ValueError("RELEASE is not supported for DISCOVERY incidents")

        self._validate_action_payload()
        self._validate_partitions()
        return self

    def _validate_action_payload(self) -> None:
        if self.action_type in {"STATUS", "SEVERITY", "ASSIGN_TO", "TAG", "FALSE_POSITIVE"} and self.value is None:
            raise ValueError(f"value is required for {self.action_type}")
        if self.action_type == "ADD_COMMENT" and self.comment is None:
            raise ValueError("comment is required for ADD_COMMENT")
        if self.action_type in {"STATUS", "SEVERITY"} and self.comment is not None:
            raise ValueError(f"comment is not supported for {self.action_type}")

        if self.action_type != "FALSE_POSITIVE" and self.value is not None and not isinstance(self.value, str):
            raise ValueError(f"value must be a string for {self.action_type}")
        if self.action_type in {"STATUS", "ASSIGN_TO", "TAG"} and isinstance(self.value, str) and not self.value:
            raise ValueError(f"value must not be empty for {self.action_type}")
        if self.action_type == "SEVERITY" and self.value not in {"HIGH", "MEDIUM", "LOW"}:
            raise ValueError("SEVERITY value must be HIGH, MEDIUM, or LOW")
        if self.action_type == "TAG" and isinstance(self.value, str) and len(self.value) > 100:
            raise ValueError("TAG value must not exceed 100 characters")
        if self.action_type == "FALSE_POSITIVE" and (
            isinstance(self.value, bool) or self.value not in {0, 1, "0", "1"}
        ):
            raise ValueError("FALSE_POSITIVE value must be numeric or string 0 or 1")

    def _validate_partitions(self) -> None:
        supports_scan = self.type == "INCIDENTS" and self.incident_keys is not None
        if not supports_scan:
            if "scan_partitions" in self.model_fields_set:
                raise ValueError("scan_partitions is supported only for INCIDENTS with incident_keys")
            self.scan_partitions = None
        elif self.scan_partitions is None:
            self.scan_partitions = "NONE"

        if self.incident_keys is None:
            return
        if self.type == "DISCOVERY":
            if any(key.partition_index is not None for key in self.incident_keys):
                raise ValueError("partition_index is not supported for DISCOVERY incident keys")
            return
        if self.scan_partitions == "NONE" and any(key.partition_index is None for key in self.incident_keys):
            raise ValueError("partition_index is required on every INCIDENTS key when scan_partitions is NONE")


class IncidentUpdateResult(_VendorResponse):
    # The response example uses strings even when the corresponding request used numeric IDs.
    unprocessed_ids: list[VendorId] = Field(default_factory=list)


class ForcepointIncidentCursor(TimeIdCursor):
    """Time+ID cursor for overlapping incident windows.

    ``ts`` is the committed window high-water mark and ``last_ids_at_ts`` contains incident IDs
    already committed at that boundary. ``kind`` and ``schema_version`` are inherited serialized
    discriminator/version fields; ``overlap_s`` controls replay of the boundary window.
    """
