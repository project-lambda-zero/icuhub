"""Strict typed contracts for derived Forcepoint incident investigations.

These models describe ICUHUB query compilation, deterministic collection, encrypted
snapshots, stable pages, and aggregation. They do not describe vendor pagination or
semantic incident search.
"""

from __future__ import annotations

import uuid
from datetime import date as calendar_date
from datetime import datetime
from typing import Annotated, Literal, Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator, model_validator

from .models import (
    ForcepointIncident,
    GetIncidentsArgs,
    IncidentAction,
    IncidentChannel,
    IncidentEndpointType,
    IncidentSeverity,
    IncidentSort,
    IncidentType,
    VendorId,
)

__all__ = [
    "CalendarDateRangeWindow",
    "CalendarDateWindow",
    "ExactDatetimeRangeWindow",
    "IncidentCoverage",
    "IncidentField",
    "IncidentFilters",
    "IncidentGroup",
    "IncidentGroupBucket",
    "IncidentGroupBy",
    "IncidentInvestigationRequest",
    "IncidentInvestigationResult",
    "IncidentPage",
    "IncidentPageRequest",
    "IncidentPageResult",
    "IncidentQueryPlan",
    "IncidentQueryRequest",
    "IncidentSnapshotPayload",
    "IncidentSummaryProjection",
    "IncidentSummaryRequest",
    "IncidentSummaryResult",
    "IncidentWindow",
    "Last30CalendarDaysWindow",
    "Last7CalendarDaysWindow",
    "RelativeDurationWindow",
    "TodayWindow",
    "VendorWindow",
    "YesterdayWindow",
]

IncidentField = Literal[
    "id",
    "incident_time",
    "event_time",
    "event_id",
    "severity",
    "status",
    "action",
    "channel",
    "policies",
    "source",
    "sources",
    "destination",
    "assigned_to",
    "detected_by",
    "analyzed_by",
    "endpoint_type",
    "tag",
    "partition_index",
    "released_incident",
    "maximum_matches",
    "transaction_size",
    "ignored_incidents",
    "violation_triggers",
    "file_name",
    "file_path",
    "details",
    "history",
]
IncidentGroupBy = Literal[
    "severity",
    "status",
    "action",
    "channel",
    "policy",
    "assigned_to",
    "detected_by",
    "source_login",
    "source_email",
    "source_host",
    "source_ip",
    "destination",
    "endpoint_type",
    "tag",
]
QueryHash = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _timezone(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        ZoneInfo(value)
    except (ValueError, ZoneInfoNotFoundError) as exc:
        raise ValueError("timezone must be a valid IANA timezone name") from exc
    return value


class _CalendarWindow(_StrictModel):
    timezone: str | None = Field(
        default=None,
        description="IANA timezone for calendar boundaries; defaults to the connection's manager_timezone.",
        examples=["America/New_York"],
    )

    @field_validator("timezone")
    @classmethod
    def _valid_timezone(cls, value: str | None) -> str | None:
        return _timezone(value)


class TodayWindow(_CalendarWindow):
    """The current calendar day according to the server clock and selected timezone."""

    kind: Literal["today"] = "today"


class YesterdayWindow(_CalendarWindow):
    """The complete calendar day before today according to the server clock."""

    kind: Literal["yesterday"] = "yesterday"


class Last7CalendarDaysWindow(_CalendarWindow):
    """Seven inclusive calendar dates, ending with today."""

    kind: Literal["last_7_calendar_days"] = "last_7_calendar_days"


class Last30CalendarDaysWindow(_CalendarWindow):
    """Thirty inclusive calendar dates, ending with today."""

    kind: Literal["last_30_calendar_days"] = "last_30_calendar_days"


class CalendarDateWindow(_CalendarWindow):
    """One arbitrary inclusive calendar date."""

    kind: Literal["date"] = "date"
    date: calendar_date = Field(description="Calendar date to investigate, in YYYY-MM-DD form.", examples=["2026-12-15"])


class CalendarDateRangeWindow(_CalendarWindow):
    """An arbitrary inclusive calendar-date range compiled to a half-open interval."""

    kind: Literal["date_range"] = "date_range"
    start_date: calendar_date = Field(description="First included calendar date.", examples=["2026-11-01"])
    end_date: calendar_date = Field(description="Last included calendar date.", examples=["2026-11-30"])

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.start_date > self.end_date:
            raise ValueError("start_date must be earlier than or equal to end_date")
        return self


class RelativeDurationWindow(_CalendarWindow):
    """An exact duration ending at the server clock, not a natural-language expression."""

    kind: Literal["relative"] = "relative"
    amount: int = Field(ge=1, le=10_000, description="Positive number of duration units.", examples=[24])
    unit: Literal["minutes", "hours", "days", "weeks"] = Field(
        description="Deterministic duration unit; days and weeks are fixed 24-hour durations for this window."
    )


class ExactDatetimeRangeWindow(_StrictModel):
    """An exact half-open [start, end) range with explicit RFC 3339 offsets."""

    kind: Literal["datetime_range"] = "datetime_range"
    start: datetime = Field(description="Included offset-aware RFC 3339 start.", examples=["2026-12-01T00:00:00Z"])
    end: datetime = Field(description="Excluded offset-aware RFC 3339 end.", examples=["2026-12-08T00:00:00Z"])

    @field_validator("start", "end", mode="before")
    @classmethod
    def _rfc3339_string(cls, value: object) -> object:
        if not isinstance(value, str):
            raise ValueError("datetime_range values must be RFC 3339 strings")
        return value

    @field_validator("start", "end")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("datetime_range values must include an explicit UTC offset")
        return value

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.start >= self.end:
            raise ValueError("datetime_range start must be earlier than end")
        return self


IncidentWindow = Annotated[
    TodayWindow
    | YesterdayWindow
    | Last7CalendarDaysWindow
    | Last30CalendarDaysWindow
    | CalendarDateWindow
    | CalendarDateRangeWindow
    | RelativeDurationWindow
    | ExactDatetimeRangeWindow,
    Field(discriminator="kind"),
]


class IncidentFilters(_StrictModel):
    """Only filters supported by the vendor-shaped GetIncidentsArgs contract."""

    detected_by: str | None = Field(default=None, min_length=1, max_length=512)
    analyzed_by: str | None = Field(default=None, min_length=1, max_length=512)
    event_id: VendorId | None = None
    destination: str | None = Field(default=None, min_length=1, max_length=2048)
    policies: str | None = Field(default=None, min_length=1, max_length=2048)
    action: IncidentAction | None = None
    source: str | None = Field(default=None, min_length=1, max_length=2048)
    status: str | None = Field(
        default=None,
        min_length=1,
        max_length=200,
        description="Documented status or an administrator-defined custom status string.",
    )
    severity: IncidentSeverity | None = None
    endpoint_type: IncidentEndpointType | None = None
    channel: IncidentChannel | None = None
    assigned_to: str | None = Field(default=None, min_length=1, max_length=512)
    tag: str | None = Field(default=None, min_length=1, max_length=100)


class IncidentQueryRequest(_StrictModel):
    """Exactly one ID lookup or one windowed filter query, with no free-form query DSL."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "oneOf": [
                {
                    "title": "Incident ID lookup",
                    "required": ["incident_type", "ids"],
                    "properties": {"ids": {"type": "array", "minItems": 1, "maxItems": 1000}},
                    "not": {"anyOf": [{"required": [name]} for name in ("window", "filters", "sort_by", "remove_ignored_incidents")]},
                },
                {
                    "title": "Windowed incident filters",
                    "required": ["incident_type", "window"],
                    "properties": {"window": {"type": "object"}},
                    "not": {"required": ["ids"]},
                },
            ],
            "examples": [
                {
                    "incident_type": "INCIDENTS",
                    "window": {"kind": "today"},
                    "filters": {"severity": "HIGH", "action": "BLOCKED"},
                    "sort_by": "INSERT_DATE",
                    "remove_ignored_incidents": False,
                },
                {
                    "incident_type": "INCIDENTS",
                    "window": {"kind": "relative", "amount": 24, "unit": "hours"},
                    "filters": {"channel": "ENDPOINT_REMOVABLE_MEDIA"},
                },
                {
                    "incident_type": "DISCOVERY",
                    "window": {"kind": "date_range", "start_date": "2026-11-01", "end_date": "2026-11-30"},
                    "filters": {"severity": "HIGH", "assigned_to": "analyst@example.test"},
                },
                {
                    "incident_type": "INCIDENTS",
                    "window": {
                        "kind": "datetime_range",
                        "start": "2026-12-01T00:00:00Z",
                        "end": "2026-12-08T00:00:00Z",
                    },
                },
                {"incident_type": "INCIDENTS", "ids": [373623, "373624"]},
            ],
        },
    )

    incident_type: IncidentType = Field(description="Forcepoint incident family; DISCOVERY rejects DLP-only filters.")
    ids: list[VendorId] | None = Field(default=None, min_length=1, max_length=1_000)
    window: IncidentWindow | None = None
    filters: IncidentFilters | None = None
    sort_by: IncidentSort = Field(default="INSERT_DATE", description="Stable vendor ordering used during adaptive collection.")
    remove_ignored_incidents: bool = False

    @model_validator(mode="after")
    def _exactly_one_mode(self) -> Self:
        if self.ids is not None:
            supplied = {"window", "filters", "sort_by", "remove_ignored_incidents"}.intersection(self.model_fields_set)
            if supplied:
                raise ValueError("ID lookup rejects window and filter fields: " + ", ".join(sorted(supplied)))
            return self
        if self.window is None:
            raise ValueError("window is required when ids is not supplied")
        return self


class VendorWindow(_StrictModel):
    """Second-precision timestamps sent to Forcepoint in manager_timezone."""

    from_date: str = Field(pattern=r"^[0-9]{2}/[0-9]{2}/[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}$")
    to_date: str = Field(pattern=r"^[0-9]{2}/[0-9]{2}/[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}$")


class IncidentQueryPlan(_StrictModel):
    """Auditable deterministic compilation of one typed query."""

    kind: Literal["icuhub.forcepoint.incident_query_plan.v1"] = "icuhub.forcepoint.incident_query_plan.v1"
    normalized_request: IncidentQueryRequest
    effective_start: datetime | None = Field(default=None, description="Included exact aware boundary; null for ID lookup.")
    effective_end: datetime | None = Field(default=None, description="Excluded exact aware boundary; null for ID lookup.")
    timezone: str = Field(description="Timezone used to resolve calendar or relative-window input.")
    manager_timezone: str = Field(description="Connection timezone used for vendor timestamps and incident_time parsing.")
    vendor_window: VendorWindow | None = None
    initial_args: GetIncidentsArgs = Field(description="First vendor-shaped request; adaptive slices retain the same filters.")
    query_hash: QueryHash = Field(description="SHA-256 drift check over normalized input, resolved boundaries, and connector contract.")
    supported: Literal[True] = True
    diagnostics: list[str]
    derived_by: Literal["icuhub"] = "icuhub"

    @field_serializer("normalized_request")
    def _serialize_normalized_request(self, value: IncidentQueryRequest) -> dict[str, object]:
        # Defaults and explicit nulls are not reintroduced as forbidden ID-mode filters when
        # an encrypted plan is decrypted and authoritatively revalidated.
        return value.model_dump(mode="json", exclude_unset=True, exclude_none=True)

    @field_serializer("initial_args")
    def _serialize_initial_args(self, value: GetIncidentsArgs) -> dict[str, object]:
        return value.model_dump(mode="json", exclude_unset=True, exclude_none=True)

    @field_validator("effective_start", "effective_end")
    @classmethod
    def _aware_effective_boundary(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("effective query boundaries must include an explicit UTC offset")
        return value

    @field_validator("timezone", "manager_timezone")
    @classmethod
    def _valid_plan_timezone(cls, value: str) -> str:
        validated = _timezone(value)
        if validated is None:  # pragma: no cover - the input field is non-nullable.
            raise ValueError("timezone must be a valid IANA timezone name")
        return validated

    @model_validator(mode="after")
    def _consistent_effective_window(self) -> Self:
        if self.normalized_request.ids is not None:
            if self.effective_start is not None or self.effective_end is not None or self.vendor_window is not None:
                raise ValueError("ID lookup plans cannot contain an effective or vendor window")
            return self
        if self.effective_start is None or self.effective_end is None or self.vendor_window is None:
            raise ValueError("windowed query plans require effective_start, effective_end, and vendor_window")
        if self.effective_start >= self.effective_end:
            raise ValueError("effective_start must be earlier than effective_end")
        return self


class IncidentCoverage(_StrictModel):
    """Completeness evidence for deterministic adaptive collection."""

    complete: bool
    reason: Literal[
        "vendor_truncated",
        "query_cap_exhausted",
        "unsplittable_window",
        "unplaceable_records",
        "ambiguous_time_range_membership",
        "invalid_contract",
    ] | None = None
    vendor_calls: int = Field(ge=0)
    vendor_returned: int = Field(ge=0, description="Rows returned across overlapping vendor calls before de-duplication.")
    records: int = Field(ge=0, description="Unique, exactly post-filtered records retained in the snapshot.")
    unplaceable_records: int = Field(ge=0)
    ambiguous_records: int = Field(
        default=0,
        ge=0,
        description=(
            "Retained records whose repeated local timestamp has valid UTC interpretations on both sides of an exact "
            "range boundary. Their membership is unknowable, so complete is false; evidence remains pageable."
        ),
    )
    invalid_records: int = Field(ge=0)
    time_field: Literal["incident_time"] = "incident_time"
    manager_timezone: str
    derived_by: Literal["icuhub"] = "icuhub"


class IncidentPage(_StrictModel):
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    total: int = Field(ge=0)
    next_offset: int | None = Field(default=None, ge=0)


class IncidentSummaryProjection(_StrictModel):
    total: int = Field(ge=0)
    returned: int = Field(ge=0)
    complete: bool
    next_offset: int | None = Field(default=None, ge=0)


class _FieldsModel(_StrictModel):
    fields: list[IncidentField] | None = Field(
        default=None,
        max_length=28,
        description="Optional allowlisted projection; omitted fields use the bounded default projection.",
    )

    @field_validator("fields")
    @classmethod
    def _unique_fields(cls, value: list[IncidentField] | None) -> list[IncidentField] | None:
        if value is not None and len(set(value)) != len(value):
            raise ValueError("fields must not contain duplicates")
        return value


class IncidentInvestigationRequest(_FieldsModel):
    query: IncidentQueryRequest
    prepared_query: IncidentQueryPlan | None = Field(
        default=None,
        description=(
            "Optional complete prepare_incident_query result. Reuses its exact effective window instead of resolving "
            "relative or calendar input against a new clock reading; ICUHUB recompiles and compares every plan field."
        ),
    )
    expected_query_hash: QueryHash | None = Field(
        default=None, description="Optional prepare-result drift check; this is not an approval token."
    )
    limit: int = Field(default=50, ge=1, le=200)


class IncidentPageRequest(_FieldsModel):
    snapshot_id: uuid.UUID
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1, le=200)


class IncidentInvestigationResult(_StrictModel):
    kind: Literal["icuhub.forcepoint.incident_investigation.v1"] = "icuhub.forcepoint.incident_investigation.v1"
    query_plan: IncidentQueryPlan
    coverage: IncidentCoverage
    snapshot_id: uuid.UUID
    expires_at: datetime
    incidents: list[dict[str, object]]
    page: IncidentPage
    summary_projection: IncidentSummaryProjection


class IncidentPageResult(_StrictModel):
    kind: Literal["icuhub.forcepoint.incident_page.v1"] = "icuhub.forcepoint.incident_page.v1"
    query_plan: IncidentQueryPlan
    query_hash: QueryHash
    coverage: IncidentCoverage
    snapshot_id: uuid.UUID
    expires_at: datetime
    incidents: list[dict[str, object]]
    page: IncidentPage


class IncidentSummaryRequest(_StrictModel):
    query: IncidentQueryRequest
    prepared_query: IncidentQueryPlan | None = Field(
        default=None,
        description=(
            "Optional complete prepare_incident_query result used to reuse and server-verify the prepared effective "
            "window instead of resolving the query against a new clock reading."
        ),
    )
    expected_query_hash: QueryHash | None = None
    group_by: list[IncidentGroupBy] = Field(
        default_factory=lambda: ["severity", "status", "action"], min_length=1, max_length=14
    )
    top: int = Field(default=10, ge=1, le=100)

    @field_validator("group_by")
    @classmethod
    def _unique_groups(cls, value: list[IncidentGroupBy]) -> list[IncidentGroupBy]:
        if len(set(value)) != len(value):
            raise ValueError("group_by must not contain duplicates")
        return value


class IncidentGroupBucket(_StrictModel):
    label: str
    count: int = Field(ge=0)


class IncidentGroup(_StrictModel):
    buckets: list[IncidentGroupBucket]
    other_count: int = Field(ge=0)


class IncidentSummaryResult(_StrictModel):
    kind: Literal["icuhub.forcepoint.incident_summary.v1"] = "icuhub.forcepoint.incident_summary.v1"
    query_plan: IncidentQueryPlan
    query_hash: QueryHash
    generated_at: datetime
    total: int = Field(ge=0)
    groups: dict[str, IncidentGroup]
    coverage: IncidentCoverage
    snapshot_id: uuid.UUID
    expires_at: datetime


class IncidentSnapshotPayload(_StrictModel):
    """Canonical plaintext shape exists only inside the encrypted raw_batch payload."""

    kind: Literal["icuhub.forcepoint.incident_snapshot.v1"] = "icuhub.forcepoint.incident_snapshot.v1"
    query_plan: IncidentQueryPlan
    coverage: IncidentCoverage
    incidents: list[ForcepointIncident]
