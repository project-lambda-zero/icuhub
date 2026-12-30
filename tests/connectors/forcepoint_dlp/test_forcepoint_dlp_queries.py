"""Synthetic vendor coverage for deterministic Forcepoint investigation workflows."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from icuhub.connectors.forcepoint_dlp.connector import ForcepointDlp
from icuhub.connectors.forcepoint_dlp.models import (
    ForcepointDlpConfig,
    ForcepointIncident,
    GetIncidentsArgs,
    IncidentListResult,
)
from icuhub.connectors.forcepoint_dlp.queries import (
    collect_incidents,
    prepare_incident_query,
    summarize_incidents,
)
from icuhub.connectors.forcepoint_dlp.query_models import (
    IncidentInvestigationRequest,
    IncidentPageRequest,
    IncidentQueryRequest,
    IncidentSummaryRequest,
)
from icuhub.kit.errors import BudgetExhausted, ConfigError
from icuhub.kit.snapshots import OperationSnapshot, OperationSnapshotMetadata
from icuhub.kit.types import SecretRef
from tests.connectors.forcepoint_dlp.conftest import INCIDENTS, make_forcepoint


def _config(timezone: str = "UTC") -> ForcepointDlpConfig:
    return ForcepointDlpConfig(
        base_url="https://forcepoint.example.test:9443",
        username="fixture-admin",
        password=SecretRef(ref="vault:fixture-password"),
        manager_timezone=timezone,
    )


def _query(window: dict[str, Any], **extra: Any) -> IncidentQueryRequest:
    return IncidentQueryRequest.model_validate({"incident_type": "INCIDENTS", "window": window, **extra})


def _plan(
    window: dict[str, Any], *, timezone: str = "UTC", now: datetime | None = None, **extra: Any
) -> Any:
    return prepare_incident_query(
        _query(window, **extra),
        _config(timezone),
        now=now or datetime(2026, 11, 9, 12, 30, tzinfo=UTC),
        connector_version=ForcepointDlp.version,
    )


def _incident(
    incident_id: int | str | None,
    incident_time: str | None,
    **extra: Any,
) -> dict[str, Any]:
    return {"id": incident_id, "incident_time": incident_time, **extra}


class _Vendor:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[GetIncidentsArgs] = []

    async def get_incidents(self, args: GetIncidentsArgs) -> IncidentListResult:
        self.calls.append(args)
        result = self.handler(args, len(self.calls))
        if isinstance(result, IncidentListResult):
            return result
        incidents = result
        return IncidentListResult.model_validate(
            {"incidents": incidents, "total_count": len(incidents), "total_returned": len(incidents)}
        )


class _MemorySnapshots:
    def __init__(self) -> None:
        self.rows: dict[uuid.UUID, OperationSnapshot] = {}
        self.creates = 0

    async def create(
        self,
        *,
        kind: str,
        query_hash: str,
        complete: bool,
        record_count: int,
        payload: dict[str, Any],
        ttl_minutes: int,
        max_bytes: int,
    ) -> OperationSnapshotMetadata:
        self.creates += 1
        now = datetime(2026, 11, 9, tzinfo=UTC)
        metadata = OperationSnapshotMetadata(
            snapshot_id=uuid.uuid4(),
            query_hash=query_hash,
            complete=complete,
            record_count=record_count,
            created_at=now,
            expires_at=now + timedelta(minutes=ttl_minutes),
        )
        self.rows[metadata.snapshot_id] = OperationSnapshot(metadata=metadata, payload=payload)
        return metadata

    async def read(self, snapshot_id: uuid.UUID) -> OperationSnapshot:
        return self.rows[snapshot_id]


def test_get_incidents_schema_enforces_modes_dates_and_discovery() -> None:
    schema = GetIncidentsArgs.model_json_schema()
    validator = Draft202012Validator(schema)
    valid = [
        {"type": "INCIDENTS", "ids": [373623, "373624"]},
        {"type": "INCIDENTS", "from_date": "01/12/2026 00:00:00", "to_date": "02/12/2026 00:00:00"},
    ]
    invalid = [
        {"type": "INCIDENTS"},
        {"type": "INCIDENTS", "ids": [1], "from_date": "01/12/2026 00:00:00", "to_date": "02/12/2026 00:00:00"},
        {"type": "INCIDENTS", "from_date": "2026-12-01", "to_date": "02/12/2026 00:00:00"},
        {
            "type": "DISCOVERY",
            "from_date": "01/12/2026 00:00:00",
            "to_date": "02/12/2026 00:00:00",
            "channel": "EMAIL",
        },
    ]
    assert all(not list(validator.iter_errors(value)) for value in valid)
    assert all(list(validator.iter_errors(value)) for value in invalid)
    assert schema["examples"]
    assert schema["properties"]["from_date"]["description"]
    with pytest.raises(ValidationError):
        GetIncidentsArgs.model_validate(
            {"type": "INCIDENTS", "from_date": "31/02/2026 00:00:00", "to_date": "02/03/2026 00:00:00"}
        )


@pytest.mark.parametrize(
    ("window", "expected_start", "expected_end", "vendor_from", "vendor_to"),
    [
        ({"kind": "today"}, "2026-11-09T05:00:00+00:00", "2026-11-10T05:00:00+00:00", "08/11/2026 23:59:59", "10/11/2026 00:00:00"),
        ({"kind": "yesterday"}, "2026-11-08T05:00:00+00:00", "2026-11-09T05:00:00+00:00", "07/11/2026 23:59:59", "09/11/2026 00:00:00"),
        ({"kind": "last_7_calendar_days"}, "2026-11-03T05:00:00+00:00", "2026-11-10T05:00:00+00:00", "02/11/2026 23:59:59", "10/11/2026 00:00:00"),
        ({"kind": "date", "date": "2026-03-08"}, "2026-03-08T05:00:00+00:00", "2026-03-09T04:00:00+00:00", "07/03/2026 23:59:59", "09/03/2026 00:00:00"),
        ({"kind": "date", "date": "2026-11-01"}, "2026-11-01T04:00:00+00:00", "2026-11-02T05:00:00+00:00", "31/10/2026 23:59:59", "02/11/2026 00:00:00"),
    ],
)
def test_calendar_windows_use_server_clock_and_dst(
    window: dict[str, Any], expected_start: str, expected_end: str, vendor_from: str, vendor_to: str
) -> None:
    plan = _plan(window, timezone="America/New_York")
    assert plan.effective_start == datetime.fromisoformat(expected_start)
    assert plan.effective_end == datetime.fromisoformat(expected_end)
    assert plan.vendor_window is not None
    assert (plan.vendor_window.from_date, plan.vendor_window.to_date) == (vendor_from, vendor_to)


def test_relative_exact_and_arbitrary_ranges_are_deterministic() -> None:
    now = datetime(2026, 12, 15, 12, 34, 56, tzinfo=UTC)
    relative = _plan({"kind": "relative", "amount": 24, "unit": "hours"}, now=now)
    assert relative.effective_start == now - timedelta(hours=24)
    assert relative.effective_end == now

    inclusive = _plan(
        {"kind": "date_range", "start_date": "2026-11-01", "end_date": "2026-11-30"},
        timezone="America/New_York",
        now=now,
    )
    assert inclusive.effective_start == datetime(2026, 11, 1, 4, tzinfo=UTC)
    assert inclusive.effective_end == datetime(2026, 12, 1, 5, tzinfo=UTC)

    exact = _plan(
        {
            "kind": "datetime_range",
            "start": "2026-12-01T00:00:00+02:00",
            "end": "2026-12-08T00:00:00Z",
        },
        now=now,
    )
    assert exact.effective_start == datetime(2026, 11, 30, 22, tzinfo=UTC)
    assert exact.vendor_window is not None
    assert exact.vendor_window.from_date == "30/11/2026 21:59:59"
    assert exact.query_hash != relative.query_hash


@pytest.mark.parametrize(
    "value",
    [
        {"incident_type": "INCIDENTS"},
        {"incident_type": "INCIDENTS", "ids": [1], "window": {"kind": "today"}},
        {"incident_type": "INCIDENTS", "ids": [1], "filters": {"severity": "HIGH"}},
        {"incident_type": "INCIDENTS", "window": {"kind": "datetime_range", "start": "2026-12-01T00:00:00", "end": "2026-12-02T00:00:00Z"}},
        {"incident_type": "INCIDENTS", "window": {"kind": "datetime_range", "start": "2026-12-03T00:00:00Z", "end": "2026-12-02T00:00:00Z"}},
        {"incident_type": "INCIDENTS", "window": {"kind": "date_range", "start_date": "2026-12-03", "end_date": "2026-12-02"}},
        {"incident_type": "INCIDENTS", "window": {"kind": "today", "timezone": "Not/A_Real_Zone"}},
    ],
)
def test_invalid_and_mixed_query_modes_fail_before_vendor(value: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        IncidentQueryRequest.model_validate(value)


def test_discovery_restrictions_and_hash_drift_fail_before_vendor() -> None:
    query = IncidentQueryRequest.model_validate(
        {
            "incident_type": "DISCOVERY",
            "window": {"kind": "today"},
            "filters": {"channel": "ENDPOINT_DISCOVERY"},
        }
    )
    with pytest.raises(ValidationError):
        prepare_incident_query(query, _config(), now=datetime(2026, 11, 9, tzinfo=UTC), connector_version="0.1.0")

    connector = make_forcepoint({INCIDENTS: {"json": {"incidents": []}}})
    request = IncidentInvestigationRequest(query=_query({"kind": "today"}), expected_query_hash="0" * 64)
    with pytest.raises(ConfigError):
        asyncio.run(connector.investigate_incidents(request))


def test_prepare_performs_no_vendor_incident_request() -> None:
    calls = 0

    def incidents(_request: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"json": {"incidents": []}}

    connector = make_forcepoint({INCIDENTS: incidents})
    plan = asyncio.run(connector.prepare_incident_query(_query({"kind": "today"})))
    assert plan.initial_args.from_date == "08/11/2026 23:59:59"
    assert plan.initial_args.to_date == "10/11/2026 00:00:00"
    assert calls == 0


def test_relative_prepare_investigate_reuses_verified_effective_window() -> None:
    connector = make_forcepoint(
        {
            INCIDENTS: {
                "json": {
                    "incidents": [_incident(1, "08/11/2026 23:30:00", severity="HIGH")],
                    "total_count": 1,
                    "total_returned": 1,
                }
            }
        }
    )
    snapshots = _MemorySnapshots()
    connector.ctx.snapshots = snapshots
    moments = iter(
        [
            datetime(2026, 11, 9, 0, 0, tzinfo=UTC),
            datetime(2026, 11, 9, 1, 0, tzinfo=UTC),
            datetime(2026, 11, 9, 2, 0, tzinfo=UTC),
            datetime(2026, 11, 9, 3, 0, tzinfo=UTC),
        ]
    )
    connector.ctx.clock = lambda: next(moments, datetime(2026, 11, 9, 3, 0, tzinfo=UTC))
    query = _query({"kind": "relative", "amount": 24, "unit": "hours"})
    prepared = asyncio.run(connector.prepare_incident_query(query))
    request = IncidentInvestigationRequest.model_validate(
        {
            "query": query.model_dump(mode="json"),
            "prepared_query": prepared.model_dump(mode="json"),
            "expected_query_hash": prepared.query_hash,
            "limit": 1,
        }
    )

    investigated = asyncio.run(connector.investigate_incidents(request))
    assert investigated.query_plan.model_dump(mode="json") == prepared.model_dump(mode="json")
    assert investigated.coverage.complete is True
    assert investigated.incidents[0]["id"] == 1

    summarized = asyncio.run(
        connector.summarize_incidents(
            IncidentSummaryRequest(
                query=query,
                prepared_query=prepared,
                expected_query_hash=prepared.query_hash,
                group_by=["severity"],
            )
        )
    )
    assert summarized.query_plan.model_dump(mode="json") == prepared.model_dump(mode="json")
    assert summarized.total == 1
    assert summarized.groups["severity"].buckets[0].label == "HIGH"


def test_prepared_plan_drift_and_tampering_fail_before_vendor() -> None:
    calls = 0

    def incidents(_request: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"json": {"incidents": []}}

    connector = make_forcepoint({INCIDENTS: incidents})
    connector.ctx.snapshots = _MemorySnapshots()
    query = _query({"kind": "relative", "amount": 24, "unit": "hours"})
    prepared = asyncio.run(connector.prepare_incident_query(query))
    connector.ctx.clock = lambda: datetime(2026, 11, 10, tzinfo=UTC)

    without_prepared = IncidentInvestigationRequest(query=query, expected_query_hash=prepared.query_hash)
    with pytest.raises(ConfigError, match="expected_query_hash"):
        asyncio.run(connector.investigate_incidents(without_prepared))

    tampered = prepared.model_copy(update={"effective_end": prepared.effective_end + timedelta(hours=1)})
    with pytest.raises(ConfigError, match="prepared_query"):
        asyncio.run(
            connector.investigate_incidents(IncidentInvestigationRequest(query=query, prepared_query=tampered))
        )

    tampered_hash = prepared.model_copy(update={"query_hash": "0" * 64})
    with pytest.raises(ConfigError, match="prepared_query"):
        asyncio.run(
            connector.investigate_incidents(IncidentInvestigationRequest(query=query, prepared_query=tampered_hash))
        )

    changed_query = _query({"kind": "relative", "amount": 12, "unit": "hours"})
    with pytest.raises(ConfigError, match="prepared_query"):
        asyncio.run(
            connector.investigate_incidents(
                IncidentInvestigationRequest(query=changed_query, prepared_query=prepared)
            )
        )
    assert calls == 0


@pytest.mark.parametrize("inclusive", [True, False])
def test_exact_boundary_postfilter_tolerates_vendor_inclusivity(inclusive: bool) -> None:
    rows = [
        _incident(99, "31/12/2025 23:59:59"),
        _incident(1, "01/01/2026 00:00:00"),
        _incident(2, "01/01/2026 00:30:00"),
        _incident(3, "01/01/2026 01:00:00"),
    ]

    def handler(args: GetIncidentsArgs, _call: int) -> list[dict[str, Any]]:
        start = datetime.strptime(args.from_date or "", "%d/%m/%Y %H:%M:%S")
        end = datetime.strptime(args.to_date or "", "%d/%m/%Y %H:%M:%S")

        def included(row: dict[str, Any]) -> bool:
            value = datetime.strptime(row["incident_time"], "%d/%m/%Y %H:%M:%S")
            return start <= value <= end if inclusive else start <= value < end

        return [row for row in rows if included(row)]

    plan = _plan(
        {
            "kind": "datetime_range",
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T01:00:00Z",
        }
    )
    collected = asyncio.run(collect_incidents(_Vendor(handler), plan, max_vendor_calls=4, max_records=10))
    assert [row.id for row in collected.incidents] == [1, 2]
    assert collected.coverage.complete is True


def test_dst_repeated_and_nonexistent_manager_times_are_explicit() -> None:
    repeated = _plan(
        {
            "kind": "datetime_range",
            "start": "2026-11-01T05:00:00Z",
            "end": "2026-11-01T07:00:00Z",
        },
        timezone="America/New_York",
    )
    collected = asyncio.run(
        collect_incidents(
            _Vendor(lambda *_: [_incident(1, "01/11/2026 01:30:00")]),
            repeated,
            max_vendor_calls=2,
            max_records=10,
        )
    )
    assert collected.coverage.complete is True
    assert [row.id for row in collected.incidents] == [1]

    nonexistent = _plan(
        {
            "kind": "datetime_range",
            "start": "2026-03-08T07:00:00Z",
            "end": "2026-03-08T08:00:00Z",
        },
        timezone="America/New_York",
    )
    gap = asyncio.run(
        collect_incidents(
            _Vendor(lambda *_: [_incident(2, "08/03/2026 02:30:00")]),
            nonexistent,
            max_vendor_calls=2,
            max_records=10,
        )
    )
    assert gap.coverage.complete is False
    assert gap.coverage.reason == "unplaceable_records"


@pytest.mark.parametrize(
    ("start", "end"),
    [
        ("2026-11-01T05:00:00Z", "2026-11-01T06:00:00Z"),
        ("2026-11-01T06:00:00Z", "2026-11-01T07:00:00Z"),
    ],
)
def test_dst_fold_boundary_membership_fails_closed_with_evidence(start: str, end: str) -> None:
    plan = _plan(
        {"kind": "datetime_range", "start": start, "end": end},
        timezone="America/New_York",
    )
    collected = asyncio.run(
        collect_incidents(
            _Vendor(lambda *_: [_incident(1, "01/11/2026 01:30:00")]),
            plan,
            max_vendor_calls=2,
            max_records=10,
        )
    )
    assert [row.id for row in collected.incidents] == [1]
    assert collected.coverage.complete is False
    assert collected.coverage.reason == "ambiguous_time_range_membership"
    assert collected.coverage.ambiguous_records == 1
    assert collected.coverage.records == 1

    calendar_fold = _plan(
        {"kind": "date", "date": "2026-11-01"},
        timezone="America/New_York",
    )
    complete = asyncio.run(
        collect_incidents(
            _Vendor(lambda *_: [_incident(1, "01/11/2026 01:30:00")]),
            calendar_fold,
            max_vendor_calls=2,
            max_records=10,
        )
    )
    assert complete.coverage.complete is True
    assert complete.coverage.ambiguous_records == 0
    assert [row.id for row in complete.incidents] == [1]


def test_ambiguous_fold_snapshot_pages_and_summary_fail_closed() -> None:
    connector = make_forcepoint(
        {
            INCIDENTS: {
                "json": {
                    "incidents": [_incident(1, "01/11/2026 01:30:00", severity="HIGH")],
                    "total_count": 1,
                    "total_returned": 1,
                }
            }
        },
        config_overrides={"manager_timezone": "America/New_York"},
    )
    snapshots = _MemorySnapshots()
    connector.ctx.snapshots = snapshots
    query = _query(
        {
            "kind": "datetime_range",
            "start": "2026-11-01T05:00:00Z",
            "end": "2026-11-01T06:00:00Z",
        }
    )
    prepared = asyncio.run(connector.prepare_incident_query(query))
    investigated = asyncio.run(
        connector.investigate_incidents(
            IncidentInvestigationRequest(
                query=query,
                prepared_query=prepared,
                expected_query_hash=prepared.query_hash,
            )
        )
    )
    assert investigated.coverage.complete is False
    assert investigated.coverage.ambiguous_records == 1
    assert investigated.incidents[0]["id"] == 1
    page = asyncio.run(
        connector.read_incident_page(IncidentPageRequest(snapshot_id=investigated.snapshot_id, offset=0, limit=1))
    )
    assert page.incidents[0]["id"] == 1
    assert page.coverage.reason == "ambiguous_time_range_membership"

    with pytest.raises(BudgetExhausted, match="ambiguous_time_range_membership"):
        asyncio.run(
            connector.summarize_incidents(
                IncidentSummaryRequest(
                    query=query,
                    prepared_query=prepared,
                    expected_query_hash=prepared.query_hash,
                )
            )
        )
    assert snapshots.creates == 1


def test_adaptive_split_deduplicates_and_stably_orders_records() -> None:
    first = _incident(2, "01/01/2026 00:15:00")
    second = _incident(10, "01/01/2026 00:45:00")

    def handler(_args: GetIncidentsArgs, call: int) -> IncidentListResult | list[dict[str, Any]]:
        if call == 1:
            return IncidentListResult(incidents=[], total_count=3, total_returned=0)
        if call == 2:
            return [first]
        return [first, second]

    vendor = _Vendor(handler)
    plan = _plan({"kind": "datetime_range", "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z"})
    collected = asyncio.run(collect_incidents(vendor, plan, max_vendor_calls=4, max_records=10))
    assert len(vendor.calls) == 3
    assert [row.id for row in collected.incidents] == [2, 10]
    assert collected.coverage.vendor_returned == 3
    assert collected.coverage.records == 2
    assert collected.coverage.complete is True


def test_unsplittable_caps_unplaceable_and_invalid_records_fail_closed() -> None:
    one_second = _plan({"kind": "datetime_range", "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:00:01Z"})

    def truncated(_args: GetIncidentsArgs, _call: int) -> IncidentListResult:
        return IncidentListResult(incidents=[], total_count=2, total_returned=0)

    unsplittable = asyncio.run(collect_incidents(_Vendor(truncated), one_second, max_vendor_calls=4, max_records=10))
    assert unsplittable.coverage.complete is False
    assert unsplittable.coverage.reason == "unsplittable_window"

    capped = asyncio.run(collect_incidents(_Vendor(truncated), one_second, max_vendor_calls=1, max_records=10))
    # The one-second truncation is detected before another call can be made.
    assert capped.coverage.complete is False

    broad = _plan({"kind": "datetime_range", "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z"})
    call_capped = asyncio.run(collect_incidents(_Vendor(truncated), broad, max_vendor_calls=1, max_records=10))
    assert call_capped.coverage.reason == "query_cap_exhausted"

    rows = [_incident(1, "01/01/2026 00:10:00"), _incident(2, "01/01/2026 00:20:00")]
    record_capped = asyncio.run(collect_incidents(_Vendor(lambda *_: rows), broad, max_vendor_calls=2, max_records=1))
    assert record_capped.coverage.reason == "query_cap_exhausted"
    assert record_capped.coverage.records == 1

    unplaceable = asyncio.run(
        collect_incidents(
            _Vendor(lambda *_: [_incident(1, "not-a-time"), _incident(2, "01/01/2026 00:20:00")]),
            broad,
            max_vendor_calls=2,
            max_records=10,
        )
    )
    assert unplaceable.coverage.reason == "unplaceable_records"
    assert unplaceable.coverage.unplaceable_records == 1
    assert [row.id for row in unplaceable.incidents] == [2]

    invalid = asyncio.run(
        collect_incidents(_Vendor(lambda *_: [_incident(None, "01/01/2026 00:20:00")]), broad, max_vendor_calls=2, max_records=10)
    )
    assert invalid.coverage.reason == "invalid_contract"
    assert invalid.coverage.complete is False


def test_cancellation_is_not_converted_into_a_partial_snapshot() -> None:
    def cancel(_args: GetIncidentsArgs, _call: int) -> Any:
        raise asyncio.CancelledError

    plan = _plan({"kind": "today"})
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(collect_incidents(_Vendor(cancel), plan, max_vendor_calls=2, max_records=10))


def test_summary_buckets_ties_unknown_and_other_count_are_deterministic() -> None:
    incidents = [
        ForcepointIncident.model_validate(
            _incident(1, "01/01/2026 00:00:00", severity="HIGH", status="NEW", policies="B; A", source={"login_name": "alice"})
        ),
        ForcepointIncident.model_validate(
            _incident(2, "01/01/2026 00:01:00", severity="HIGH", status="NEW", policies="A", source={"login_name": "bob"})
        ),
        ForcepointIncident.model_validate(_incident(3, "01/01/2026 00:02:00", severity=None, status=None)),
    ]
    groups = summarize_incidents(incidents, group_by=["severity", "policy", "source_login", "status"], top=1)
    assert groups["severity"].buckets[0].label == "HIGH"
    assert groups["severity"].other_count == 1
    assert [(bucket.label, bucket.count) for bucket in groups["policy"].buckets] == [("A", 2)]
    assert groups["policy"].other_count == 2
    assert [(bucket.label, bucket.count) for bucket in groups["source_login"].buckets] == [("alice", 1)]
    assert groups["source_login"].other_count == 2
    assert groups["status"].buckets[0].label == "NEW"


def test_investigation_pages_do_not_repeat_vendor_and_summary_rejects_partial() -> None:
    calls = 0

    def incidents(_request: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        rows = [
            _incident(1, "09/11/2026 00:10:00", severity="HIGH", details="first-sensitive-detail"),
            _incident(2, "09/11/2026 00:20:00", severity="LOW", details="second-sensitive-detail"),
        ]
        return {"json": {"incidents": rows, "total_count": 2, "total_returned": 2}}

    connector = make_forcepoint({INCIDENTS: incidents})
    snapshots = _MemorySnapshots()
    connector.ctx.snapshots = snapshots
    request = IncidentInvestigationRequest(query=_query({"kind": "today"}), limit=1)
    first = asyncio.run(connector.investigate_incidents(request))
    assert calls == 1
    assert first.page.next_offset == 1
    assert "details" not in first.incidents[0]

    second = asyncio.run(
        connector.read_incident_page(IncidentPageRequest(snapshot_id=first.snapshot_id, offset=1, limit=1))
    )
    assert calls == 1
    assert second.incidents[0]["id"] == 2
    assert second.page.next_offset is None
    assert second.query_hash == first.query_plan.query_hash

    def truncated(_request: Any) -> dict[str, Any]:
        return {"json": {"incidents": [], "total_count": 2, "total_returned": 0}}

    partial = make_forcepoint({INCIDENTS: truncated}, config_overrides={"query_max_vendor_calls": 1})
    partial_snapshots = _MemorySnapshots()
    partial.ctx.snapshots = partial_snapshots
    with pytest.raises(BudgetExhausted):
        asyncio.run(partial.summarize_incidents(IncidentSummaryRequest(query=_query({"kind": "today"}))))
    assert partial_snapshots.creates == 0


def test_id_lookup_investigation_and_projection_are_stable() -> None:
    id_plan = prepare_incident_query(
        IncidentQueryRequest(incident_type="INCIDENTS", ids=[1, 2]),
        _config(),
        now=datetime(2026, 11, 9, tzinfo=UTC),
        connector_version=ForcepointDlp.version,
    )
    assert id_plan.model_validate(id_plan.model_dump(mode="json")).query_hash == id_plan.query_hash
    assert _plan({"kind": "today"}).model_validate(_plan({"kind": "today"}).model_dump(mode="json"))

    connector = make_forcepoint(
        {
            INCIDENTS: {
                "json": {
                    "incidents": [
                        _incident("0002", "09/11/2026 00:20:00"),
                        _incident(1, "09/11/2026 00:10:00"),
                        _incident(2, "09/11/2026 00:20:00"),
                    ],
                    "total_count": 3,
                    "total_returned": 3,
                }
            }
        }
    )
    snapshots = _MemorySnapshots()
    connector.ctx.snapshots = snapshots
    result = asyncio.run(
        connector.investigate_incidents(
            IncidentInvestigationRequest(query=IncidentQueryRequest(incident_type="INCIDENTS", ids=[1, 2]), limit=50)
        )
    )
    assert [row["id"] for row in result.incidents] == [1, "0002"]
    assert result.coverage.complete is True
    assert result.page.total == 2
    page = asyncio.run(
        connector.read_incident_page(IncidentPageRequest(snapshot_id=result.snapshot_id, offset=1, limit=1))
    )
    assert page.incidents[0]["id"] == "0002"
