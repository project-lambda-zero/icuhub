"""Deterministic Forcepoint query compilation, collection, projection, and aggregation.

Adaptive time slicing and exact post-filtering are ICUHUB-derived behavior. Forcepoint
continues to expose only its vendor-shaped incident endpoint; no vendor continuation or
semantic incident search is implied.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections import Counter, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any, Protocol
from zoneinfo import ZoneInfo

from icuhub.kit.errors import BudgetExhausted, ConfigError

from .models import ForcepointDlpConfig, ForcepointIncident, GetIncidentsArgs, IncidentListResult
from .query_models import (
    CalendarDateRangeWindow,
    CalendarDateWindow,
    ExactDatetimeRangeWindow,
    IncidentCoverage,
    IncidentField,
    IncidentGroup,
    IncidentGroupBucket,
    IncidentGroupBy,
    IncidentPage,
    IncidentQueryPlan,
    IncidentQueryRequest,
    Last7CalendarDaysWindow,
    Last30CalendarDaysWindow,
    RelativeDurationWindow,
    TodayWindow,
    VendorWindow,
    YesterdayWindow,
)

__all__ = [
    "DEFAULT_INCIDENT_FIELDS",
    "CollectedIncidents",
    "IncidentReader",
    "collect_incidents",
    "prepare_incident_query",
    "project_incident",
    "project_page",
    "require_complete_coverage",
    "summarize_incidents",
    "validate_expected_query_hash",
]

DEFAULT_INCIDENT_FIELDS: tuple[IncidentField, ...] = (
    "id",
    "incident_time",
    "severity",
    "status",
    "action",
    "channel",
    "policies",
    "source",
    "destination",
)
_VENDOR_DATE_FORMAT = "%d/%m/%Y %H:%M:%S"
_UNKNOWN = "unknown"


@dataclass(frozen=True)
class CollectedIncidents:
    """Unique records and their truthful collection coverage."""

    incidents: list[ForcepointIncident]
    coverage: IncidentCoverage


class IncidentReader(Protocol):
    """The single vendor-shaped read used by deterministic collection."""

    async def get_incidents(self, args: GetIncidentsArgs) -> IncidentListResult:
        """Retrieve one vendor response without implicit pagination."""
        ...


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _canonical_plan(plan: IncidentQueryPlan) -> bytes:
    """Compare all semantic fields, independent of which optional defaults clients explicitly sent."""
    payload = plan.model_dump(mode="json", exclude={"normalized_request", "initial_args"})
    payload["normalized_request"] = plan.normalized_request.model_dump(mode="json")
    payload["initial_args"] = plan.initial_args.model_dump(mode="json")
    return _canonical(payload)


def _day(value: date, timezone: ZoneInfo) -> datetime:
    return datetime.combine(value, time.min, tzinfo=timezone)


def _resolve_window(
    request: IncidentQueryRequest, config: ForcepointDlpConfig, now: datetime
) -> tuple[datetime, datetime, ZoneInfo] | None:
    window = request.window
    if window is None:
        return None
    if now.tzinfo is None or now.utcoffset() is None:
        raise ConfigError("incident query clock must be timezone-aware")
    if isinstance(window, ExactDatetimeRangeWindow):
        return window.start, window.end, ZoneInfo(config.manager_timezone)

    timezone = ZoneInfo(window.timezone or config.manager_timezone)
    local_today = now.astimezone(timezone).date()
    if isinstance(window, TodayWindow):
        start_date = end_date = local_today
    elif isinstance(window, YesterdayWindow):
        start_date = end_date = local_today - timedelta(days=1)
    elif isinstance(window, Last7CalendarDaysWindow):
        start_date, end_date = local_today - timedelta(days=6), local_today
    elif isinstance(window, Last30CalendarDaysWindow):
        start_date, end_date = local_today - timedelta(days=29), local_today
    elif isinstance(window, CalendarDateWindow):
        start_date = end_date = window.date
    elif isinstance(window, CalendarDateRangeWindow):
        start_date, end_date = window.start_date, window.end_date
    elif isinstance(window, RelativeDurationWindow):
        duration = timedelta(**{window.unit: window.amount})
        return now - duration, now, timezone
    else:  # pragma: no cover - the discriminated Pydantic union is exhaustive.
        raise ConfigError("unsupported incident window")
    return _day(start_date, timezone), _day(end_date + timedelta(days=1), timezone), timezone


def _vendor_window(start: datetime, end: datetime, manager_timezone: ZoneInfo) -> VendorWindow:
    # Widen only the lower vendor boundary. Exact aware post-filtering removes overlap and
    # makes either vendor inclusivity choice safe without claiming live vendor verification.
    return VendorWindow(
        from_date=(start.astimezone(manager_timezone) - timedelta(seconds=1)).strftime(_VENDOR_DATE_FORMAT),
        to_date=end.astimezone(manager_timezone).strftime(_VENDOR_DATE_FORMAT),
    )


def prepare_incident_query(
    request: IncidentQueryRequest,
    config: ForcepointDlpConfig,
    *,
    now: datetime,
    connector_version: str,
    prepared: IncidentQueryPlan | None = None,
) -> IncidentQueryPlan:
    """Resolve typed input or verify a reusable prepared plan without vendor I/O."""
    manager_timezone = ZoneInfo(config.manager_timezone)
    if prepared is None:
        resolved = _resolve_window(request, config, now)
    elif prepared.effective_start is None:
        resolved = None
    else:
        resolved = (
            prepared.effective_start,
            prepared.effective_end,
            ZoneInfo(prepared.timezone),
        )
    if resolved is None:
        initial_args = GetIncidentsArgs(type=request.incident_type, ids=request.ids)
        effective_start = effective_end = None
        vendor_window = None
        timezone_name = config.manager_timezone
    else:
        effective_start, effective_end, timezone = resolved
        timezone_name = timezone.key
        vendor_window = _vendor_window(effective_start, effective_end, manager_timezone)
        filters = request.filters.model_dump(exclude_none=True) if request.filters is not None else {}
        initial_args = GetIncidentsArgs(
            type=request.incident_type,
            sort_by=request.sort_by,
            from_date=vendor_window.from_date,
            to_date=vendor_window.to_date,
            remove_ignored_incidents=request.remove_ignored_incidents,
            **filters,
        )
    hash_payload = {
        "connector_contract": connector_version,
        "request": request.model_dump(mode="json"),
        "effective_start": effective_start.isoformat() if effective_start is not None else None,
        "effective_end": effective_end.isoformat() if effective_end is not None else None,
        "timezone": timezone_name,
        "manager_timezone": config.manager_timezone,
        "vendor_window": vendor_window.model_dump(mode="json") if vendor_window is not None else None,
    }
    diagnostics = [
        "ICUHUB derives time resolution, adaptive slicing, exact post-filtering, de-duplication, and snapshots.",
        "Forcepoint get_incidents has no vendor continuation argument; complete coverage requires adaptive collection.",
        "Vendor boundary inclusivity is tolerated by one-second lower widening and exact post-filtering, not assumed.",
    ]
    if resolved is None:
        diagnostics = ["ID lookup is passed directly to vendor-shaped get_incidents without adaptive time collection."]
    plan = IncidentQueryPlan(
        normalized_request=request,
        effective_start=effective_start,
        effective_end=effective_end,
        timezone=timezone_name,
        manager_timezone=config.manager_timezone,
        vendor_window=vendor_window,
        initial_args=initial_args,
        query_hash=hashlib.sha256(_canonical(hash_payload)).hexdigest(),
        diagnostics=diagnostics,
    )
    if prepared is not None:
        if _canonical_plan(plan) != _canonical_plan(prepared):
            raise ConfigError(
                "prepared_query does not match the query, prepared effective window, connector contract, "
                "or connection configuration"
            )
        return prepared
    return plan


def validate_expected_query_hash(plan: IncidentQueryPlan, expected: str | None) -> None:
    """Reject execution after clock, timezone, config, or normalized-request drift."""
    if expected is not None and not hmac.compare_digest(plan.query_hash, expected):
        raise ConfigError("expected_query_hash does not match the freshly resolved query; prepare the query again")


def _incident_key(incident: ForcepointIncident, incident_type: str) -> tuple[str, str, int | None] | None:
    if incident.id is None:
        return None
    return incident_type, str(int(incident.id)), incident.partition_index


def _incident_times(incident: ForcepointIncident, timezone: ZoneInfo) -> list[datetime]:
    """Return valid UTC interpretations, handling repeated and nonexistent local times explicitly."""
    value = incident.incident_time
    if value is None:
        return []
    try:
        local = datetime.strptime(value, _VENDOR_DATE_FORMAT)
    except ValueError:
        return []
    candidates: set[datetime] = set()
    for fold in (0, 1):
        aware = local.replace(tzinfo=timezone, fold=fold)
        utc = aware.astimezone(UTC)
        # A nonexistent local time does not round-trip to the same wall clock.
        if utc.astimezone(timezone).replace(tzinfo=None) == local:
            candidates.add(utc)
    return sorted(candidates)


def _slice_args(plan: IncidentQueryPlan, start: datetime, end: datetime) -> GetIncidentsArgs:
    vendor = _vendor_window(start, end, ZoneInfo(plan.manager_timezone))
    values = plan.initial_args.model_dump(exclude_none=True)
    values.update(from_date=vendor.from_date, to_date=vendor.to_date)
    return GetIncidentsArgs.model_validate(values)


def _coverage_reason(
    *,
    cap_exhausted: bool,
    unsplittable: bool,
    invalid_records: int,
    unplaceable_records: int,
    ambiguous_records: int,
) -> str | None:
    if cap_exhausted:
        return "query_cap_exhausted"
    if unsplittable:
        return "unsplittable_window"
    if invalid_records:
        return "invalid_contract"
    if unplaceable_records:
        return "unplaceable_records"
    if ambiguous_records:
        return "ambiguous_time_range_membership"
    return None


async def _collect_id_lookup(
    connector: IncidentReader, plan: IncidentQueryPlan, *, max_records: int
) -> CollectedIncidents:
    result = await connector.get_incidents(plan.initial_args)
    returned = len(result.incidents)
    effective_returned = result.total_returned if result.total_returned is not None else returned
    invalid_records = 0
    truncated = result.total_count is not None and result.total_count > effective_returned
    if result.total_count is None and returned >= 10_000:
        invalid_records += 1
    records: dict[tuple[str, str, int | None], tuple[datetime, str, ForcepointIncident]] = {}
    manager_timezone = ZoneInfo(plan.manager_timezone)
    cap_exhausted = False
    for incident in result.incidents:
        key = _incident_key(incident, plan.normalized_request.incident_type)
        if key is None:
            invalid_records += 1
            continue
        if key in records:
            continue
        if len(records) >= max_records:
            cap_exhausted = True
            break
        candidates = _incident_times(incident, manager_timezone)
        sort_time = candidates[0] if candidates else datetime.max.replace(tzinfo=UTC)
        canonical = _canonical(incident.model_dump(mode="json"))
        records[key] = (sort_time, hashlib.sha256(canonical).hexdigest(), incident)
    ordered = sorted(
        records.items(),
        key=lambda item: (item[1][0], item[0][1], -1 if item[0][2] is None else item[0][2], item[1][1]),
    )
    incidents = [entry[2] for _, entry in ordered]
    if cap_exhausted:
        reason = "query_cap_exhausted"
    elif invalid_records:
        reason = "invalid_contract"
    elif truncated:
        reason = "vendor_truncated"
    else:
        reason = None
    coverage = IncidentCoverage(
        complete=reason is None,
        reason=reason,  # type: ignore[arg-type]
        vendor_calls=1,
        vendor_returned=returned,
        records=len(incidents),
        unplaceable_records=0,
        invalid_records=invalid_records,
        manager_timezone=plan.manager_timezone,
    )
    return CollectedIncidents(incidents=incidents, coverage=coverage)


async def collect_incidents(
    connector: IncidentReader,
    plan: IncidentQueryPlan,
    *,
    max_vendor_calls: int,
    max_records: int,
) -> CollectedIncidents:
    """Collect complete unique coverage or return an explicitly incomplete snapshot.

    A truncated response is never treated as a complete page. Truncated windows split at
    their exact midpoint; one-second windows and all configured ceilings fail closed.
    Cancellation is deliberately not caught or converted into partial success.
    """
    if plan.effective_start is None or plan.effective_end is None:
        if plan.normalized_request.ids is None:
            raise ConfigError("adaptive incident collection requires a windowed query")
        return await _collect_id_lookup(connector, plan, max_records=max_records)
    start = plan.effective_start
    end = plan.effective_end
    manager_timezone = ZoneInfo(plan.manager_timezone)
    pending = deque([(start, end)])
    records: dict[tuple[str, str, int | None], tuple[datetime, str, ForcepointIncident]] = {}
    unplaceable_keys: set[tuple[str, str, int | None]] = set()
    ambiguous_keys: set[tuple[str, str, int | None]] = set()
    vendor_calls = vendor_returned = invalid_records = 0
    cap_exhausted = unsplittable = False

    while pending and not (cap_exhausted or unsplittable):
        if vendor_calls >= max_vendor_calls:
            cap_exhausted = True
            break
        slice_start, slice_end = pending.popleft()
        result = await connector.get_incidents(_slice_args(plan, slice_start, slice_end))
        vendor_calls += 1
        returned = len(result.incidents)
        vendor_returned += returned
        effective_returned = result.total_returned if result.total_returned is not None else returned
        truncated = result.total_count is not None and result.total_count > effective_returned
        if result.total_count is None and returned >= 10_000:
            invalid_records += 1
            break
        if truncated:
            duration = slice_end - slice_start
            midpoint = slice_start + duration / 2
            if duration <= timedelta(seconds=1) or not slice_start < midpoint < slice_end:
                unsplittable = True
                break
            pending.append((slice_start, midpoint))
            pending.append((midpoint, slice_end))
            continue

        for incident in result.incidents:
            key = _incident_key(incident, plan.normalized_request.incident_type)
            if key is None:
                invalid_records += 1
                continue
            candidates = _incident_times(incident, manager_timezone)
            members = [candidate for candidate in candidates if start <= candidate < end]
            if not candidates:
                unplaceable_keys.add(key)
                continue
            if not members or key in unplaceable_keys:
                continue
            if len(members) != len(candidates):
                # The vendor's local timestamp cannot prove whether this record belongs to
                # an exact range that includes only one side of the repeated wall-clock hour.
                # Retain it as pageable evidence, but never claim complete exact coverage.
                ambiguous_keys.add(key)
            if key in records:
                continue
            if len(records) >= max_records:
                cap_exhausted = True
                break
            canonical = _canonical(incident.model_dump(mode="json")).decode("utf-8")
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            records[key] = (members[0], digest, incident)

    ordered = sorted(
        records.items(),
        key=lambda item: (item[1][0], item[0][1], -1 if item[0][2] is None else item[0][2], item[1][1]),
    )
    incidents = [entry[2] for _, entry in ordered]
    unplaceable_records = len(unplaceable_keys)
    ambiguous_records = len(ambiguous_keys)
    reason = _coverage_reason(
        cap_exhausted=cap_exhausted,
        unsplittable=unsplittable,
        invalid_records=invalid_records,
        unplaceable_records=unplaceable_records,
        ambiguous_records=ambiguous_records,
    )
    coverage = IncidentCoverage(
        complete=reason is None,
        reason=reason,  # type: ignore[arg-type]
        vendor_calls=vendor_calls,
        vendor_returned=vendor_returned,
        records=len(incidents),
        unplaceable_records=unplaceable_records,
        ambiguous_records=ambiguous_records,
        invalid_records=invalid_records,
        manager_timezone=plan.manager_timezone,
    )
    return CollectedIncidents(incidents=incidents, coverage=coverage)


def require_complete_coverage(coverage: IncidentCoverage) -> None:
    """Summaries never aggregate an incomplete or capped sample as range-wide truth."""
    if not coverage.complete:
        raise BudgetExhausted(f"incident coverage is incomplete: {coverage.reason or 'invalid_contract'}")


def project_incident(incident: ForcepointIncident, fields: Sequence[IncidentField] | None) -> dict[str, object]:
    """Apply a fixed field allowlist, never an arbitrary expression language."""
    selected = fields or DEFAULT_INCIDENT_FIELDS
    values = incident.model_dump(mode="json")
    return {field: values.get(field) for field in selected}


def project_page(
    incidents: Sequence[ForcepointIncident], *, offset: int, limit: int, fields: Sequence[IncidentField] | None
) -> tuple[list[dict[str, object]], IncidentPage]:
    """Return one deterministic snapshot page without repeating a vendor request."""
    total = len(incidents)
    if offset > total:
        raise ConfigError("incident page offset exceeds the snapshot record count")
    selected = incidents[offset : offset + limit]
    next_offset = offset + len(selected) if offset + len(selected) < total else None
    page = IncidentPage(offset=offset, limit=limit, total=total, next_offset=next_offset)
    return [project_incident(incident, fields) for incident in selected], page


def _source_values(incident: ForcepointIncident, field: str) -> Iterable[str]:
    sources: list[object] = []
    if incident.source is not None:
        sources.append(incident.source)
    if isinstance(incident.sources, list):
        sources.extend(incident.sources)
    elif incident.sources is not None:
        sources.append(incident.sources)
    for source in sources:
        value = getattr(source, field, None)
        if isinstance(value, str) and value.strip():
            yield value.strip()


def _group_labels(incident: ForcepointIncident, group_by: IncidentGroupBy) -> list[str]:
    if group_by == "policy":
        if not incident.policies:
            return [_UNKNOWN]
        values = [part.strip() for part in incident.policies.split(";") if part.strip()]
        return sorted(set(values)) or [_UNKNOWN]
    source_fields = {
        "source_login": "login_name",
        "source_email": "email_address",
        "source_host": "host_name",
        "source_ip": "ip_address",
    }
    if group_by in source_fields:
        values = sorted(set(_source_values(incident, source_fields[group_by])))
        return values or [_UNKNOWN]
    value = getattr(incident, group_by)
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return [_UNKNOWN]


def summarize_incidents(
    incidents: Sequence[ForcepointIncident], *, group_by: Sequence[IncidentGroupBy], top: int
) -> dict[str, IncidentGroup]:
    """Compute deterministic counts with count-descending, label-ascending tie order."""
    groups: dict[str, IncidentGroup] = {}
    for name in group_by:
        counts: Counter[str] = Counter()
        for incident in incidents:
            counts.update(set(_group_labels(incident, name)))
        ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        groups[name] = IncidentGroup(
            buckets=[IncidentGroupBucket(label=label, count=count) for label, count in ordered[:top]],
            other_count=sum(count for _, count in ordered[top:]),
        )
    return groups
