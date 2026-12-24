"""Pure Forcepoint DLP incident to OCSF Data Security Finding mapping.

Forcepoint does not document the timezone of ``event_time``, ``incident_time``, or history
``update_time`` strings. The mapper therefore uses the host observation time for OCSF ``time`` and
retains every vendor date string unchanged in ``unmapped`` rather than implicitly treating it as UTC.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from pydantic import TypeAdapter, ValidationError

from icuhub.kit.errors import VendorContractError
from icuhub.kit.mapping import epoch_ms
from icuhub.kit.types import MapContext
from icuhub_schemas.ocsf import (
    Cloud,
    DataSecurityFinding,
    File,
    FileTypeId,
    FindingInfo,
    FindingStatusId,
    Metadata,
    NetworkEndpoint,
    Product,
    SeverityId,
)

from .models import ForcepointIncident, VendorId

__all__ = ["map_incident"]

_PRODUCT = Product(name="Forcepoint DLP", vendor_name="Forcepoint")
_ID_ADAPTER = TypeAdapter(VendorId)
_SEVERITY: dict[str, tuple[SeverityId, str]] = {
    "HIGH": (4, "High"),
    "MEDIUM": (3, "Medium"),
    "LOW": (2, "Low"),
}
# OCSF FindingStatusId: 0 Unknown, 1 New, 2 In Progress, 3 Suppressed, 4 Resolved.
_STATUS: dict[str, tuple[FindingStatusId, str]] = {
    "NEW": (1, "New"),
    "IN_PROCESS": (2, "In Progress"),
    "CLOSE": (4, "Resolved"),
    "CLOSED": (4, "Resolved"),
    "FALSE_POSITIVE": (3, "Suppressed"),
    "ESCALATED": (2, "In Progress"),
}
# OCSF activity 1 (Create): the incident was observed by this connector.
_ACTIVITY_CREATE = 1
# No file-type evidence is published by the incident API.
_FILE_TYPE_UNKNOWN: FileTypeId = 0
_SEVERITY_UNKNOWN: tuple[SeverityId, str] = (0, "Unknown")
_STATUS_UNKNOWN: tuple[FindingStatusId, str] = (0, "Unknown")


def _raw_record(record: ForcepointIncident | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(record, ForcepointIncident):
        # exclude_unset keeps absent vendor fields absent while retaining explicit nulls and extras.
        return record.model_dump(mode="python", exclude_unset=True)
    if isinstance(record, Mapping):
        return dict(record)
    raise VendorContractError("Forcepoint incident must be an object")


def _incident_uid(raw: Mapping[str, Any]) -> str:
    try:
        incident_id = _ID_ADAPTER.validate_python(raw.get("id"))
    except ValidationError as exc:
        raise VendorContractError("Forcepoint incident id must be a positive integer or decimal string") from exc
    incident_type = raw.get("incident_type")
    family = f"{incident_type}:" if incident_type in {"INCIDENTS", "DISCOVERY"} else ""
    return f"forcepoint_dlp:incident:{family}{incident_id}"


def _label(raw: Mapping[str, Any], key: str) -> str | None:
    value = raw.get(key)
    return value if isinstance(value, str) else None


def _observed_ms(ctx: MapContext) -> int:
    if ctx.received_at.tzinfo is None or ctx.received_at.utcoffset() is None:
        raise VendorContractError("Forcepoint mapper received_at must be timezone-aware")
    observed = epoch_ms(ctx.received_at.isoformat())
    if observed is None:
        raise VendorContractError("Forcepoint observation time is unavailable")
    return observed


def _policy_types(raw: Mapping[str, Any]) -> list[str] | None:
    policies = _label(raw, "policies")
    if policies is None:
        return None
    # The guide's response example represents multiple triggered policies as semicolon-separated text.
    values = [part.strip() for part in policies.split(";") if part.strip()]
    return values or None


def _source_candidates(raw: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    candidates: list[Mapping[str, Any]] = []
    source = raw.get("source")
    if isinstance(source, Mapping):
        candidates.append(source)
    sources = raw.get("sources")
    if isinstance(sources, Mapping):
        candidates.append(sources)
    elif isinstance(sources, list):
        candidates.extend(item for item in sources if isinstance(item, Mapping))
    return candidates


def _src_endpoint(raw: Mapping[str, Any]) -> NetworkEndpoint | None:
    # Prefer the singular example shape, then the plural output-table shape. Do not merge fields
    # from different source objects: their host/IP relationship is not documented.
    for source in _source_candidates(raw):
        hostname = _label(source, "host_name")
        ip = _label(source, "ip_address")
        hostname = hostname or None
        ip = ip or None
        if hostname is not None or ip is not None:
            return NetworkEndpoint(hostname=hostname, ip=ip)
    return None


def _file(raw: Mapping[str, Any]) -> File | None:
    name = _label(raw, "file_name") or None
    path = _label(raw, "file_path") or None
    if name is None and path is not None:
        # Discovery documents file_path without file_name; OCSF File still requires a name.
        name = re.split(r"[\\/]", path)[-1] or path
    if name is None:
        return None
    return File(name=name, path=path, type_id=_FILE_TYPE_UNKNOWN)


def map_incident(
    record: ForcepointIncident | Mapping[str, Any], ctx: MapContext
) -> DataSecurityFinding:
    """Map one Forcepoint incident to an OCSF 2006/200601 Data Security Finding.

    Unknown severity and status labels map to OCSF Unknown (ID 0). Normalized enum captions populate
    ``severity`` and ``status``; original vendor labels remain in ``unmapped`` and ``status_detail``.
    Every source field, including fields with no OCSF target and timezone-less date strings, remains
    under ``unmapped.forcepoint_dlp``.

    Raises:
        VendorContractError: the incident ID is absent/invalid or the observation time is invalid.
    """

    raw = _raw_record(record)
    uid = _incident_uid(raw)
    severity_label = _label(raw, "severity")
    status_label = _label(raw, "status")
    severity_id, severity = (
        _SEVERITY.get(severity_label.strip().upper(), _SEVERITY_UNKNOWN)
        if severity_label
        else _SEVERITY_UNKNOWN
    )
    status_id, status = (
        _STATUS.get(status_label.strip().upper(), _STATUS_UNKNOWN) if status_label else _STATUS_UNKNOWN
    )
    return DataSecurityFinding(
        activity_id=_ACTIVITY_CREATE,
        type_uid=200601,
        time=_observed_ms(ctx),
        severity_id=severity_id,
        severity=severity,
        status_id=status_id,
        status=status,
        status_detail=status_label,
        finding_info=FindingInfo(
            uid=uid,
            # The incident API has no title field; policy names are classifications, not a title.
            desc=_label(raw, "details"),
            types=_policy_types(raw),
        ),
        metadata=Metadata(product=_PRODUCT, uid=uid),
        cloud=Cloud(provider="forcepoint_dlp"),
        osint=[],
        file=_file(raw),
        src_endpoint=_src_endpoint(raw),
        unmapped={"forcepoint_dlp": raw},
    )
