"""Configuration, operation, and action models for Fortify on Demand."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from icuhub.kit.types import ConnectorConfig, SecretRef

__all__ = [
    "ApplicationArgs",
    "BulkAuditInput",
    "CancelScanInput",
    "CreateReportInput",
    "DataExportArgs",
    "DataExportRecord",
    "DataExportType",
    "DeleteResourceInput",
    "DownloadFprArgs",
    "DownloadOutput",
    "EmptyArgs",
    "FortifyFodConfig",
    "ImportScanInput",
    "IssueArgs",
    "IssueField",
    "IssueFilterField",
    "IssueHistoryArgs",
    "IssueInstanceArgs",
    "ListApplicationsArgs",
    "ListAssessmentTypesArgs",
    "ListDataExportsArgs",
    "ListIssuesArgs",
    "ListReleasesArgs",
    "ListReportsArgs",
    "ListScansArgs",
    "ListScanSetupOptionsArgs",
    "MicroservicesArgs",
    "PageArgs",
    "ReleaseArgs",
    "ReleaseScanArgs",
    "ReportArgs",
    "ScanArgs",
    "ScanProfile",
    "ScanRecord",
    "SearchIssuesArgs",
    "SortDirection",
    "StartScanInput",
    "StrictModel",
    "VendorListOutput",
    "VendorObjectOutput",
]

_DIGITS = r"^[0-9]+$"
_DIGITS_RE = re.compile(_DIGITS)
_SHA256 = r"^[0-9a-f]{64}$"
_MAX_BYTES = 1024 * 1024 * 1024
_MAX_OFFSET = 2_147_483_647

DataExportType = Literal[
    "IssuesExport",
    "ScansExport",
    "ReleasesExport",
    "ApplicationsExport",
    "EntitlementConsumptionExport",
]
ScanType = Literal["Static", "Dynamic", "Mobile", "Monitoring", "Network", "OpenSource", "SASTAviator"]
SortDirection = Literal["ASC", "DESC"]
IssueField = Literal[
    "id",
    "releaseId",
    "fisma",
    "nistsp800_53rev5",
    "severityString",
    "severity",
    "category",
    "kingdom",
    "owasp2017",
    "owasp2021",
    "owasp2023",
    "owaspAsvs4_0",
    "owaspAsvs5_0",
    "cwe",
    "cwetop25_2023",
    "cwetop25_2024",
    "package",
    "primaryLocation",
    "vulnId",
    "analysisType",
    "lineNumber",
    "hasComments",
    "assignedUser",
    "scantype",
    "subtype",
    "primaryLocationFull",
    "hasAttachments",
    "pci1_2",
    "pci2",
    "wasc24_2",
    "isSuppressed",
    "suppressedBy",
    "scanId",
    "pci3",
    "pci4",
    "pci401",
    "pcissf1",
    "stig6",
    "instanceId",
    "auditPendingAuditorStatus",
    "auditorStatus",
    "checkId",
    "closedDate",
    "closedStatus",
    "developerStatus",
    "falsePositiveChallenge",
    "introducedDate",
    "scanStartedDate",
    "scanCompletedDate",
    "status",
    "bugSubmitted",
    "bugLink",
    "auditPendingSuppression",
    "source",
    "sink",
    "timeToFixDays",
    "fortifyAviator",
    "lastModifiedDate",
    "aviatorRemediationGuidanceAvailable",
]
# FoD explicitly rejects the other IssueField values for filtering. Keeping a
# separate type prevents arbitrary vendor filter expressions from reaching the API.
IssueFilterField = Literal[
    "id",
    "releaseId",
    "fisma",
    "nistsp800_53rev5",
    "severityString",
    "severity",
    "category",
    "kingdom",
    "owasp2017",
    "owasp2021",
    "owasp2023",
    "owaspAsvs4_0",
    "owaspAsvs5_0",
    "cwe",
    "cwetop25_2023",
    "cwetop25_2024",
    "package",
    "primaryLocation",
    "vulnId",
    "analysisType",
    "lineNumber",
    "hasComments",
    "assignedUser",
    "scantype",
    "subtype",
    "primaryLocationFull",
    "hasAttachments",
    "pci2",
    "wasc24_2",
    "isSuppressed",
    "scanId",
    "pci3",
    "pci4",
    "pci401",
    "pcissf1",
    "auditorStatus",
    "developerStatus",
    "introducedDate",
    "scanStartedDate",
    "scanCompletedDate",
    "status",
    "bugSubmitted",
    "bugLink",
    "fortifyAviator",
    "lastModifiedDate",
    "aviatorRemediationGuidanceAvailable",
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FortifyFodConfig(ConnectorConfig):
    """OAuth client credentials, bounded reads, and the destructive-action gate."""

    client_id: str = Field(min_length=1)
    client_secret: SecretRef
    write_enabled: bool = False
    destructive_enabled: bool = False
    probe_release_id: str | None = Field(default=None, pattern=_DIGITS)
    page_size: int = Field(default=50, ge=1, le=50)
    max_download_bytes: int = Field(default=512 * 1024 * 1024, gt=0, le=_MAX_BYTES)
    max_payload_bytes: int = Field(default=512 * 1024 * 1024, gt=0, le=_MAX_BYTES)


class VendorObjectOutput(StrictModel):
    record: dict


class VendorListOutput(StrictModel):
    records: list[dict]
    total_count: int = Field(ge=0)
    offset: int = Field(default=0, ge=0, le=_MAX_OFFSET)
    limit: int | None = Field(default=None, ge=1, le=50)
    next_offset: int | None = Field(default=None, ge=0, le=_MAX_OFFSET)


class DownloadOutput(StrictModel):
    ready: bool
    vendor_ref: str
    status: str | None = None
    sha256: str | None = Field(default=None, pattern=_SHA256)
    size_bytes: int = Field(default=0, ge=0)
    content_base64: str | None = None


class ScanRecord(StrictModel):
    scan_id: int
    release_id: int
    analysis_status: str | None = None
    observed_at: datetime


class DataExportRecord(StrictModel):
    data_export_id: int
    data_export_type: DataExportType
    status: Literal["Started", "Completed", "Failed", "Queued", "Canceled"]
    ready: bool
    sha256: str | None = Field(default=None, pattern=_SHA256)
    size_bytes: int = Field(default=0, ge=0)


class EmptyArgs(StrictModel):
    """Operation with no input."""


class PageArgs(StrictModel):
    """One bounded FoD offset page; pass ``next_offset`` back as ``offset``."""

    offset: int = Field(default=0, ge=0, le=_MAX_OFFSET)
    limit: int = Field(default=50, ge=1, le=50)


class ReleaseArgs(StrictModel):
    release_id: str = Field(pattern=_DIGITS)


class ApplicationArgs(StrictModel):
    application_id: str = Field(pattern=_DIGITS)


class MicroservicesArgs(ApplicationArgs):
    pass


class ListApplicationsArgs(PageArgs):
    modified_since: datetime | None = None


class ListReleasesArgs(PageArgs):
    application_id: str | None = Field(default=None, pattern=_DIGITS)
    modified_since: datetime | None = None


class ListIssuesArgs(PageArgs):
    release_id: str = Field(pattern=_DIGITS)
    filters: dict[IssueFilterField, list[str | int | bool]] = Field(default_factory=dict, max_length=64)
    modified_since: datetime | None = None
    include_fixed: bool = False
    include_suppressed: bool = False
    fields: list[IssueField] | None = Field(default=None, min_length=1, max_length=64)
    sort: IssueField | None = None
    direction: SortDirection = "ASC"

    @field_validator("filters")
    @classmethod
    def _filter_values_are_bounded(
        cls, value: dict[IssueFilterField, list[str | int | bool]]
    ) -> dict[IssueFilterField, list[str | int | bool]]:
        for field, values in value.items():
            if not 1 <= len(values) <= 100:
                raise ValueError(f"filter {field} must contain between 1 and 100 values")
            for item in values:
                if isinstance(item, str):
                    if not item or len(item) > 256 or any(char in item for char in ":+|"):
                        raise ValueError(f"filter {field} contains an empty, oversized, or reserved-delimiter value")
                    if any(ord(char) < 32 for char in item):
                        raise ValueError(f"filter {field} contains a control character")
                elif isinstance(item, int) and not isinstance(item, bool) and not -_MAX_OFFSET <= item <= _MAX_OFFSET:
                    raise ValueError(f"filter {field} integer values must fit in a signed 32-bit integer")
        return value

    @field_validator("fields")
    @classmethod
    def _fields_are_unique(cls, value: list[IssueField] | None) -> list[IssueField] | None:
        if value is not None and len(set(value)) != len(value):
            raise ValueError("fields must not contain duplicates")
        return value


class SearchIssuesArgs(ListIssuesArgs):
    keyword: str = Field(min_length=1, max_length=256)


class IssueInstanceArgs(ReleaseArgs):
    instance_id: str = Field(min_length=1, max_length=128)


class IssueArgs(ReleaseArgs):
    vuln_id: str = Field(min_length=1, max_length=128)


class IssueHistoryArgs(IssueArgs):
    include_system_events: bool = False


class ListScansArgs(PageArgs):
    release_id: str | None = Field(default=None, pattern=_DIGITS)
    modified_since: datetime | None = None


class ListReportsArgs(PageArgs):
    pass


class ListAssessmentTypesArgs(PageArgs):
    release_id: str = Field(pattern=_DIGITS)
    scan_type: Literal["Static", "Dynamic", "Mobile", "Monitoring", "Network", "OpenSource"] = "Static"


class ListScanSetupOptionsArgs(StrictModel):
    lookup_type: Literal[
        "TechnologyTypes",
        "LanguageLevels",
        "ScanTypes",
        "EntitlementFrequencyTypes",
        "AuditPreferenceTypes",
    ]


class ScanArgs(StrictModel):
    scan_id: str = Field(pattern=_DIGITS)


class ReleaseScanArgs(ReleaseArgs):
    scan_id: str = Field(pattern=_DIGITS)


class DownloadFprArgs(ReleaseArgs):
    scan_type: ScanType | None = None
    scan_id: str | None = Field(default=None, pattern=_DIGITS)

    @model_validator(mode="after")
    def _one_download_mode(self) -> DownloadFprArgs:
        if (self.scan_type is None) == (self.scan_id is None):
            raise ValueError("provide exactly one of scan_type or scan_id")
        return self


class ReportArgs(StrictModel):
    report_id: str = Field(pattern=_DIGITS)


class ListDataExportsArgs(PageArgs):
    data_export_type: DataExportType | None = None


class DataExportArgs(StrictModel):
    data_export_id: str = Field(pattern=_DIGITS)
    expected_type: DataExportType | None = None


class BulkAuditInput(StrictModel):
    """One bulk-edit request against a release's vulnerabilities."""

    release_id: str = Field(pattern=_DIGITS)
    vulnerability_ids: list[str] = Field(min_length=1, max_length=1000)
    user_id: int | None = Field(default=None, gt=0)
    developer_status: str | None = Field(default=None, min_length=1, max_length=128)
    auditor_status: str | None = Field(default=None, min_length=1, max_length=128)
    severity: str | None = Field(default=None, min_length=1, max_length=128)
    comment: str | None = Field(default=None, min_length=1, max_length=4000)
    attributes: dict[str, str] | None = None

    @field_validator("vulnerability_ids")
    @classmethod
    def _ids_are_bounded(cls, value: list[str]) -> list[str]:
        for vuln_id in value:
            if len(vuln_id) > 128 or not _DIGITS_RE.fullmatch(vuln_id):
                raise ValueError("vulnerability ids must be bounded decimal numeric IDs")
        return value

    @model_validator(mode="after")
    def _has_an_update(self) -> BulkAuditInput:
        if all(
            value is None
            for value in (
                self.user_id,
                self.developer_status,
                self.auditor_status,
                self.severity,
                self.comment,
                self.attributes,
            )
        ):
            raise ValueError("bulk audit needs at least one field to change")
        return self


class ScanProfile(StrictModel):
    technology_stack: str = Field(min_length=1, max_length=128)
    language_level: str | None = Field(default=None, min_length=1, max_length=128)
    audit_preference_type: Literal["Manual", "Automated"] = "Manual"
    scan_policy: Literal["Security", "DevOps", "Classic", "FoD_Legacy_"] | None = None


class StartScanInput(ReleaseArgs):
    assessment_type_id: int = Field(gt=0)
    entitlement_id: int = Field(gt=0)
    entitlement_frequency_type: Literal["SingleScan", "Subscription"]
    profile: ScanProfile
    payload_base64: str = Field(min_length=1)
    payload_sha256: str = Field(pattern=_SHA256)
    billable_acknowledged: Literal[True]


class ImportScanInput(ReleaseArgs):
    payload_base64: str = Field(min_length=1)
    payload_sha256: str = Field(pattern=_SHA256)


class CreateReportInput(StrictModel):
    application_id: str = Field(pattern=_DIGITS)
    release_id: str = Field(pattern=_DIGITS)
    report_template_type_id: int = Field(gt=0)
    report_format: Literal["Pdf", "Html"]
    report_name: str = Field(min_length=1, max_length=255)
    notes: str | None = Field(default=None, max_length=4000)


class CancelScanInput(ReleaseArgs):
    scan_id: str = Field(pattern=_DIGITS)
    approval_ref: str = Field(min_length=1)


class DeleteResourceInput(StrictModel):
    resource_type: Literal["release", "application", "report"]
    resource_id: str = Field(pattern=_DIGITS)
    approval_ref: str = Field(min_length=1)


def is_decimal_id(value: str) -> bool:
    """Return whether a caller-supplied identifier is the numeric ``id`` form."""
    return bool(_DIGITS_RE.fullmatch(value))
