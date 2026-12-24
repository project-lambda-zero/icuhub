from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from icuhub.connectors.fortify_fod import FortifyFod
from icuhub.connectors.fortify_fod.models import (
    EmptyArgs,
    ListApplicationsArgs,
    ListAssessmentTypesArgs,
    ListDataExportsArgs,
    ListIssuesArgs,
    ListReleasesArgs,
    ListReportsArgs,
    ListScansArgs,
    ListScanSetupOptionsArgs,
    ReleaseArgs,
    SearchIssuesArgs,
)
from icuhub.kit.errors import VendorContractError
from icuhub.kit.testing import RouteTransport, make_connector

BASE = "https://api.ams.fortify.com"
CONFIG = {"base_url": BASE, "client_id": "client-1", "client_secret": {"ref": "fod_secret"}}
SECRETS = {"fod_secret": b"not-a-real-secret"}
TOKEN = {"status": 200, "json": {"access_token": "token-1", "expires_in": 3600}}


def _connector(routes: dict[tuple[str, str], Any]) -> Any:
    transport = RouteTransport({("POST", "/oauth/token"): TOKEN, **routes})
    connector: Any = make_connector(FortifyFod, CONFIG, transport=transport, secrets=SECRETS)
    connector._test_transport = transport
    return connector


def _response(items: list[dict[str, Any]], *, offset: int, total: int) -> dict[str, Any]:
    return {"status": 200, "json": {"items": items, "offset": offset, "totalCount": total}}


@pytest.mark.parametrize(
    "kwargs",
    [
        {"offset": -1},
        {"offset": 2_147_483_648},
        {"limit": 0},
        {"limit": 51},
        {"filters": {"unknownField": ["value"]}},
        {"filters": {"instanceId": ["unsupported-by-vendor"]}},
        {"filters": {"category": []}},
        {"filters": {"category": ["reserved+delimiter"]}},
        {"filters": {"severity": [2_147_483_648]}},
        {"fields": []},
        {"fields": ["id", "id"]},
        {"fields": ["notAField"]},
        {"sort": "notAField"},
        {"direction": "desc"},
    ],
)
def test_issue_query_models_reject_invalid_or_unbounded_input(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ListIssuesArgs(release_id="42", **kwargs)


def test_search_requires_a_bounded_keyword() -> None:
    with pytest.raises(ValidationError):
        SearchIssuesArgs(release_id="42", keyword="")
    with pytest.raises(ValidationError):
        SearchIssuesArgs(release_id="42", keyword="x" * 257)


def test_issue_list_and_search_encode_only_typed_vendor_parameters() -> None:
    def vulnerabilities(request: Any) -> dict[str, Any]:
        offset = int(request.url.params["offset"])
        return _response([{"id": 10001}], offset=offset, total=offset + 2)

    connector = _connector({("GET", "/api/v3/releases/42/vulnerabilities"): vulnerabilities})
    modified = datetime(2026, 11, 9, 17, 30, tzinfo=UTC)
    listed = asyncio.run(
        connector.list_issues(
            ListIssuesArgs(
                release_id="42",
                offset=50,
                limit=1,
                filters={"severity": [4, 3], "category": ["SQL Injection"], "isSuppressed": [False]},
                modified_since=modified,
                include_fixed=True,
                include_suppressed=True,
                fields=["id", "severity", "lastModifiedDate"],
                sort="lastModifiedDate",
                direction="DESC",
            )
        )
    )
    searched = asyncio.run(
        connector.search_issues(SearchIssuesArgs(release_id="42", keyword="SQL injection", filters={"status": ["Open"]}))
    )

    assert listed.offset == 50
    assert listed.limit == 1
    assert listed.total_count == 52
    assert listed.next_offset == 51
    assert searched.next_offset == 1
    list_request = connector._test_transport.requests[1]
    params = list_request.url.params
    assert params["offset"] == "50"
    assert params["limit"] == "1"
    assert params["filters"] == "severity:4|3+category:SQL Injection+isSuppressed:false"
    assert params["lastModifiedDate"] == "2026/11/09"
    assert params["includeFixed"] == "true"
    assert params["includeSuppressed"] == "true"
    assert params["excludeFilters"] == "true"
    assert params["fields"] == "id,severity,lastModifiedDate"
    assert params["orderBy"] == "lastModifiedDate"
    assert params["orderByDirection"] == "DESC"
    assert "keywordSearch" not in params
    search_params = connector._test_transport.requests[2].url.params
    assert search_params["keywordSearch"] == "SQL injection"
    assert search_params["filters"] == "status:Open"
    assert search_params["includeFixed"] == "false"
    assert search_params["includeSuppressed"] == "false"
    assert "orderByDirection" not in search_params


@pytest.mark.parametrize(
    ("method", "path", "args", "extra_params"),
    [
        ("list_applications", "/api/v3/applications", ListApplicationsArgs(offset=1, limit=2), {}),
        (
            "list_releases",
            "/api/v3/applications/7/releases",
            ListReleasesArgs(application_id="7", offset=1, limit=2),
            {},
        ),
        ("list_scans", "/api/v3/scans", ListScansArgs(offset=1, limit=2), {}),
        (
            "list_data_exports",
            "/api/v3/reports/dataexports",
            ListDataExportsArgs(data_export_type="IssuesExport", offset=1, limit=2),
            {"filters": "dataExportType:IssuesExport"},
        ),
    ],
)
def test_collection_reads_fetch_one_bounded_resumable_page(
    method: str, path: str, args: Any, extra_params: dict[str, str]
) -> None:
    seen: list[Any] = []

    def page(request: Any) -> dict[str, Any]:
        seen.append(request)
        return _response([{"sequence": 1}, {"sequence": 2}], offset=1, total=5)

    connector = _connector({("GET", path): page})
    output = asyncio.run(getattr(connector, method)(args))

    assert len(seen) == 1
    assert output.records == [{"sequence": 1}, {"sequence": 2}]
    assert output.total_count == 5
    assert output.offset == 1
    assert output.next_offset == 3
    assert seen[0].url.params["offset"] == "1"
    assert seen[0].url.params["limit"] == "2"
    for key, value in extra_params.items():
        assert seen[0].url.params[key] == value


def test_release_scan_modified_filter_preserves_raw_page_continuation() -> None:
    connector = _connector(
        {
            ("GET", "/api/v3/releases/42/scans"): _response(
                [{"scanId": 1, "releaseId": 42, "modifiedDate": "2026-11-08T00:00:00Z"}],
                offset=0,
                total=2,
            )
        }
    )

    output = asyncio.run(
        connector.list_scans(
            ListScansArgs(release_id="42", modified_since=datetime(2026, 11, 9, tzinfo=UTC), limit=1)
        )
    )

    assert output.records == []
    assert output.total_count == 2
    assert output.next_offset == 1
    assert "modifiedStartDate" not in connector._test_transport.requests[1].url.params


def test_report_templates_and_scan_setup_discovery_match_existing_writes() -> None:
    lookup_requests: list[Any] = []

    def lookups(request: Any) -> dict[str, Any]:
        lookup_requests.append(request)
        lookup_type = request.url.params["type"]
        value = "7" if lookup_type == "ReportTemplateTypes" else "Python"
        return _response([{"value": value, "text": value}], offset=0, total=1)

    connector = _connector(
        {
            ("GET", "/api/v3/reports"): _response([{"reportId": 8}], offset=2, total=3),
            ("GET", "/api/v3/lookup-items"): lookups,
            ("GET", "/api/v3/releases/42/assessment-types"): _response(
                [{"assessmentTypeId": 11}], offset=0, total=1
            ),
            ("GET", "/api/v3/tenant-entitlements"): {
                "status": 200,
                "json": {"tenantEntitlements": [{"entitlementId": 9}]},
            },
            ("GET", "/api/v3/releases/42/import-scan-session-id"): {
                "status": 200,
                "json": {"importScanSessionId": "session-1"},
            },
        }
    )

    reports = asyncio.run(connector.list_reports(ListReportsArgs(offset=2, limit=1)))
    templates = asyncio.run(connector.list_report_templates(EmptyArgs()))
    technologies = asyncio.run(
        connector.list_scan_setup_options(ListScanSetupOptionsArgs(lookup_type="TechnologyTypes"))
    )
    assessments = asyncio.run(connector.list_assessment_types(ListAssessmentTypesArgs(release_id="42")))
    entitlements = asyncio.run(connector.list_tenant_entitlements(EmptyArgs()))
    session = asyncio.run(connector.get_import_scan_session(ReleaseArgs(release_id="42")))

    assert reports.records == [{"reportId": 8}]
    assert reports.next_offset is None
    assert templates.records[0]["value"] == "7"
    assert technologies.records[0]["value"] == "Python"
    assert assessments.records == [{"assessmentTypeId": 11}]
    assert entitlements.records == [{"entitlementId": 9}]
    assert session.record == {"importScanSessionId": "session-1"}
    assert [request.url.params["type"] for request in lookup_requests] == [
        "ReportTemplateTypes",
        "TechnologyTypes",
    ]
    assessment_request = next(
        request for request in connector._test_transport.requests if request.url.path == "/api/v3/releases/42/assessment-types"
    )
    assert assessment_request.url.params["scanType"] == "Static"


def test_lookup_discovery_rejects_an_incomplete_unpaged_response() -> None:
    connector = _connector(
        {
            ("GET", "/api/v3/lookup-items"): _response(
                [{"value": "7", "text": "Report"}], offset=0, total=2
            )
        }
    )

    with pytest.raises(VendorContractError, match="lookup response is incomplete"):
        asyncio.run(connector.list_report_templates(EmptyArgs()))
