"""Forcepoint DLP connector behavior exercised through the real kit HTTP client."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

import icuhub.connectors.forcepoint_dlp.connector as connector_module
import icuhub.connectors.forcepoint_dlp.models as models_module
from icuhub.connectors.forcepoint_dlp import ForcepointDlp
from icuhub.connectors.forcepoint_dlp.models import (
    ForcepointIncidentCursor,
    GetIncidentsArgs,
    IncidentKey,
    UpdateIncidentsArgs,
)
from icuhub.connectors.forcepoint_dlp.policy_models import (
    EnabledPoliciesArgs,
    PolicyNameArgs,
    RuleExceptionsArgs,
    RuleExceptionsInput,
)
from icuhub.kit import testing as kit_testing
from icuhub.kit.errors import (
    AuthFailed,
    BudgetExhausted,
    NotFound,
    PermissionDenied,
    VendorContractError,
)
from icuhub.kit.testing import RouteTransport as KitRouteTransport
from icuhub.kit.testing import collect_stream, conformance_problems, map_all

from .conftest import (
    ACCESS,
    ALL_EXCEPTIONS,
    ENABLED_POLICIES,
    EXCEPTION_DETAILS,
    INCIDENT_UPDATE,
    INCIDENTS,
    POLICY_RULES,
    REFRESH,
    SEVERITY_ACTION,
    SOURCE_DESTINATION,
    RouteTransport,
    make_forcepoint,
    refresh_response,
)

ENABLED_BODY = {"enabled_policies": ["PCI Audit"], "total_enabled_policies": 1}
EMPTY_INCIDENTS = {"incidents": [], "total_count": 0, "total_returned": 0}
POLICY_RULES_BODY = {
    "policy_name": "PCI Audit",
    "predefined_policy": "false",
    "dlp_version": "9.0.0",
    "policy_level": {"level": 1, "data_type": "NETWORKING"},
    "rules": [
        {
            "rule_name": "Cardholder data",
            "enabled": "true",
            "parts_count_type": "CROSS_COUNT",
            "condition_relation_type": "AND",
            "classifiers": [
                {
                    "classifier_name": "Card numbers",
                    "predefined": "true",
                    "position": 1,
                    "threshold_type": "CHECK_GREATER_THAN",
                    "threshold_value_from": 1,
                    "threshold_calculate_type": "UNIQUE",
                }
            ],
        }
    ],
}
SEVERITY_BODY = {
    "policy_name": "PCI Audit",
    "rules": [
        {
            "rule_name": "Cardholder data",
            "type": "EVERY_MATCHED_CONDITION",
            "max_matches": "GREATEST_NUMBER",
            "classifier_details": [
                {
                    "selected": "true",
                    "number_of_matches": 0,
                    "severity_type": "HIGH",
                    "action_plan": "Block and audit",
                }
            ],
            "risk_adaptive_protection_enabled": "false",
        }
    ],
}
SOURCE_DESTINATION_BODY = {
    "policy_name": "PCI Audit",
    "rules": [
        {
            "rule_name": "Cardholder data",
            "rule_source": {
                "endpoint_channel_machine_type": "ALL_MACHINES",
                "endpoint_connection_type": "ANYWARE",
            },
            "rule_destination": {
                "email_monitor_directions": ["OUTGOING"],
                "channels": [{"channel_type": "HTTPS", "enabled": "true"}],
            },
        }
    ],
}
ALL_EXCEPTIONS_BODY = {
    "exception_rules": [
        {
            "policy_name": "PCI Audit",
            "rule_name": "Cardholder data",
            "exception_rule_names": ["Approved test harness"],
        }
    ],
    "number_of_exception_rules": 1,
}
EXCEPTION_DETAILS_BODY = {
    "parent_rule_name": "Cardholder data",
    "policy_type": "DLP",
    "exception_rules": [
        {
            "exception_rule_name": "Approved test harness",
            "enabled": "true",
            "parts_count_type": "CROSS_COUNT",
            "condition_relation_type": "AND",
            "condition_enabled": "true",
            "source_enabled": "false",
            "destination_enabled": "false",
            "classifiers": [
                {
                    "classifier_name": "Synthetic card numbers",
                    "predefined": "false",
                    "position": 1,
                    "threshold_type": "CHECK_GREATER_THAN",
                    "threshold_value_from": 1,
                    "threshold_calculate_type": "ALL",
                }
            ],
            "severity_action": {
                "max_matches": "GREATEST_NUMBER",
                "classifier_details": [
                    {
                        "selected": "true",
                        "number_of_matches": 0,
                        "severity_type": "LOW",
                        "action_plan": "Audit only",
                    }
                ],
            },
        }
    ],
}


@pytest.fixture
def session_clock(monkeypatch: pytest.MonkeyPatch) -> dict[str, datetime]:
    now = {"value": datetime(2026, 1, 10, 12, 0, tzinfo=UTC)}
    monkeypatch.setattr(kit_testing, "_fixed_clock", lambda: now["value"])
    return now


def _count(transport: KitRouteTransport, route: tuple[str, str]) -> int:
    return sum(1 for request in transport.requests if (request.method, request.url.path) == route)


def _last_api_request(transport: KitRouteTransport) -> Any:
    return transport.requests[-1]


def _body(request: Any) -> Any:
    return json.loads(request.content)


def test_registry_independent_conformance_and_planning_path_boundary() -> None:
    assert conformance_problems(ForcepointDlp) == []
    assert ForcepointDlp.plan_safe_post_paths == (
        "/dlp/rest/v1/auth/refresh-token",
        "/dlp/rest/v1/auth/access-token",
        "/dlp/rest/v1/incidents",
    )
    assert all(spec.egress_class == "internal" for spec in ForcepointDlp.operations().values())
    assert ForcepointDlp.streams()["incidents"].requires_target is False


def test_full_login_has_exact_headers_and_immediately_reuses_access_token() -> None:
    transport = RouteTransport({ENABLED_POLICIES: {"json": ENABLED_BODY}})
    connector = make_forcepoint(transport)

    async def scenario() -> None:
        args = EnabledPoliciesArgs(type="DLP")
        await connector.list_enabled_policies(args)
        await connector.list_enabled_policies(args)

    asyncio.run(scenario())

    assert _count(transport, REFRESH) == 1
    assert _count(transport, ACCESS) == 0
    login = next(request for request in transport.requests if request.url.path == REFRESH[1])
    assert login.headers["username"] == "application-admin"
    assert login.headers["password"] == "fixture-password"
    assert "Authorization" not in login.headers
    assert "refresh-token" not in login.headers
    assert "Content-Type" not in login.headers
    api_requests = [request for request in transport.requests if request.url.path == ENABLED_POLICIES[1]]
    assert [request.headers["Authorization"] for request in api_requests] == [
        "Bearer access-1",
        "Bearer access-1",
    ]


def test_expired_access_token_uses_refresh_header_and_fixed_workflow_ttl(
    session_clock: dict[str, datetime],
) -> None:
    transport = RouteTransport({ENABLED_POLICIES: {"json": ENABLED_BODY}})
    connector = make_forcepoint(transport)

    async def scenario() -> None:
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))
        session_clock["value"] += timedelta(minutes=15)
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))

    asyncio.run(scenario())

    assert _count(transport, REFRESH) == 1
    assert _count(transport, ACCESS) == 1
    renewal = next(request for request in transport.requests if request.url.path == ACCESS[1])
    assert renewal.headers["refresh-token"] == "Bearer refresh-1"
    assert "Authorization" not in renewal.headers
    assert "username" not in renewal.headers
    assert "password" not in renewal.headers
    assert "Content-Type" not in renewal.headers
    assert _last_api_request(transport).headers["Authorization"] == "Bearer access-2"


def test_one_day_refresh_expiry_forces_a_new_full_login(session_clock: dict[str, datetime]) -> None:
    transport = RouteTransport({ENABLED_POLICIES: {"json": ENABLED_BODY}})
    connector = make_forcepoint(transport)

    async def scenario() -> None:
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))
        session_clock["value"] += timedelta(days=1)
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))

    asyncio.run(scenario())

    assert _count(transport, REFRESH) == 2
    assert _count(transport, ACCESS) == 0


@pytest.mark.parametrize("rejection_status", [401, 403])
def test_rejected_access_renewal_falls_back_to_full_login(
    rejection_status: int, session_clock: dict[str, datetime]
) -> None:
    full_logins = {"count": 0}

    def full_login(_request: Any) -> dict[str, Any]:
        full_logins["count"] += 1
        number = full_logins["count"]
        return refresh_response(refresh_token=f"refresh-{number}", access_token=f"access-full-{number}")

    transport = RouteTransport(
        {
            REFRESH: full_login,
            ACCESS: {"status": rejection_status, "json": {"message": "rejected"}},
            ENABLED_POLICIES: {"json": ENABLED_BODY},
        }
    )
    connector = make_forcepoint(transport)

    async def scenario() -> None:
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))
        session_clock["value"] += timedelta(minutes=15)
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))

    asyncio.run(scenario())

    assert _count(transport, REFRESH) == 2
    assert _count(transport, ACCESS) == 1
    assert _last_api_request(transport).headers["Authorization"] == "Bearer access-full-2"


def test_concurrent_expired_callers_share_one_access_renewal(session_clock: dict[str, datetime]) -> None:
    transport = RouteTransport({ENABLED_POLICIES: {"json": ENABLED_BODY}})
    connector = make_forcepoint(transport)

    async def scenario() -> None:
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))
        session_clock["value"] += timedelta(minutes=15)
        await asyncio.gather(
            *(connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP")) for _ in range(8))
        )

    asyncio.run(scenario())

    assert _count(transport, REFRESH) == 1
    assert _count(transport, ACCESS) == 1
    assert _count(transport, ENABLED_POLICIES) == 9


def test_one_api_401_refreshes_and_replays_the_read_once() -> None:
    calls = {"count": 0}

    def enabled(request: Any) -> dict[str, Any]:
        calls["count"] += 1
        if calls["count"] == 1:
            assert request.headers["Authorization"] == "Bearer access-1"
            return {"status": 401, "json": {"message": "expired"}}
        assert request.headers["Authorization"] == "Bearer access-2"
        return {"json": ENABLED_BODY}

    transport = RouteTransport({ENABLED_POLICIES: enabled})
    connector = make_forcepoint(transport)

    result = asyncio.run(connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP")))

    assert result.enabled_policies == ["PCI Audit"]
    assert _count(transport, ENABLED_POLICIES) == 2
    assert _count(transport, REFRESH) == 1
    assert _count(transport, ACCESS) == 1


def test_full_login_403_is_auth_failure_and_never_reaches_api() -> None:
    transport = RouteTransport(
        {
            REFRESH: {"status": 403, "json": {"message": "fixture-password must not be reflected"}},
            ENABLED_POLICIES: {"json": ENABLED_BODY},
        }
    )
    connector = make_forcepoint(transport)

    with pytest.raises(AuthFailed) as caught:
        asyncio.run(connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP")))

    assert "fixture-password" not in str(caught.value)
    assert _count(transport, REFRESH) == 1
    assert _count(transport, ENABLED_POLICIES) == 0


def test_get_incidents_posts_exact_safe_read_body_and_preserves_vendor_fields() -> None:
    transport = RouteTransport(
        {
            INCIDENTS: {
                "json": {
                    "incidents": [
                        {
                            "id": 373623,
                            "incident_time": "10/01/2026 06:30:00",
                            "severity": "HIGH",
                            "vendor_extension": {"sanitized": True},
                        }
                    ],
                    "total_count": 1,
                    "total_returned": 1,
                }
            }
        }
    )
    connector = make_forcepoint(transport)
    args = GetIncidentsArgs(
        type="INCIDENTS",
        from_date="09/01/2026 00:00:00",
        to_date="10/01/2026 07:00:00",
        sort_by="INSERT_DATE",
        severity="HIGH",
        policies="PCI Audit",
    )

    result = asyncio.run(connector.get_incidents(args))

    assert result.total_count == 1
    assert result.incidents[0].id == 373623
    assert result.incidents[0].model_dump()["vendor_extension"] == {"sanitized": True}
    request = _last_api_request(transport)
    assert request.headers["Content-Type"] == "application/json"
    assert request.headers["Authorization"] == "Bearer access-1"
    assert _body(request) == {
        "type": "INCIDENTS",
        "sort_by": "INSERT_DATE",
        "from_date": "09/01/2026 00:00:00",
        "to_date": "10/01/2026 07:00:00",
        "policies": "PCI Audit",
        "severity": "HIGH",
    }


def test_get_incidents_420_returns_typed_empty_result_with_not_found_ids() -> None:
    transport = RouteTransport(
        {
            INCIDENTS: {
                "status": 420,
                "json": {**EMPTY_INCIDENTS, "not_found_ids": [373623], "vendor_note": "sanitized"},
            }
        }
    )
    connector = make_forcepoint(transport)

    result = asyncio.run(connector.get_incidents(GetIncidentsArgs(type="INCIDENTS", ids=[373623])))

    assert result.incidents == []
    assert result.total_count == 0
    assert result.total_returned == 0
    assert result.not_found_ids == [373623]
    assert result.model_dump()["vendor_note"] == "sanitized"


def test_enabled_policies_uses_type_query_and_typed_response() -> None:
    transport = RouteTransport({ENABLED_POLICIES: {"json": ENABLED_BODY}})
    connector = make_forcepoint(transport)

    result = asyncio.run(connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP")))

    assert result.enabled_policies == ["PCI Audit"]
    request = _last_api_request(transport)
    assert request.url.params["type"] == "DLP"
    assert request.headers["Content-Type"] == "application/json"


def test_policy_rules_uses_policy_name_alias_and_parses_nested_classifiers() -> None:
    transport = RouteTransport({POLICY_RULES: {"json": POLICY_RULES_BODY}})
    connector = make_forcepoint(transport)

    result = asyncio.run(connector.get_policy_rules(PolicyNameArgs(policyName="PCI Audit")))

    assert result.rules[0].classifiers[0].classifier_name == "Card numbers"
    request = _last_api_request(transport)
    assert request.url.params["policyName"] == "PCI Audit"
    assert "policy_name" not in request.url.params


def test_severity_actions_use_policy_name_alias_and_parse_numeric_match_counts() -> None:
    transport = RouteTransport({SEVERITY_ACTION: {"json": SEVERITY_BODY}})
    connector = make_forcepoint(transport)

    result = asyncio.run(connector.get_rule_severity_actions(PolicyNameArgs(policyName="PCI Audit")))

    assert result.rules[0].classifier_details[0].number_of_matches == 0
    assert _last_api_request(transport).url.params["policyName"] == "PCI Audit"


def test_source_destinations_parse_documented_array_direction_and_channels() -> None:
    transport = RouteTransport({SOURCE_DESTINATION: {"json": SOURCE_DESTINATION_BODY}})
    connector = make_forcepoint(transport)

    result = asyncio.run(connector.get_rule_source_destinations(PolicyNameArgs(policyName="PCI Audit")))

    destination = result.rules[0].rule_destination
    assert destination.email_monitor_directions == ["OUTGOING"]
    assert destination.channels[0].channel_type == "HTTPS"
    assert _last_api_request(transport).url.params["policyName"] == "PCI Audit"


def test_all_rule_exceptions_uses_type_query_and_parses_grouped_names() -> None:
    transport = RouteTransport({ALL_EXCEPTIONS: {"json": ALL_EXCEPTIONS_BODY}})
    connector = make_forcepoint(transport)

    result = asyncio.run(connector.list_rule_exceptions(EnabledPoliciesArgs(type="DLP")))

    assert result.exception_rules is not None
    assert result.exception_rules[0].exception_rule_names == ["Approved test harness"]
    assert _last_api_request(transport).url.params["type"] == "DLP"


def test_exception_details_use_exact_type_and_rule_name_aliases() -> None:
    transport = RouteTransport({EXCEPTION_DETAILS: {"json": EXCEPTION_DETAILS_BODY}})
    connector = make_forcepoint(transport)
    args = RuleExceptionsArgs(type="DLP", ruleName="Cardholder data")

    result = asyncio.run(connector.get_rule_exception_details(args))

    assert result.exception_rules is not None
    assert result.exception_rules[0].classifiers[0].classifier_name == "Synthetic card numbers"
    request = _last_api_request(transport)
    assert request.url.params["type"] == "DLP"
    assert request.url.params["ruleName"] == "Cardholder data"
    assert "rule_name" not in request.url.params


@pytest.mark.parametrize(
    ("route", "method", "args", "count_field"),
    [
        (ENABLED_POLICIES, "list_enabled_policies", EnabledPoliciesArgs(type="DLP"), "total_enabled_policies"),
        (ALL_EXCEPTIONS, "list_rule_exceptions", EnabledPoliciesArgs(type="DLP"), "number_of_exception_rules"),
    ],
)
def test_policy_list_420_maps_to_typed_empty_results(
    route: tuple[str, str], method: str, args: Any, count_field: str
) -> None:
    transport = RouteTransport({route: {"status": 420, "json": {"ignored": "vendor error body"}}})
    connector = make_forcepoint(transport)

    result = asyncio.run(getattr(connector, method)(args))

    entries = result.enabled_policies if hasattr(result, "enabled_policies") else result.exception_rules
    assert entries == []
    assert getattr(result, count_field) == 0


@pytest.mark.parametrize(
    ("route", "method", "args"),
    [
        (POLICY_RULES, "get_policy_rules", PolicyNameArgs(policyName="PCI Audit")),
        (SEVERITY_ACTION, "get_rule_severity_actions", PolicyNameArgs(policyName="PCI Audit")),
        (SOURCE_DESTINATION, "get_rule_source_destinations", PolicyNameArgs(policyName="PCI Audit")),
        (
            EXCEPTION_DETAILS,
            "get_rule_exception_details",
            RuleExceptionsArgs(type="DLP", ruleName="Cardholder data"),
        ),
    ],
)
def test_policy_detail_420_raises_not_found_without_parsing_error_body(
    route: tuple[str, str], method: str, args: Any
) -> None:
    transport = RouteTransport({route: {"status": 420, "text": "not JSON"}})
    connector = make_forcepoint(transport)

    with pytest.raises(NotFound):
        asyncio.run(getattr(connector, method)(args))


@pytest.mark.parametrize(
    "payload",
    [
        {"incidents": [{"id": 1}], "total_count": 1, "total_returned": 2},
        {"incidents": [{"id": 1}, {"id": 2}], "total_count": 1, "total_returned": 2},
        {"incidents": [{"id": 1}], "total_count": 1, "total_returned": 10_001},
    ],
)
def test_incident_count_drift_and_response_cap_are_rejected(payload: dict[str, Any]) -> None:
    transport = RouteTransport({INCIDENTS: {"json": payload}})
    connector = make_forcepoint(transport)

    with pytest.raises(VendorContractError):
        asyncio.run(connector.get_incidents(GetIncidentsArgs(type="INCIDENTS", ids=[1])))


def test_on_demand_incident_read_allows_legitimate_truncation() -> None:
    transport = RouteTransport(
        {INCIDENTS: {"json": {"incidents": [{"id": 1}], "total_count": 2, "total_returned": 1}}}
    )
    connector = make_forcepoint(transport)

    result = asyncio.run(connector.get_incidents(GetIncidentsArgs(type="INCIDENTS", ids=[1])))

    assert result.total_count == 2
    assert result.total_returned == 1
    assert len(result.incidents) == 1


@pytest.mark.parametrize(
    ("route", "method", "args", "payload"),
    [
        (
            ENABLED_POLICIES,
            "list_enabled_policies",
            EnabledPoliciesArgs(type="DLP"),
            {"enabled_policies": ["One"], "total_enabled_policies": 2},
        ),
        (
            ALL_EXCEPTIONS,
            "list_rule_exceptions",
            EnabledPoliciesArgs(type="DLP"),
            {
                "exception_rules": [
                    {"policy_name": "P", "rule_name": "R", "exception_rule_names": ["E"]}
                ],
                "number_of_exception_rules": 2,
            },
        ),
    ],
)
def test_policy_list_count_drift_is_rejected(
    route: tuple[str, str], method: str, args: Any, payload: dict[str, Any]
) -> None:
    transport = RouteTransport({route: {"json": payload}})
    connector = make_forcepoint(transport)

    with pytest.raises(VendorContractError):
        asyncio.run(getattr(connector, method)(args))


def test_malformed_policy_response_is_secret_safe_vendor_contract_error() -> None:
    marker = "sensitive-vendor-value-not-for-errors"
    transport = RouteTransport(
        {POLICY_RULES: {"json": {"policy_name": marker, "rules": marker, "access_token": marker}}}
    )
    connector = make_forcepoint(transport)

    with pytest.raises(VendorContractError) as caught:
        asyncio.run(connector.get_policy_rules(PolicyNameArgs(policyName="PCI Audit")))

    message = str(caught.value)
    assert marker not in message
    assert "fixture-password" not in message
    assert "access-1" not in message


@pytest.mark.parametrize("missing", ["refresh_token", "refresh_expires_in", "access_token", "access_expires_in"])
def test_refresh_response_requires_tokens_and_ttl_fields_without_using_their_units(missing: str) -> None:
    payload = refresh_response()["json"]
    payload["refresh_expires_in"] = 86_400
    payload["access_expires_in"] = 900
    secret_value = payload[missing]
    del payload[missing]
    transport = RouteTransport({REFRESH: {"json": payload}, ENABLED_POLICIES: {"json": ENABLED_BODY}})
    connector = make_forcepoint(transport)

    with pytest.raises(VendorContractError) as caught:
        asyncio.run(connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP")))

    assert str(secret_value) not in str(caught.value)
    assert _count(transport, ENABLED_POLICIES) == 0


@pytest.mark.parametrize("missing", ["access_token", "access_expires_in", "token_type"])
def test_access_response_requires_token_ttl_and_type(
    missing: str, session_clock: dict[str, datetime]
) -> None:
    payload = {"access_token": "renewed-access-secret", "access_expires_in": 900, "token_type": "JWT"}
    secret_value = payload[missing]
    del payload[missing]
    transport = RouteTransport({ACCESS: {"json": payload}, ENABLED_POLICIES: {"json": ENABLED_BODY}})
    connector = make_forcepoint(transport)

    async def scenario() -> None:
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))
        session_clock["value"] += timedelta(minutes=15)
        await connector.list_enabled_policies(EnabledPoliciesArgs(type="DLP"))

    with pytest.raises(VendorContractError) as caught:
        asyncio.run(scenario())

    assert str(secret_value) not in str(caught.value)
    assert _count(transport, ENABLED_POLICIES) == 1
    assert _count(transport, ACCESS) == 1


def test_incident_write_helper_sends_stored_body_and_accepts_empty_200() -> None:
    transport = RouteTransport({INCIDENT_UPDATE: {"content": b""}})
    connector = make_forcepoint(transport, config_overrides={"write_enabled": True})
    args = UpdateIncidentsArgs(
        type="INCIDENTS",
        action_type="STATUS",
        value="NEW",
        incident_keys=[IncidentKey(incident_id=2719662, partition_index=20260110)],
    )

    result = asyncio.run(connector._post_incident_update(args.model_dump(mode="json", exclude_none=True)))

    assert result.status == 200
    assert result.content == b""
    request = _last_api_request(transport)
    assert request.headers["Content-Type"] == "application/json"
    assert _body(request) == {
        "type": "INCIDENTS",
        "action_type": "STATUS",
        "value": "NEW",
        "scan_partitions": "NONE",
        "incident_keys": [{"incident_id": 2719662, "partition_index": 20260110}],
    }


def test_incident_write_helper_returns_422_without_retry() -> None:
    transport = RouteTransport(
        {INCIDENT_UPDATE: {"status": 422, "json": {"unprocessed_ids": ["2719662"]}}}
    )
    connector = make_forcepoint(transport, config_overrides={"write_enabled": True})
    args = UpdateIncidentsArgs(
        type="INCIDENTS",
        action_type="STATUS",
        value="NEW",
        incident_keys=[IncidentKey(incident_id=2719662, partition_index=20260110)],
    )

    result = asyncio.run(connector._post_incident_update(args.model_dump(mode="json", exclude_none=True)))

    assert result.status == 422
    assert result.json() == {"unprocessed_ids": ["2719662"]}
    assert _count(transport, INCIDENT_UPDATE) == 1


def test_api_write_403_is_permission_denied_and_is_not_replayed() -> None:
    transport = RouteTransport({INCIDENT_UPDATE: {"status": 403, "json": {"message": "denied"}}})
    connector = make_forcepoint(transport, config_overrides={"write_enabled": True})
    args = UpdateIncidentsArgs(
        type="INCIDENTS",
        action_type="STATUS",
        value="NEW",
        incident_keys=[IncidentKey(incident_id=2719662, partition_index=20260110)],
    )

    with pytest.raises(PermissionDenied):
        asyncio.run(connector._post_incident_update(args.model_dump(mode="json", exclude_none=True)))

    assert _count(transport, INCIDENT_UPDATE) == 1
    assert _count(transport, ACCESS) == 0


def test_write_disabled_gate_fires_before_authentication_or_http() -> None:
    transport = RouteTransport({})
    connector = make_forcepoint(transport)
    args = UpdateIncidentsArgs(
        type="INCIDENTS",
        action_type="STATUS",
        value="NEW",
        incident_keys=[IncidentKey(incident_id=2719662, partition_index=20260110)],
    )

    with pytest.raises(PermissionDenied):
        asyncio.run(connector._post_incident_update(args.model_dump(mode="json", exclude_none=True)))

    assert transport.requests == []


@pytest.mark.parametrize("success_status", [201, 206])
def test_policy_write_helper_preserves_explicit_null_and_does_not_parse_success(
    success_status: int,
) -> None:
    transport = RouteTransport({("POST", EXCEPTION_DETAILS[1]): {"status": success_status, "content": b""}})
    connector = make_forcepoint(transport, config_overrides={"write_enabled": True})
    args = RuleExceptionsInput(
        parent_rule_name="Cardholder data", policy_type="DLP", exception_rules=None
    )

    result = asyncio.run(
        connector._post_policy_write(
            EXCEPTION_DETAILS[1], args.model_dump(mode="json", by_alias=True, exclude_none=True)
        )
    )

    assert result.status == success_status
    assert result.content == b""
    assert _body(_last_api_request(transport)) == {
        "parent_rule_name": "Cardholder data",
        "policy_type": "DLP",
        "exception_rules": None,
    }


def test_policy_write_420_raises_not_found_without_parsing_body() -> None:
    route = ("POST", POLICY_RULES[1])
    transport = RouteTransport({route: {"status": 420, "text": "not JSON"}})
    connector = make_forcepoint(transport, config_overrides={"write_enabled": True})
    args = RuleExceptionsInput(parent_rule_name="Cardholder data", policy_type="DLP", exception_rules=[])

    with pytest.raises(NotFound):
        asyncio.run(
            connector._post_policy_write(
                POLICY_RULES[1], args.model_dump(mode="json", by_alias=True, exclude_none=True)
            )
        )

    assert _count(transport, route) == 1


def test_stream_uses_manager_local_window_preserves_raw_records_and_maps_them(
    session_clock: dict[str, datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_manager_timezone = timezone(timedelta(hours=-5))

    def test_zone_info(name: str) -> Any:
        assert name == "Test/Manager"
        return fixed_manager_timezone

    monkeypatch.setattr(connector_module, "ZoneInfo", test_zone_info)
    monkeypatch.setattr(models_module, "ZoneInfo", test_zone_info)
    payload = {
        "incidents": [
            {
                "id": 1,
                "incident_time": "08/01/2026 06:00:00",
                "severity": "HIGH",
                "vendor_extension": {"retained": "yes"},
            },
            {"id": 2, "incident_time": "09/01/2026 07:00:00", "severity": "LOW"},
        ],
        "total_count": 2,
        "total_returned": 2,
    }
    transport = RouteTransport({INCIDENTS: {"json": payload}})
    connector = make_forcepoint(
        transport,
        config_overrides={"manager_timezone": "Test/Manager", "initial_lookback_days": 2},
    )

    batches = collect_stream(connector, "incidents", mode="full")

    assert len(batches) == 1
    assert batches[0].complete is True
    assert [record["id"] for record in batches[0].records] == [1, 2]
    assert batches[0].records[0]["vendor_extension"] == {"retained": "yes"}
    assert all(record["incident_type"] == "INCIDENTS" for record in batches[0].records)
    checkpoint = batches[0].checkpoint
    assert isinstance(checkpoint, ForcepointIncidentCursor)
    assert checkpoint.ts == datetime(2026, 1, 9, 12, 0, tzinfo=UTC)
    assert checkpoint.last_ids_at_ts == ["2"]
    request = _last_api_request(transport)
    assert _body(request) == {
        "type": "INCIDENTS",
        "sort_by": "INSERT_DATE",
        "from_date": "08/01/2026 07:00:00",
        "to_date": "10/01/2026 07:00:00",
    }
    mapped = map_all(connector, "incidents", batches[0].records)
    assert len(mapped) == 2
    assert getattr(mapped[0], "class_uid") == 2006


def test_stream_overlap_deduplicates_only_committed_ids_and_retains_unparseable_records(
    session_clock: dict[str, datetime],
) -> None:
    boundary = datetime(2026, 1, 9, 12, 0, tzinfo=UTC)
    payload = {
        "incidents": [
            {"id": 1, "incident_time": "09/01/2026 12:00:00"},
            {"id": 2, "incident_time": "09/01/2026 12:00:00"},
            {"id": 3, "details": "untimed record retained"},
            {"id": 4, "incident_time": "not-a-date"},
            {"id": 5, "incident_time": "09/01/2026 11:54:59"},
        ],
        "total_count": 5,
        "total_returned": 5,
    }
    transport = RouteTransport({INCIDENTS: {"json": payload}})
    connector = make_forcepoint(transport, config_overrides={"manager_timezone": "UTC", "overlap_s": 300})
    checkpoint = ForcepointIncidentCursor(ts=boundary, last_ids_at_ts=["1"], overlap_s=300)

    batches = collect_stream(connector, "incidents", checkpoint=checkpoint, mode="incremental")

    assert [record["id"] for record in batches[0].records] == [2, 3, 4]
    discovered = batches[0].checkpoint
    assert isinstance(discovered, ForcepointIncidentCursor)
    assert discovered.ts == boundary
    assert discovered.last_ids_at_ts == ["1", "2"]
    assert batches[0].complete is True
    assert _body(_last_api_request(transport))["from_date"] == "09/01/2026 11:55:00"


def test_stream_truncation_fails_closed_without_emitting_or_mutating_checkpoint(
    session_clock: dict[str, datetime],
) -> None:
    original = datetime(2026, 1, 8, 12, 0, tzinfo=UTC)
    checkpoint = ForcepointIncidentCursor(ts=original, last_ids_at_ts=["old"], overlap_s=300)
    transport = RouteTransport(
        {
            INCIDENTS: {
                "json": {
                    "incidents": [{"id": 1, "incident_time": "10/01/2026 11:00:00"}],
                    "total_count": 2,
                    "total_returned": 1,
                }
            }
        }
    )
    connector = make_forcepoint(transport, config_overrides={"manager_timezone": "UTC"})

    with pytest.raises(BudgetExhausted, match="no continuation"):
        collect_stream(connector, "incidents", checkpoint=checkpoint, mode="incremental")

    assert checkpoint.ts == original
    assert checkpoint.last_ids_at_ts == ["old"]
    assert _count(transport, INCIDENTS) == 1


def test_health_uses_only_enabled_policy_and_by_id_incident_probes() -> None:
    transport = RouteTransport(
        {
            ENABLED_POLICIES: {"status": 420, "json": {}},
            INCIDENTS: {"status": 420, "json": EMPTY_INCIDENTS},
            INCIDENT_UPDATE: {"status": 500, "json": {}},
        }
    )
    connector = make_forcepoint(transport)

    report = asyncio.run(connector.check())

    assert report.status == "healthy"
    assert {name for name, health in report.capabilities.items() if health.status == "healthy"} == {
        "FindingSource",
        "TelemetrySearch",
        "Enforcer",
    }
    assert report.detail["incident_write"] == "not_evaluated"
    assert report.detail["policy_write"] == "not_evaluated"
    assert _count(transport, ENABLED_POLICIES) == 1
    assert _count(transport, INCIDENTS) == 1
    assert _count(transport, INCIDENT_UPDATE) == 0
    incident_request = next(request for request in transport.requests if request.url.path == INCIDENTS[1])
    assert _body(incident_request) == {"type": "INCIDENTS", "ids": [1]}


def test_health_maps_authentication_failure_to_failing() -> None:
    transport = RouteTransport({REFRESH: {"status": 403, "json": {}}})
    connector = make_forcepoint(transport)

    report = asyncio.run(connector.check())

    assert report.status == "failing"
    assert set(report.capabilities) == {"FindingSource", "TelemetrySearch", "Enforcer"}
    assert all(health.status == "failing" for health in report.capabilities.values())
    assert all(health.reason == "AuthFailed" for health in report.capabilities.values())
    assert _count(transport, ENABLED_POLICIES) == 0
    assert _count(transport, INCIDENTS) == 0


def test_health_maps_denied_read_scopes_to_degraded_not_evaluated_without_write_probes() -> None:
    transport = RouteTransport(
        {
            ENABLED_POLICIES: {"status": 403, "json": {}},
            INCIDENTS: {"status": 403, "json": {}},
            INCIDENT_UPDATE: {"status": 500, "json": {}},
        }
    )
    connector = make_forcepoint(transport)

    report = asyncio.run(connector.check())

    assert report.status == "degraded"
    assert all(health.status == "not_evaluated" for health in report.capabilities.values())
    assert all(health.reason == "PermissionDenied" for health in report.capabilities.values())
    assert _count(transport, INCIDENT_UPDATE) == 0
    assert _count(transport, ACCESS) == 0
