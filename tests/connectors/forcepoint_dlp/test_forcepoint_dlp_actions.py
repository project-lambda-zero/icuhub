"""Behavior tests for Forcepoint DLP plan/apply/reconcile lifecycles."""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Coroutine, Mapping
from typing import Any

import pytest

from icuhub.connectors.forcepoint_dlp import ForcepointDlp
from icuhub.connectors.forcepoint_dlp.actions import (
    apply_update_incidents,
    apply_update_rule_severity_actions,
    apply_update_rule_source_destinations,
    apply_upsert_policy_rules,
    apply_upsert_rule_exceptions,
    plan_update_incidents,
    plan_update_rule_severity_actions,
    plan_update_rule_source_destinations,
    plan_upsert_policy_rules,
    plan_upsert_rule_exceptions,
    reconcile_update_incidents,
    reconcile_update_rule_severity_actions,
    reconcile_update_rule_source_destinations,
    reconcile_upsert_policy_rules,
    reconcile_upsert_rule_exceptions,
)
from icuhub.connectors.forcepoint_dlp.models import UpdateIncidentsArgs
from icuhub.connectors.forcepoint_dlp.policy_models import (
    PolicyRulesInput,
    PolicySeverityActionInput,
    PolicySourceDestinationInput,
    RuleExceptionsInput,
)
from icuhub.kit import (
    PermissionDenied,
    ReadOnlyGuard,
    RecordedTransport,
    RouteTransport,
    StalePlan,
    make_connector,
)

_BASE_URL = "https://forcepoint.example.test"
_REFRESH_PATH = "/dlp/rest/v1/auth/refresh-token"
_ACCESS_PATH = "/dlp/rest/v1/auth/access-token"
_INCIDENTS_PATH = "/dlp/rest/v1/incidents"
_INCIDENT_UPDATE_PATH = "/dlp/rest/v1/incidents/update"
_POLICY_NAME = "Example DLP"
_RULE_NAME = "Example rule"
_PARTITION = 20261130
_INCIDENT_ID = 101
_POLICY_PATHS = {
    "upsert_policy_rules": "/dlp/rest/v1/policy/rules",
    "update_rule_severity_actions": "/dlp/rest/v1/policy/rules/severity-action",
    "update_rule_source_destinations": "/dlp/rest/v1/policy/rules/source-destination",
    "upsert_rule_exceptions": "/dlp/rest/v1/policy/rules/exceptions",
}
_POLICY_FUNCTIONS = {
    "upsert_policy_rules": (plan_upsert_policy_rules, apply_upsert_policy_rules, reconcile_upsert_policy_rules),
    "update_rule_severity_actions": (
        plan_update_rule_severity_actions,
        apply_update_rule_severity_actions,
        reconcile_update_rule_severity_actions,
    ),
    "update_rule_source_destinations": (
        plan_update_rule_source_destinations,
        apply_update_rule_source_destinations,
        reconcile_update_rule_source_destinations,
    ),
    "upsert_rule_exceptions": (plan_upsert_rule_exceptions, apply_upsert_rule_exceptions, reconcile_upsert_rule_exceptions),
}
_POLICY_NAMES = tuple(_POLICY_FUNCTIONS)
_WRITE_PATHS = frozenset({*_POLICY_PATHS.values(), _INCIDENT_UPDATE_PATH})
_TOKEN_RESPONSE = {
    "refresh_token": "fixture-refresh-token",
    "refresh_expires_in": 86400,
    "access_token": "fixture-access-token",
    "access_expires_in": 900,
    "token_type": "JWT",
}


def _run(awaitable: Coroutine[Any, Any, Any]) -> Any:
    return asyncio.run(awaitable)


def _response(payload: Any, status: int = 200) -> dict[str, Any]:
    return {"status": status, "json": payload}


def _empty(status: int) -> dict[str, Any]:
    return {"status": status, "text": ""}


def _connector(transport: Any, *, write_enabled: bool = True) -> ForcepointDlp:
    config = {
        "base_url": _BASE_URL,
        "username": "fixture-admin",
        "password": {"ref": "vault:forcepoint-password"},
        "write_enabled": write_enabled,
    }
    return make_connector(
        ForcepointDlp,
        config,
        transport,
        {"vault:forcepoint-password": b"fixture-password-not-for-output"},
    )  # type: ignore[return-value]


def _routes_connector(
    routes: Mapping[tuple[str, str], Any], *, read_only: bool = False, write_enabled: bool = True
) -> tuple[ForcepointDlp, RouteTransport]:
    transport = RouteTransport({("POST", _REFRESH_PATH): _response(_TOKEN_RESPONSE), **routes})
    guarded: Any = transport
    if read_only:
        guarded = ReadOnlyGuard(
            transport, allowed_post_paths=(_REFRESH_PATH, _ACCESS_PATH, _INCIDENTS_PATH)
        )
    return _connector(guarded, write_enabled=write_enabled), transport


def _writes(transport: RouteTransport) -> list[Any]:
    return [
        request
        for request in transport.requests
        if request.method == "POST" and request.url.path in _WRITE_PATHS
    ]


def _body(args: Any) -> dict[str, Any]:
    return args.model_dump(mode="json", by_alias=True, exclude_none=True)


def _policy_args(action: str) -> Any:
    if action == "upsert_policy_rules":
        return PolicyRulesInput.model_validate(
            {
                "policy_name": _POLICY_NAME,
                "description": "after",
                "predefined_policy": "false",
                "dlp_version": "9.0.0",
                "policy_level": {"level": 1, "data_type": "NETWORKING"},
                "rules": [
                    {
                        "rule_name": _RULE_NAME,
                        "enabled": "true",
                        "parts_count_type": "CROSS_COUNT",
                        "condition_relation_type": "AND",
                        "classifiers": [
                            {
                                "classifier_name": "classifier-a",
                                "predefined": "false",
                                "position": 1,
                                "threshold_type": "CHECK_GREATER_THAN",
                                "threshold_value_from": 1,
                                "threshold_calculate_type": "ALL",
                            }
                        ],
                    }
                ],
            }
        )
    if action == "update_rule_severity_actions":
        return PolicySeverityActionInput.model_validate(
            {
                "policy_name": _POLICY_NAME,
                "rules": [
                    {
                        "rule_name": _RULE_NAME,
                        "type": "EVERY_MATCHED_CONDITION",
                        "max_matches": "GREATEST_NUMBER",
                        "classifier_details": [
                            {
                                "selected": "true",
                                "number_of_matches": 0,
                                "severity_type": "HIGH",
                                "action_plan": "Audit Only",
                            }
                        ],
                        "risk_adaptive_protection_enabled": "false",
                    }
                ],
            }
        )
    if action == "update_rule_source_destinations":
        return PolicySourceDestinationInput.model_validate(
            {
                "policy_name": _POLICY_NAME,
                "rules": [
                    {
                        "rule_name": _RULE_NAME,
                        "rule_source": {
                            "endpoint_channel_machine_type": "ALL_MACHINES",
                            "endpoint_connection_type": "NONE",
                            "resources": [
                                {
                                    "resource_name": "Example group",
                                    "type": "DIRECTORY_ENTRY_GROUP",
                                    "include": "true",
                                }
                            ],
                        },
                        "rule_destination": {
                            "email_monitor_directions": ["OUTGOING"],
                            "channels": [{"channel_type": "HTTPS", "enabled": "true"}],
                        },
                    }
                ],
            }
        )
    return RuleExceptionsInput.model_validate(
        {
            "parent_rule_name": _RULE_NAME,
            "policy_type": "DLP",
            "exception_rules": [
                {
                    "exception_rule_name": "exception-a",
                    "description": "after",
                    "enabled": "true",
                    "parts_count_type": "CROSS_COUNT",
                    "condition_relation_type": "AND",
                    "condition_enabled": "true",
                    "source_enabled": "false",
                    "destination_enabled": "false",
                    "classifiers": [
                        {
                            "classifier_name": "classifier-a",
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
                                "severity_type": "MEDIUM",
                                "action_plan": "Audit Only",
                            }
                        ],
                    },
                }
            ],
        }
    )


def _initial_policy(action: str, args: Any) -> dict[str, Any]:
    current = copy.deepcopy(_body(args))
    if action in {"upsert_policy_rules", "upsert_rule_exceptions"}:
        current["description"] = "before"
        if action == "upsert_rule_exceptions":
            current["exception_rules"][0]["description"] = "before"
            current.pop("description", None)
    elif action == "update_rule_severity_actions":
        current["rules"][0]["classifier_details"][0]["severity_type"] = "LOW"
    else:
        current["rules"][0]["rule_source"]["endpoint_connection_type"] = "ANYWARE"
    current["vendor_extra"] = {"retained": True}
    return current


def _policy_state(action: str) -> tuple[Any, dict[str, Any]]:
    args = _policy_args(action)
    return args, {
        "desired": _body(args),
        "current": _initial_policy(action, args),
        "writes": [],
        "read_error": False,
    }


def _policy_routes(
    action: str,
    state: dict[str, Any],
    *,
    write_status: int = 201,
    update_on_write: bool = True,
    read_error_after_write: bool = False,
) -> dict[tuple[str, str], Any]:
    def read(_request: Any) -> dict[str, Any]:
        if state["read_error"]:
            return _response({"message": "read denied"}, 403)
        if state["current"] is None:
            return _response({}, 420)
        return _response(state["current"])

    def write(request: Any) -> dict[str, Any]:
        state["writes"].append(json.loads(request.content))
        if update_on_write and write_status in {201, 206, 500}:
            state["current"] = copy.deepcopy(state["desired"])
        if read_error_after_write:
            state["read_error"] = True
        if write_status in {201, 206, 420}:
            return _empty(write_status)
        return _response({"message": "ambiguous"}, write_status)

    return {
        ("GET", _POLICY_PATHS[action]): read,
        ("POST", _POLICY_PATHS[action]): write,
    }


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_plan_is_deterministic_read_only_and_exact(action: str) -> None:
    args, state = _policy_state(action)
    plan_fn, _, _ = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state), read_only=True)

    first = _run(plan_fn(connector, args))
    second = _run(plan_fn(connector, args))

    assert first.model_dump() == second.model_dump()
    assert first.plan_hash == second.plan_hash
    assert first.changed is True
    assert first.diff == {"desired_body": state["desired"]}
    assert first.request == {
        "path": _POLICY_PATHS[action],
        "body": state["desired"],
        "read_back": (
            {"type": "DLP", "rule_name": _RULE_NAME}
            if action == "upsert_rule_exceptions"
            else {"policy_name": _POLICY_NAME}
        ),
    }
    assert len(first.preconditions["current_digest"]) == 64
    assert _writes(transport) == []
    serialized = json.dumps(first.model_dump())
    assert "fixture-password-not-for-output" not in serialized
    assert "fixture-access-token" not in serialized


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_no_op_has_no_apply_http(action: str) -> None:
    args, state = _policy_state(action)
    state["current"] = {**copy.deepcopy(state["desired"]), "server_only": "ignored"}
    plan_fn, apply_fn, _ = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state), read_only=True)
    plan = _run(plan_fn(connector, args))

    assert plan.changed is False
    before = len(transport.requests)
    outcome = _run(apply_fn(connector, plan))
    assert outcome.status == "no_op"
    assert len(transport.requests) == before
    assert _writes(transport) == []


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_apply_rejects_stale_precondition_without_write(action: str) -> None:
    args, state = _policy_state(action)
    plan_fn, apply_fn, _ = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state))
    plan = _run(plan_fn(connector, args))
    state["current"]["stale_marker"] = "changed-after-approval"

    with pytest.raises(StalePlan):
        _run(apply_fn(connector, plan))
    assert _writes(transport) == []


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_apply_enforces_write_enabled_before_http(action: str) -> None:
    args, state = _policy_state(action)
    plan_fn, apply_fn, _ = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state))
    plan = _run(plan_fn(connector, args))
    disabled = _connector(transport, write_enabled=False)
    before = len(transport.requests)

    with pytest.raises(PermissionDenied):
        _run(apply_fn(disabled, plan))
    assert len(transport.requests) == before
    assert _writes(transport) == []


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_201_empty_body_requires_matching_read_back(action: str) -> None:
    args, state = _policy_state(action)
    plan_fn, apply_fn, _ = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state, write_status=201))
    plan = _run(plan_fn(connector, args))

    outcome = _run(apply_fn(connector, plan))

    assert outcome.status == "succeeded"
    assert outcome.result["verified"] is True
    assert state["writes"] == [state["desired"]]
    assert len(_writes(transport)) == 1


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_read_back_mismatch_is_unverified_and_reconcile_does_not_post(action: str) -> None:
    args, state = _policy_state(action)
    plan_fn, apply_fn, reconcile_fn = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state, update_on_write=False))
    plan = _run(plan_fn(connector, args))

    outcome = _run(apply_fn(connector, plan))
    reconciled = _run(reconcile_fn(connector, plan, outcome))

    assert outcome.status == "unverified"
    assert reconciled.status == "unverified"
    assert len(_writes(transport)) == 1


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_206_is_partial_unverified_then_read_only_reconcile(action: str) -> None:
    args, state = _policy_state(action)
    plan_fn, apply_fn, reconcile_fn = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state, write_status=206))
    plan = _run(plan_fn(connector, args))

    outcome = _run(apply_fn(connector, plan))
    reconciled = _run(reconcile_fn(connector, plan, outcome))

    assert outcome.status == "unverified"
    assert outcome.result["partial_success"] is True
    assert reconciled.status == "unverified"
    assert reconciled.result["partial_success"] is True
    assert reconciled.result["desired_state_observed"] is True
    assert len(_writes(transport)) == 1


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_420_is_failed_not_found_without_retry(action: str) -> None:
    args, state = _policy_state(action)
    plan_fn, apply_fn, _ = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state, write_status=420))
    plan = _run(plan_fn(connector, args))

    outcome = _run(apply_fn(connector, plan))

    assert outcome.status == "failed"
    assert len(_writes(transport)) == 1


@pytest.mark.parametrize("action", _POLICY_NAMES)
def test_policy_ambiguous_write_reconciles_with_total_one_write(action: str) -> None:
    args, state = _policy_state(action)
    plan_fn, apply_fn, reconcile_fn = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state, write_status=500))
    plan = _run(plan_fn(connector, args))

    outcome = _run(apply_fn(connector, plan))
    reconciled = _run(reconcile_fn(connector, plan, outcome))

    assert outcome.status == "outcome_unknown"
    assert outcome.vendor_ref == plan.plan_hash
    assert reconciled.status == "succeeded"
    assert len(_writes(transport)) == 1


def test_policy_read_failure_after_sent_write_is_outcome_unknown() -> None:
    action = "upsert_policy_rules"
    args, state = _policy_state(action)
    plan_fn, apply_fn, reconcile_fn = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state, read_error_after_write=True))
    plan = _run(plan_fn(connector, args))

    outcome = _run(apply_fn(connector, plan))
    assert outcome.status == "outcome_unknown"
    assert outcome.vendor_ref == plan.plan_hash
    state["read_error"] = False
    reconciled = _run(reconcile_fn(connector, plan, outcome))
    assert reconciled.status == "succeeded"
    assert len(_writes(transport)) == 1


def test_policy_create_uses_explicit_absent_precondition() -> None:
    action = "upsert_policy_rules"
    args, state = _policy_state(action)
    state["current"] = None
    plan_fn, apply_fn, _ = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(_policy_routes(action, state))
    plan = _run(plan_fn(connector, args))

    assert plan.preconditions == {"current_digest": "absent"}
    assert plan.changed is True
    outcome = _run(apply_fn(connector, plan))
    assert outcome.status == "succeeded"
    assert len(_writes(transport)) == 1


def test_policy_subset_matching_ignores_array_order_but_counts_duplicates() -> None:
    action = "update_rule_severity_actions"
    args = _policy_args(action)
    first = args.rules[0].classifier_details[0]
    second = first.model_copy(update={"number_of_matches": 2})
    args.rules[0].classifier_details = [first, second]
    desired = _body(args)
    state = {"desired": desired, "current": copy.deepcopy(desired), "writes": [], "read_error": False}
    state["current"]["rules"][0]["classifier_details"].reverse()
    connector, _ = _routes_connector(_policy_routes(action, state), read_only=True)

    reordered = _run(plan_update_rule_severity_actions(connector, args))
    assert reordered.changed is False

    args.rules[0].classifier_details = [first, first]
    state["desired"] = _body(args)
    state["current"] = copy.deepcopy(desired)
    state["current"]["rules"][0]["classifier_details"] = [first.model_dump(mode="json")]
    duplicate_plan = _run(plan_update_rule_severity_actions(connector, args))
    assert duplicate_plan.changed is True


@pytest.mark.parametrize("delete_value", [None, []])
def test_exception_null_and_empty_delete_all_round_trip(delete_value: Any) -> None:
    action = "upsert_rule_exceptions"
    args = RuleExceptionsInput(parent_rule_name=_RULE_NAME, policy_type="DLP", exception_rules=delete_value)
    _, state = _policy_state(action)
    state["desired"] = _body(args)
    connector, transport = _routes_connector(_policy_routes(action, state))
    plan = _run(plan_upsert_rule_exceptions(connector, args))

    assert "exception_rules" in plan.request["body"]
    assert plan.request["body"]["exception_rules"] == delete_value
    outcome = _run(apply_upsert_rule_exceptions(connector, plan))
    assert outcome.status == "succeeded"
    assert state["writes"] == [{"parent_rule_name": _RULE_NAME, "policy_type": "DLP", "exception_rules": delete_value}]
    assert len(_writes(transport)) == 1


def test_exception_omission_does_not_delete_existing_rules() -> None:
    action = "upsert_rule_exceptions"
    _, state = _policy_state(action)
    original = copy.deepcopy(state["current"])
    args = RuleExceptionsInput(parent_rule_name=_RULE_NAME, policy_type="DLP")
    connector, transport = _routes_connector(_policy_routes(action, state), read_only=True)

    plan = _run(plan_upsert_rule_exceptions(connector, args))
    assert "exception_rules" not in plan.request["body"]
    assert plan.changed is False
    before = len(transport.requests)
    outcome = _run(apply_upsert_rule_exceptions(connector, plan))
    assert outcome.status == "no_op"
    assert len(transport.requests) == before
    assert state["current"] == original


def _incident_args(action: str) -> UpdateIncidentsArgs:
    values: dict[str, Any] = {
        "STATUS": {"value": "CLOSE"},
        "SEVERITY": {"value": "HIGH"},
        "ASSIGN_TO": {"value": "analyst-b"},
        "TAG": {"value": "reviewed"},
        "ADD_COMMENT": {"comment": "investigation note"},
        "RELEASE": {},
        "FALSE_POSITIVE": {"value": 1},
    }
    return UpdateIncidentsArgs.model_validate(
        {
            "type": "INCIDENTS",
            "action_type": action,
            "incident_keys": [{"incident_id": _INCIDENT_ID, "partition_index": _PARTITION}],
            **values[action],
        }
    )


def _incident_record(action: str, *, desired: bool = False) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": _INCIDENT_ID,
        "partition_index": _PARTITION,
        "status": "NEW",
        "severity": "LOW",
        "assigned_to": "analyst-a",
        "tag": "old-tag",
        "released_incident": False,
        "action": "AUDITED",
        "ignored_incidents": False,
        "history": [],
    }
    if desired:
        _set_incident_effect(record, _body(_incident_args(action)))
    return record


def _set_incident_effect(record: dict[str, Any], body: dict[str, Any]) -> None:
    action = body["action_type"]
    if action == "STATUS":
        record["status"] = body["value"]
    elif action == "SEVERITY":
        record["severity"] = body["value"]
    elif action == "ASSIGN_TO":
        record["assigned_to"] = body["value"]
    elif action == "TAG":
        record["tag"] = body["value"]
    elif action == "ADD_COMMENT":
        record.setdefault("history", []).append({"task_name": "ADD_COMMENT", "comments": body["comment"]})
    elif action == "RELEASE":
        record["released_incident"] = True
        record["action"] = "RELEASED"
    elif action == "FALSE_POSITIVE":
        record["ignored_incidents"] = body["value"] in {1, "1"}
    comment = body.get("comment")
    if action != "ADD_COMMENT" and comment is not None:
        record.setdefault("history", []).append({"task_name": action, "comments": comment})


def _incident_result(record: dict[str, Any]) -> dict[str, Any]:
    return {"incidents": [record], "total_count": 1, "total_returned": 1, "not_found_ids": []}


def _incident_state(action: str, *, desired: bool = False) -> tuple[UpdateIncidentsArgs, dict[str, Any]]:
    args = _incident_args(action)
    return args, {
        "desired": _body(args),
        "current": _incident_result(_incident_record(action, desired=desired)),
        "writes": [],
        "read_error": False,
    }


def _incident_routes(
    state: dict[str, Any],
    *,
    write_status: int = 200,
    update_on_write: bool = True,
    read_error_after_write: bool = False,
) -> dict[tuple[str, str], Any]:
    def read(_request: Any) -> dict[str, Any]:
        if state["read_error"]:
            return _response({"message": "read denied"}, 403)
        return _response(state["current"])

    def write(request: Any) -> dict[str, Any]:
        body = json.loads(request.content)
        state["writes"].append(body)
        if update_on_write and write_status in {200, 500}:
            _set_incident_effect(state["current"]["incidents"][0], body)
        if read_error_after_write:
            state["read_error"] = True
        if write_status == 200:
            return _empty(200)
        if write_status == 422:
            return _response({"unprocessed_ids": [str(_INCIDENT_ID), "999"]}, 422)
        return _response({"message": "ambiguous"}, write_status)

    return {("POST", _INCIDENTS_PATH): read, ("POST", _INCIDENT_UPDATE_PATH): write}


@pytest.mark.parametrize("action", ["STATUS", "SEVERITY", "ASSIGN_TO", "TAG", "ADD_COMMENT", "RELEASE", "FALSE_POSITIVE"])
def test_incident_200_empty_body_observes_each_desired_effect(action: str) -> None:
    args, state = _incident_state(action)
    connector, transport = _routes_connector(_incident_routes(state))
    plan = _run(plan_update_incidents(connector, args))

    outcome = _run(apply_update_incidents(connector, plan))

    assert outcome.status == "succeeded"
    assert outcome.result["verified_ids"] == [str(_INCIDENT_ID)]
    assert state["writes"] == [state["desired"]]
    assert len(_writes(transport)) == 1


def test_incident_plan_is_deterministic_and_read_only() -> None:
    args, state = _incident_state("STATUS")
    connector, transport = _routes_connector(_incident_routes(state), read_only=True)

    first = _run(plan_update_incidents(connector, args))
    second = _run(plan_update_incidents(connector, args))

    assert first.model_dump() == second.model_dump()
    assert first.plan_hash == second.plan_hash
    assert first.diff["current"] == {f"{_INCIDENT_ID}@{_PARTITION}": {"status": "NEW"}}
    assert _writes(transport) == []


@pytest.mark.parametrize("action", ["STATUS", "SEVERITY", "ASSIGN_TO", "TAG", "ADD_COMMENT", "RELEASE", "FALSE_POSITIVE"])
def test_incident_readable_no_op_has_no_apply_http(action: str) -> None:
    args, state = _incident_state(action, desired=True)
    connector, transport = _routes_connector(_incident_routes(state), read_only=True)
    plan = _run(plan_update_incidents(connector, args))

    assert plan.changed is False
    before = len(transport.requests)
    outcome = _run(apply_update_incidents(connector, plan))
    assert outcome.status == "no_op"
    assert len(transport.requests) == before


def test_incident_apply_rejects_stale_precondition_without_write() -> None:
    args, state = _incident_state("STATUS")
    connector, transport = _routes_connector(_incident_routes(state))
    plan = _run(plan_update_incidents(connector, args))
    state["current"]["incidents"][0]["severity"] = "MEDIUM"

    with pytest.raises(StalePlan):
        _run(apply_update_incidents(connector, plan))
    assert _writes(transport) == []


def test_incident_apply_enforces_write_enabled_before_http() -> None:
    args, state = _incident_state("STATUS")
    connector, transport = _routes_connector(_incident_routes(state))
    plan = _run(plan_update_incidents(connector, args))
    disabled = _connector(transport, write_enabled=False)
    before = len(transport.requests)

    with pytest.raises(PermissionDenied):
        _run(apply_update_incidents(disabled, plan))
    assert len(transport.requests) == before


def test_incident_mismatch_is_unverified_and_reconcile_never_posts_again() -> None:
    args, state = _incident_state("STATUS")
    connector, transport = _routes_connector(_incident_routes(state, update_on_write=False))
    plan = _run(plan_update_incidents(connector, args))

    outcome = _run(apply_update_incidents(connector, plan))
    reconciled = _run(reconcile_update_incidents(connector, plan, outcome))

    assert outcome.status == "unverified"
    assert outcome.result["unverified_ids"] == [str(_INCIDENT_ID)]
    assert reconciled.status == "unverified"
    assert len(_writes(transport)) == 1


def test_incident_ambiguous_write_reconciles_with_total_one_write() -> None:
    args, state = _incident_state("STATUS")
    connector, transport = _routes_connector(_incident_routes(state, write_status=500))
    plan = _run(plan_update_incidents(connector, args))

    outcome = _run(apply_update_incidents(connector, plan))
    reconciled = _run(reconcile_update_incidents(connector, plan, outcome))

    assert outcome.status == "outcome_unknown"
    assert outcome.vendor_ref == plan.plan_hash
    assert reconciled.status == "succeeded"
    assert len(_writes(transport)) == 1


def test_incident_read_failure_after_sent_write_is_outcome_unknown() -> None:
    args, state = _incident_state("STATUS")
    connector, transport = _routes_connector(_incident_routes(state, read_error_after_write=True))
    plan = _run(plan_update_incidents(connector, args))

    outcome = _run(apply_update_incidents(connector, plan))
    assert outcome.status == "outcome_unknown"
    assert outcome.vendor_ref == plan.plan_hash
    assert len(_writes(transport)) == 1


def test_incident_422_returns_unprocessed_ids_without_retry() -> None:
    args, state = _incident_state("STATUS")
    connector, transport = _routes_connector(_incident_routes(state, write_status=422))
    plan = _run(plan_update_incidents(connector, args))

    outcome = _run(apply_update_incidents(connector, plan))

    assert outcome.status == "failed"
    assert outcome.result["unprocessed_ids"] == [str(_INCIDENT_ID), "999"]
    assert str(_INCIDENT_ID) in (outcome.error or "")
    assert len(_writes(transport)) == 1


def test_incident_recorded_transport_proves_exact_stored_request_body() -> None:
    args = _incident_args("STATUS")
    read_request = {"type": "INCIDENTS", "ids": [_INCIDENT_ID]}
    update_body = _body(args)
    before = _incident_result(_incident_record("STATUS"))
    after = _incident_result(_incident_record("STATUS", desired=True))
    interactions = [
        {"request": {"method": "POST", "path": _REFRESH_PATH}, "response": _response(_TOKEN_RESPONSE)},
        {
            "request": {"method": "POST", "path": _INCIDENTS_PATH, "json": read_request},
            "response": _response(before),
        },
        {
            "request": {"method": "POST", "path": _INCIDENTS_PATH, "json": read_request},
            "response": _response(before),
        },
        {
            "request": {"method": "POST", "path": _INCIDENT_UPDATE_PATH, "json": update_body},
            "response": _empty(200),
        },
        {
            "request": {"method": "POST", "path": _INCIDENTS_PATH, "json": read_request},
            "response": _response(after),
        },
    ]
    transport = RecordedTransport(interactions=interactions)
    connector = _connector(transport)

    plan = _run(plan_update_incidents(connector, args))
    outcome = _run(apply_update_incidents(connector, plan))

    assert outcome.status == "succeeded"
    assert plan.request["body"] == update_body
    transport.assert_all_used()


def _event_args() -> UpdateIncidentsArgs:
    return UpdateIncidentsArgs(type="INCIDENTS", action_type="TAG", value="event-review", event_ids=[991, 992])


def test_event_id_plan_and_success_never_invent_a_read() -> None:
    args = _event_args()
    connector, transport = _routes_connector({("POST", _INCIDENT_UPDATE_PATH): _empty(200)})

    plan = _run(plan_update_incidents(connector, args))
    assert transport.requests == []
    assert plan.preconditions == {"current_digest": "unavailable"}
    assert plan.diff["current"] == "unavailable"
    assert plan.changed is True

    outcome = _run(apply_update_incidents(connector, plan))
    assert outcome.status == "succeeded"
    assert [request.url.path for request in transport.requests] == [_REFRESH_PATH, _INCIDENT_UPDATE_PATH]
    assert len(_writes(transport)) == 1


def test_event_id_ambiguity_reconciles_unverified_without_read_or_second_post() -> None:
    args = _event_args()
    connector, transport = _routes_connector(
        {("POST", _INCIDENT_UPDATE_PATH): _response({"message": "ambiguous"}, 500)}
    )
    plan = _run(plan_update_incidents(connector, args))

    outcome = _run(apply_update_incidents(connector, plan))
    before = len(transport.requests)
    reconciled = _run(reconcile_update_incidents(connector, plan, outcome))

    assert outcome.status == "outcome_unknown"
    assert reconciled.status == "unverified"
    assert len(transport.requests) == before
    assert len(_writes(transport)) == 1


def test_event_id_200_success_is_preserved_by_reconcile_without_http() -> None:
    args = _event_args()
    connector, transport = _routes_connector({("POST", _INCIDENT_UPDATE_PATH): _empty(200)})
    plan = _run(plan_update_incidents(connector, args))
    outcome = _run(apply_update_incidents(connector, plan))
    before = len(transport.requests)

    reconciled = _run(reconcile_update_incidents(connector, plan, outcome))

    assert reconciled == outcome
    assert len(transport.requests) == before


def test_incident_reconcile_keeps_ambiguous_mismatch_unverified_without_post() -> None:
    args, state = _incident_state("STATUS")
    connector, transport = _routes_connector(_incident_routes(state, write_status=500, update_on_write=False))
    plan = _run(plan_update_incidents(connector, args))
    outcome = _run(apply_update_incidents(connector, plan))

    reconciled = _run(reconcile_update_incidents(connector, plan, outcome))

    assert reconciled.status == "unverified"
    assert len(_writes(transport)) == 1


def test_policy_ambiguous_mismatch_stays_unverified_without_second_write() -> None:
    action = "update_rule_severity_actions"
    args, state = _policy_state(action)
    plan_fn, apply_fn, reconcile_fn = _POLICY_FUNCTIONS[action]
    connector, transport = _routes_connector(
        _policy_routes(action, state, write_status=500, update_on_write=False)
    )
    plan = _run(plan_fn(connector, args))

    outcome = _run(apply_fn(connector, plan))
    reconciled = _run(reconcile_fn(connector, plan, outcome))

    assert outcome.status == "outcome_unknown"
    assert reconciled.status == "unverified"
    assert len(_writes(transport)) == 1


def test_incident_malformed_422_is_failed_without_raw_response_disclosure() -> None:
    args, state = _incident_state("STATUS")
    routes = _incident_routes(state)
    routes[("POST", _INCIDENT_UPDATE_PATH)] = lambda _request: {
        "status": 422,
        "text": "{malformed-private-response-data",
    }
    connector, transport = _routes_connector(routes)
    plan = _run(plan_update_incidents(connector, args))

    outcome = _run(apply_update_incidents(connector, plan))

    assert outcome.status == "failed"
    assert "malformed-private-response-data" not in (outcome.error or "")
    assert "malformed-private-response-data" not in json.dumps(outcome.result)
    assert len(_writes(transport)) == 1
