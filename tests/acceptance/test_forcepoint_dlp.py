"""Opt-in Forcepoint DLP live acceptance with separately governed destructive writes.

Read parameters are ``incident_type``, ``from_date``, ``to_date``, ``policy_name``,
``rule_name``, and optional ``policy_type`` (DLP by default). Each write uses the exact
vendor-shaped mapping in ``params`` named by its test; no target or body is synthesized.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx2

from icuhub.connectors.forcepoint_dlp import ForcepointDlp
from icuhub.connectors.forcepoint_dlp.models import GetIncidentsArgs, UpdateIncidentsArgs
from icuhub.connectors.forcepoint_dlp.policy_models import (
    EnabledPoliciesArgs,
    PolicyNameArgs,
    PolicyRulesInput,
    PolicySeverityActionInput,
    PolicySourceDestinationInput,
    RuleExceptionsArgs,
    RuleExceptionsInput,
)
from icuhub.kit.testing import collect_stream, make_connector

ACCEPTANCE_KIND = "forcepoint_dlp"
_APPLY_OUTCOMES = {"succeeded", "no_op", "outcome_unknown"}
_WRITE_PATHS = (
    "/dlp/rest/v1/incidents/update",
    "/dlp/rest/v1/policy/rules",
    "/dlp/rest/v1/policy/rules/severity-action",
    "/dlp/rest/v1/policy/rules/source-destination",
    "/dlp/rest/v1/policy/rules/exceptions",
)


class _WriteTrackingTransport(httpx2.AsyncBaseTransport):
    """Real HTTP transport that counts vendor mutations to prove reconcile is read-only."""

    def __init__(self) -> None:
        self._delegate = httpx2.AsyncHTTPTransport()
        self.write_count = 0

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        if any(request.url.path.endswith(path) for path in _WRITE_PATHS):
            self.write_count += 1
        return await self._delegate.handle_async_request(request)


def _connector(acceptance, transport: httpx2.AsyncBaseTransport | None = None) -> ForcepointDlp:
    config = {**acceptance.config, "write_enabled": acceptance.allow_writes}
    return make_connector(  # type: ignore[return-value]
        ForcepointDlp,
        config,
        transport or httpx2.AsyncHTTPTransport(),
        acceptance.secrets,
    )


def _not_evaluated(acceptance, check: str, parameter: str) -> None:
    acceptance.record(check, True, f"not_evaluated: set acceptance.params.{parameter}")


def test_health(acceptance) -> None:
    report = asyncio.run(_connector(acceptance).check())
    passed = report.status == "healthy"
    acceptance.record("health", passed, report.status)
    assert passed


def test_enabled_policies(acceptance) -> None:
    connector = _connector(acceptance)
    for policy_type in ("DLP", "DISCOVERY"):
        result = asyncio.run(connector.list_enabled_policies(EnabledPoliciesArgs(type=policy_type)))
        count = len(result.enabled_policies or ())
        passed = result.total_enabled_policies == count
        acceptance.record(
            f"list_enabled_policies_{policy_type.lower()}",
            passed,
            f"{count} enabled policies",
        )
        assert passed


def test_get_incidents_and_stream(acceptance) -> None:
    required = ("incident_type", "from_date", "to_date")
    missing = [name for name in required if acceptance.params.get(name) is None]
    if missing:
        acceptance.record(
            "get_incidents",
            True,
            f"not_evaluated: set acceptance.params.{', acceptance.params.'.join(missing)}",
        )
    else:
        connector = _connector(acceptance)
        args = GetIncidentsArgs(
            type=acceptance.params["incident_type"],
            from_date=acceptance.params["from_date"],
            to_date=acceptance.params["to_date"],
        )
        result = asyncio.run(connector.get_incidents(args))
        acceptance.record("get_incidents", True, f"{len(result.incidents)} incidents")

    batches = collect_stream(_connector(acceptance), "incidents", mode="full")
    record_count = sum(len(batch.records) for batch in batches)
    passed = bool(batches) and all(batch.complete for batch in batches)
    acceptance.record("incidents_stream", passed, f"{record_count} incident records")
    assert passed


def test_policy_reads(acceptance) -> None:
    connector = _connector(acceptance)
    policy_name = acceptance.params.get("policy_name")
    rule_name = acceptance.params.get("rule_name")
    policy_type = acceptance.params.get("policy_type", "DLP")

    all_exceptions = asyncio.run(connector.list_rule_exceptions(EnabledPoliciesArgs(type=policy_type)))
    count = len(all_exceptions.exception_rules or ())
    passed = all_exceptions.number_of_exception_rules == count
    acceptance.record("list_rule_exceptions", passed, f"{count} parent rules")
    assert passed

    if policy_name is None:
        for check in ("get_policy_rules", "get_rule_severity_actions", "get_rule_source_destinations"):
            _not_evaluated(acceptance, check, "policy_name")
    else:
        args = PolicyNameArgs(policyName=policy_name)
        rules = asyncio.run(connector.get_policy_rules(args))
        acceptance.record("get_policy_rules", True, f"{len(rules.rules)} rules")
        severity = asyncio.run(connector.get_rule_severity_actions(args))
        acceptance.record("get_rule_severity_actions", True, f"{len(severity.rules)} rules")
        source_destination = asyncio.run(connector.get_rule_source_destinations(args))
        acceptance.record(
            "get_rule_source_destinations",
            True,
            f"{len(source_destination.rules)} rules",
        )

    if rule_name is None:
        _not_evaluated(acceptance, "get_rule_exception_details", "rule_name")
        return
    details = asyncio.run(
        connector.get_rule_exception_details(
            RuleExceptionsArgs(type=policy_type, ruleName=rule_name),
        )
    )
    acceptance.record(
        "get_rule_exception_details",
        True,
        f"{len(details.exception_rules or ())} exception rules",
    )


def _incident_read_back(connector: ForcepointDlp, args: UpdateIncidentsArgs) -> bool | None:
    if args.incident_keys is None:
        return None
    result = asyncio.run(
        connector.get_incidents(
            GetIncidentsArgs(
                type=args.type,
                ids=[key.incident_id for key in args.incident_keys],
            )
        )
    )
    actual = {str(incident.id) for incident in result.incidents if incident.id is not None}
    expected = {str(key.incident_id) for key in args.incident_keys}
    return expected <= actual


def _read_back(connector: ForcepointDlp, name: str, args: Any) -> bool | None:
    if name == "update_incidents":
        return _incident_read_back(connector, args)
    if name == "upsert_policy_rules":
        result = asyncio.run(connector.get_policy_rules(PolicyNameArgs(policyName=args.policy_name)))
        return result.policy_name == args.policy_name
    if name == "update_rule_severity_actions":
        result = asyncio.run(
            connector.get_rule_severity_actions(PolicyNameArgs(policyName=args.policy_name))
        )
        return result.policy_name == args.policy_name
    if name == "update_rule_source_destinations":
        result = asyncio.run(
            connector.get_rule_source_destinations(PolicyNameArgs(policyName=args.policy_name))
        )
        return result.policy_name == args.policy_name
    if name == "upsert_rule_exceptions":
        result = asyncio.run(
            connector.get_rule_exception_details(
                RuleExceptionsArgs(type=args.policy_type, ruleName=args.parent_rule_name)
            )
        )
        return (
            result.parent_rule_name == args.parent_rule_name
            and result.policy_type == args.policy_type
        )
    raise AssertionError(f"no read-back defined for {name}")


def _exercise_write(acceptance, name: str, parameter: str, model: type[Any]) -> None:
    payload = acceptance.params.get(parameter)
    if payload is None:
        _not_evaluated(acceptance, name, parameter)
        return
    acceptance.require_writes()

    transport = _WriteTrackingTransport()
    connector = _connector(acceptance, transport)
    args = model.model_validate(payload)
    plan = asyncio.run(getattr(connector, f"plan_{name}")(args))
    outcome = asyncio.run(getattr(connector, f"{name}_apply")(plan))
    apply_passed = outcome.status in _APPLY_OUTCOMES
    acceptance.record(f"{name}_apply", apply_passed, outcome.status, changed=plan.changed)
    assert apply_passed

    writes_after_apply = transport.write_count
    settled = asyncio.run(getattr(connector, f"{name}_reconcile")(plan, outcome))
    read_back = _read_back(connector, name, args)
    no_resend = transport.write_count == writes_after_apply
    acceptance.record(f"{name}_reconcile_read_only", no_resend, f"{transport.write_count} total writes")
    assert no_resend

    if read_back is None:
        acceptance.record(
            f"{name}_read_back",
            True,
            "not_evaluated: event-ID updates have no authoritative direct incident read",
        )
    else:
        acceptance.record(f"{name}_read_back", read_back, "connector read-back")
        assert read_back

    # Event-ID updates may remain genuinely unverifiable; every keyed/policy write must settle.
    unknown_allowed = name == "update_incidents" and args.incident_keys is None
    expected = _APPLY_OUTCOMES if unknown_allowed else {"succeeded", "no_op"}
    settled_passed = settled.status in expected
    acceptance.record(f"{name}_reconcile", settled_passed, settled.status)
    assert settled_passed


def test_update_incidents_write(acceptance) -> None:
    _exercise_write(acceptance, "update_incidents", "incident_update", UpdateIncidentsArgs)


def test_upsert_policy_rules_write(acceptance) -> None:
    _exercise_write(acceptance, "upsert_policy_rules", "policy_rules", PolicyRulesInput)


def test_update_rule_severity_actions_write(acceptance) -> None:
    _exercise_write(
        acceptance,
        "update_rule_severity_actions",
        "policy_severity_action",
        PolicySeverityActionInput,
    )


def test_update_rule_source_destinations_write(acceptance) -> None:
    _exercise_write(
        acceptance,
        "update_rule_source_destinations",
        "policy_source_destination",
        PolicySourceDestinationInput,
    )


def test_upsert_rule_exceptions_write(acceptance) -> None:
    _exercise_write(acceptance, "upsert_rule_exceptions", "rule_exceptions", RuleExceptionsInput)
