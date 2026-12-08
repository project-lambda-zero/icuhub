"""Deterministic Forcepoint DLP incident and policy action lifecycles.

Every apply performs at most one vendor write. Policy success is established by the
corresponding GET; incident-key updates use Get Incidents ID mode. Reconciliation
only reads and never constructs or sends another write.
"""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any, Literal, cast

from pydantic import ValidationError

from icuhub.kit import (
    ActionOutcome,
    ActionPlan,
    AuthFailed,
    Conflict,
    NotFound,
    OutcomeUnknown,
    PermissionDenied,
    RateLimited,
    StalePlan,
    TransientVendorError,
    VendorContractError,
)

from .models import GetIncidentsArgs, IncidentListResult, IncidentType, IncidentUpdateResult, UpdateIncidentsArgs
from .policy_models import (
    PolicyNameArgs,
    PolicyRulesInput,
    PolicySeverityActionInput,
    PolicySourceDestinationInput,
    RuleExceptionsArgs,
    RuleExceptionsInput,
)

if TYPE_CHECKING:
    from .connector import ForcepointDlp

__all__ = [
    "apply_update_incidents",
    "apply_update_rule_severity_actions",
    "apply_update_rule_source_destinations",
    "apply_upsert_policy_rules",
    "apply_upsert_rule_exceptions",
    "plan_update_incidents",
    "plan_update_rule_severity_actions",
    "plan_update_rule_source_destinations",
    "plan_upsert_policy_rules",
    "plan_upsert_rule_exceptions",
    "reconcile_update_incidents",
    "reconcile_update_rule_severity_actions",
    "reconcile_update_rule_source_destinations",
    "reconcile_upsert_policy_rules",
    "reconcile_upsert_rule_exceptions",
]

_INCIDENT_UPDATE_PATH = "/dlp/rest/v1/incidents/update"
_POLICY_PATHS = {
    "upsert_policy_rules": "/dlp/rest/v1/policy/rules",
    "update_rule_severity_actions": "/dlp/rest/v1/policy/rules/severity-action",
    "update_rule_source_destinations": "/dlp/rest/v1/policy/rules/source-destination",
    "upsert_rule_exceptions": "/dlp/rest/v1/policy/rules/exceptions",
}
_ABSENT = "absent"
_UNAVAILABLE = "unavailable"
_AMBIGUOUS_WRITE = (OutcomeUnknown, TransientVendorError, RateLimited)
_REJECTED_WRITE = (AuthFailed, Conflict, NotFound, PermissionDenied, VendorContractError)
_READ_ERRORS = (*_AMBIGUOUS_WRITE, *_REJECTED_WRITE)

_PolicyAction = Literal[
    "upsert_policy_rules",
    "update_rule_severity_actions",
    "update_rule_source_destinations",
    "upsert_rule_exceptions",
]
_PolicyArgs = PolicyRulesInput | PolicySeverityActionInput | PolicySourceDestinationInput | RuleExceptionsInput


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical(value: Any) -> Any:
    """Canonicalize mappings and treat arrays as multisets, retaining duplicates."""
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, list):
        items = [_canonical(item) for item in value]
        return sorted(items, key=_json)
    return value


def _digest(value: Any) -> str:
    return hashlib.sha256(_json(_canonical(value)).encode("utf-8")).hexdigest()


def _natural_key(conn: ForcepointDlp, action: str, target_ref: str, body: dict[str, Any]) -> str:
    material = {
        "tenant_id": conn.ctx.tenant_id,
        "connection_id": conn.ctx.connection_id,
        "action": action,
        "target_ref": target_ref,
        "desired": body,
    }
    return _digest(material)


def _model_dump(model: Any, *, exclude_none: bool) -> dict[str, Any]:
    return model.model_dump(mode="json", by_alias=True, exclude_none=exclude_none)


def _desired_subset(desired: Any, current: Any) -> bool:
    """Match a desired subtree without array-order coupling or duplicate collapsing.

    Non-empty arrays are desired multisets: every desired entry must match a distinct
    current entry. An empty desired array instead requires an empty current array so
    clear/delete-all requests cannot be mistaken for no-ops.
    """
    if isinstance(desired, dict):
        if not isinstance(current, dict):
            return False
        return all(key in current and _desired_subset(value, current[key]) for key, value in desired.items())
    if isinstance(desired, list):
        if not isinstance(current, list):
            return False
        if not desired:
            return not current
        consumed: set[int] = set()
        for wanted in desired:
            for index, candidate in enumerate(current):
                if index not in consumed and _desired_subset(wanted, candidate):
                    consumed.add(index)
                    break
            else:
                return False
        return True
    return desired == current


def _policy_matches(action: _PolicyAction, desired: dict[str, Any], current: dict[str, Any]) -> bool:
    if action == "upsert_rule_exceptions" and "exception_rules" in desired:
        rules = desired["exception_rules"]
        if rules is None or rules == []:
            # The API defines both null and [] as delete-all. Either null or an
            # empty array on GET proves the resulting empty state.
            remainder = {key: value for key, value in desired.items() if key != "exception_rules"}
            return current.get("exception_rules") in (None, []) and _desired_subset(remainder, current)
    return _desired_subset(desired, current)


def _require_write(conn: ForcepointDlp) -> None:
    if not conn.config.write_enabled:
        raise PermissionDenied("write", "Forcepoint DLP writes require write_enabled on this connection")


def _unknown(plan: ActionPlan, error: str) -> ActionOutcome:
    return ActionOutcome(status="outcome_unknown", vendor_ref=plan.plan_hash, error=error)


def _policy_target(action: _PolicyAction, args: _PolicyArgs) -> str:
    if isinstance(args, RuleExceptionsInput):
        return f"{args.policy_type}:rule:{args.parent_rule_name}:exceptions"
    suffix = {
        "upsert_policy_rules": "rules",
        "update_rule_severity_actions": "severity-action",
        "update_rule_source_destinations": "source-destination",
    }[action]
    return f"policy:{args.policy_name}:{suffix}"


def _policy_read_back(args: _PolicyArgs) -> dict[str, Any]:
    if isinstance(args, RuleExceptionsInput):
        return {"type": args.policy_type, "rule_name": args.parent_rule_name}
    return {"policy_name": args.policy_name}


async def _read_policy(conn: ForcepointDlp, action: _PolicyAction, read_back: dict[str, Any]) -> Any:
    if action == "upsert_rule_exceptions":
        return await conn.get_rule_exception_details(
            RuleExceptionsArgs(type=read_back["type"], ruleName=read_back["rule_name"])
        )
    args = PolicyNameArgs(policyName=read_back["policy_name"])
    if action == "upsert_policy_rules":
        return await conn.get_policy_rules(args)
    if action == "update_rule_severity_actions":
        return await conn.get_rule_severity_actions(args)
    return await conn.get_rule_source_destinations(args)


def _current_policy_digest(current: Any) -> tuple[dict[str, Any] | None, str]:
    if current is None:
        return None, _ABSENT
    payload = _model_dump(current, exclude_none=False)
    return payload, _digest(payload)


async def _plan_policy(conn: ForcepointDlp, action: _PolicyAction, args: _PolicyArgs) -> ActionPlan:
    body = _model_dump(args, exclude_none=True)
    read_back = _policy_read_back(args)
    try:
        current_model = await _read_policy(conn, action, read_back)
    except NotFound:
        if action != "upsert_policy_rules":
            raise
        current_model = None
    current, current_digest = _current_policy_digest(current_model)
    target_ref = _policy_target(action, args)
    changed = current is None or not _policy_matches(action, body, current)
    return ActionPlan(
        action=action,
        target_ref=target_ref,
        diff={"desired_body": body},
        preconditions={"current_digest": current_digest},
        idempotency_key=_natural_key(conn, action, target_ref, body),
        changed=changed,
        request={"path": _POLICY_PATHS[action], "body": body, "read_back": read_back},
    )


async def _recheck_policy(conn: ForcepointDlp, plan: ActionPlan) -> None:
    expected = plan.preconditions["current_digest"]
    try:
        current = await _read_policy(conn, cast(_PolicyAction, plan.action), plan.request["read_back"])
    except NotFound:
        if expected != _ABSENT:
            raise StalePlan(f"{plan.target_ref} is no longer present") from None
        current = None
    _, actual = _current_policy_digest(current)
    if actual != expected:
        raise StalePlan(f"{plan.target_ref} current-state digest changed after planning")


def _partial_success(plan: ActionPlan) -> ActionOutcome:
    return ActionOutcome(
        status="unverified",
        vendor_ref=plan.target_ref,
        result={"vendor_status": 206, "partial_success": True},
        error="Forcepoint reported partial success; the desired state is not verified",
    )


def _policy_mismatch(plan: ActionPlan, outcome: ActionOutcome | None = None) -> ActionOutcome:
    if outcome is not None and outcome.status == "failed":
        return ActionOutcome(
            status="failed",
            vendor_ref=plan.target_ref,
            error="policy read-back does not contain the complete desired state",
        )
    return ActionOutcome(
        status="unverified",
        vendor_ref=plan.target_ref,
        error="policy read-back does not yet contain the complete desired state",
    )


async def _policy_read_back_outcome(
    conn: ForcepointDlp,
    plan: ActionPlan,
    *,
    prior: ActionOutcome | None = None,
) -> ActionOutcome:
    try:
        current_model = await _read_policy(conn, cast(_PolicyAction, plan.action), plan.request["read_back"])
    except _READ_ERRORS as exc:
        return _unknown(plan, f"policy read-back failed after the write: {exc}")
    current, current_digest = _current_policy_digest(current_model)
    if current is not None and _policy_matches(
        cast(_PolicyAction, plan.action), plan.request["body"], current
    ):
        if prior is not None and prior.result.get("vendor_status") == 206:
            return ActionOutcome(
                status="unverified",
                vendor_ref=plan.target_ref,
                result={
                    "vendor_status": 206,
                    "partial_success": True,
                    "desired_state_observed": True,
                    "current_digest": current_digest,
                },
                error="Forcepoint partial success remains unverified even when the desired subset is readable",
            )
        status = "no_op" if not plan.changed else "succeeded"
        return ActionOutcome(
            status=status,
            vendor_ref=plan.target_ref,
            result={"verified": True, "current_digest": current_digest},
        )
    return _policy_mismatch(plan, prior)


async def _apply_policy(conn: ForcepointDlp, plan: ActionPlan) -> ActionOutcome:
    _require_write(conn)
    if not plan.changed:
        return ActionOutcome(status="no_op", vendor_ref=plan.target_ref)

    # This read is deliberately adjacent to the one permitted write. No retry or
    # re-planning is attempted if the approved precondition is stale.
    await _recheck_policy(conn, plan)
    try:
        response = await conn._post_policy_write(plan.request["path"], plan.request["body"])
    except _AMBIGUOUS_WRITE as exc:
        return _unknown(plan, str(exc))
    except NotFound as exc:
        return ActionOutcome(status="failed", vendor_ref=plan.target_ref, error=str(exc))
    except _REJECTED_WRITE as exc:
        return ActionOutcome(status="failed", vendor_ref=plan.target_ref, error=str(exc))

    if response.status == 206:
        return _partial_success(plan)
    if response.status == 420:
        return ActionOutcome(
            status="failed", vendor_ref=plan.target_ref, error="Forcepoint policy resource was not found"
        )
    if response.status != 201:
        return _unknown(plan, f"unexpected policy write status {response.status}")
    return await _policy_read_back_outcome(conn, plan)


async def _reconcile_policy(conn: ForcepointDlp, plan: ActionPlan, outcome: ActionOutcome) -> ActionOutcome:
    return await _policy_read_back_outcome(conn, plan, prior=outcome)


async def plan_upsert_policy_rules(conn: ForcepointDlp, args: PolicyRulesInput) -> ActionPlan:
    return await _plan_policy(conn, "upsert_policy_rules", args)


async def apply_upsert_policy_rules(conn: ForcepointDlp, plan: ActionPlan) -> ActionOutcome:
    return await _apply_policy(conn, plan)


async def reconcile_upsert_policy_rules(
    conn: ForcepointDlp, plan: ActionPlan, outcome: ActionOutcome
) -> ActionOutcome:
    return await _reconcile_policy(conn, plan, outcome)


async def plan_update_rule_severity_actions(conn: ForcepointDlp, args: PolicySeverityActionInput) -> ActionPlan:
    return await _plan_policy(conn, "update_rule_severity_actions", args)


async def apply_update_rule_severity_actions(conn: ForcepointDlp, plan: ActionPlan) -> ActionOutcome:
    return await _apply_policy(conn, plan)


async def reconcile_update_rule_severity_actions(
    conn: ForcepointDlp, plan: ActionPlan, outcome: ActionOutcome
) -> ActionOutcome:
    return await _reconcile_policy(conn, plan, outcome)


async def plan_update_rule_source_destinations(
    conn: ForcepointDlp, args: PolicySourceDestinationInput
) -> ActionPlan:
    return await _plan_policy(conn, "update_rule_source_destinations", args)


async def apply_update_rule_source_destinations(conn: ForcepointDlp, plan: ActionPlan) -> ActionOutcome:
    return await _apply_policy(conn, plan)


async def reconcile_update_rule_source_destinations(
    conn: ForcepointDlp, plan: ActionPlan, outcome: ActionOutcome
) -> ActionOutcome:
    return await _reconcile_policy(conn, plan, outcome)


async def plan_upsert_rule_exceptions(conn: ForcepointDlp, args: RuleExceptionsInput) -> ActionPlan:
    return await _plan_policy(conn, "upsert_rule_exceptions", args)


async def apply_upsert_rule_exceptions(conn: ForcepointDlp, plan: ActionPlan) -> ActionOutcome:
    return await _apply_policy(conn, plan)


async def reconcile_upsert_rule_exceptions(
    conn: ForcepointDlp, plan: ActionPlan, outcome: ActionOutcome
) -> ActionOutcome:
    return await _reconcile_policy(conn, plan, outcome)


# Incident updates


def _incident_ids(args: UpdateIncidentsArgs) -> list[int | str]:
    if args.incident_keys is not None:
        return [key.incident_id for key in args.incident_keys]
    return list(args.event_ids or ())


def _incident_target_ref(args: UpdateIncidentsArgs) -> str:
    mode = "incident-keys" if args.incident_keys is not None else "event-ids"
    ids = sorted(str(value) for value in _incident_ids(args))
    return f"{args.type}:{mode}:{','.join(ids)}"


async def _get_incidents_by_id(
    conn: ForcepointDlp, incident_type: IncidentType, ids: list[int | str]
) -> IncidentListResult:
    return await conn.get_incidents(GetIncidentsArgs(type=incident_type, ids=ids))


def _incident_current_digest(current: IncidentListResult) -> str:
    return _digest(_model_dump(current, exclude_none=False))


def _key_matches_record(key: dict[str, Any], record: Any) -> bool:
    if record.id is None or str(record.id) != str(key["incident_id"]):
        return False
    partition = key.get("partition_index")
    return partition is None or record.partition_index == partition


def _comment_observed(record: Any, comment: str) -> bool:
    return any(entry.comments == comment for entry in record.history or ())


def _incident_effect_observed(record: Any, body: dict[str, Any]) -> bool:
    action = body["action_type"]
    value = body.get("value")
    if action == "STATUS":
        primary = record.status == value
    elif action == "SEVERITY":
        primary = record.severity == value
    elif action == "ASSIGN_TO":
        primary = record.assigned_to == value
    elif action == "TAG":
        primary = record.tag == value
    elif action == "ADD_COMMENT":
        primary = _comment_observed(record, body["comment"])
    elif action == "RELEASE":
        primary = record.released_incident is True or record.action == "RELEASED"
    elif action == "FALSE_POSITIVE":
        primary = record.ignored_incidents is (str(value) == "1")
    else:
        return False
    comment = body.get("comment")
    if primary and action != "ADD_COMMENT" and comment is not None:
        return _comment_observed(record, comment)
    return primary


def _incident_projection(record: Any, action: str, comment: str | None) -> dict[str, Any]:
    if action == "STATUS":
        return {"status": record.status}
    if action == "SEVERITY":
        return {"severity": record.severity}
    if action == "ASSIGN_TO":
        return {"assigned_to": record.assigned_to}
    if action == "TAG":
        return {"tag": record.tag}
    if action == "FALSE_POSITIVE":
        return {"ignored_incidents": record.ignored_incidents}
    if action == "RELEASE":
        return {"released_incident": record.released_incident, "action": record.action}
    comments = [entry.comments for entry in record.history or () if entry.comments is not None]
    projection: dict[str, Any] = {"comments": comments}
    if action == "ADD_COMMENT":
        return projection
    primary = _incident_projection(record, action, None)
    primary.update(projection if comment is not None else {})
    return primary


def _incident_unverified_keys(records: list[Any], keys: list[dict[str, Any]], body: dict[str, Any]) -> list[str]:
    unresolved: list[str] = []
    for key in keys:
        candidates = [record for record in records if _key_matches_record(key, record)]
        if not any(_incident_effect_observed(record, body) for record in candidates):
            unresolved.append(str(key["incident_id"]))
    return unresolved


def _incident_current_diff(records: list[Any], keys: list[dict[str, Any]], body: dict[str, Any]) -> dict[str, Any]:
    action = body["action_type"]
    comment = body.get("comment")
    result: dict[str, Any] = {}
    for key in keys:
        candidates = [record for record in records if _key_matches_record(key, record)]
        label = str(key["incident_id"])
        if key.get("partition_index") is not None:
            label += f"@{key['partition_index']}"
        result[label] = (
            _incident_projection(candidates[0], action, comment) if candidates else None
        )
    return result


async def plan_update_incidents(conn: ForcepointDlp, args: UpdateIncidentsArgs) -> ActionPlan:
    body = _model_dump(args, exclude_none=True)
    target_ref = _incident_target_ref(args)
    ids = _incident_ids(args)
    if args.incident_keys is not None:
        current = await _get_incidents_by_id(conn, args.type, ids)
        current_digest = _incident_current_digest(current)
        keys = [key.model_dump(mode="json", exclude_none=True) for key in args.incident_keys]
        changed = bool(_incident_unverified_keys(current.incidents, keys, body))
        current_diff: Any = _incident_current_diff(current.incidents, keys, body)
        read_back: dict[str, Any] = {"mode": "incident_keys", "type": args.type, "ids": ids}
    else:
        # Event IDs have no documented direct multi-ID Get Incidents read. Do not
        # substitute a broad date/filter search or assert a synthetic empty state.
        current_digest = _UNAVAILABLE
        changed = True
        current_diff = _UNAVAILABLE
        read_back = {"mode": "event_ids", "type": args.type}
    return ActionPlan(
        action="update_incidents",
        target_ref=target_ref,
        diff={"desired_body": body, "current": current_diff},
        preconditions={"current_digest": current_digest},
        idempotency_key=_natural_key(conn, "update_incidents", target_ref, body),
        changed=changed,
        request={"path": _INCIDENT_UPDATE_PATH, "body": body, "read_back": read_back},
    )


def _incident_read_keys(plan: ActionPlan) -> list[dict[str, Any]]:
    return list(plan.request["body"].get("incident_keys") or ())


def _incident_readback_outcome(
    plan: ActionPlan,
    current: IncidentListResult,
    *,
    prior: ActionOutcome | None = None,
) -> ActionOutcome:
    keys = _incident_read_keys(plan)
    unresolved = _incident_unverified_keys(current.incidents, keys, plan.request["body"])
    if not unresolved:
        return ActionOutcome(
            status="no_op" if not plan.changed else "succeeded",
            vendor_ref=plan.target_ref,
            result={"verified_ids": sorted(str(key["incident_id"]) for key in keys)},
        )
    error = "incident read-back did not observe the desired effect for IDs: " + ", ".join(unresolved)
    if prior is not None and prior.status == "failed":
        return ActionOutcome(
            status="failed", vendor_ref=plan.target_ref, result={"unverified_ids": unresolved}, error=error
        )
    return ActionOutcome(
        status="unverified", vendor_ref=plan.target_ref, result={"unverified_ids": unresolved}, error=error
    )


async def _read_incident_outcome(
    conn: ForcepointDlp,
    plan: ActionPlan,
    *,
    prior: ActionOutcome | None = None,
) -> ActionOutcome:
    read_back = plan.request["read_back"]
    try:
        current = await _get_incidents_by_id(conn, read_back["type"], read_back["ids"])
    except _READ_ERRORS as exc:
        return _unknown(plan, f"incident read-back failed after the write: {exc}")
    return _incident_readback_outcome(plan, current, prior=prior)


def _unprocessed_ids(response: Any) -> list[int | str]:
    try:
        return list(IncidentUpdateResult.model_validate(response.json()).unprocessed_ids)
    except (ValidationError, VendorContractError) as exc:
        raise VendorContractError("422 Update Incidents response has invalid unprocessed_ids") from exc


async def apply_update_incidents(conn: ForcepointDlp, plan: ActionPlan) -> ActionOutcome:
    _require_write(conn)
    if not plan.changed:
        return ActionOutcome(status="no_op", vendor_ref=plan.target_ref)

    read_back = plan.request["read_back"]
    if read_back["mode"] == "incident_keys":
        current = await _get_incidents_by_id(conn, read_back["type"], read_back["ids"])
        actual = _incident_current_digest(current)
        if actual != plan.preconditions["current_digest"]:
            raise StalePlan("incident current-state digest changed after planning")

    try:
        response = await conn._post_incident_update(plan.request["body"])
    except _AMBIGUOUS_WRITE as exc:
        return _unknown(plan, str(exc))
    except _REJECTED_WRITE as exc:
        return ActionOutcome(status="failed", vendor_ref=plan.target_ref, error=str(exc))

    if response.status == 422:
        try:
            ids = _unprocessed_ids(response)
        except VendorContractError as exc:
            return ActionOutcome(status="failed", vendor_ref=plan.target_ref, error=str(exc))
        return ActionOutcome(
            status="failed",
            vendor_ref=plan.target_ref,
            result={"unprocessed_ids": ids},
            error="Forcepoint did not process incident IDs: " + ", ".join(str(value) for value in ids),
        )
    if response.status != 200:
        return _unknown(plan, f"unexpected incident write status {response.status}")
    if read_back["mode"] == "event_ids":
        # The documented empty 200 is the only success evidence available for
        # event-ID mode; there is deliberately no fabricated read-back request.
        return ActionOutcome(
            status="succeeded", vendor_ref=plan.target_ref, result={"vendor_status": 200}
        )
    return await _read_incident_outcome(conn, plan)


async def reconcile_update_incidents(
    conn: ForcepointDlp, plan: ActionPlan, outcome: ActionOutcome
) -> ActionOutcome:
    if plan.request["read_back"]["mode"] == "event_ids":
        if outcome.status in {"succeeded", "failed"}:
            return outcome
        return ActionOutcome(
            status="unverified",
            vendor_ref=plan.plan_hash,
            error="event-ID update has no direct read-back and no documented 200 success was recorded",
        )
    return await _read_incident_outcome(conn, plan, prior=outcome)
