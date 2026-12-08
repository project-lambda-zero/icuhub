"""Forcepoint DLP 9.0 Manager REST connector (F-131, F-132).

The vendor publishes fixed workflow lifetimes (one-day refresh tokens and 15-minute
access tokens) but does not document the units of the returned expiration fields. The
fields are therefore validated for presence and positive numeric values, while session
expiry is derived only from the documented workflow lifetimes and the context clock.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any, ClassVar, Literal, TypeVar, cast
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from icuhub.kit.auth import SessionLogin
from icuhub.kit.connector import Connector, action, mapper, operation, stream
from icuhub.kit.errors import (
    AuthFailed,
    BudgetExhausted,
    ConfigError,
    ConnectorError,
    NotFound,
    PermissionDenied,
    VendorContractError,
)
from icuhub.kit.http import HttpResult
from icuhub.kit.types import (
    CapabilityHealth,
    ConnectorConfig,
    HealthReport,
    MapContext,
    RawBatch,
    Scope,
    Target,
)

from . import actions
from .mappers import map_incident
from .models import (
    ForcepointDlpConfig,
    ForcepointIncident,
    ForcepointIncidentCursor,
    GetIncidentsArgs,
    IncidentListResult,
    UpdateIncidentsArgs,
)
from .policy_models import (
    AllRuleExceptionsResult,
    EnabledPoliciesArgs,
    EnabledPoliciesResult,
    PolicyNameArgs,
    PolicyRulesInput,
    PolicyRulesResult,
    PolicySeverityActionInput,
    PolicySeverityActionResult,
    PolicySourceDestinationInput,
    PolicySourceDestinationResult,
    RuleExceptionDetailsResult,
    RuleExceptionsArgs,
    RuleExceptionsInput,
)

__all__ = ["ForcepointDlp"]

_API_ROOT = "/dlp/rest/v1"
_REFRESH_TOKEN_PATH = f"{_API_ROOT}/auth/refresh-token"
_ACCESS_TOKEN_PATH = f"{_API_ROOT}/auth/access-token"
_INCIDENTS_PATH = f"{_API_ROOT}/incidents"
_INCIDENT_UPDATE_PATH = f"{_API_ROOT}/incidents/update"
_ENABLED_POLICIES_PATH = f"{_API_ROOT}/policy/enabled-names"
_POLICY_RULES_PATH = f"{_API_ROOT}/policy/rules"
_SEVERITY_ACTION_PATH = f"{_API_ROOT}/policy/rules/severity-action"
_SOURCE_DESTINATION_PATH = f"{_API_ROOT}/policy/rules/source-destination"
_ALL_EXCEPTIONS_PATH = f"{_API_ROOT}/policy/rules/exceptions/all"
_EXCEPTION_DETAILS_PATH = f"{_API_ROOT}/policy/rules/exceptions"
_JSON_HEADERS = {"Content-Type": "application/json"}
_ACCESS_TTL = timedelta(minutes=15)
_REFRESH_TTL = timedelta(days=1)
_ACCESS_EXPIRY_SKEW = timedelta(minutes=1)
_REFRESH_EXPIRY_SKEW = timedelta(minutes=5)
_MAX_INCIDENTS = 10_000
_VENDOR_DATE_FORMAT = "%d/%m/%Y %H:%M:%S"

_ModelT = TypeVar("_ModelT", bound=BaseModel)


class _TokenResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    access_token: str = Field(min_length=1)
    access_expires_in: int | float
    token_type: Literal["JWT"]

    @field_validator("access_expires_in", mode="before")
    @classmethod
    def _validate_access_ttl(cls, value: Any) -> Any:
        if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
            raise ValueError("access_expires_in must be a positive number")
        return value


class _RefreshTokenResponse(_TokenResponse):
    refresh_token: str = Field(min_length=1)
    refresh_expires_in: int | float

    @field_validator("refresh_expires_in", mode="before")
    @classmethod
    def _validate_refresh_ttl(cls, value: Any) -> Any:
        if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
            raise ValueError("refresh_expires_in must be a positive number")
        return value


def _parse_response(model: type[_ModelT], result: HttpResult, label: str) -> _ModelT:
    """Parse a vendor JSON object without reflecting response values into errors."""
    try:
        payload = result.json()
    except ValueError:
        raise VendorContractError(f"Forcepoint {label} response is not JSON") from None
    if not isinstance(payload, dict):
        raise VendorContractError(f"Forcepoint {label} response is not a JSON object")
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        # ValidationError stringification includes input values. Token responses contain
        # credentials, and incident/policy payloads can contain sensitive customer data.
        raise VendorContractError(
            f"Forcepoint {label} response does not match its contract ({len(exc.errors())} errors)"
        ) from None


def _validate_incident_counts(result: IncidentListResult) -> IncidentListResult:
    returned = len(result.incidents)
    if returned > _MAX_INCIDENTS or (
        result.total_returned is not None and result.total_returned > _MAX_INCIDENTS
    ):
        raise VendorContractError("Forcepoint incident response exceeds the documented 10,000-row maximum")
    if result.total_returned is not None and result.total_returned != returned:
        raise VendorContractError("Forcepoint incident total_returned does not match the incidents array")
    effective_returned = result.total_returned if result.total_returned is not None else returned
    if result.total_count is not None and result.total_count < effective_returned:
        raise VendorContractError("Forcepoint incident total_count is smaller than total_returned")
    # total_count may legitimately exceed total_returned for this on-demand operation.
    # The stream applies the stricter complete-retrieval rule before advancing a cursor.
    return result


def _validate_enabled_policy_count(result: EnabledPoliciesResult) -> EnabledPoliciesResult:
    if result.enabled_policies is not None and result.total_enabled_policies != len(result.enabled_policies):
        raise VendorContractError("Forcepoint enabled-policy count does not match the returned names")
    return result


def _validate_exception_count(result: AllRuleExceptionsResult) -> AllRuleExceptionsResult:
    if result.exception_rules is not None and result.number_of_exception_rules != len(result.exception_rules):
        raise VendorContractError("Forcepoint exception-rule count does not match the returned rules")
    return result


def _manager_incident_time(incident: ForcepointIncident, timezone: tzinfo) -> datetime | None:
    value = incident.incident_time
    if value is None:
        return None
    try:
        local = datetime.strptime(value, _VENDOR_DATE_FORMAT)
    except ValueError:
        return None
    return local.replace(tzinfo=timezone).astimezone(UTC)


class ForcepointDlp(Connector):
    """Forcepoint DLP and Discovery incident search, ingestion, and policy reads."""

    kind: ClassVar[str] = "forcepoint_dlp"
    version: ClassVar[str] = "0.1.0"
    display_name: ClassVar[str] = "Forcepoint DLP"
    support: ClassVar[Literal["core", "community", "archived"]] = "core"
    config_model: ClassVar[type[ConnectorConfig]] = ForcepointDlpConfig
    auth_modes: ClassVar[tuple[str, ...]] = ("SessionLogin",)
    capabilities: ClassVar[tuple[str, ...]] = ("FindingSource", "TelemetrySearch", "Enforcer")
    flows: ClassVar[tuple[str, ...]] = ("F-131", "F-132")
    scopes: ClassVar[tuple[Scope, ...]] = (
        Scope(
            name="incident_read",
            probe="POST /dlp/rest/v1/incidents with one incident ID",
            required_by=("FindingSource", "TelemetrySearch"),
        ),
        Scope(
            name="policy_read",
            probe="GET /dlp/rest/v1/policy/enabled-names?type=<policy type>",
            required_by=("Enforcer",),
        ),
        Scope(
            name="incident_write",
            probe="Not probed: POST /dlp/rest/v1/incidents/update mutates incidents",
            required_by=("Enforcer",),
        ),
        Scope(
            name="policy_write",
            probe="Not probed: policy import POSTs mutate enforcement",
            required_by=("Enforcer",),
        ),
    )
    plan_safe_post_paths: ClassVar[tuple[str, ...]] = (
        _REFRESH_TOKEN_PATH,
        _ACCESS_TOKEN_PATH,
        _INCIDENTS_PATH,
    )

    def _config(self) -> ForcepointDlpConfig:
        if not isinstance(self.config, ForcepointDlpConfig):
            raise ConfigError("Forcepoint DLP connector requires ForcepointDlpConfig")
        return self.config

    async def build_auth(self) -> SessionLogin:
        cfg = self._config()
        # The actual model deliberately keeps username as an ordinary identifier and
        # password as an opaque SecretRef. Only the password enters the secret broker.
        username = cfg.username
        password = (await self.ctx.secrets.resolve(cfg.password)).decode("utf-8")
        refresh_token: str | None = None
        refresh_expires_at: datetime | None = None

        async def full_login() -> tuple[str, str, datetime]:
            nonlocal refresh_token, refresh_expires_at
            result = await self.http.request(
                "POST",
                _REFRESH_TOKEN_PATH,
                headers={"username": username, "password": password},
                idempotency="non_idempotent",
                expected=(200, 401, 403),
                authenticate=False,
            )
            if result.status in (401, 403):
                raise AuthFailed("Forcepoint DLP rejected the application administrator credentials")
            tokens = _parse_response(_RefreshTokenResponse, result, "refresh-token")
            issued_at = self.ctx.clock()
            refresh_token = tokens.refresh_token
            refresh_expires_at = issued_at + _REFRESH_TTL - _REFRESH_EXPIRY_SKEW
            return (
                "Authorization",
                f"Bearer {tokens.access_token}",
                issued_at + _ACCESS_TTL - _ACCESS_EXPIRY_SKEW,
            )

        async def login() -> tuple[str, str, datetime]:
            now = self.ctx.clock()
            if (
                refresh_token is not None
                and refresh_expires_at is not None
                and now < refresh_expires_at
            ):
                result = await self.http.request(
                    "POST",
                    _ACCESS_TOKEN_PATH,
                    headers={"refresh-token": f"Bearer {refresh_token}"},
                    idempotency="non_idempotent",
                    expected=(200, 401, 403),
                    authenticate=False,
                )
                if result.status == 200:
                    tokens = _parse_response(_TokenResponse, result, "access-token")
                    return (
                        "Authorization",
                        f"Bearer {tokens.access_token}",
                        now + _ACCESS_TTL - _ACCESS_EXPIRY_SKEW,
                    )
                # A rejected refresh token is an authentication event, not a vendor
                # permission failure. Obtain both tokens through one fresh full login.
            return await full_login()

        return SessionLogin(login=login, clock=self.ctx.clock)

    @operation(
        "get_incidents",
        classification="read",
        capability="TelemetrySearch",
        input_model=GetIncidentsArgs,
        output_model=IncidentListResult,
        egress_class="internal",
    )
    async def get_incidents(self, args: GetIncidentsArgs) -> IncidentListResult:
        result = await self.http.request(
            "POST",
            _INCIDENTS_PATH,
            json=args.model_dump(mode="json", exclude_none=True, exclude_unset=True),
            headers=_JSON_HEADERS,
            idempotency="safe_read",
            expected=(200, 420),
        )
        parsed = _parse_response(IncidentListResult, result, "incident list")
        if result.status == 420:
            if (
                parsed.incidents
                or parsed.total_count not in (None, 0)
                or parsed.total_returned not in (None, 0)
            ):
                raise VendorContractError("Forcepoint 420 incident response is not empty")
            parsed = parsed.model_copy(
                update={
                    "total_count": 0 if parsed.total_count is None else parsed.total_count,
                    "total_returned": 0 if parsed.total_returned is None else parsed.total_returned,
                }
            )
        return _validate_incident_counts(parsed)

    @operation(
        "list_enabled_policies",
        classification="read",
        capability="Enforcer",
        input_model=EnabledPoliciesArgs,
        output_model=EnabledPoliciesResult,
        egress_class="internal",
    )
    async def list_enabled_policies(self, args: EnabledPoliciesArgs) -> EnabledPoliciesResult:
        result = await self.http.request(
            "GET",
            _ENABLED_POLICIES_PATH,
            params=args.model_dump(mode="json", by_alias=True, exclude_none=True),
            headers=_JSON_HEADERS,
            expected=(200, 420),
        )
        if result.status == 420:
            return EnabledPoliciesResult(enabled_policies=[], total_enabled_policies=0)
        return _validate_enabled_policy_count(_parse_response(EnabledPoliciesResult, result, "enabled policies"))

    @operation(
        "get_policy_rules",
        classification="read",
        capability="Enforcer",
        input_model=PolicyNameArgs,
        output_model=PolicyRulesResult,
        egress_class="internal",
    )
    async def get_policy_rules(self, args: PolicyNameArgs) -> PolicyRulesResult:
        result = await self.http.request(
            "GET",
            _POLICY_RULES_PATH,
            params=args.model_dump(mode="json", by_alias=True, exclude_none=True),
            headers=_JSON_HEADERS,
            expected=(200, 420),
        )
        if result.status == 420:
            raise NotFound("Forcepoint policy rules were not found")
        return _parse_response(PolicyRulesResult, result, "policy rules")

    @operation(
        "get_rule_severity_actions",
        classification="read",
        capability="Enforcer",
        input_model=PolicyNameArgs,
        output_model=PolicySeverityActionResult,
        egress_class="internal",
    )
    async def get_rule_severity_actions(self, args: PolicyNameArgs) -> PolicySeverityActionResult:
        result = await self.http.request(
            "GET",
            _SEVERITY_ACTION_PATH,
            params=args.model_dump(mode="json", by_alias=True, exclude_none=True),
            headers=_JSON_HEADERS,
            expected=(200, 420),
        )
        if result.status == 420:
            raise NotFound("Forcepoint rule severity/action data was not found")
        return _parse_response(PolicySeverityActionResult, result, "rule severity/action")

    @operation(
        "get_rule_source_destinations",
        classification="read",
        capability="Enforcer",
        input_model=PolicyNameArgs,
        output_model=PolicySourceDestinationResult,
        egress_class="internal",
    )
    async def get_rule_source_destinations(self, args: PolicyNameArgs) -> PolicySourceDestinationResult:
        result = await self.http.request(
            "GET",
            _SOURCE_DESTINATION_PATH,
            params=args.model_dump(mode="json", by_alias=True, exclude_none=True),
            headers=_JSON_HEADERS,
            expected=(200, 420),
        )
        if result.status == 420:
            raise NotFound("Forcepoint rule source/destination data was not found")
        return _parse_response(PolicySourceDestinationResult, result, "rule source/destination")

    @operation(
        "list_rule_exceptions",
        classification="read",
        capability="Enforcer",
        input_model=EnabledPoliciesArgs,
        output_model=AllRuleExceptionsResult,
        egress_class="internal",
    )
    async def list_rule_exceptions(self, args: EnabledPoliciesArgs) -> AllRuleExceptionsResult:
        result = await self.http.request(
            "GET",
            _ALL_EXCEPTIONS_PATH,
            params=args.model_dump(mode="json", by_alias=True, exclude_none=True),
            headers=_JSON_HEADERS,
            expected=(200, 420),
        )
        if result.status == 420:
            return AllRuleExceptionsResult(exception_rules=[], number_of_exception_rules=0)
        return _validate_exception_count(_parse_response(AllRuleExceptionsResult, result, "rule exception list"))

    @operation(
        "get_rule_exception_details",
        classification="read",
        capability="Enforcer",
        input_model=RuleExceptionsArgs,
        output_model=RuleExceptionDetailsResult,
        egress_class="internal",
    )
    async def get_rule_exception_details(self, args: RuleExceptionsArgs) -> RuleExceptionDetailsResult:
        result = await self.http.request(
            "GET",
            _EXCEPTION_DETAILS_PATH,
            params=args.model_dump(mode="json", by_alias=True, exclude_none=True),
            headers=_JSON_HEADERS,
            expected=(200, 420),
        )
        if result.status == 420:
            raise NotFound("Forcepoint rule exception details were not found")
        return _parse_response(RuleExceptionDetailsResult, result, "rule exception details")

    async def _post_policy_write(self, path: str, body: dict[str, Any]) -> HttpResult:
        """Send one approved policy import exactly as serialized in its stored plan."""
        if not self._config().write_enabled:
            raise PermissionDenied("Forcepoint DLP policy writes are disabled for this connection")
        result = await self.http.request(
            "POST",
            path,
            json=body,
            headers=_JSON_HEADERS,
            idempotency="non_idempotent",
            expected=(201, 206, 420),
        )
        if result.status == 420:
            raise NotFound("Forcepoint policy write target was not found")
        return result

    async def _post_incident_update(self, body: dict[str, Any]) -> HttpResult:
        """Send one approved incident update exactly as serialized in its stored plan."""
        if not self._config().write_enabled:
            raise PermissionDenied("Forcepoint DLP incident writes are disabled for this connection")
        return await self.http.request(
            "POST",
            _INCIDENT_UPDATE_PATH,
            json=body,
            headers=_JSON_HEADERS,
            idempotency="non_idempotent",
            expected=(200, 422),
        )

    plan_update_incidents = action(
        "update_incidents",
        classification="destructive",
        capability="Enforcer",
        input_model=UpdateIncidentsArgs,
        idempotency="natural_key",
    )(actions.plan_update_incidents)
    update_incidents_apply = plan_update_incidents.apply(actions.apply_update_incidents)
    update_incidents_reconcile = plan_update_incidents.reconcile(actions.reconcile_update_incidents)

    plan_upsert_policy_rules = action(
        "upsert_policy_rules",
        classification="destructive",
        capability="Enforcer",
        input_model=PolicyRulesInput,
        idempotency="natural_key",
    )(actions.plan_upsert_policy_rules)
    upsert_policy_rules_apply = plan_upsert_policy_rules.apply(actions.apply_upsert_policy_rules)
    upsert_policy_rules_reconcile = plan_upsert_policy_rules.reconcile(actions.reconcile_upsert_policy_rules)

    plan_update_rule_severity_actions = action(
        "update_rule_severity_actions",
        classification="destructive",
        capability="Enforcer",
        input_model=PolicySeverityActionInput,
        idempotency="natural_key",
    )(actions.plan_update_rule_severity_actions)
    update_rule_severity_actions_apply = plan_update_rule_severity_actions.apply(
        actions.apply_update_rule_severity_actions
    )
    update_rule_severity_actions_reconcile = plan_update_rule_severity_actions.reconcile(
        actions.reconcile_update_rule_severity_actions
    )

    plan_update_rule_source_destinations = action(
        "update_rule_source_destinations",
        classification="destructive",
        capability="Enforcer",
        input_model=PolicySourceDestinationInput,
        idempotency="natural_key",
    )(actions.plan_update_rule_source_destinations)
    update_rule_source_destinations_apply = plan_update_rule_source_destinations.apply(
        actions.apply_update_rule_source_destinations
    )
    update_rule_source_destinations_reconcile = plan_update_rule_source_destinations.reconcile(
        actions.reconcile_update_rule_source_destinations
    )

    plan_upsert_rule_exceptions = action(
        "upsert_rule_exceptions",
        classification="destructive",
        capability="Enforcer",
        input_model=RuleExceptionsInput,
        idempotency="natural_key",
    )(actions.plan_upsert_rule_exceptions)
    upsert_rule_exceptions_apply = plan_upsert_rule_exceptions.apply(actions.apply_upsert_rule_exceptions)
    upsert_rule_exceptions_reconcile = plan_upsert_rule_exceptions.reconcile(
        actions.reconcile_upsert_rule_exceptions
    )

    @stream(
        "incidents",
        cursor=ForcepointIncidentCursor,
        capability="FindingSource",
        ocsf_class=2006,
        modes=("incremental", "full"),
        requires_target=False,
    )
    async def incidents(
        self, target: Target | None, checkpoint: Any, mode: str
    ) -> AsyncIterator[RawBatch]:
        del target  # Incident retrieval is connection-wide.
        cfg = self._config()
        now = self.ctx.clock()
        if now.utcoffset() is None:
            raise ConfigError("Forcepoint incident stream requires an aware context clock")
        now = now.astimezone(UTC)
        committed = (
            checkpoint
            if isinstance(checkpoint, ForcepointIncidentCursor)
            else ForcepointIncidentCursor(ts=None)
        )
        if committed.ts is not None and committed.ts.utcoffset() is None:
            raise VendorContractError("Forcepoint incident checkpoint timestamp must be timezone-aware")
        committed = committed.model_copy(
            update={
                "ts": committed.ts.astimezone(UTC) if committed.ts is not None else None,
                "overlap_s": cfg.overlap_s,
            }
        )
        window_start = committed.window_start() if mode == "incremental" else None
        if window_start is None:
            window_start = now - timedelta(days=cfg.initial_lookback_days)
        timezone = UTC if cfg.manager_timezone == "UTC" else ZoneInfo(cfg.manager_timezone)
        args = GetIncidentsArgs(
            type=cfg.incident_type,
            from_date=window_start.astimezone(timezone).strftime(_VENDOR_DATE_FORMAT),
            to_date=now.astimezone(timezone).strftime(_VENDOR_DATE_FORMAT),
            sort_by="INSERT_DATE",
        )
        result = await self.get_incidents(args)
        if result.total_count is None or result.total_returned is None:
            raise VendorContractError("Forcepoint incident stream requires both response count fields")
        if result.total_count > result.total_returned:
            raise BudgetExhausted(
                "Forcepoint incident result is truncated and the vendor provides no continuation API"
            )

        records: list[dict[str, Any]] = []
        stamped: list[tuple[datetime, str]] = []
        for incident in result.incidents:
            occurred_at = _manager_incident_time(incident, timezone)
            incident_id = str(incident.id) if incident.id is not None else None
            if mode == "incremental" and occurred_at is not None and incident_id is not None:
                if occurred_at < window_start or committed.is_duplicate(occurred_at, incident_id):
                    continue
            raw = incident.model_dump(mode="json", exclude_unset=True)
            raw["incident_type"] = cfg.incident_type
            records.append(raw)
            if occurred_at is not None and incident_id is not None:
                stamped.append((occurred_at, incident_id))

        discovered = committed
        if stamped:
            discovered = cast(
                ForcepointIncidentCursor,
                committed.advance(stamped, ts_of=lambda row: row[0], id_of=lambda row: row[1]),
            )
        # Exactly one closing batch is emitted after all validation and de-duplication.
        # Any transport, contract, or cap failure therefore leaves the committed cursor untouched.
        yield RawBatch(records=records, checkpoint=discovered, complete=True)

    @mapper("incidents", version=1)
    def map_incident_record(self, raw: dict[str, Any], ctx: MapContext) -> list[Any]:
        return [map_incident(raw, ctx)]

    async def check(self) -> HealthReport:
        capabilities: dict[str, CapabilityHealth] = {}
        status: Literal["healthy", "degraded", "failing"] = "healthy"
        cfg = self._config()
        policy_type = "DLP" if cfg.incident_type == "INCIDENTS" else "DISCOVERY"

        try:
            await self.list_enabled_policies(EnabledPoliciesArgs(type=policy_type))
            capabilities["Enforcer"] = CapabilityHealth(status="healthy")
        except AuthFailed:
            capabilities["Enforcer"] = CapabilityHealth(status="failing", reason="AuthFailed")
            status = "failing"
        except PermissionDenied:
            capabilities["Enforcer"] = CapabilityHealth(status="not_evaluated", reason="PermissionDenied")
            status = "degraded"
        except ConnectorError as exc:
            capabilities["Enforcer"] = CapabilityHealth(status="degraded", reason=type(exc).__name__)
            status = "degraded"

        try:
            await self.get_incidents(GetIncidentsArgs(type=cfg.incident_type, ids=[1]))
            health = CapabilityHealth(status="healthy")
            capabilities["FindingSource"] = health
            capabilities["TelemetrySearch"] = health.model_copy()
        except AuthFailed:
            health = CapabilityHealth(status="failing", reason="AuthFailed")
            capabilities["FindingSource"] = health
            capabilities["TelemetrySearch"] = health.model_copy()
            status = "failing"
        except PermissionDenied:
            health = CapabilityHealth(status="not_evaluated", reason="PermissionDenied")
            capabilities["FindingSource"] = health
            capabilities["TelemetrySearch"] = health.model_copy()
            if status != "failing":
                status = "degraded"
        except ConnectorError as exc:
            health = CapabilityHealth(status="degraded", reason=type(exc).__name__)
            capabilities["FindingSource"] = health
            capabilities["TelemetrySearch"] = health.model_copy()
            if status != "failing":
                status = "degraded"

        return HealthReport(
            status=status,
            capabilities=capabilities,
            detail={
                "incident_write": "not_evaluated",
                "policy_write": "not_evaluated",
                "write_probe_reason": "write probes would mutate Forcepoint manager state",
            },
        )
