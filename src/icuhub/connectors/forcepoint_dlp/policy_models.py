"""Forcepoint DLP 9.0 policy-management query, response, and write-body models."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__ = [
    "AllRuleExceptionsResult",
    "EnabledPoliciesArgs",
    "EnabledPoliciesResult",
    "ExceptionChannel",
    "ExceptionClassifier",
    "ExceptionClassifierDetail",
    "ExceptionClassifierDetailInput",
    "ExceptionClassifierInput",
    "ExceptionRule",
    "ExceptionRuleDestination",
    "ExceptionRuleInput",
    "ExceptionRuleSummary",
    "ExceptionSeverityAction",
    "ExceptionSeverityActionInput",
    "PolicyChannel",
    "PolicyChannelInput",
    "PolicyClassifier",
    "PolicyLevel",
    "PolicyLevelInput",
    "PolicyNameArgs",
    "PolicyOwner",
    "PolicyResource",
    "PolicyResourceInput",
    "PolicyRule",
    "PolicyRuleClassifierInput",
    "PolicyRuleInput",
    "PolicyRulesInput",
    "PolicyRulesResult",
    "PolicySeverityActionInput",
    "PolicySeverityActionResult",
    "PolicySourceDestinationInput",
    "PolicySourceDestinationResult",
    "RiskAdaptiveProtection",
    "RuleDestination",
    "RuleDestinationInput",
    "RuleExceptionDetailsResult",
    "RuleExceptionsArgs",
    "RuleExceptionsInput",
    "RuleSource",
    "RuleSourceInput",
    "SeverityActionRule",
    "SeverityActionRuleInput",
    "SeverityClassifierDetail",
    "SeverityClassifierDetailInput",
    "SourceDestinationRule",
    "SourceDestinationRuleInput",
]

_PolicyType = Literal["DLP", "DISCOVERY"]
_StringBoolean = Literal["true", "false"]
_PartsCountType = Literal["CROSS_COUNT", "INTERNAL_COUNT"]
_ConditionRelationType = Literal["AND", "OR", "CUSTOMIZED"]
_ThresholdType = Literal["CHECK_EMPTY", "CHECK_GREATER_THAN", "CHECK_IN_RANGE"]
_ThresholdCalculateType = Literal["UNIQUE", "ALL"]
_SeverityRuleType = Literal["CUMULATIVE_CONDITION", "EVERY_MATCHED_CONDITION"]
_MaxMatches = Literal["GREATEST_NUMBER", "SUM_ALL"]
_CountType = Literal["EVENTS", "UNIQUE_MATCHES", "MATCHES"]
_CountTimePeriod = Literal[
    "FIVE_MINUTES",
    "FIFTEEN_MINUTES",
    "THIRTY_MINUTES",
    "ONE_HOUR",
    "FOUR_HOURS",
    "EIGHT_HOURS",
    "TWENTY_FOUR_HOURS",
    "THREE_DAYS",
    "SEVEN_DAYS",
]
_SeverityType = Literal["LOW", "MEDIUM", "HIGH"]
_EndpointChannelMachineType = Literal["ALL_MACHINES", "ALL_MACHINES_EXCEPT_LAPTOPS", "LAPTOPS_ONLY"]
_EndpointConnectionType = Literal[
    "NONE",
    "ANYWARE",
    "CONNECTED_TO_CORPORATE_NETWORK",
    "NOT_CONNECTED_TO_CORPORATE_NETWORK",
]
_EmailMonitorDirection = Literal["INCOMING", "OUTGOING", "INTERNAL"]
_EmailMonitorDirections = _EmailMonitorDirection | list[_EmailMonitorDirection]
_ChannelType = Literal[
    "EMAIL",
    "ENDPOINT_EMAIL",
    "FTP",
    "IM",
    "HTTP",
    "HTTPS",
    "GENERIC_TEXT",
    "ENDPOINT_HTTP",
    "ENDPOINT_HTTPS",
    "NETWORK_PRINTING",
    "ENDPOINT_PRINTING",
    "ENDPOINT_APPLICATION",
    "ENDPOINT_REMOVABLE_MEDIA",
    "ENDPOINT_LAN",
    "MOBILE_AIRSYNC",
    "EFSS",
    "CASB_REAL_TIME",
    "CASB_NEAR_REAL_TIME",
]
_UserOperations = Literal[
    "FILE_UPLOADING_ATTACHING",
    "FILE_DOWNLOADING",
    "UNRECOGNIZED_FILE_SHARING",
    "EXTERNAL_FILE_SHARING",
]
_ResourceType = Literal[
    "DIRECTORY_ENTRY_USER",
    "DIRECTORY_ENTRY_GROUP",
    "DIRECTORY_ENTRY_OU",
    "CUSTOM_USER",
    "NETWORK",
    "CUSTOM_COMPUTER",
    "DOMAIN",
    "BUSINESS_UNIT",
    "APPLICATION_GROUP",
    "ONLINE_APPLICATION_GROUP",
    "PRINTER",
    "DEVICE",
    "COUNTRY",
    "URL_CATEGORY",
    "CLOUD_APPLICATION",
]
_PolicyAnalyzedField = Literal[
    "SUBJECT",
    "BODY",
    "ATTACHMENT",
    "FILE",
    "BCC",
    "CC",
    "TO",
    "FROM",
    "SENT",
    "PRIORITY",
    "CONTENT_DESCRIPTOR",
    "HTTP_HEADERS",
    "METADATA",
    "HTTP_GET",
    "AGENT_DESTINATION",
    "OTHER",
    "BY_PASS_FIELD",
    "FORENSICS",
    "FORM_DATA",
    "MIME_HEADERS",
    "MESSAGE_ID",
    "FORM_URL_ENCODED",
    "MIME_X_HEADERS",
]
_ExceptionAnalyzedField = Literal[
    "METADATA",
    "TO",
    "SUBJECT",
    "ATTACHMENT",
    "MIME_HEADERS",
    "BODY",
    "BCC",
    "CC",
    "FROM",
]


class _RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class _ResponseModel(BaseModel):
    model_config = ConfigDict(extra="allow")


def _validate_threshold_from(threshold_type: _ThresholdType, value: int | None) -> None:
    if threshold_type in {"CHECK_GREATER_THAN", "CHECK_IN_RANGE"} and value is None:
        raise ValueError(f"threshold_value_from is required for {threshold_type}")


def _validate_threshold_range(
    threshold_type: _ThresholdType,
    value_from: int | None,
    value_to: int | None,
) -> None:
    _validate_threshold_from(threshold_type, value_from)
    if threshold_type == "CHECK_IN_RANGE" and value_to is None:
        raise ValueError("threshold_value_to is required for CHECK_IN_RANGE")
    if value_from is not None and value_to is not None and value_from > value_to:
        raise ValueError("threshold_value_from must not exceed threshold_value_to")


def _validate_custom_header(analyzed_fields: Sequence[str] | None, custom_header: str | None) -> None:
    if custom_header is not None and (analyzed_fields is None or "MIME_HEADERS" not in analyzed_fields):
        raise ValueError("analyzed_custom_header requires MIME_HEADERS in analyzed_specific_fields")


def _validate_custom_expression(condition_type: _ConditionRelationType, expression: str | None) -> None:
    if condition_type == "CUSTOMIZED" and expression is None:
        raise ValueError("custom_expression is required for CUSTOMIZED conditions")


class _ExceptionEnabledFields(Protocol):
    source_enabled: _StringBoolean | None
    destination_enabled: _StringBoolean | None


def _validate_exception_enabled_fields(
    policy_type: _PolicyType,
    rules: Sequence[_ExceptionEnabledFields] | None,
) -> None:
    for rule in rules or ():
        if policy_type == "DLP":
            if rule.source_enabled is None:
                raise ValueError("source_enabled is required for DLP exception rules")
            if rule.destination_enabled is None:
                raise ValueError("destination_enabled is required for DLP exception rules")
        elif rule.source_enabled is not None or rule.destination_enabled is not None:
            raise ValueError("source_enabled and destination_enabled are valid only for DLP exception rules")


# GET operation arguments


class EnabledPoliciesArgs(_RequestModel):
    type: _PolicyType


class PolicyNameArgs(_RequestModel):
    policy_name: str = Field(alias="policyName")


class RuleExceptionsArgs(_RequestModel):
    type: _PolicyType
    rule_name: str = Field(alias="ruleName")


# GET enabled policy names


class EnabledPoliciesResult(_ResponseModel):
    enabled_policies: list[str] | None = None
    total_enabled_policies: int


# GET policy rules and classifiers


class PolicyLevel(_ResponseModel):
    level: int | float
    data_type: str


class PolicyClassifier(_ResponseModel):
    classifier_name: str
    predefined: _StringBoolean
    position: int
    threshold_type: _ThresholdType
    threshold_value_from: int | None = None
    threshold_value_to: int | None = None
    threshold_calculate_type: _ThresholdCalculateType
    analyzed_specific_fields: list[_PolicyAnalyzedField] | None = None
    analyzed_custom_header: str | None = None

    @model_validator(mode="after")
    def validate_classifier(self) -> Self:
        _validate_threshold_range(self.threshold_type, self.threshold_value_from, self.threshold_value_to)
        _validate_custom_header(self.analyzed_specific_fields, self.analyzed_custom_header)
        return self


class PolicyRule(_ResponseModel):
    rule_name: str
    description: str | None = None
    enabled: _StringBoolean
    parts_count_type: _PartsCountType
    condition_relation_type: _ConditionRelationType
    custom_expression: str | None = None
    classifiers: list[PolicyClassifier]

    @model_validator(mode="after")
    def validate_condition(self) -> Self:
        _validate_custom_expression(self.condition_relation_type, self.custom_expression)
        return self


class PolicyOwner(_ResponseModel):
    email: str
    admin: _StringBoolean


class PolicyRulesResult(_ResponseModel):
    policy_name: str
    description: str | None = None
    predefined_policy: _StringBoolean
    predefined_policy_name: str | None = None
    dlp_version: str
    policy_level: PolicyLevel
    rules: list[PolicyRule]
    owners: list[PolicyOwner] | None = None


# GET rule severity and action


class SeverityClassifierDetail(_ResponseModel):
    selected: _StringBoolean
    number_of_matches: str | int
    severity_type: _SeverityType
    action_plan: str


class RiskAdaptiveProtection(_ResponseModel):
    risk_level: Literal[1, 2, 3, 4, 5]
    action_plan: str


class SeverityActionRule(_ResponseModel):
    rule_name: str
    type: _SeverityRuleType
    max_matches: _MaxMatches
    count_type: _CountType | None = None
    count_time_period: _CountTimePeriod | None = None
    count_time_period_window: _CountTimePeriod | None = None
    classifier_details: list[SeverityClassifierDetail]
    risk_adaptive_protection_enabled: _StringBoolean
    risk_adaptive_protection: RiskAdaptiveProtection | None = None

    @model_validator(mode="after")
    def validate_cumulative_condition(self) -> Self:
        if self.type == "CUMULATIVE_CONDITION":
            for field_name in ("count_type", "count_time_period", "count_time_period_window"):
                if getattr(self, field_name) is None:
                    raise ValueError(f"{field_name} is required for CUMULATIVE_CONDITION")
        if self.risk_adaptive_protection_enabled == "false" and self.risk_adaptive_protection is not None:
            raise ValueError("risk_adaptive_protection requires risk_adaptive_protection_enabled='true'")
        return self


class PolicySeverityActionResult(_ResponseModel):
    policy_name: str
    rules: list[SeverityActionRule]


# GET rule source and destination


class PolicyResource(_ResponseModel):
    resource_name: str
    type: _ResourceType
    include: _StringBoolean


class PolicyChannel(_ResponseModel):
    channel_type: _ChannelType
    enabled: _StringBoolean
    user_operations: _UserOperations | None = None
    resources: list[PolicyResource] | None = None


class RuleSource(_ResponseModel):
    endpoint_channel_machine_type: _EndpointChannelMachineType
    endpoint_connection_type: _EndpointConnectionType
    resources: list[PolicyResource] | None = None


class RuleDestination(_ResponseModel):
    email_monitor_directions: _EmailMonitorDirections | None = None
    channels: list[PolicyChannel]


class SourceDestinationRule(_ResponseModel):
    rule_name: str
    rule_source: RuleSource
    rule_destination: RuleDestination


class PolicySourceDestinationResult(_ResponseModel):
    policy_name: str
    rules: list[SourceDestinationRule]


# GET all rule exceptions


class ExceptionRuleSummary(_ResponseModel):
    policy_name: str
    rule_name: str
    exception_rule_names: list[str]


class AllRuleExceptionsResult(_ResponseModel):
    exception_rules: list[ExceptionRuleSummary] | None = None
    number_of_exception_rules: int


# GET rule exception details


class ExceptionClassifier(_ResponseModel):
    classifier_name: str
    predefined: _StringBoolean
    position: int
    threshold_type: _ThresholdType
    threshold_value_from: int | None = None
    threshold_value_to: int | None = None
    threshold_calculate_type: _ThresholdCalculateType
    analyzed_specific_fields: list[_ExceptionAnalyzedField] | None = None
    analyzed_custom_header: str | None = None

    @model_validator(mode="after")
    def validate_classifier(self) -> Self:
        _validate_threshold_range(self.threshold_type, self.threshold_value_from, self.threshold_value_to)
        _validate_custom_header(self.analyzed_specific_fields, self.analyzed_custom_header)
        return self


class ExceptionClassifierDetail(_ResponseModel):
    selected: _StringBoolean
    number_of_matches: int
    severity_type: _SeverityType
    action_plan: str


class ExceptionSeverityAction(_ResponseModel):
    max_matches: _MaxMatches
    classifier_details: list[ExceptionClassifierDetail]


class ExceptionChannel(_ResponseModel):
    channel_type: _ChannelType
    enabled: _StringBoolean
    user_operations: _UserOperations | None = None
    resources: list[PolicyResource]


class ExceptionRuleDestination(_ResponseModel):
    email_monitor_directions: _EmailMonitorDirections | None = None
    channels: list[ExceptionChannel]


class ExceptionRule(_ResponseModel):
    exception_rule_name: str
    description: str | None = None
    enabled: _StringBoolean
    parts_count_type: _PartsCountType
    condition_relation_type: _ConditionRelationType
    custom_expression: str | None = None
    condition_enabled: _StringBoolean
    source_enabled: _StringBoolean | None = None
    destination_enabled: _StringBoolean | None = None
    classifiers: list[ExceptionClassifier]
    severity_action: ExceptionSeverityAction
    # The published example omits these objects despite their response-table Y markers.
    rule_source: RuleSource | None = None
    rule_destination: ExceptionRuleDestination | None = None

    @model_validator(mode="after")
    def validate_condition(self) -> Self:
        _validate_custom_expression(self.condition_relation_type, self.custom_expression)
        return self


class RuleExceptionDetailsResult(_ResponseModel):
    parent_rule_name: str
    policy_type: _PolicyType
    exception_rules: list[ExceptionRule] | None = None

    @model_validator(mode="after")
    def validate_policy_fields(self) -> Self:
        _validate_exception_enabled_fields(self.policy_type, self.exception_rules)
        return self


# POST policy rules and classifiers


class PolicyLevelInput(_RequestModel):
    level: int | float
    data_type: str


class PolicyRuleClassifierInput(_RequestModel):
    classifier_name: str
    predefined: _StringBoolean
    position: int
    threshold_type: _ThresholdType
    threshold_value_from: int | None = None
    threshold_calculate_type: _ThresholdCalculateType

    @model_validator(mode="after")
    def validate_classifier(self) -> Self:
        _validate_threshold_from(self.threshold_type, self.threshold_value_from)
        return self


class PolicyRuleInput(_RequestModel):
    rule_name: str
    enabled: _StringBoolean
    parts_count_type: _PartsCountType
    condition_relation_type: _ConditionRelationType
    classifiers: list[PolicyRuleClassifierInput]


class PolicyRulesInput(_RequestModel):
    policy_name: str
    description: str | None = None
    predefined_policy: _StringBoolean
    dlp_version: str
    policy_level: PolicyLevelInput
    rules: list[PolicyRuleInput]


# POST rule severity and action


class SeverityClassifierDetailInput(_RequestModel):
    selected: _StringBoolean
    number_of_matches: str | int
    severity_type: _SeverityType
    action_plan: str


class SeverityActionRuleInput(_RequestModel):
    rule_name: str
    type: _SeverityRuleType
    max_matches: _MaxMatches
    classifier_details: list[SeverityClassifierDetailInput]
    risk_adaptive_protection_enabled: _StringBoolean


class PolicySeverityActionInput(_RequestModel):
    policy_name: str
    rules: list[SeverityActionRuleInput]


# POST rule source and destination


class PolicyResourceInput(_RequestModel):
    resource_name: str
    type: _ResourceType
    include: _StringBoolean


class PolicyChannelInput(_RequestModel):
    channel_type: _ChannelType
    enabled: _StringBoolean
    user_operations: _UserOperations | None = None
    resources: list[PolicyResourceInput] | None = None


class RuleSourceInput(_RequestModel):
    endpoint_channel_machine_type: _EndpointChannelMachineType
    endpoint_connection_type: _EndpointConnectionType
    resources: list[PolicyResourceInput] | None = None


class RuleDestinationInput(_RequestModel):
    email_monitor_directions: _EmailMonitorDirections | None = None
    channels: list[PolicyChannelInput]


class SourceDestinationRuleInput(_RequestModel):
    rule_name: str
    rule_source: RuleSourceInput
    rule_destination: RuleDestinationInput


class PolicySourceDestinationInput(_RequestModel):
    policy_name: str
    rules: list[SourceDestinationRuleInput]


# POST rule exceptions


class ExceptionClassifierInput(_RequestModel):
    classifier_name: str
    predefined: _StringBoolean
    position: int
    threshold_type: _ThresholdType
    threshold_value_from: int | None = None
    threshold_value_to: int | None = None
    threshold_calculate_type: _ThresholdCalculateType
    analyzed_specific_fields: list[_ExceptionAnalyzedField] | None = None
    analyzed_custom_header: str | None = None

    @model_validator(mode="after")
    def validate_classifier(self) -> Self:
        _validate_threshold_range(self.threshold_type, self.threshold_value_from, self.threshold_value_to)
        _validate_custom_header(self.analyzed_specific_fields, self.analyzed_custom_header)
        return self


class ExceptionClassifierDetailInput(_RequestModel):
    selected: _StringBoolean
    number_of_matches: int
    severity_type: _SeverityType
    action_plan: str


class ExceptionSeverityActionInput(_RequestModel):
    max_matches: _MaxMatches
    classifier_details: list[ExceptionClassifierDetailInput]


class ExceptionRuleInput(_RequestModel):
    exception_rule_name: str
    description: str | None = None
    enabled: _StringBoolean
    parts_count_type: _PartsCountType
    condition_relation_type: _ConditionRelationType
    condition_enabled: _StringBoolean
    source_enabled: _StringBoolean | None = None
    destination_enabled: _StringBoolean | None = None
    classifiers: list[ExceptionClassifierInput]
    # The official example and child schema define this object, but its requiredness is undocumented.
    severity_action: ExceptionSeverityActionInput | None = None


class RuleExceptionsInput(_RequestModel):
    parent_rule_name: str
    policy_type: _PolicyType
    exception_rules: list[ExceptionRuleInput] | None = None

    @model_validator(mode="after")
    def validate_policy_fields(self) -> Self:
        _validate_exception_enabled_fields(self.policy_type, self.exception_rules)
        return self

    def model_dump(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Keep an explicitly supplied null deletion marker with ``exclude_none=True``."""
        payload = super().model_dump(*args, **kwargs)
        if (
            kwargs.get("exclude_none", False)
            and self.exception_rules is None
            and "exception_rules" in self.model_fields_set
        ):
            payload["exception_rules"] = None
        return payload
