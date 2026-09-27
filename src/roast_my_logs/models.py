"""Shared data models used across discovery, classification, and reporting.

These are plain dataclasses (not Pydantic) because they're passed between
internal functions, not across an MCP tool boundary — the Pydantic models
that validate actual tool inputs live next to each tool in server.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class ServiceArchetype(str, Enum):
    """How a service's traffic is shaped, which determines which cost-cutting
    phase (Trim / Refine / Distill) carries most of the savings."""

    REQUEST_RESPONSE = "request_response"
    EVENT_DRIVEN = "event_driven"
    SCHEDULED = "scheduled"
    HYBRID = "hybrid"
    UNKNOWN = "unknown"


class Phase(str, Enum):
    """The three independently-approved change phases, cheapest/lowest-risk
    first."""

    TRIM = "trim"       # config-only, no source changes
    REFINE = "refine"   # line-level source changes
    DISTILL = "distill"  # architectural: many lines -> one canonical log


class Verdict(str, Enum):
    """Outcome of classifying a single log statement against the rules
    engine. First matching rule wins; UNKNOWN_KEEP is the conservative
    default when nothing else matches."""

    KEEP = "keep"
    PROMOTE_WARN = "promote_warn"
    PROMOTE_ERROR = "promote_error"
    DEMOTE_DEBUG = "demote_debug"
    DROP_DUPLICATE = "drop_duplicate"
    DROP_DEAD_CODE = "drop_dead_code"
    AGGREGATE_LOOP = "aggregate_loop"
    REDACT_AND_RESIZE = "redact_and_resize"
    SUPPRESS_AT_CONFIG = "suppress_at_config"
    CONFIG_FIX_DUPLICATE_FIELD = "config_fix_duplicate_field"
    FLAG_FOR_HUMAN_REVIEW = "flag_for_human_review"
    SUPPRESS_STACK_TRACE = "suppress_stack_trace"
    MERGE_CANDIDATE = "merge_candidate"
    DEMOTE_OR_DROP_LOW_VALUE = "demote_or_drop_low_value"
    UNKNOWN_KEEP = "unknown_keep"


class SafetyLabel(str, Enum):
    """Operational-safety cross-check outcome for a proposed change. Never
    left "unverified" — if the check can't run, it defaults to BLOCKED."""

    CLEAR = "clear"
    BLOCKED = "blocked"
    INFORMATIONAL_GAP = "informational_gap"  # kept at high severity, nothing monitors it


@dataclass
class LogStatement:
    """One matched log emission site, from any of the four discovery scan
    passes (explicit call site, framework annotation, log-line pattern,
    third-party library)."""

    file_path: str
    line_number: int
    raw_text: str
    current_level: Optional[str] = None
    source: str = "explicit_call_site"  # explicit_call_site | framework_annotation | pattern | third_party
    is_loop_body: bool = False
    has_sensitive_data_pattern: bool = False
    is_duplicate_within_flow: bool = False
    is_dead_code: bool = False
    is_stack_trace_on_handled_path: bool = False
    covered_by_tracing: bool = False
    is_business_audit_event: bool = False
    signals_recoverable_problem: bool = False
    signals_hard_failure: bool = False
    payload_size_bytes: Optional[int] = None


@dataclass
class ClassificationResult:
    statement: LogStatement
    verdict: Verdict
    phase: Optional[Phase]
    reason: str


@dataclass
class SafetyCheck:
    target_description: str  # e.g. "demote handler.py:42 to DEBUG"
    label: SafetyLabel
    matched_alerts: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class CostAnchor:
    """A cost/volume read, always sourced — never a guessed $/GB figure."""

    source: str  # e.g. "splunk_licenser_usage"
    window_start: str
    window_end: str
    total_bytes: int
    query_ref: str
    is_stale: bool = False


@dataclass
class DiscoveryResult:
    language: Optional[str] = None
    logging_framework: Optional[str] = None
    archetype: ServiceArchetype = ServiceArchetype.UNKNOWN
    has_tracing: bool = False
    tracing_library: Optional[str] = None
    duplicate_field_config_bug: bool = False
    existing_redaction_helpers: list[str] = field(default_factory=list)
    log_statements: list[LogStatement] = field(default_factory=list)
    entry_points: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
