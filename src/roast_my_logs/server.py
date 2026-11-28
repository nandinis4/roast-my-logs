#!/usr/bin/env python3
"""roast_my_logs MCP server.

Exposes the log-cost-optimization pipeline as composable MCP tools rather
than one all-or-nothing "run everything" command, so a caller can use just
the pieces they trust — e.g. classify log statements from a local repo with
no credentials at all, without ever supplying a Splunk token.

Read-only by default: nothing here edits source code or opens a pull
request. That's a deliberate v1 scope decision, not a missing feature —
see the README for why.

Transport: stdio (local, single-client). Run with `roast-my-logs` after
installing, or `python -m roast_my_logs.server` from a checkout.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Optional

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, ConfigDict, Field

from .discovery import discover_service
from .models import LogStatement, ServiceArchetype
from .providers.splunk import SplunkClient, SplunkConfig, SplunkAuthError, SplunkUnreachableError, is_cost_anchor_stale
from .report import QueryLedgerEntry, ReportInput, generate_html_report
from .rules_engine import classify_log_statements
from .safety import check_operational_safety, find_informational_gaps
from .verify import BaselineAlertResult, verify_post_change

mcp = MCPServer("roast_my_logs_mcp")


# --- shared helpers ----------------------------------------------------

def _splunk_client_from_env() -> SplunkClient:
    base_url = os.environ.get("SPLUNK_BASE_URL")
    token = os.environ.get("SPLUNK_TOKEN")
    if not base_url or not token:
        raise SplunkAuthError(
            "SPLUNK_BASE_URL and SPLUNK_TOKEN environment variables are required for this tool. "
            "Set them to your Splunk management endpoint (e.g. https://splunk.example.com:8089) "
            "and a valid auth token."
        )
    verify_tls = os.environ.get("SPLUNK_VERIFY_TLS", "true").lower() != "false"
    return SplunkClient(SplunkConfig(base_url=base_url, token=token, verify_tls=verify_tls))


def _handle_splunk_error(e: Exception) -> str:
    if isinstance(e, SplunkAuthError):
        return f"Error: {e}"
    if isinstance(e, SplunkUnreachableError):
        return f"Error: {e}"
    return f"Error: Unexpected error talking to Splunk: {type(e).__name__}: {e}"


# --- discover_service ----------------------------------------------------

class DiscoverServiceInput(BaseModel):
    """Input for repo-only static discovery."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    repo_path: str = Field(
        ...,
        description="Absolute or relative path to the root of the service's repository checkout, e.g. '/home/user/my-service' or './my-service'.",
        min_length=1,
    )


@mcp.tool(
    name="discover_service",
    annotations={
        "title": "Discover Service Logging Setup",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def discover_service_tool(params: DiscoverServiceInput) -> str:
    """Statically analyze a repository to detect its language, logging
    framework, traffic archetype, tracing coverage, and every log statement
    found via explicit call sites and framework annotations.

    This tool needs no credentials and makes no network calls — it only
    reads files under repo_path. It's the first tool to run in the
    pipeline, and the only one whose output you can inspect before
    deciding whether to hand this server a Splunk token at all.

    Args:
        params (DiscoverServiceInput): Validated input containing:
            - repo_path (str): Path to the repository root to scan.

    Returns:
        str: JSON with schema:
        {
            "language": str | null,
            "logging_framework": str | null,
            "archetype": str,  # one of request_response, event_driven, scheduled, hybrid, unknown
            "has_tracing": bool,
            "tracing_library": str | null,
            "duplicate_field_config_bug": bool,
            "log_statement_count": int,
            "log_statements": [
                {"file_path": str, "line_number": int, "raw_text": str,
                 "current_level": str | null, "source": str, "covered_by_tracing": bool}
            ],
            "notes": [str]
        }

    Examples:
        - Use when: "audit the logging in ./payments-service" -> repo_path="./payments-service"
        - Don't use when: you already have discovery output and just want to classify it (use classify_log_statements)

    Error Handling:
        - Returns "Error: repo_path does not exist" if the path is invalid.
    """
    repo_root = Path(params.repo_path).expanduser().resolve()
    if not repo_root.exists() or not repo_root.is_dir():
        return f"Error: repo_path '{params.repo_path}' does not exist or is not a directory."

    result = discover_service(repo_root)
    payload = {
        "language": result.language,
        "logging_framework": result.logging_framework,
        "archetype": result.archetype.value,
        "has_tracing": result.has_tracing,
        "tracing_library": result.tracing_library,
        "duplicate_field_config_bug": result.duplicate_field_config_bug,
        "log_statement_count": len(result.log_statements),
        "log_statements": [
            {
                "file_path": s.file_path,
                "line_number": s.line_number,
                "raw_text": s.raw_text,
                "current_level": s.current_level,
                "source": s.source,
                "covered_by_tracing": s.covered_by_tracing,
            }
            for s in result.log_statements
        ],
        "notes": result.notes,
    }
    return json.dumps(payload, indent=2)


# --- classify_log_statements ---------------------------------------------

class LogStatementInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    file_path: str = Field(..., description="Path to the file containing this log statement.")
    line_number: int = Field(..., description="1-based line number of the log statement.", ge=1)
    raw_text: str = Field(..., description="The log statement's source text, e.g. 'log.info(\"Entering handler\")'.")
    current_level: Optional[str] = Field(default=None, description="Current log level, e.g. 'info', 'warn', 'error'.")
    source: str = Field(
        default="explicit_call_site",
        description="How this statement was found: 'explicit_call_site', 'framework_annotation', 'pattern', or 'third_party'.",
    )
    is_loop_body: bool = Field(default=False, description="True if this log statement executes once per loop iteration.")
    has_sensitive_data_pattern: bool = Field(default=False, description="True if the statement appears to log PII or secrets.")
    is_duplicate_within_flow: bool = Field(default=False, description="True if this event is already logged elsewhere in the same request/event flow.")
    is_dead_code: bool = Field(default=False, description="True if this statement is in unreachable code.")
    is_stack_trace_on_handled_path: bool = Field(default=False, description="True if this logs a full stack trace for an expected/handled error.")
    covered_by_tracing: bool = Field(default=False, description="True if distributed tracing already covers this request's lifecycle.")
    is_business_audit_event: bool = Field(default=False, description="True if this is a business-relevant audit event that must never be touched.")
    signals_recoverable_problem: bool = Field(default=False, description="True if an info-level line actually signals a recoverable problem.")
    signals_hard_failure: bool = Field(default=False, description="True if an info-level line actually signals a hard failure.")
    payload_size_bytes: Optional[int] = Field(default=None, description="Approximate size in bytes of the logged payload, if known.", ge=0)


class ClassifyLogStatementsInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    statements: list[LogStatementInput] = Field(
        ...,
        description="Log statements to classify, typically the log_statements array from discover_service's output.",
        min_length=1,
        max_length=5000,
    )
    archetype: str = Field(
        default="unknown",
        description="Service traffic archetype from discover_service: 'request_response', 'event_driven', 'scheduled', 'hybrid', or 'unknown'. Gates the entry/exit demotion rule.",
    )


@mcp.tool(
    name="classify_log_statements",
    annotations={
        "title": "Classify Log Statements Against Cost Rules",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def classify_log_statements_tool(params: ClassifyLogStatementsInput) -> str:
    """Run each log statement through the fixed, ordered rules engine and
    return a verdict, phase, and reason for each one.

    Pure function — no I/O, no credentials needed. This is the tool to use
    if you only want the classification logic and already have your own
    discovery data (from discover_service or elsewhere).

    Args:
        params (ClassifyLogStatementsInput): Validated input containing:
            - statements (list[LogStatementInput]): Log statements to classify.
            - archetype (str): Traffic archetype, gates the tracing-covered demotion rule.

    Returns:
        str: JSON with schema:
        {
            "results": [
                {"file_path": str, "line_number": int, "verdict": str,
                 "phase": str | null, "reason": str}
            ],
            "phase_math_problems": [str]  # non-empty means a statement was double-counted across phases
        }

    Examples:
        - Use when: you have discover_service output and want verdicts -> pass its log_statements array here
        - Don't use when: you need the actual HTML report (use generate_report, which calls this internally... actually generate_report expects already-classified results, so run this first)

    Error Handling:
        - Input validation errors are handled by Pydantic (e.g. empty statements list).
    """
    try:
        archetype = ServiceArchetype(params.archetype)
    except ValueError:
        archetype = ServiceArchetype.UNKNOWN

    stmts = [
        LogStatement(
            file_path=s.file_path,
            line_number=s.line_number,
            raw_text=s.raw_text,
            current_level=s.current_level,
            source=s.source,
            is_loop_body=s.is_loop_body,
            has_sensitive_data_pattern=s.has_sensitive_data_pattern,
            is_duplicate_within_flow=s.is_duplicate_within_flow,
            is_dead_code=s.is_dead_code,
            is_stack_trace_on_handled_path=s.is_stack_trace_on_handled_path,
            covered_by_tracing=s.covered_by_tracing,
            is_business_audit_event=s.is_business_audit_event,
            signals_recoverable_problem=s.signals_recoverable_problem,
            signals_hard_failure=s.signals_hard_failure,
            payload_size_bytes=s.payload_size_bytes,
        )
        for s in params.statements
    ]
    results = classify_log_statements(stmts, archetype)
    from .rules_engine import check_phase_math_consistency

    problems = check_phase_math_consistency(results)
    payload = {
        "results": [
            {
                "file_path": r.statement.file_path,
                "line_number": r.statement.line_number,
                "raw_text": r.statement.raw_text,
                "verdict": r.verdict.value,
                "phase": r.phase.value if r.phase else None,
                "reason": r.reason,
            }
            for r in results
        ],
        "phase_math_problems": problems,
    }
    return json.dumps(payload, indent=2)


# --- check_splunk_volume ---------------------------------------------

class CheckSplunkVolumeInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    index: str = Field(..., description="Splunk index to measure, e.g. 'main' or 'app_logs'.", min_length=1)
    earliest: str = Field(default="-24h", description="Splunk time modifier for window start, e.g. '-24h', '-7d'.")
    latest: str = Field(default="now", description="Splunk time modifier for window end, e.g. 'now'.")
    top_n: int = Field(default=10, description="Number of top-emitting sources to return.", ge=1, le=50)


@mcp.tool(
    name="check_splunk_volume",
    annotations={
        "title": "Check Splunk Log Volume",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def check_splunk_volume_tool(params: CheckSplunkVolumeInput) -> str:
    """Query a live Splunk instance for actual event volume and top-emitting
    sources over a time window. Requires SPLUNK_BASE_URL and SPLUNK_TOKEN
    environment variables. No offline estimate is substituted if this
    fails — a failure is returned as an explicit error, not a fabricated
    number.

    Args:
        params (CheckSplunkVolumeInput): Validated input containing:
            - index (str): Splunk index to measure.
            - earliest (str): Window start, Splunk time modifier syntax.
            - latest (str): Window end, Splunk time modifier syntax.
            - top_n (int): How many top emitters to return (1-50).

    Returns:
        str: JSON with schema:
        {
            "index": str, "window_start": str, "window_end": str,
            "total_events": int, "total_bytes": int,
            "top_emitters": [{"source": str, "event_count": int, "estimated_bytes": int}],
            "query_ref": str
        }
        Or "Error: <message>" if Splunk is unreachable or the token lacks permission.

    Examples:
        - Use when: "what's eating the most log volume in payments-service today" -> index="payments_service", earliest="-24h"

    Error Handling:
        - Returns "Error: ..." with a specific cause (auth, network, timeout) rather than raising.
    """
    try:
        client = _splunk_client_from_env()
        report = await client.get_volume_report(params.index, params.earliest, params.latest, params.top_n)
    except Exception as e:  # noqa: BLE001
        return _handle_splunk_error(e)

    payload = {
        "index": report.index,
        "window_start": report.window_start,
        "window_end": report.window_end,
        "total_events": report.total_events,
        "total_bytes": report.total_bytes,
        "top_emitters": [
            {"source": e.source, "event_count": e.event_count, "estimated_bytes": e.estimated_bytes}
            for e in report.top_emitters
        ],
        "query_ref": report.query_ref,
    }
    return json.dumps(payload, indent=2)


# --- check_splunk_cost ---------------------------------------------

class CheckSplunkCostInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    index: str = Field(..., description="Splunk index to read licenser usage for.", min_length=1)
    days: int = Field(default=1, description="Number of days the usage window covers.", ge=1, le=365)


@mcp.tool(
    name="check_splunk_cost",
    annotations={
        "title": "Check Splunk Cost Anchor",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def check_splunk_cost_tool(params: CheckSplunkCostInput) -> str:
    """Read the cost anchor from Splunk's own licenser usage endpoint — real
    ingested bytes for the index, never a guessed $/GB figure. A read older
    than 14 days is flagged as stale and should be treated the same as
    unavailable by the caller.

    Args:
        params (CheckSplunkCostInput): Validated input containing:
            - index (str): Splunk index to read usage for.
            - days (int): Window size in days for the usage read.

    Returns:
        str: JSON with schema:
        {"source": str, "window_start": str, "window_end": str,
         "total_bytes": int, "query_ref": str, "is_stale": bool}
        Or "Error: <message>" if the token lacks licenser-read permission or Splunk is unreachable.

    Examples:
        - Use when: "how much is payments-service actually costing us in ingest" -> index="payments_service"

    Error Handling:
        - Returns "Error: ..." rather than fabricating a dollar figure when the read fails.
    """
    try:
        client = _splunk_client_from_env()
        anchor = await client.get_cost_anchor(params.index, params.days)
    except Exception as e:  # noqa: BLE001
        return _handle_splunk_error(e)

    stale = is_cost_anchor_stale(anchor)
    payload = {
        "source": anchor.source,
        "window_start": anchor.window_start,
        "window_end": anchor.window_end,
        "total_bytes": anchor.total_bytes,
        "query_ref": anchor.query_ref,
        "is_stale": stale,
    }
    return json.dumps(payload, indent=2)


# --- check_operational_safety ---------------------------------------------

class CheckOperationalSafetyInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    classified_results: str = Field(
        ...,
        description="The JSON string returned by classify_log_statements (the object with a 'results' array).",
        min_length=1,
    )
    statements: list[LogStatementInput] = Field(
        ...,
        description="The same log statements passed to classify_log_statements, needed here to cross-match file paths and text against live alerts.",
        min_length=1,
        max_length=5000,
    )
    require_live_data: bool = Field(
        default=True,
        description="If true (default) and Splunk saved-search data can't be fetched, every risky change defaults to BLOCKED rather than being left unverified.",
    )


@mcp.tool(
    name="check_operational_safety",
    annotations={
        "title": "Check Operational Safety Against Live Alerts",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def check_operational_safety_tool(params: CheckOperationalSafetyInput) -> str:
    """Cross-check every visibility-reducing verdict (demote, drop,
    suppress, aggregate) against live Splunk saved searches/alerts. Every
    change is labeled CLEAR or BLOCKED — never left unverified. Also runs
    the inverse check: a log kept at high severity that nothing actually
    monitors is flagged as an informational gap.

    Requires SPLUNK_BASE_URL and SPLUNK_TOKEN. If require_live_data is true
    and that data can't be fetched, every risky change is BLOCKED by
    default (fail safe, not fail open).

    Args:
        params (CheckOperationalSafetyInput): Validated input containing:
            - classified_results (str): JSON output from classify_log_statements.
            - statements (list[LogStatementInput]): The same statements classified, for text cross-matching.
            - require_live_data (bool): Whether missing live data forces BLOCKED.

    Returns:
        str: JSON with schema:
        {
            "safety_checks": [{"target": str, "label": str, "matched_alerts": [str], "notes": str}],
            "informational_gaps": [{"target": str, "label": str, "notes": str}]
        }
        Or "Error: <message>" if Splunk is unreachable and require_live_data forced a hard stop is not applicable (this tool degrades to BLOCKED instead of erroring, per design principle #3).

    Examples:
        - Use when: you have classify_log_statements output and are about to propose demoting/dropping lines -> run this before generate_report

    Error Handling:
        - Missing/unreachable Splunk data does not raise; it defaults every risky change to BLOCKED.
    """
    try:
        classified = json.loads(params.classified_results)
    except json.JSONDecodeError:
        return "Error: classified_results is not valid JSON. Pass the exact string returned by classify_log_statements."

    from .models import ClassificationResult, Phase, Verdict

    stmt_lookup = {(s.file_path, s.line_number): s for s in params.statements}
    results: list[ClassificationResult] = []
    for row in classified.get("results", []):
        key = (row["file_path"], row["line_number"])
        stmt_input = stmt_lookup.get(key)
        if stmt_input is None:
            continue
        stmt = LogStatement(
            file_path=stmt_input.file_path,
            line_number=stmt_input.line_number,
            raw_text=stmt_input.raw_text,
            current_level=stmt_input.current_level,
        )
        results.append(
            ClassificationResult(
                statement=stmt,
                verdict=Verdict(row["verdict"]),
                phase=Phase(row["phase"]) if row.get("phase") else None,
                reason=row.get("reason", ""),
            )
        )

    saved_searches = None
    try:
        client = _splunk_client_from_env()
        saved_searches = await client.list_saved_searches()
    except Exception:  # noqa: BLE001
        saved_searches = None  # fail safe: checks below default to BLOCKED

    checks = check_operational_safety(results, saved_searches)
    gaps = find_informational_gaps(results, saved_searches)

    payload = {
        "safety_checks": [
            {"target": c.target_description, "label": c.label.value, "matched_alerts": c.matched_alerts, "notes": c.notes}
            for c in checks
        ],
        "informational_gaps": [
            {"target": g.target_description, "label": g.label.value, "notes": g.notes} for g in gaps
        ],
        "live_data_available": saved_searches is not None,
    }
    return json.dumps(payload, indent=2)


# --- generate_report ---------------------------------------------

class GenerateReportInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    service_name: str = Field(..., description="Name of the service this report is for.", min_length=1)
    environment: str = Field(default="production", description="Environment scope, e.g. 'production' or 'staging'. Reports are scoped per environment.")
    archetype: str = Field(default="unknown", description="Traffic archetype from discover_service.")
    classified_results: str = Field(..., description="JSON string from classify_log_statements.")
    safety_results: Optional[str] = Field(default=None, description="JSON string from check_operational_safety, if available.")
    cost_anchor: Optional[str] = Field(default=None, description="JSON string from check_splunk_cost, if available.")
    caveats: list[str] = Field(default_factory=list, description="Any caveats to surface, e.g. 'cost read is volume-only, no licenser access'.")
    confidence: str = Field(default="medium", description="Overall confidence in this report: 'high', 'medium', or 'low'.")


@mcp.tool(
    name="generate_report",
    annotations={
        "title": "Generate Log Cost HTML Report",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
)
async def generate_report_tool(params: GenerateReportInput) -> str:
    """Assemble a single self-contained HTML report from classification,
    safety, and cost data. This tool writes no files and calls no
    external service — it only formats data already produced by the
    other tools. The report has a fixed section order (see README) ending
    in a pre-approval checklist; nothing is applied automatically.

    Args:
        params (GenerateReportInput): Validated input containing:
            - service_name, environment, archetype (str): Report header fields.
            - classified_results (str): Output of classify_log_statements.
            - safety_results (str | None): Output of check_operational_safety.
            - cost_anchor (str | None): Output of check_splunk_cost.
            - caveats (list[str]): Free-text caveats to surface prominently.
            - confidence (str): 'high' | 'medium' | 'low'.

    Returns:
        str: The complete HTML report as a string, ready to write to a
        .html file. On error, returns "Error: <message>" instead.

    Examples:
        - Use when: you've run discover_service, classify_log_statements, and (optionally) check_operational_safety / check_splunk_cost, and want the final report.

    Error Handling:
        - Returns "Error: ..." if classified_results/safety_results/cost_anchor aren't valid JSON.
    """
    try:
        classified = json.loads(params.classified_results)
    except json.JSONDecodeError:
        return "Error: classified_results is not valid JSON."

    from .models import ClassificationResult, Phase, SafetyCheck, SafetyLabel, Verdict, CostAnchor

    results: list[ClassificationResult] = []
    for row in classified.get("results", []):
        stmt = LogStatement(file_path=row["file_path"], line_number=row["line_number"], raw_text=row.get("raw_text", ""))
        results.append(
            ClassificationResult(
                statement=stmt,
                verdict=Verdict(row["verdict"]),
                phase=Phase(row["phase"]) if row.get("phase") else None,
                reason=row.get("reason", ""),
            )
        )

    safety_checks: list[SafetyCheck] = []
    informational_gaps: list[SafetyCheck] = []
    if params.safety_results:
        try:
            safety_data = json.loads(params.safety_results)
        except json.JSONDecodeError:
            return "Error: safety_results is not valid JSON."
        safety_checks = [
            SafetyCheck(target_description=c["target"], label=SafetyLabel(c["label"]), matched_alerts=c.get("matched_alerts", []), notes=c.get("notes", ""))
            for c in safety_data.get("safety_checks", [])
        ]
        informational_gaps = [
            SafetyCheck(target_description=g["target"], label=SafetyLabel(g["label"]), notes=g.get("notes", ""))
            for g in safety_data.get("informational_gaps", [])
        ]

    cost_anchor_obj: Optional[object] = None
    if params.cost_anchor:
        try:
            cost_data = json.loads(params.cost_anchor)
        except json.JSONDecodeError:
            return "Error: cost_anchor is not valid JSON."
        cost_anchor_obj = CostAnchor(
            source=cost_data["source"],
            window_start=cost_data["window_start"],
            window_end=cost_data["window_end"],
            total_bytes=cost_data["total_bytes"],
            query_ref=cost_data["query_ref"],
            is_stale=cost_data.get("is_stale", False),
        )

    ledger = []
    if cost_anchor_obj is not None:
        ledger.append(QueryLedgerEntry(description="Cost anchor read", query_ref=cost_anchor_obj.query_ref, ran_at=cost_anchor_obj.window_end))
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for c in safety_checks:
        if c.matched_alerts:
            ledger.append(QueryLedgerEntry(description=f"Safety check: {c.target_description}", query_ref=", ".join(c.matched_alerts), ran_at=now))

    report_input = ReportInput(
        service_name=params.service_name,
        confidence=params.confidence,
        archetype=params.archetype,
        classifications=results,
        safety_checks=safety_checks,
        informational_gaps=informational_gaps,
        cost_anchor=cost_anchor_obj,
        query_ledger=ledger,
        caveats=params.caveats,
        environment=params.environment,
    )
    return generate_html_report(report_input)


# --- verify_post_change ---------------------------------------------

class BaselineAlertInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    alert_name: str = Field(..., description="Name of the saved search/alert.")
    query: str = Field(..., description="The alert's SPL query.")
    pre_merge_result_count: int = Field(..., description="How many results this query returned before the change merged.", ge=0)


class VerifyPostChangeInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    baselines: list[BaselineAlertInput] = Field(
        ...,
        description="Alerts and their pre-merge result counts, captured during check_operational_safety, to re-check now that the change has merged.",
        min_length=1,
        max_length=200,
    )
    earliest: str = Field(default="-24h", description="Post-merge window start.")
    latest: str = Field(default="now", description="Post-merge window end.")


@mcp.tool(
    name="verify_post_change",
    annotations={
        "title": "Verify No Alert Went Silent Post-Merge",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
)
async def verify_post_change_tool(params: VerifyPostChangeInput) -> str:
    """Re-run each alert query captured before a phase merged and check
    whether it went from firing to silent. This is the step that closes
    the loop on the safety cross-check — checking safety before shipping
    isn't enough, because a demoted line can look fine in review and still
    silently blind an alert weeks later. Requires SPLUNK_BASE_URL and
    SPLUNK_TOKEN.

    Args:
        params (VerifyPostChangeInput): Validated input containing:
            - baselines (list[BaselineAlertInput]): Alerts with their pre-merge counts.
            - earliest, latest (str): Post-merge comparison window.

    Returns:
        str: JSON with schema:
        {
            "all_clear": bool,
            "top_severity_alert": str | null,  # the single previously-firing alert that's now silent, if any
            "findings": [{"alert_name": str, "pre_merge_count": int, "post_merge_count": int, "went_silent": bool, "notes": str}],
            "reminder": str
        }
        Or "Error: <message>" if Splunk is unreachable.

    Examples:
        - Use when: a Trim/Refine/Distill phase just merged and you want to confirm nothing broke.

    Error Handling:
        - A per-alert query failure is recorded as a finding with post_merge_count=-1 and a note, not a hard error for the whole call.
    """
    try:
        client = _splunk_client_from_env()
    except Exception as e:  # noqa: BLE001
        return _handle_splunk_error(e)

    baselines = [
        BaselineAlertResult(alert_name=b.alert_name, query=b.query, pre_merge_result_count=b.pre_merge_result_count)
        for b in params.baselines
    ]
    report = await verify_post_change(client, baselines, params.earliest, params.latest)

    payload = {
        "all_clear": report.all_clear,
        "top_severity_alert": report.top_severity.alert_name if report.top_severity else None,
        "findings": [
            {
                "alert_name": f.alert_name,
                "pre_merge_count": f.pre_merge_count,
                "post_merge_count": f.post_merge_count,
                "went_silent": f.went_silent,
                "notes": f.notes,
            }
            for f in report.findings
        ],
        "reminder": report.reminder,
    }
    return json.dumps(payload, indent=2)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
