"""The classification rules engine.

A fixed, ordered rule set — first match wins — that maps each discovered
LogStatement to a Verdict. This module is a pure function over its inputs:
no file I/O, no network calls, nothing here needs a Splunk token or repo
access beyond what discovery already extracted. That separation is
deliberate: it means `classify_log_statements` can run, and be tested, with
zero credentials.

Rule order encodes priority, not just conditions — e.g. a business audit
event is protected from every later rule, and sensitive-data redaction is
checked before dead-code/duplicate rules so a sensitive line is never simply
dropped without also being flagged for redaction first.
"""

from __future__ import annotations

from .models import ClassificationResult, LogStatement, Phase, ServiceArchetype, Verdict

# Levels that count as "informational" for the purposes of demotion rules.
_INFO_LEVELS = {"info", "debug", "trace"}


def classify_statement(
    stmt: LogStatement,
    archetype: ServiceArchetype = ServiceArchetype.UNKNOWN,
) -> ClassificationResult:
    """Classify a single log statement. First matching rule wins.

    Args:
        stmt: The discovered log statement to classify.
        archetype: The owning service's traffic archetype. Gates the
            entry/exit demotion rule — event-driven services can't blanket
            demote per-event INFO logs because on-call depends on them at
            query time during an incident, so that rule is skipped for them.

    Returns:
        A ClassificationResult carrying the verdict, the phase it belongs to
        (None for verdicts that don't ship a change, like KEEP), and a
        human-readable reason.
    """
    level = (stmt.current_level or "").lower()

    # Rule 1: business-relevant audit event -> keep, full stop.
    if stmt.is_business_audit_event:
        return ClassificationResult(
            stmt, Verdict.KEEP, None, "Business audit event; never touched by cost rules."
        )

    # Rule 2: sensitive-data pattern -> patch first, before any other rule
    # gets a chance to just drop or demote it.
    if stmt.has_sensitive_data_pattern:
        return ClassificationResult(
            stmt,
            Verdict.REDACT_AND_RESIZE,
            Phase.REFINE,
            "Matches a sensitive-data pattern; redact before any other classification applies.",
        )

    # Rule 3: informational level that actually signals a recoverable problem
    # -> promote to WARN.
    if level in _INFO_LEVELS and stmt.signals_recoverable_problem:
        return ClassificationResult(
            stmt,
            Verdict.PROMOTE_WARN,
            Phase.REFINE,
            "Reads as informational but signals a recoverable problem; promoting so it surfaces.",
        )

    # Rule 4: informational level that signals a hard failure -> promote to
    # ERROR.
    if level in _INFO_LEVELS and stmt.signals_hard_failure:
        return ClassificationResult(
            stmt,
            Verdict.PROMOTE_ERROR,
            Phase.REFINE,
            "Reads as informational but signals a hard failure; promoting so on-call sees it.",
        )

    # Rule 5: dead/unreachable code -> drop. Checked before the duplicate and
    # loop rules since a dead line is dead regardless of what it duplicates.
    if stmt.is_dead_code:
        return ClassificationResult(
            stmt, Verdict.DROP_DEAD_CODE, Phase.TRIM, "Log statement is in dead/unreachable code."
        )

    # Rule 6: redundant emission of the same event within one flow -> drop
    # the duplicate.
    if stmt.is_duplicate_within_flow:
        return ClassificationResult(
            stmt,
            Verdict.DROP_DUPLICATE,
            Phase.REFINE,
            "Duplicate emission of an event already logged elsewhere in this flow.",
        )

    # Rule 7: stack trace on an expected/handled error path -> suppress the
    # trace, keep the summary line.
    if stmt.is_stack_trace_on_handled_path:
        return ClassificationResult(
            stmt,
            Verdict.SUPPRESS_STACK_TRACE,
            Phase.REFINE,
            "Stack trace on a handled/expected error path; keep the one-line summary only.",
        )

    # Rule 8: per-item loop logging -> demote or aggregate into a summary
    # line.
    if stmt.is_loop_body:
        return ClassificationResult(
            stmt,
            Verdict.AGGREGATE_LOOP,
            Phase.REFINE,
            "Per-item logging inside a loop; aggregate into one summary line.",
        )

    # Rule 9: pure per-request entry/exit noise, when tracing already covers
    # it -> demote to DEBUG. Suppressed entirely for event-driven services
    # (per the archetype check) since on-call may depend on this log at
    # query time during an incident.
    if (
        stmt.covered_by_tracing
        and level in _INFO_LEVELS
        and archetype != ServiceArchetype.EVENT_DRIVEN
    ):
        return ClassificationResult(
            stmt,
            Verdict.DEMOTE_DEBUG,
            Phase.TRIM,
            "Entry/exit noise already covered by distributed tracing; safe to demote.",
        )

    # Rule 10: large payload/body dump -> redact + resize, then this would
    # normally be re-evaluated by a later pass; here we surface it directly.
    if stmt.payload_size_bytes is not None and stmt.payload_size_bytes > 4096:
        return ClassificationResult(
            stmt,
            Verdict.REDACT_AND_RESIZE,
            Phase.REFINE,
            f"Payload is {stmt.payload_size_bytes} bytes; redact and cap size.",
        )

    # Rule 11: internal control-flow narration with no business meaning ->
    # demote to DEBUG. (Distinct from rule 9: no tracing dependency here,
    # just narration value.)
    if level in _INFO_LEVELS and not stmt.covered_by_tracing and _looks_like_control_flow_narration(stmt):
        return ClassificationResult(
            stmt,
            Verdict.DEMOTE_DEBUG,
            Phase.TRIM,
            "Internal control-flow narration with no business meaning.",
        )

    # Rule 12: a post-response log with no unique diagnostic value -> demote
    # or drop.
    if _looks_like_post_response_noise(stmt):
        return ClassificationResult(
            stmt,
            Verdict.DEMOTE_OR_DROP_LOW_VALUE,
            Phase.REFINE,
            "Post-response log carrying no unique diagnostic value.",
        )

    # Rule 13: a value that appears to never change -> flag for human
    # confirmation before dropping (never auto-drop this one).
    if "static" in stmt.raw_text.lower() or "constant" in stmt.raw_text.lower():
        return ClassificationResult(
            stmt,
            Verdict.FLAG_FOR_HUMAN_REVIEW,
            None,
            "Logged value appears static; confirm with a human before dropping.",
        )

    # Rule 14 (default): nothing else matches -> conservative keep.
    return ClassificationResult(
        stmt, Verdict.UNKNOWN_KEEP, None, "No cost-reduction rule matched; kept conservatively."
    )


def _looks_like_control_flow_narration(stmt: LogStatement) -> bool:
    """Heuristic surface signal only — real discovery would derive this from
    AST context (no downstream call, no correlation ID, etc.), not string
    matching. Kept intentionally simple and overridable via the
    LogStatement fields above so callers can set this explicitly."""
    narration_markers = ("entering", "exiting", "starting", "finished", "about to", "calling")
    text = stmt.raw_text.lower()
    return any(marker in text for marker in narration_markers)


def _looks_like_post_response_noise(stmt: LogStatement) -> bool:
    text = stmt.raw_text.lower()
    return "response sent" in text or "returning response" in text


def classify_log_statements(
    statements: list[LogStatement],
    archetype: ServiceArchetype = ServiceArchetype.UNKNOWN,
) -> list[ClassificationResult]:
    """Classify every discovered log statement, then group related findings.

    Args:
        statements: Log statements from discovery's scan passes.
        archetype: The service's traffic archetype (gates rule 9).

    Returns:
        One ClassificationResult per input statement, in input order.
        Grouping identical findings into one aggregated report entry is a
        reporting-layer concern (see report.py), not this function's job —
        this stays a straight 1:1 map so it's simple to test and reuse.
    """
    return [classify_statement(s, archetype) for s in statements]


def check_phase_math_consistency(results: list[ClassificationResult]) -> list[str]:
    """Sanity-check that no single statement is counted toward more than one
    phase's savings estimate. Returns a list of problem descriptions; empty
    means consistent.
    """
    problems: list[str] = []
    seen: dict[tuple[str, int], Phase] = {}
    for r in results:
        if r.phase is None:
            continue
        key = (r.statement.file_path, r.statement.line_number)
        if key in seen and seen[key] != r.phase:
            problems.append(
                f"{key[0]}:{key[1]} counted in both {seen[key].value} and {r.phase.value}"
            )
        else:
            seen[key] = r.phase
    return problems
