"""Operational-safety cross-check: every proposed log-level change is
checked against live saved searches/alerts before it's allowed to ship.
Per the design principle, a check that can't run defaults to BLOCKED, never
"unverified" — and the inverse check also runs: a line kept at high
severity that nothing actually monitors is flagged as an informational
gap, not silently ignored.
"""

from __future__ import annotations

import re

from .models import ClassificationResult, SafetyCheck, SafetyLabel, Verdict
from .providers.splunk import SavedSearchAlert

# Verdicts that reduce or remove a log line's visibility — these are the
# ones that need a safety cross-check before they ship.
_RISKY_VERDICTS = {
    Verdict.DEMOTE_DEBUG,
    Verdict.DROP_DUPLICATE,
    Verdict.DROP_DEAD_CODE,
    Verdict.AGGREGATE_LOOP,
    Verdict.SUPPRESS_AT_CONFIG,
    Verdict.SUPPRESS_STACK_TRACE,
    Verdict.DEMOTE_OR_DROP_LOW_VALUE,
}


def _mentions_source(alert_query: str, file_path: str, raw_text: str) -> bool:
    """Cheap heuristic cross-match: does this alert's search reference
    anything that looks like it depends on this log line? Matches on the
    filename stem and any quoted literal substring from the log text that's
    at least 6 characters, since alerts commonly key off a distinctive
    message fragment (e.g. `search "payment failed"`)."""
    stem = file_path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    if stem and stem.lower() in alert_query.lower():
        return True
    literals = re.findall(r'"([^"]{6,})"', raw_text) + re.findall(r"'([^']{6,})'", raw_text)
    return any(lit.lower() in alert_query.lower() for lit in literals if lit)


def check_operational_safety(
    results: list[ClassificationResult],
    saved_searches: list[SavedSearchAlert] | None,
) -> list[SafetyCheck]:
    """Cross-check every risky verdict against live saved searches/alerts.

    Args:
        results: Classification results from the rules engine.
        saved_searches: Live saved-search/alert content from Splunk, or
            None if that check couldn't be run (missing token, network
            failure, etc.) — in which case every risky change defaults to
            BLOCKED rather than being left unverified.

    Returns:
        One SafetyCheck per risky-verdict result. Non-risky verdicts (KEEP,
        UNKNOWN_KEEP, PROMOTE_*, FLAG_FOR_HUMAN_REVIEW) are not included —
        they don't reduce visibility, so there's nothing to cross-check.
    """
    checks: list[SafetyCheck] = []
    enabled_alerts = [a for a in (saved_searches or []) if a.is_enabled]

    for r in results:
        if r.verdict not in _RISKY_VERDICTS:
            continue

        description = f"{r.verdict.value} on {r.statement.file_path}:{r.statement.line_number}"

        if saved_searches is None:
            checks.append(
                SafetyCheck(
                    target_description=description,
                    label=SafetyLabel.BLOCKED,
                    notes="Operational-safety check could not run (no saved-search data available); defaulting to BLOCKED.",
                )
            )
            continue

        matched = [
            a.name
            for a in enabled_alerts
            if _mentions_source(a.search_query, r.statement.file_path, r.statement.raw_text)
        ]

        if matched:
            checks.append(
                SafetyCheck(
                    target_description=description,
                    label=SafetyLabel.BLOCKED,
                    matched_alerts=matched,
                    notes=f"Referenced by {len(matched)} active alert(s); do not ship without updating them first.",
                )
            )
        else:
            checks.append(
                SafetyCheck(
                    target_description=description,
                    label=SafetyLabel.CLEAR,
                    notes="No active saved search appears to depend on this log line.",
                )
            )

    return checks


def find_informational_gaps(
    results: list[ClassificationResult],
    saved_searches: list[SavedSearchAlert] | None,
) -> list[SafetyCheck]:
    """The inverse check: a log kept at a high severity (WARN/ERROR) that
    *nothing* actually monitors gets flagged as an informational gap —
    it's not a cost problem, but it's a finding worth surfacing."""
    if saved_searches is None:
        return []
    enabled_alerts = [a for a in saved_searches if a.is_enabled]
    gaps: list[SafetyCheck] = []
    for r in results:
        level = (r.statement.current_level or "").lower()
        if level not in {"warn", "warning", "error", "critical"}:
            continue
        matched = [
            a.name
            for a in enabled_alerts
            if _mentions_source(a.search_query, r.statement.file_path, r.statement.raw_text)
        ]
        if not matched:
            gaps.append(
                SafetyCheck(
                    target_description=f"{r.statement.file_path}:{r.statement.line_number} (level={level})",
                    label=SafetyLabel.INFORMATIONAL_GAP,
                    notes="Kept at high severity but no active alert appears to reference it.",
                )
            )
    return gaps
