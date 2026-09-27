"""Step 6: assemble a single, self-contained HTML report — no external
dependencies (no CDN scripts, no remote fonts) so it opens correctly on any
machine, including one with no network access, months after it was
generated.

Fixed section order: header with confidence rating, phased cost/effort/risk
table, plain-language decision helper, top emitters, structural findings,
the full operational-safety verdict list, sourced cost math, risks, a
pre-approval checklist, illustrative before/after snippets, a transparency
ledger of every query run, and reusable validation queries.
"""

from __future__ import annotations

import html
from dataclasses import dataclass
from datetime import datetime, timezone

from .models import ClassificationResult, CostAnchor, Phase, SafetyCheck, SafetyLabel, Verdict
from .rules_engine import check_phase_math_consistency

# Verdicts phase savings are attributed to as "reduction" for the cost math.
_REDUCTION_VERDICTS = {
    Verdict.DEMOTE_DEBUG,
    Verdict.DROP_DUPLICATE,
    Verdict.DROP_DEAD_CODE,
    Verdict.AGGREGATE_LOOP,
    Verdict.SUPPRESS_AT_CONFIG,
    Verdict.SUPPRESS_STACK_TRACE,
    Verdict.DEMOTE_OR_DROP_LOW_VALUE,
    Verdict.REDACT_AND_RESIZE,
}


@dataclass
class QueryLedgerEntry:
    description: str
    query_ref: str
    ran_at: str


@dataclass
class ReportInput:
    service_name: str
    confidence: str  # "high" | "medium" | "low" — set by caller based on data completeness
    archetype: str
    classifications: list[ClassificationResult]
    safety_checks: list[SafetyCheck]
    informational_gaps: list[SafetyCheck]
    cost_anchor: CostAnchor | None
    query_ledger: list[QueryLedgerEntry]
    caveats: list[str]
    environment: str = "production"


def _esc(s: str) -> str:
    return html.escape(s, quote=True)


def _phase_summary(classifications: list[ClassificationResult]) -> dict[Phase, int]:
    counts: dict[Phase, int] = {p: 0 for p in Phase}
    for r in classifications:
        if r.phase is not None:
            counts[r.phase] += 1
    return counts


def _estimate_savings(cost_anchor: CostAnchor | None, classifications: list[ClassificationResult]) -> dict[str, str]:
    """Cost math per §4 Step 4: raw cost over window -> daily average ->
    annualized -> x measured reduction fraction -> a banded estimate, never
    a single fake-precise number. Every number here traces back to
    cost_anchor.query_ref; if cost_anchor is None, this returns a
    volume-only, explicitly-labeled result with no dollar figures."""
    total = len(classifications) or 1
    reduced = sum(1 for r in classifications if r.verdict in _REDUCTION_VERDICTS)
    fraction = reduced / total

    if cost_anchor is None:
        return {
            "mode": "volume_only",
            "note": "No cost anchor available — reporting statement-count reduction only, no dollar figures.",
            "reduction_fraction": f"{fraction:.0%}",
        }

    daily_bytes = cost_anchor.total_bytes  # anchor window is already normalized to ~1 day by caller
    annualized_bytes = daily_bytes * 365
    low = annualized_bytes * fraction * 0.7
    high = annualized_bytes * fraction * 1.0
    return {
        "mode": "cost_anchored",
        "reduction_fraction": f"{fraction:.0%}",
        "annualized_bytes_saved_low": f"{low:,.0f}",
        "annualized_bytes_saved_high": f"{high:,.0f}",
        "source_query": cost_anchor.query_ref,
        "note": "Banded estimate (70%-100% of the measured reduction fraction applied to annualized bytes), not a single fake-precise figure.",
    }


def generate_html_report(data: ReportInput) -> str:
    """Build the fixed-order HTML report.

    Args:
        data: All inputs the report needs — classification results, safety
            checks, the cost anchor (or None), the query ledger, and any
            caveats the caller wants surfaced (e.g. "cost read is
            volume-only because the Splunk token lacks licenser access").

    Returns:
        A complete, self-contained HTML document as a string.
    """
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    phase_counts = _phase_summary(data.classifications)
    savings = _estimate_savings(data.cost_anchor, data.classifications)
    math_problems = check_phase_math_consistency(data.classifications)

    blocked = [c for c in data.safety_checks if c.label == SafetyLabel.BLOCKED]
    clear = [c for c in data.safety_checks if c.label == SafetyLabel.CLEAR]

    sections = [
        _section_header(data, generated_at),
        _section_phase_table(phase_counts, savings),
        _section_decision_helper(blocked, clear, savings),
        _section_structural_findings(data.classifications),
        _section_safety_verdicts(data.safety_checks, data.informational_gaps),
        _section_cost_math(savings, data.cost_anchor, math_problems),
        _section_caveats(data.caveats),
        _section_checklist(blocked),
        _section_illustrative_snippets(data.classifications),
        _section_transparency_ledger(data.query_ledger),
        _section_validation_queries(data.query_ledger),
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Log Cost Report — {_esc(data.service_name)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, Arial, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; line-height: 1.5; }}
  h1 {{ font-size: 1.6rem; }}
  h2 {{ font-size: 1.15rem; margin-top: 2.2rem; border-bottom: 1px solid #ddd; padding-bottom: 0.3rem; }}
  table {{ width: 100%; border-collapse: collapse; margin: 0.75rem 0; }}
  th, td {{ text-align: left; padding: 0.4rem 0.6rem; border-bottom: 1px solid #eee; font-size: 0.92rem; }}
  th {{ background: #f6f6f6; }}
  .badge {{ display: inline-block; padding: 0.1rem 0.5rem; border-radius: 0.3rem; font-size: 0.8rem; font-weight: 600; }}
  .badge-clear {{ background: #e3f7e8; color: #1a7a34; }}
  .badge-blocked {{ background: #fde8e8; color: #a3181f; }}
  .badge-gap {{ background: #fff4d6; color: #8a6100; }}
  .badge-confidence-high {{ background: #e3f7e8; color: #1a7a34; }}
  .badge-confidence-medium {{ background: #fff4d6; color: #8a6100; }}
  .badge-confidence-low {{ background: #fde8e8; color: #a3181f; }}
  code, pre {{ background: #f6f6f6; padding: 0.15rem 0.3rem; border-radius: 0.25rem; font-size: 0.85rem; }}
  pre {{ padding: 0.75rem; overflow-x: auto; }}
  .caveat {{ background: #fff8e6; border-left: 3px solid #e0a800; padding: 0.5rem 0.75rem; margin: 0.4rem 0; }}
  .muted {{ color: #666; font-size: 0.88rem; }}
</style>
</head>
<body>
{''.join(sections)}
</body>
</html>"""


def _section_header(data: ReportInput, generated_at: str) -> str:
    confidence_class = f"badge-confidence-{data.confidence.lower()}"
    return f"""
<h1>Log Cost Report — {_esc(data.service_name)}</h1>
<p class="muted">Environment: {_esc(data.environment)} · Archetype: {_esc(data.archetype)} · Generated {_esc(generated_at)}</p>
<p><span class="badge {confidence_class}">Confidence: {_esc(data.confidence)}</span></p>
"""


def _section_phase_table(phase_counts: dict[Phase, int], savings: dict[str, str]) -> str:
    rows = "".join(
        f"<tr><td>{_esc(p.value.title())}</td><td>{count}</td>"
        f"<td>{_esc({'trim':'Low','refine':'Medium','distill':'Medium/High'}[p.value])}</td></tr>"
        for p, count in phase_counts.items()
    )
    return f"""
<h2>Phased cost / effort / risk</h2>
<table>
<tr><th>Phase</th><th>Statements affected</th><th>Risk</th></tr>
{rows}
</table>
<p class="muted">Estimated reduction: {_esc(savings.get('reduction_fraction', 'n/a'))} of classified statements ({_esc(savings.get('mode', ''))}).</p>
"""


def _section_decision_helper(blocked: list[SafetyCheck], clear: list[SafetyCheck], savings: dict[str, str]) -> str:
    if blocked:
        verdict = f"Hold: {len(blocked)} proposed change(s) are BLOCKED by an active alert dependency. Resolve those first."
    elif clear:
        verdict = f"Safe to proceed: {len(clear)} change(s) passed the operational-safety cross-check with no blocking alert dependency."
    else:
        verdict = "No risky changes were proposed for this run."
    return f"""
<h2>Decision helper</h2>
<p>{_esc(verdict)}</p>
"""


def _section_structural_findings(classifications: list[ClassificationResult]) -> str:
    grouped: dict[str, list[ClassificationResult]] = {}
    for r in classifications:
        grouped.setdefault(r.verdict.value, []).append(r)

    rows = ""
    for verdict, items in sorted(grouped.items(), key=lambda kv: -len(kv[1])):
        example = items[0]
        rows += (
            f"<tr><td>{_esc(verdict)}</td><td>{len(items)}</td>"
            f"<td><code>{_esc(example.statement.file_path)}:{example.statement.line_number}</code></td>"
            f"<td>{_esc(example.reason)}</td></tr>"
        )
    return f"""
<h2>Structural findings</h2>
<table>
<tr><th>Verdict</th><th>Count</th><th>Example</th><th>Reason</th></tr>
{rows}
</table>
"""


def _section_safety_verdicts(checks: list[SafetyCheck], gaps: list[SafetyCheck]) -> str:
    def badge(label: SafetyLabel) -> str:
        cls = {"clear": "badge-clear", "blocked": "badge-blocked", "informational_gap": "badge-gap"}[label.value]
        return f'<span class="badge {cls}">{_esc(label.value)}</span>'

    rows = "".join(
        f"<tr><td>{_esc(c.target_description)}</td><td>{badge(c.label)}</td>"
        f"<td>{_esc(', '.join(c.matched_alerts) or '—')}</td><td>{_esc(c.notes)}</td></tr>"
        for c in checks
    )
    gap_rows = "".join(
        f"<tr><td>{_esc(g.target_description)}</td><td>{badge(g.label)}</td><td>{_esc(g.notes)}</td></tr>"
        for g in gaps
    )
    gap_table = (
        f"""
<h3>Informational gaps</h3>
<p class="muted">Logs kept at high severity that nothing appears to monitor.</p>
<table><tr><th>Location</th><th>Label</th><th>Notes</th></tr>{gap_rows}</table>
"""
        if gaps
        else ""
    )
    return f"""
<h2>Operational-safety verdicts</h2>
<table>
<tr><th>Change</th><th>Label</th><th>Matched alerts</th><th>Notes</th></tr>
{rows}
</table>
{gap_table}
"""


def _section_cost_math(savings: dict[str, str], anchor: CostAnchor | None, math_problems: list[str]) -> str:
    if savings.get("mode") == "volume_only":
        body = f"<p>{_esc(savings['note'])}</p>"
    else:
        body = f"""
<table>
<tr><th>Metric</th><th>Value</th></tr>
<tr><td>Reduction fraction</td><td>{_esc(savings['reduction_fraction'])}</td></tr>
<tr><td>Annualized bytes saved (band)</td><td>{_esc(savings['annualized_bytes_saved_low'])} – {_esc(savings['annualized_bytes_saved_high'])}</td></tr>
<tr><td>Source query</td><td><code>{_esc(savings['source_query'])}</code></td></tr>
</table>
<p class="muted">{_esc(savings['note'])}</p>
"""
    problems_html = ""
    if math_problems:
        problems_html = "<div class='caveat'><strong>Phase math inconsistency detected:</strong><ul>" + "".join(
            f"<li>{_esc(p)}</li>" for p in math_problems
        ) + "</ul></div>"
    anchor_html = ""
    if anchor is not None:
        anchor_html = f"<p class='muted'>Cost anchor: {_esc(anchor.source)}, window {_esc(anchor.window_start)} to {_esc(anchor.window_end)}, {anchor.total_bytes:,} bytes.</p>"
    return f"""
<h2>Cost math (sourced)</h2>
{body}
{anchor_html}
{problems_html}
"""


def _section_caveats(caveats: list[str]) -> str:
    if not caveats:
        return ""
    items = "".join(f"<div class='caveat'>{_esc(c)}</div>" for c in caveats)
    return f"""
<h2>Environment-specific caveats</h2>
{items}
"""


def _section_checklist(blocked: list[SafetyCheck]) -> str:
    items = [
        "I have reviewed every BLOCKED item and either updated the dependent alert or removed that change from this phase.",
        "I understand each phase ships as a separate, independently-approved PR.",
        "I will re-run verify_post_change after this phase merges to confirm nothing went dark.",
    ]
    if blocked:
        items.insert(0, f"{len(blocked)} item(s) are currently BLOCKED — see Operational-safety verdicts above.")
    lis = "".join(f"<li>{_esc(i)}</li>" for i in items)
    return f"""
<h2>Pre-approval checklist</h2>
<ul>{lis}</ul>
<p><strong>Approval:</strong> Reply with which phase(s) to apply (trim / refine / distill), or "none" to stop here.</p>
"""


def _section_illustrative_snippets(classifications: list[ClassificationResult]) -> str:
    examples = [r for r in classifications if r.phase is not None][:5]
    if not examples:
        return ""
    blocks = ""
    for r in examples:
        blocks += f"""
<p><code>{_esc(r.statement.file_path)}:{r.statement.line_number}</code> — {_esc(r.verdict.value)}</p>
<pre>- {_esc(r.statement.raw_text)}</pre>
"""
    return f"""
<h2>Illustrative before/after (appendix only — no full diffs)</h2>
{blocks}
"""


def _section_transparency_ledger(ledger: list[QueryLedgerEntry]) -> str:
    rows = "".join(
        f"<tr><td>{_esc(e.description)}</td><td><code>{_esc(e.query_ref)}</code></td><td>{_esc(e.ran_at)}</td></tr>"
        for e in ledger
    )
    return f"""
<h2>Transparency ledger — every query run</h2>
<table><tr><th>Description</th><th>Query</th><th>Ran at</th></tr>{rows}</table>
"""


def _section_validation_queries(ledger: list[QueryLedgerEntry]) -> str:
    if not ledger:
        return ""
    queries = "\n".join(e.query_ref for e in ledger)
    return f"""
<h2>Reusable validation queries</h2>
<p class="muted">Re-run these later to re-check this result (used by verify_post_change).</p>
<pre>{_esc(queries)}</pre>
"""
