"""Step 8: post-merge verification — "did anyone notice?"

Three checks after a phase merges:
1. Dashboards tied to the service are still receiving fresh data.
2. Captured alert/saved-search queries, re-run against post-merge data and
   diffed against the pre-merge baseline — a previously-firing alert that's
   now silent is the top-severity finding.
3. Qualitative feedback from the owning team (out of scope for automation;
   this module returns a prompt for it rather than trying to fetching it).

Findings are meant to be recorded to a persistent local log by the caller
(the MCP tool wrapping this function) — this module is a pure comparison
step and doesn't own storage.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .providers.splunk import SplunkClient


@dataclass
class BaselineAlertResult:
    alert_name: str
    query: str
    pre_merge_result_count: int


@dataclass
class VerificationFinding:
    alert_name: str
    pre_merge_count: int
    post_merge_count: int
    went_silent: bool
    notes: str = ""


@dataclass
class VerificationReport:
    findings: list[VerificationFinding] = field(default_factory=list)
    top_severity: VerificationFinding | None = None
    all_clear: bool = True
    reminder: str = "Prompt the on-call/owning team for qualitative feedback on this change."


async def verify_post_change(
    client: SplunkClient,
    baselines: list[BaselineAlertResult],
    earliest: str = "-24h",
    latest: str = "now",
) -> VerificationReport:
    """Re-run each captured alert/saved-search query against post-merge
    data and diff against its pre-merge baseline count.

    Args:
        client: An authenticated SplunkClient.
        baselines: The alert queries and their pre-merge result counts,
            captured during the original operational-safety check (this is
            what "closes the loop" on the safety cross-check — it's not
            enough to check safety before shipping, you have to check again
            after).
        earliest: Post-merge window start.
        latest: Post-merge window end.

    Returns:
        A VerificationReport. The single previously-firing alert that's now
        silent (if any) is surfaced as top_severity — per the design's
        "silently blind an alert nobody remembers depends on it" failure
        mode, that's the finding that matters most, not an average.
    """
    findings: list[VerificationFinding] = []
    for baseline in baselines:
        try:
            data = await client.run_search(baseline.query, earliest, latest)
            post_count = len(data["results"])
        except Exception as e:  # noqa: BLE001 - surfaced as a finding, not raised
            findings.append(
                VerificationFinding(
                    alert_name=baseline.alert_name,
                    pre_merge_count=baseline.pre_merge_result_count,
                    post_merge_count=-1,
                    went_silent=False,
                    notes=f"Could not re-run this query post-merge: {e}",
                )
            )
            continue

        went_silent = baseline.pre_merge_result_count > 0 and post_count == 0
        findings.append(
            VerificationFinding(
                alert_name=baseline.alert_name,
                pre_merge_count=baseline.pre_merge_result_count,
                post_merge_count=post_count,
                went_silent=went_silent,
                notes="Previously firing, now silent — check this before anything else." if went_silent else "",
            )
        )

    silent = [f for f in findings if f.went_silent]
    top = silent[0] if silent else None

    return VerificationReport(
        findings=findings,
        top_severity=top,
        all_clear=not silent,
    )
