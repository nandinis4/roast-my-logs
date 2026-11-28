"""End-to-end check of the credential-free tools: discover -> classify -> report."""

import json
from pathlib import Path

from roast_my_logs import server

FIXTURE = Path(__file__).resolve().parent.parent / "eval" / "fixtures" / "checkout_service"


async def test_report_shows_the_original_log_lines():
    discovered = json.loads(
        await server.discover_service_tool(server.DiscoverServiceInput(repo_path=str(FIXTURE)))
    )
    classified = await server.classify_log_statements_tool(
        server.ClassifyLogStatementsInput(
            statements=discovered["log_statements"],
            archetype=discovered["archetype"],
        )
    )
    rows = json.loads(classified)["results"]
    assert rows and all(row["raw_text"] for row in rows)

    html = await server.generate_report_tool(
        server.GenerateReportInput(
            service_name="checkout_service",
            archetype=discovered["archetype"],
            classified_results=classified,
        )
    )
    assert html.startswith("<!DOCTYPE html>")
    # The before/after appendix must quote the real statement, not an empty line.
    assert "<pre>- </pre>" not in html
