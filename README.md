# roast-my-logs

[![CI](https://github.com/nandinis4/roast-my-logs/actions/workflows/ci.yml/badge.svg)](https://github.com/nandinis4/roast-my-logs/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/roast-my-logs)](https://pypi.org/project/roast-my-logs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

An MCP server that audits a backend service's logging and proposes a plan to
cut log-ingestion cost **without losing observability** — read-only by
default. It never edits code or opens a pull request; it hands you a report
and a decision.

This is a from-scratch, open-source design inspired by the shape of an
internal tool the author built at a previous job, but it contains no
proprietary code, queries, or org-specific detail — it's a generic pipeline
anchored to Splunk as its first concrete log-platform/cost integration.

## Why this exists

Log volume is one of the easiest infra costs to blow past without noticing,
and one of the easiest things to "fix" badly — silently demoting a log line
that on-call actually depends on during an incident. This tool tries to get
the savings without that failure mode, by treating every visibility-reducing
change as something that has to clear a live safety check before it ships,
and by verifying after the fact that nothing went dark.

![Sample report generated from the bundled checkout_service fixture](docs/sample-report.png)

*A report generated from the bundled `checkout_service` test fixture, without a Splunk connection.*

## Design principles

1. **Evidence over heuristics.** Every dollar figure traces back to a real
   Splunk licenser-usage read, never a guessed `$/GB`. Every "safe to
   remove" verdict is cross-checked against live saved searches/alerts, not
   assumed.
2. **Never silently degrade.** If Splunk is unreachable or the token lacks
   permission, the tool says so and stops — it does not fall back to an
   estimate and present it as fact.
3. **Fail safe, not fail open.** If the operational-safety cross-check can't
   run, every risky change defaults to `BLOCKED`, never `unverified`.
4. **Staged blast radius.** Changes are grouped into three independent,
   separately-approved phases: `trim` (config-only), `refine` (line-level
   source changes), and `distill` (architectural — many lines collapsed
   into one canonical log per unit of work).
5. **Close the loop.** `verify_post_change` re-checks that nothing went
   dark after a phase merges — closing the loop the safety check opened.

## Tools

Each tool is independently usable — you don't have to hand this server a
Splunk token just to get the classification logic.

| Tool | Needs Splunk? | What it does |
|---|---|---|
| `discover_service` | No | Repo-only static analysis: language, logging framework, traffic archetype, tracing coverage, log call sites. |
| `classify_log_statements` | No | Pure rules engine: maps each log statement to a verdict, phase, and reason. |
| `check_splunk_volume` | Yes | Live event volume + top emitters over a time window. |
| `check_splunk_cost` | Yes | Cost anchor from Splunk's licenser-usage endpoint — real ingested bytes, not a guess. |
| `check_operational_safety` | Yes (degrades to BLOCKED without it) | Cross-checks every risky verdict against live saved searches/alerts. |
| `generate_report` | No | Assembles a single self-contained HTML report from the above. |
| `verify_post_change` | Yes | Re-runs captured alert queries after a merge and flags anything that went silent. |

## Installation

Run it without installing, using [uv](https://docs.astral.sh/uv/):

```bash
uvx roast-my-logs
```

Or install it with pip:

```bash
pip install roast-my-logs
```

From source:

```bash
git clone https://github.com/nandinis4/roast-my-logs
cd roast-my-logs
pip install -e .
```

## Configuration

`check_splunk_volume`, `check_splunk_cost`, `check_operational_safety`, and
`verify_post_change` need:

```bash
export SPLUNK_BASE_URL="https://your-splunk-host:8089"
export SPLUNK_TOKEN="your-auth-token"
# optional, defaults to true:
export SPLUNK_VERIFY_TLS="true"
```

The token needs read access to `search`, `licenser/usage/pools`, and
`saved/searches`.

## Using it with Claude Code / Claude Desktop

Add to your MCP client config:

```json
{
  "mcpServers": {
    "roast-my-logs": {
      "command": "uvx",
      "args": ["roast-my-logs"],
      "env": {
        "SPLUNK_BASE_URL": "https://your-splunk-host:8089",
        "SPLUNK_TOKEN": "your-auth-token"
      }
    }
  }
}
```

## What v1 deliberately doesn't do

- **No auto-apply.** v1 stops at the HTML report and a pre-approval
  checklist. Read-only tools first, trust earned before automation that
  touches your repo.
- **No SSO-session browser automation.** Bring a direct API token instead.
- **Splunk only, for now.** The cost-anchor and log-platform dependencies
  are written as concrete Splunk integrations rather than a generic
  provider interface — cleaner to reason about for a v1, at the cost of
  needing a refactor if a second platform gets added later.
- **stdio only.** Runs locally, one client at a time. A remote/hosted
  (streamable HTTP) version is a plausible v2, not built here.

## What's tested, and what isn't

| Area | Status |
|---|---|
| `discover_service`, `classify_log_statements`, `generate_report` | Covered by unit tests and an end-to-end test on a bundled fixture, plus a 10-question [MCP evaluation suite](eval/README.md) over two fixture services (Java/Spring and Python/Kafka). |
| Safety defaults (fail safe, never estimate silently) | Covered by unit tests. |
| `check_splunk_volume`, `check_splunk_cost`, `check_operational_safety`, `verify_post_change` | Built against the Splunk REST API docs, but **not yet run against a live Splunk instance**. Expect rough edges; issues and reports from real deployments are very welcome. |

Known gaps:

- The four Splunk-backed tools have not been exercised against real Splunk data.
- Discovery recognises Java, Kotlin, Python, JavaScript and Go loggers, but only Java (slf4j) and Python (`logging`) have test fixtures so far.
- Savings without a Splunk cost anchor are a statement-count estimate, and the report labels them that way.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT — see [LICENSE](LICENSE).
