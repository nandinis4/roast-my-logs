# Evaluation Suite

This directory contains a ground-truth evaluation for `roast-my-logs`, following the
[mcp-builder evaluation format](https://github.com/anthropics/skills) (10 verified
`<qa_pair>` entries in `evaluation.xml`).

## What's here

- `evaluation.xml` — 10 question/answer pairs exercising `discover_service` and
  `classify_log_statements` against the two fixture repos below. Every answer was
  produced by actually running the installed package's own code against the
  fixtures, not hand-derived.
- `fixtures/checkout_service/` — a small Java/Spring service with slf4j logging,
  OpenTelemetry tracing, a request-response traffic archetype, and a deliberate
  duplicate-`%X{requestId}` logging-config bug (see `logback.xml`).
- `fixtures/notification_worker/` — a small Python Kafka-consumer-style service
  with no tracing, exercising the event-driven traffic archetype.

The two fixtures together cover: framework/logger detection, archetype detection
(both archetypes), tracing-library detection, the duplicate-config-bug check,
statement counting, file-path reporting, specific verdict lookups, and — the most
important case — the archetype-gating rule (rule 9 in `rules_engine.py`): the same
"Entering getOrder handler" statement gets `demote_debug` under `request_response`
but `unknown_keep` when forced to `event_driven`, because entry/exit-log demotion
is deliberately blocked for event-driven services even when tracing covers them.

## Running it

The eval harness comes from the `mcp-builder` skill (`scripts/evaluation.py`). It
spins up the MCP server over stdio, sends each question to a judge model with the
server's tools available, and grades the returned answer against the expected
answer.

From the `mcp-builder` skill's `scripts/` directory (or after copying
`evaluation.py`, `connections.py`, and `requirements.txt` into this repo):

```bash
pip install -r requirements.txt
python evaluation.py -t stdio -c roast-my-logs /path/to/roast-my-logs/eval/evaluation.xml
```

Run it from the repository root (so the fixture paths in `evaluation.xml`, e.g.
`eval/fixtures/checkout_service`, resolve correctly), with `roast-my-logs`
installed in the active environment (`pip install -e ".[dev]"` from the repo
root).

If your copy of the harness uses different flag names, check
`python evaluation.py --help` — the important pieces are: stdio transport, the
`roast-my-logs` console-script entry point as the command to launch the server,
and this file's path as the evaluation input.

## Known gap

All 10 questions exercise the credential-free, repo-only tools (`discover_service`,
`classify_log_statements`). The four Splunk-backed tools (`check_splunk_volume`,
`check_splunk_cost`, `check_operational_safety`, `verify_post_change`) are not
covered here because they need a live Splunk instance and are not yet tested
against real Splunk data — see "What's tested, and what isn't" in the main README.
