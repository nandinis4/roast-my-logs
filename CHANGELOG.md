# Changelog

## 0.1.0 — first release

- Seven MCP tools: `discover_service`, `classify_log_statements`,
  `check_splunk_volume`, `check_splunk_cost`, `check_operational_safety`,
  `generate_report` and `verify_post_change`.
- Rules engine that sorts each log statement into a verdict and a staged
  phase (trim, refine, distill), with fail-safe defaults.
- Self-contained HTML report ending in a pre-approval checklist.
- Evaluation suite with 10 verified questions over two fixture services.
- Fixed: the report's before/after appendix now shows the original log line
  instead of an empty one.
- The Splunk-backed tools have not yet been run against a live Splunk
  instance; see "What's tested, and what isn't" in the README.
