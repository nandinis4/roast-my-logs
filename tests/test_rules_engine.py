"""Tests for the pure classification rules engine — no I/O, no credentials."""

from roast_my_logs.models import LogStatement, Phase, ServiceArchetype, Verdict
from roast_my_logs.rules_engine import (
    check_phase_math_consistency,
    classify_log_statements,
    classify_statement,
)


def _stmt(**overrides) -> LogStatement:
    defaults = dict(file_path="Handler.java", line_number=10, raw_text="log.info(\"hi\")", current_level="info")
    defaults.update(overrides)
    return LogStatement(**defaults)


def test_business_audit_event_always_kept():
    stmt = _stmt(is_business_audit_event=True, is_dead_code=True, has_sensitive_data_pattern=True)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.KEEP
    assert result.phase is None


def test_sensitive_data_redacted_before_other_rules():
    stmt = _stmt(has_sensitive_data_pattern=True, is_dead_code=True)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.REDACT_AND_RESIZE
    assert result.phase == Phase.REFINE


def test_recoverable_problem_promoted_to_warn():
    stmt = _stmt(current_level="info", signals_recoverable_problem=True)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.PROMOTE_WARN


def test_hard_failure_promoted_to_error():
    stmt = _stmt(current_level="info", signals_hard_failure=True)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.PROMOTE_ERROR


def test_dead_code_dropped():
    stmt = _stmt(is_dead_code=True)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.DROP_DEAD_CODE
    assert result.phase == Phase.TRIM


def test_duplicate_within_flow_dropped():
    stmt = _stmt(is_duplicate_within_flow=True)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.DROP_DUPLICATE


def test_stack_trace_on_handled_path_suppressed():
    stmt = _stmt(is_stack_trace_on_handled_path=True)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.SUPPRESS_STACK_TRACE


def test_loop_body_aggregated():
    stmt = _stmt(is_loop_body=True)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.AGGREGATE_LOOP


def test_entry_exit_demoted_when_covered_by_tracing():
    stmt = _stmt(current_level="info", covered_by_tracing=True, raw_text="log.info(\"processed request\")")
    result = classify_statement(stmt, archetype=ServiceArchetype.REQUEST_RESPONSE)
    assert result.verdict == Verdict.DEMOTE_DEBUG
    assert result.phase == Phase.TRIM


def test_entry_exit_not_demoted_for_event_driven_archetype():
    """The archetype gate: event-driven services can't blanket-demote
    per-event INFO logs because on-call depends on them during incidents."""
    stmt = _stmt(current_level="info", covered_by_tracing=True, raw_text="log.info(\"processed event\")")
    result = classify_statement(stmt, archetype=ServiceArchetype.EVENT_DRIVEN)
    assert result.verdict != Verdict.DEMOTE_DEBUG


def test_large_payload_redacted():
    stmt = _stmt(payload_size_bytes=10_000)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.REDACT_AND_RESIZE


def test_control_flow_narration_demoted():
    stmt = _stmt(current_level="info", raw_text="log.info(\"Entering processPayment\")", covered_by_tracing=False)
    result = classify_statement(stmt)
    assert result.verdict == Verdict.DEMOTE_DEBUG
    assert result.phase == Phase.TRIM


def test_post_response_noise_flagged():
    stmt = _stmt(current_level="info", raw_text="log.info(\"Response sent to client\")")
    result = classify_statement(stmt)
    assert result.verdict == Verdict.DEMOTE_OR_DROP_LOW_VALUE


def test_static_value_flagged_for_human_review_not_dropped():
    stmt = _stmt(raw_text="log.info(\"static config value: \" + CONSTANT_TIMEOUT)")
    result = classify_statement(stmt)
    assert result.verdict == Verdict.FLAG_FOR_HUMAN_REVIEW
    # never auto-dropped
    assert result.verdict != Verdict.DROP_DEAD_CODE


def test_default_conservative_keep():
    stmt = _stmt(raw_text="log.info(\"user logged in\")", current_level="info")
    result = classify_statement(stmt)
    assert result.verdict == Verdict.UNKNOWN_KEEP
    assert result.phase is None


def test_classify_log_statements_preserves_order_and_count():
    stmts = [_stmt(line_number=i) for i in range(1, 6)]
    results = classify_log_statements(stmts)
    assert len(results) == 5
    assert [r.statement.line_number for r in results] == [1, 2, 3, 4, 5]


def test_phase_math_consistency_clean():
    stmts = [_stmt(line_number=1, is_dead_code=True), _stmt(line_number=2, is_loop_body=True)]
    results = classify_log_statements(stmts)
    assert check_phase_math_consistency(results) == []


def test_phase_math_consistency_detects_double_count():
    # Two ClassificationResults referencing the same file:line but different
    # phases should be flagged.
    from roast_my_logs.models import ClassificationResult

    stmt = _stmt(line_number=42)
    results = [
        ClassificationResult(stmt, Verdict.DROP_DEAD_CODE, Phase.TRIM, "r1"),
        ClassificationResult(stmt, Verdict.AGGREGATE_LOOP, Phase.REFINE, "r2"),
    ]
    problems = check_phase_math_consistency(results)
    assert len(problems) == 1
    assert "42" in problems[0]
