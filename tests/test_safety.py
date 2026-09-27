"""Tests for the operational-safety cross-check: fail-safe defaults and the
inverse informational-gap check."""

from roast_my_logs.models import ClassificationResult, LogStatement, Phase, SafetyLabel, Verdict
from roast_my_logs.providers.splunk import SavedSearchAlert
from roast_my_logs.safety import check_operational_safety, find_informational_gaps


def _result(verdict: Verdict, file_path="Handler.java", line=1, text="log.info(x)", level=None, phase=None) -> ClassificationResult:
    stmt = LogStatement(file_path=file_path, line_number=line, raw_text=text, current_level=level)
    return ClassificationResult(stmt, verdict, phase, "reason")


def test_risky_verdict_defaults_to_blocked_when_no_live_data():
    results = [_result(Verdict.DEMOTE_DEBUG, phase=Phase.TRIM)]
    checks = check_operational_safety(results, saved_searches=None)
    assert len(checks) == 1
    assert checks[0].label == SafetyLabel.BLOCKED
    assert "could not run" in checks[0].notes.lower()


def test_risky_verdict_clear_when_no_matching_alert():
    results = [_result(Verdict.DEMOTE_DEBUG, phase=Phase.TRIM)]
    alerts = [SavedSearchAlert(name="unrelated", search_query="index=other sourcetype=foo", is_enabled=True, cron_schedule=None)]
    checks = check_operational_safety(results, saved_searches=alerts)
    assert checks[0].label == SafetyLabel.CLEAR


def test_risky_verdict_blocked_when_alert_references_filename():
    results = [_result(Verdict.DROP_DUPLICATE, file_path="PaymentHandler.java", phase=Phase.REFINE)]
    alerts = [SavedSearchAlert(name="payment-alert", search_query="index=main PaymentHandler error", is_enabled=True, cron_schedule=None)]
    checks = check_operational_safety(results, saved_searches=alerts)
    assert checks[0].label == SafetyLabel.BLOCKED
    assert "payment-alert" in checks[0].matched_alerts


def test_disabled_alert_does_not_block():
    results = [_result(Verdict.DROP_DUPLICATE, file_path="PaymentHandler.java", phase=Phase.REFINE)]
    alerts = [SavedSearchAlert(name="payment-alert", search_query="index=main PaymentHandler error", is_enabled=False, cron_schedule=None)]
    checks = check_operational_safety(results, saved_searches=alerts)
    assert checks[0].label == SafetyLabel.CLEAR


def test_non_risky_verdicts_are_not_checked():
    results = [_result(Verdict.KEEP), _result(Verdict.UNKNOWN_KEEP), _result(Verdict.PROMOTE_WARN, phase=Phase.REFINE)]
    checks = check_operational_safety(results, saved_searches=[])
    assert checks == []


def test_informational_gap_flagged_for_unmonitored_high_severity():
    results = [_result(Verdict.KEEP, level="error", text="log.error(\"payment failed hard\")")]
    gaps = find_informational_gaps(results, saved_searches=[])
    assert len(gaps) == 1
    assert gaps[0].label == SafetyLabel.INFORMATIONAL_GAP


def test_no_gap_when_alert_covers_the_high_severity_log():
    results = [_result(Verdict.KEEP, file_path="PaymentHandler.java", level="error", text="log.error(\"failed\")")]
    alerts = [SavedSearchAlert(name="a", search_query="PaymentHandler", is_enabled=True, cron_schedule=None)]
    gaps = find_informational_gaps(results, saved_searches=alerts)
    assert gaps == []


def test_gap_check_skipped_entirely_without_live_data():
    results = [_result(Verdict.KEEP, level="error")]
    assert find_informational_gaps(results, saved_searches=None) == []
