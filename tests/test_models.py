from agent_preflight.models import Finding, Report, Severity, Verdict


def make(sev: Severity) -> Finding:
    return Finding(rule_id="TEST", severity=sev, message="test")


def test_empty_report_allows():
    report = Report(target="x")
    assert report.max_severity is None
    assert report.verdict is Verdict.ALLOW


def test_low_findings_still_allow():
    report = Report(target="x", findings=[make(Severity.INFO), make(Severity.LOW)])
    assert report.verdict is Verdict.ALLOW


def test_medium_or_high_asks():
    assert Report(target="x", findings=[make(Severity.MEDIUM)]).verdict is Verdict.ASK
    assert Report(target="x", findings=[make(Severity.HIGH)]).verdict is Verdict.ASK


def test_critical_blocks():
    report = Report(target="x", findings=[make(Severity.LOW), make(Severity.CRITICAL)])
    assert report.max_severity is Severity.CRITICAL
    assert report.verdict is Verdict.BLOCK


def test_location_formatting():
    assert Finding("R", Severity.LOW, "m").location() == ""
    assert Finding("R", Severity.LOW, "m", file="a.py").location() == "a.py"
    assert Finding("R", Severity.LOW, "m", file="a.py", line=3).location() == "a.py:3"
