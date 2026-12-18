"""Checks of the most important behavior. None of them needs Docker."""

from pathlib import Path
import pytest
from bezpieczna_strona import catalog
from bezpieczna_strona.cli import main
from bezpieczna_strona.domain import Confidence, Finding, Location, Severity, Verdict
from bezpieczna_strona.known_vulnerabilities import juice_shop_coverage
from bezpieczna_strona.risk_rules import assess, classify
from bezpieczna_strona.scanner import ScanMode, build_docker_command, build_focused_plan, build_full_plan
from bezpieczna_strona.storage import Storage
from bezpieczna_strona.zap_parser import ZapReportError, parse_report

TARGET = "http://target:3000"
FULL_SCAN_REPORT = Path(__file__).parent.parent / "reports" / "zap-full-juiceshop.json"


def test_parser_turns_a_zap_alert_into_a_finding():
    report = {"site": [{"@name": TARGET, "alerts": [_zap_alert()]}]}

    [finding] = parse_report(report)

    assert finding.rule_id == "40018"
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.MEDIUM
    assert finding.cwe_id == 89
    assert finding.wasc_id is None
    assert finding.occurrences == 4
    assert finding.location.short_path() == "/rest/search [q]"
    assert finding.attack == "'("
    assert finding.description == "Database injection"
    assert [instance.location.param for instance in finding.instances] == ["q", "id"]
    assert finding.instances[1].other_info == "second hit"


def test_parser_keeps_only_the_target_site():
    report = {"site": [
        {"@name": TARGET, "alerts": [_zap_alert("Ours")]},
        {"@name": "https://github.com", "alerts": [_zap_alert("Foreign")]},
    ]}

    assert [finding.name for finding in parse_report(report, TARGET)] == ["Ours"]


def test_parser_rejects_a_file_that_is_not_a_zap_report():
    with pytest.raises(ZapReportError):
        parse_report({"something": "else"})


def test_rules_separate_real_issues_from_noise():
    assert classify(_finding(Severity.HIGH, Confidence.LOW)) == Verdict.REAL
    assert classify(_finding(Severity.LOW, Confidence.MEDIUM)) == Verdict.REAL
    assert classify(_finding(Severity.LOW, Confidence.LOW)) == Verdict.NOISE
    assert classify(_finding(Severity.INFO, Confidence.HIGH)) == Verdict.NOISE
    assert classify(_finding(Severity.HIGH, Confidence.FALSE_POSITIVE)) == Verdict.FALSE_POSITIVE


def test_real_issues_are_ranked_by_severity_then_confidence():
    assessment = assess([
        _finding(Severity.LOW, Confidence.HIGH, name="Low"),
        _finding(Severity.HIGH, Confidence.LOW, name="High, unsure"),
        _finding(Severity.HIGH, Confidence.HIGH, name="High, sure"),
        _finding(Severity.INFO, Confidence.HIGH, name="Info"),
    ])

    assert [(finding.rank, finding.name) for finding in assessment.real] == [
        (1, "High, sure"), (2, "High, unsure"), (3, "Low"),
    ]
    assert [finding.name for finding in assessment.noise] == ["Info"]
    assert assessment.filtered_out_pct == 25


def test_catalog_matches_by_rule_then_by_cwe():
    assert catalog.categorize(_finding(rule_id="40018")).key == "injection"
    assert catalog.categorize(_finding(rule_id="unknown", cwe_id=79)).key == "xss"
    assert catalog.categorize(_finding(rule_id="unknown")) is catalog.OTHER


def test_coverage_counts_only_real_findings():
    real_injection = _finding(Severity.HIGH, Confidence.MEDIUM, rule_id="40018")
    noisy_xss = _finding(Severity.INFO, Confidence.MEDIUM, rule_id="40012")

    coverage = juice_shop_coverage(assess([real_injection, noisy_xss]))

    assert [row.category.name for row in coverage.detected] == ["Injection"]
    assert coverage.total_challenges == 116


def test_storage_keeps_the_assessment(tmp_path):
    [real] = parse_report({"site": [{"@name": TARGET, "alerts": [_zap_alert("Real")]}]})
    findings = assess([
        real,
        _finding(Severity.INFO, Confidence.HIGH, name="Noise"),
    ]).all_findings()

    with Storage(tmp_path / "scans.db") as db:
        scan_id = db.save_scan(TARGET, findings)
        saved_findings = db.load_findings(scan_id)
        summary = db.list_scans()[0]

    assert saved_findings == findings
    assert (summary.finding_count, summary.real_count) == (2, 1)


def test_scan_modes_run_the_right_zap_commands():
    assert "zap-baseline.py" in build_docker_command(TARGET, ScanMode.BASELINE, "workdir")
    focused_cmd = build_docker_command(TARGET, ScanMode.FOCUSED, "workdir")
    full_cmd = build_docker_command(TARGET, ScanMode.FULL, "workdir")
    assert "-autorun" in focused_cmd
    assert "scanner.injectable=31" in focused_cmd
    assert "-autorun" in full_cmd
    assert "scanner.injectable=31" in full_cmd

    plan = build_focused_plan(TARGET)
    assert 'defaultThreshold: "off"' in plan  # every rule is off unless listed below
    assert "defaultStrength: high" in plan
    assert "threadPerHost: 16" in plan
    assert "type: requestor" in plan
    focused_rules = catalog.focused_scan_rules()
    assert {"40018", "40019", "40033", "40040", "40046", "20012", "90034"}.issubset(focused_rules)
    assert "-addoninstall" in focused_cmd and "ascanrulesBeta" in focused_cmd and "pscanrulesBeta" in focused_cmd
    for rule in focused_rules:
        assert f"- id: {rule}\n" in plan
    assert "maxAlertsPerRule: 0" in plan
    assert "processForm: true" in plan

    full_plan = build_full_plan(TARGET)
    assert 'defaultThreshold: "low"' in full_plan
    assert "defaultStrength: insane" in full_plan
    assert "threadPerHost: 16" in full_plan
    assert "inScopeOnly: true" in full_plan
    assert "socket\\.io" in plan
    assert "maxRuleDurationInMins: 1" in build_focused_plan(TARGET, max_scan_minutes=6)
    gql_plan = build_focused_plan(TARGET, graphql_url=f"{TARGET}/graphql")
    assert "type: graphql" in gql_plan and f"{TARGET}/graphql" in gql_plan


def test_local_test_container_detection():
    from bezpieczna_strona.scanner import _local_test_container_for

    assert _local_test_container_for("http://host.docker.internal:3000") == (
        "bezpieczna-strona-juice-shop",
        "http://127.0.0.1:3000/",
    )
    assert _local_test_container_for("http://localhost:4280/login.php") == (
        "bezpieczna-strona-dvwa",
        "http://127.0.0.1:4280/login.php",
    )
    assert _local_test_container_for("https://example.com") is None


def test_real_full_scan_report_end_to_end(tmp_path, capsys):
    database = tmp_path / "scans.db"
    html_report = tmp_path / "report.html"

    exit_code = main([
        "--report", str(FULL_SCAN_REPORT),
        "--target", "http://host.docker.internal:3000",
        "--compare", "juice-shop",
        "--db", str(database),
        "--html", str(html_report),
    ])

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Do naprawienia: 13 (3 wysokie, 4 średnie, 6 niskie)" in output
    assert "Odrzucone:      7 z 20 alertów skanera (35%)" in output
    assert "Ktoś może włamać się do Twojej bazy danych" in output
    assert "Wykryto 5 z 8 kategorii" in output
    assert "SQL Injection" in html_report.read_text(encoding="utf-8")
    with Storage(database) as db:
        assert db.list_scans()[0].real_count == 13


def _finding(severity=Severity.MEDIUM, confidence=Confidence.MEDIUM, *, name="Test",
             rule_id="99999", cwe_id=None):
    return Finding(
        rule_id=rule_id,
        name=name,
        severity=severity,
        confidence=confidence,
        location=Location(f"{TARGET}/login", "POST", "email"),
        cwe_id=cwe_id,
    )


def _zap_alert(name="SQL Injection"):
    return {
        "pluginid": "40018",
        "name": name,
        "riskcode": "3",
        "confidence": "2",
        "cweid": "89",
        "wascid": "-1",
        "count": "4",
        "desc": "<p>Database <b>injection</b></p>",
        "instances": [
            {"uri": f"{TARGET}/rest/search?q=x", "method": "GET", "param": "q",
             "attack": "'(", "evidence": "HTTP/1.1 500"},
            {"uri": f"{TARGET}/rest/products/1", "method": "GET", "param": "id",
             "attack": "' OR 1=1--", "evidence": "SQLITE_ERROR", "otherinfo": "<p>second hit</p>"},
        ],
    }
