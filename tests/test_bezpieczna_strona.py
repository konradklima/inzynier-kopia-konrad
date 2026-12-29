"""Checks of the most important behavior. None of them needs Docker."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from bezpieczna_strona import catalog, cli
from bezpieczna_strona.audit_checks import Site
from bezpieczna_strona.cli import main
from bezpieczna_strona.domain import (
    Confidence,
    Finding,
    Instance,
    Location,
    Severity,
    Verdict,
    location_before_attack,
)
from bezpieczna_strona.known_vulnerabilities import juice_shop_coverage
from bezpieczna_strona.risk_rules import assess, classify
from bezpieczna_strona.scan_job import recheck_request, still_present
from bezpieczna_strona.scanner import build_docker_command, is_test_target
from bezpieczna_strona.storage import Storage
from bezpieczna_strona.zap_parser import ZapReportError, parse_report
from bezpieczna_strona.zap_plan import ScanMode, ScanRequest, build_plan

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


def _plan(request: ScanRequest) -> dict[str, dict]:
    """Jobs of the plan by type."""
    return {job["type"]: job for job in json.loads(build_plan(request))["jobs"]}


def test_every_mode_uses_the_prepared_image_and_our_plan():
    command = build_docker_command("workdir", "scan-1", "prepared-image")
    assert "prepared-image" in command
    assert "-autorun" in command
    assert "-addoninstall" not in command

    without_image = build_docker_command("workdir", "scan-1", None)
    assert "ghcr.io/zaproxy/zaproxy:stable" in without_image
    assert {"ascanrulesBeta", "pscanrulesBeta"}.issubset(without_image)


def test_quick_review_does_not_attack_or_send_forms():
    plan = _plan(ScanRequest(TARGET))
    assert "activeScan" not in plan
    assert plan["spider"]["parameters"]["postForm"] is False


def test_focused_scan_runs_only_the_rules_from_the_catalog():
    attack = _plan(ScanRequest(TARGET, ScanMode.FOCUSED))["activeScan"]
    assert attack["policyDefinition"]["defaultThreshold"] == "off"  # every rule is off unless listed
    rules = {str(rule["id"]) for rule in attack["policyDefinition"]["rules"]}
    assert rules == set(catalog.focused_scan_rules())
    slower = [rule["id"] for rule in attack["policyDefinition"]["rules"] if rule.get("strength") == "medium"]
    assert slower == [40026]
    assert {"40018", "40019", "40033", "40040", "40046", "20012", "90034"}.issubset(rules)


def test_full_scan_runs_every_rule():
    policy = _plan(ScanRequest(TARGET, ScanMode.FULL))["activeScan"]["policyDefinition"]
    assert (policy["defaultStrength"], policy["defaultThreshold"]) == ("insane", "low")
    assert policy["rules"] == [{"id": 10095, "threshold": "medium"}]  # "low" reports files that the server refuses


def test_scan_starts_from_the_pages_found_by_the_audit():
    plan = _plan(ScanRequest(TARGET, known_paths=["/ftp"]))
    assert [page["url"] for page in plan["requestor"]["requests"]] == [f"{TARGET}/", f"{TARGET}/ftp"]


@pytest.mark.parametrize("uri, param, attack, page", [
    ("/rest%27/admin", "rest", "rest'", "/rest/admin"),
    ("/api-docs/api-docs", "v2", "api-docs", "/api-docs/v2"),
    ("/search?q=%27%28&page=2", "q", "'(", "/search?q=1&page=2"),
    ("/search?q=1", "Referer", "'(", "/search?q=1"),  # sent in a header, so the address is unchanged
    ("/login", "email", "'(", "/login"),
])
def test_page_before_the_attack_is_restored(uri, param, attack, page):
    place = Instance(Location(TARGET + uri, "GET", param), attack)
    assert location_before_attack(place).uri == TARGET + page


def _sql_injection() -> Finding:
    page = Location(f"{TARGET}/search?q=%27", "GET", "q")
    return Finding("40018", "SQL Injection", Severity.HIGH, Confidence.HIGH, page, attack="'", instances=(Instance(page, "'"),))


@pytest.mark.parametrize("mode", [None, "baseline", "focused"])
def test_problem_found_by_an_attack_is_always_attacked_again(mode):
    """Without the attack the answer would always be "fixed"."""
    assert "activeScan" in _plan(recheck_request(TARGET, mode, _sql_injection()))


def test_recheck_tests_one_rule_on_the_pages_where_it_was_found():
    plan = _plan(recheck_request(TARGET, "focused", _sql_injection()))

    assert [rule["id"] for rule in plan["activeScan"]["policyDefinition"]["rules"]] == [40018]
    assert f"{TARGET}/search?q=1" in [request["url"] for request in plan["requestor"]["requests"]]
    assert "spider" not in plan


def test_recheck_looks_for_the_form_again():
    form = Location(f"{TARGET}/login", "POST", "email")
    problem = Finding("40018", "SQL Injection", Severity.HIGH, Confidence.HIGH, form, instances=(Instance(form),))
    assert "spider" in _plan(recheck_request(TARGET, "focused", problem))


def test_recheck_counts_the_places_where_the_problem_is_still_visible():
    places = [Location(f"{TARGET}/{name}", "GET", "id") for name in ("a", "b", "c")]
    before = Finding("40018", "SQL Injection", Severity.HIGH, Confidence.HIGH, places[0], attack="'",
                     instances=tuple(Instance(place) for place in places))
    # The attack may succeed in another way than before, so its name does not matter.
    now = replace(before, name="SQL Injection - SQLite", instances=(Instance(places[1]),))

    assert still_present(before, [now]) == 1
    attacked = Instance(Location(f"{TARGET}/x%27/b?id=%22", "GET", "id"), '"')
    assert still_present(before, [replace(now, instances=(attacked,))]) == 0
    assert still_present(before, []) == 0
    assert still_present(before, [replace(now, rule_id="40012")]) == 0


def test_recheck_tells_variants_of_a_passive_rule_apart():
    header = Location(f"{TARGET}/")
    missing = Finding("10038", "CSP Header Not Set", Severity.MEDIUM, Confidence.HIGH, header)
    too_weak = replace(missing, name="CSP: script-src unsafe-inline")
    assert still_present(missing, [too_weak]) == 0



def test_only_our_test_apps_are_restarted_before_a_scan():
    assert is_test_target("http://host.docker.internal:3000")
    assert is_test_target("http://localhost:4280/login.php")
    assert not is_test_target("http://localhost:9999")
    assert not is_test_target("https://example.com:3000")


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


def test_command_line_scan_of_a_local_app_uses_the_address_seen_from_the_container(monkeypatch, tmp_path, capsys):
    asked = []
    monkeypatch.setattr(cli, "prepare_target", asked.append)
    monkeypatch.setattr(cli, "visit", lambda target: Site(target, fetch=lambda url, **kwargs: None))
    assert main(["--scan", "localhost:3000", "--db", str(tmp_path / "scans.db")]) != 0
    assert asked == ["http://host.docker.internal:3000"]
    assert "nie odpowiada" in capsys.readouterr().err
