import json
from datetime import UTC, datetime, timedelta

import pytest
from test_web import PANEL, _request

from bezpieczna_strona.domain import Confidence, Finding, Location, Severity, Verdict
from bezpieczna_strona.scan_job import ScanJob
from bezpieczna_strona.scan_view import scan_list_to_json, scan_report_html, scan_to_json
from bezpieczna_strona.site_watch import SiteWatch
from bezpieczna_strona.storage import Storage, Watch
from bezpieczna_strona.web import make_handler
from bezpieczna_strona.zap_plan import ScanMode

SITE = "http://example.test"
NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)


class FakeJob:
    """Finishes at once with the prepared result."""

    def __init__(self, result=None, busy=False):
        self.result, self.busy, self.requests = result, busy, []

    def start(self, request, on_finish):
        if self.busy:
            return False
        self.requests.append(request)
        on_finish(self.result)
        return True


def found(rule_id, severity=Severity.MEDIUM, attack=""):
    return Finding(rule_id, rule_id, severity, Confidence.HIGH, Location(SITE + "/"), verdict=Verdict.REAL, rank=1, attack=attack)


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "test.db")
    with Storage(path) as db:
        db.save_scan(SITE, [], "baseline")
        db.save_watch(Watch(SITE, 7, NOW - timedelta(hours=1)))
    return path


def watch_of(db_path):
    with Storage(db_path) as db:
        [watch] = db.watches()
    return watch


def run(db_path, job):
    sent = []
    started = SiteWatch(db_path, job, notify=lambda *text: sent.append(text)).check_due(NOW)
    return started, sent


def test_due_site_gets_a_quick_scan_without_attacks(db_path):
    job = FakeJob({"state": "cancelled"})
    assert run(db_path, job) == (True, [])
    assert [(request.target, request.mode, request.attacks) for request in job.requests] == [(SITE, ScanMode.BASELINE, False)]
    assert watch_of(db_path).next_at > datetime.now(UTC) + timedelta(days=6)


def test_nothing_starts_before_time_or_during_another_scan(db_path):
    assert run(db_path, FakeJob(busy=True)) == (False, [])
    assert watch_of(db_path).next_at == NOW - timedelta(hours=1)
    with Storage(db_path) as db:
        db.save_watch(Watch(SITE, 7, NOW + timedelta(hours=1)))
    assert run(db_path, FakeJob()) == (False, [])


def test_failed_check_is_repeated_sooner_and_says_why(db_path):
    run(db_path, FakeJob({"state": "error", "error": "Strona nie odpowiada."}))
    watch = watch_of(db_path)
    assert watch.problem == "Strona nie odpowiada."
    assert watch.next_at < datetime.now(UTC) + timedelta(days=1)


@pytest.mark.parametrize("problems, sent", [
    ([], 0),
    ([found("10038", Severity.LOW)], 0),
    ([found("10038"), found("10020")], 1),
])
def test_only_new_important_problems_are_worth_a_notification(db_path, problems, sent):
    with Storage(db_path) as db:
        scan_id = db.save_scan(SITE, problems, "baseline")
    _, messages = run(db_path, FakeJob({"state": "done", "scan_id": scan_id}))
    assert len(messages) == sent
    if sent:
        assert messages[0][0] == "example.test" and messages[0][1].startswith("2 nowe ważne problemy")


def test_known_problem_is_not_announced_again(db_path):
    with Storage(db_path) as db:
        db.save_scan(SITE, [found("10038")], "baseline")
        scan_id = db.save_scan(SITE, [found("10038")], "baseline")
    assert run(db_path, FakeJob({"state": "done", "scan_id": scan_id}))[1] == []


def test_watch_can_be_turned_on_and_off_in_the_panel(tmp_path):
    db_path = str(tmp_path / "test.db")
    with Storage(db_path) as db:
        db.save_scan(SITE, [], "baseline")
    handler = make_handler(db_path, ScanJob(db_path, tmp_path))

    def send(**body):
        headers = {"Host": PANEL, "Content-Type": "application/json"}
        return _request(handler, "POST", "/api/watches", headers, json.dumps(body).encode())

    assert send(target=SITE, every_days=7)[0] == 400
    assert send(target="http://inna.test", every_days=7, consent=True)[0] == 404
    assert send(target=[SITE], every_days=7, consent=True)[0] == 404
    assert send(target=SITE, every_days=3, consent=True)[0] == 400
    status, watches = send(target=SITE, every_days=7, consent=True)
    assert (status, [(watch["target"], watch["every_days"]) for watch in watches]) == (200, [(SITE, 7)])
    assert send(target=SITE, every_days=0) == (200, [])


def test_deleting_the_last_scan_stops_the_watch(db_path):
    with Storage(db_path) as db:
        [scan] = db.list_scans()
        db.delete_scan(scan.id)
        assert db.watches() == []


def test_quick_scan_does_not_call_attack_problems_fixed(tmp_path):
    sqli, header = found("40018", Severity.HIGH, attack="' OR 1=1"), found("10038")
    with Storage(tmp_path / "test.db") as db:
        full = db.save_scan(SITE, [sqli, header], "focused")
        quick = db.save_scan(SITE, [], "baseline")
        scan = scan_to_json(db, quick)
        listed = scan_list_to_json(db)
        report = scan_report_html(db, quick)
        assert [problem["rule_id"] for problem in scan["resolved"]] == ["10038"]
        assert scan["untested"] == {"scan_id": full, "problems": [{"rule_id": "40018", "path": "/", "tier": "high", "category": "injection"}]}
        assert [row["untested"] for row in listed] == [scan["untested"], None]

        assert "Ochrona strony: <strong>słaba</strong>" in report and f"ze skanu #{full}" in report

        db.save_recheck(full, 1, places_left=0)
        assert scan_to_json(db, quick)["untested"] is None
