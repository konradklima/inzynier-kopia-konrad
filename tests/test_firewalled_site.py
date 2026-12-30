"""A site behind a firewall: after a suspicious address it refuses everything for a while."""

import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from bezpieczna_strona import verifying_agent
from bezpieczna_strona.domain import CheckResult, Confidence, Finding, Instance, Location, Severity, Verdict
from bezpieczna_strona.http_client import fetch
from bezpieczna_strona.problem_map import problem_map
from bezpieczna_strona.risk_rules import assess
from bezpieczna_strona.verifying_agent import verify

_SUSPICIOUS = (".git", ".svn", ".DS_Store")


class _AlwaysReal:
    """A model that is sure of everything, like ours was about the files that did not exist."""

    def classify_with_reason(self, finding):
        return Verdict.REAL, "sure"


class _Firewall(ThreadingHTTPServer):
    lock_for = 0.0
    locked_until = 0.0
    asked = 0


class _Site(BaseHTTPRequestHandler):
    def do_GET(self):
        server = self.server
        server.asked += 1
        suspicious = any(name in self.path for name in _SUSPICIOUS)
        if suspicious and server.lock_for:
            server.locked_until = max(server.locked_until, time.monotonic() + server.lock_for)
        if suspicious or time.monotonic() < server.locked_until:
            status, body = 403, "Web Page Blocked!"
        else:
            status, body = {"/": (200, "home"), "/backup.zip": (200, "PK")}.get(self.path, (404, "not found"))
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def firewall(monkeypatch):
    monkeypatch.setattr(verifying_agent, "_ASK_EVERY", 0.02)
    monkeypatch.setattr(verifying_agent, "_MAX_WAIT", 2.0)
    server = _Firewall(("127.0.0.1", 0), _Site)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _files(server, *paths):
    address = f"http://127.0.0.1:{server.server_port}"
    places = tuple(Instance(Location(f"{address}{path}", "GET", ""), path.rsplit("/", 1)[1]) for path in paths)
    finding = Finding(
        "10095", "Backup File Disclosure", Severity.MEDIUM, Confidence.LOW, places[0].location,
        attack=places[0].attack, occurrences=len(places), instances=places,
    )
    return finding, f"{address}/"


def _checked(server, *paths, statuses=None):
    finding, home = _files(server, *paths)
    [checked] = verify([finding], fetch, on_status=(statuses if statuses is not None else []).append, home=home)
    return checked


@pytest.mark.parametrize("lock_for", [0.0, 60.0])
def test_files_refused_by_the_firewall_are_not_reported(firewall, lock_for):
    firewall.lock_for = lock_for
    checked = _checked(firewall, "/.DS_Store.~bk", "/.git~", "/.svn/.htaccess")
    assert (checked.check.result, checked.check.reason) == (CheckResult.REFUTED, "refused_any")
    assert assess([checked], _AlwaysReal()).real == []


def test_file_that_is_not_there_needs_one_question(firewall):
    checked = _checked(firewall, "/old.bak")
    assert (checked.check.result, checked.check.reason) == (CheckResult.REFUTED, "missing")
    assert [step.status for step in checked.check.steps] == [404]


def test_agent_waits_until_the_firewall_lets_it_in(firewall):
    firewall.locked_until = time.monotonic() + 0.3
    statuses = []
    checked = _checked(firewall, "/backup.zip", statuses=statuses)
    assert checked.check.result is CheckResult.CONFIRMED
    assert "nie wpuszcza skanera" in statuses[0]


def test_real_file_stays_when_the_others_are_refused(firewall):
    checked = _checked(firewall, "/.git~", "/backup.zip", "/.svn~")
    assert checked.check.result is CheckResult.CONFIRMED
    assert [place.attack for place in checked.instances] == ["backup.zip"]


def test_nothing_is_guessed_when_the_scanner_is_never_let_in(firewall, monkeypatch):
    monkeypatch.setattr(verifying_agent, "_MAX_WAIT", 0.1)
    firewall.locked_until = time.monotonic() + 60
    checked = _checked(firewall, "/old.bak", "/.git~", "/copy.zip")
    assert (checked.check.result, checked.check.reason) == (CheckResult.REFUTED, "locked_out")
    assert assess([checked], _AlwaysReal()).real == []


def test_locked_out_agent_stops_asking(firewall):
    firewall.lock_for = 60.0
    _checked(firewall, *(f"/.git{number}" for number in range(100)))
    assert firewall.asked < 40


def test_thousands_of_guessed_names_are_judged_by_a_sample(firewall, monkeypatch):
    monkeypatch.setattr(verifying_agent, "_MAX_PLACES", 5)
    names = [f"/.git{number}" for number in range(20)]
    assert assess([_checked(firewall, *names)], _AlwaysReal()).real == []
    real = _checked(firewall, "/backup.zip", *names)
    assert ([place.attack for place in real.instances], real.occurrences) == (["backup.zip"], 1)


def test_delay_attack_is_not_refuted_by_a_refusal(firewall):
    firewall.locked_until = time.monotonic() + 60
    address = f"http://127.0.0.1:{firewall.server_port}/list?id=sleep(5)"
    place = Instance(Location(address, "GET", "id"), "sleep(5)")
    check = verifying_agent.check_place("40019", place, fetch)
    assert (check.result, check.reason) == (CheckResult.UNCERTAIN, "blocked")


def test_rejected_files_are_not_pages_of_the_site(firewall):
    checked = replace(_checked(firewall, "/.git~", "/old.bak"), verdict=Verdict.FALSE_POSITIVE)
    assert problem_map([checked])["list"] == []
