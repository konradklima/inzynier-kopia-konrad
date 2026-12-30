"""The agent works against a small local site that is vulnerable on purpose."""

import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Barrier
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from bezpieczna_strona.domain import (
    Check,
    CheckResult,
    CheckStep,
    Confidence,
    Finding,
    Instance,
    Location,
    Severity,
    Verdict,
)
from bezpieczna_strona.http_client import fetch
from bezpieczna_strona.problem_map import problem_map
from bezpieczna_strona.report_pdf import render_scan_pdf
from bezpieczna_strona.risk_rules import assess, protection_level
from bezpieczna_strona.scan_pdf_data import InvalidScanPdf, parse_scan_pdf
from bezpieczna_strona.storage import Storage
from bezpieczna_strona.verifying_agent import check_place, verify

SQL, NOSQL, XSS, REDIRECT, TRAVERSAL, BACKUP = "40018", "40033", "40012", "20019", "6", "10095"
SERVER_ERROR = "HTTP/1.1 500 Internal Server Error"
CONFIRMED, REFUTED, UNCERTAIN = CheckResult.CONFIRMED, CheckResult.REFUTED, CheckResult.UNCERTAIN


class _Shop(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = urlsplit(self.path)
        query = {name: values[0] for name, values in parse_qs(parts.query, keep_blank_values=True).items()}
        status, body, headers = self._answer(unquote(parts.path), query)
        self.send_response(status)
        for name, value in ({"Content-Type": "text/html"} | headers).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def _answer(self, path, query):
        text = next(iter(query.values()), "")
        match path:
            case "/search":  # the text goes straight into the query
                try:
                    return 200, self._products(f"name LIKE '%{text}%'"), {}
                except sqlite3.Error:
                    return 500, "error", {}
            case "/product":  # errors are hidden, only the content changes
                try:
                    return 200, self._products(f"id = {text}"), {}
                except sqlite3.Error:
                    return 200, "nothing", {}
            case "/safe":
                return 200, f"No results for {escape(text)}, page made at {time.time_ns()}", {}
            case "/strict":  # does not like special characters, but has no database
                return (200, "ok", {}) if text.isalnum() else (500, "error", {})
            case "/echo":
                return 200, f"<p>{text}</p>", {}
            case "/echo.json":
                return 200, f'{{"text": "{text}"}}', {"Content-Type": "application/json"}
            case "/go":
                return 302, "", {"Location": text}
            case "/mongo":
                return 200, "all users" if "q[$ne]" in query else "nobody", {}
            case "/backup.zip":
                return 200, "PK", {}
            case "/blocked":
                return 403, "stop", {}
            case _ if path.startswith("/api"):  # fails on every unknown address
                return 500, f"Unexpected path: {path}", {}
            case "/.well-known/security.txt" | "/security.txt/security.txt":
                return 200, "Contact: us", {}
            case _ if path.startswith("/app"):  # a single-page application answers everything
                return 200, "<html>app</html>", {}
        return 404, "not found", {}

    @staticmethod
    def _products(condition):
        with sqlite3.connect(":memory:") as db:
            db.executescript("CREATE TABLE p (id INTEGER, name TEXT); INSERT INTO p VALUES (1, 'apple'), (2, 'pear')")
            return str(db.execute(f"SELECT name FROM p WHERE {condition}").fetchall())

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def shop():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Shop)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _place(url, param, attack, evidence=""):
    return Instance(Location(url, "GET", param), attack, evidence)


def _finding(*places, rule=SQL, severity=Severity.HIGH):
    first = places[0]
    return Finding(
        rule, "Alert", severity, Confidence.LOW, first.location,
        attack=first.attack, evidence=first.evidence, occurrences=len(places), instances=places,
    )


@pytest.mark.parametrize("rule, page, param, attack, evidence, result, reason", [
    (SQL, "/search?q={}", "q", "'(", SERVER_ERROR, CONFIRMED, "quote"),
    (SQL, "/product?id={}", "id", "1 AND 1=1 -- ", "", CONFIRMED, "condition"),
    (SQL, "/safe?q={}", "q", "1 AND 1=1 -- ", "", REFUTED, "same_answer"),
    (SQL, "/strict?q={}", "q", "a'", SERVER_ERROR, UNCERTAIN, "special"),
    (SQL, "/{}/version", "api", "api'", SERVER_ERROR, REFUTED, "same_error"),
    (SQL, "/search?q={}", "q", "apple", SERVER_ERROR, UNCERTAIN, "not_repeated"),
    (SQL, "/blocked?q={}", "q", "'", "", UNCERTAIN, "blocked"),
    (XSS, "/echo?q={}", "q", "<script>alert(1);</script>", "<script>alert(1);</script>", CONFIRMED, "evidence"),
    (XSS, "/echo.json?q={}", "q", "<script>alert(1);</script>", "<script>alert(1);</script>", UNCERTAIN, "not_html"),
    (REDIRECT, "/go?to={}", "to", "https://123456.owasp.org", "https://123456.owasp.org", CONFIRMED, "evidence"),
    (REDIRECT, "/echo?to={}", "to", "https://123456.owasp.org", "https://123456.owasp.org", UNCERTAIN, "not_repeated"),
    (NOSQL, "/app//page", "files", "files[$ne]", "", REFUTED, "not_sent"),
    (NOSQL, "/mongo?q%5B%24ne%5D=", "q", "q[$ne]", "", CONFIRMED, "operator"),
    (NOSQL, "/safe?q%5B%24ne%5D=", "q", "q[$ne]", "", REFUTED, "same_answer"),
    (TRAVERSAL, "/{}/security.txt", ".well-known", "security.txt", "", REFUTED, "public_page"),
    (BACKUP, "/backup.zip", "", "backup.zip", "", CONFIRMED, "file"),
    (BACKUP, "/app/backup.zip", "", "backup.zip", "", REFUTED, "any_file"),
    ("40026", "/echo?q={}", "q", "<img onerror=x>", "", None, None),  # only a browser can see DOM XSS
])
def test_agent_tells_a_working_attack_from_a_false_alarm(shop, rule, page, param, attack, evidence, result, reason):
    check = check_place(rule, _place(shop + page.format(quote(attack)), param, attack, evidence), fetch)
    assert (check and check.result, check and check.reason) == (result, reason)


def test_form_is_not_repeated(shop):
    place = Instance(Location(f"{shop}/search", "POST", "q"), "'", SERVER_ERROR)
    assert check_place(SQL, place, fetch) is None


@pytest.mark.parametrize("answers_after, result, reason", [
    ((5.0, 0.1, 5.2), CONFIRMED, "delay"),
    ((0.1, 0.1, 0.1), REFUTED, "no_delay"),
    ((5.0, 6.0, 5.0), UNCERTAIN, "slow_site"),  # everything is slow
    ((5.0, 0.1, 0.1), UNCERTAIN, "slow_site"),  # it was slow only once
])
def test_delay_has_to_happen_every_time(shop, monkeypatch, answers_after, result, reason):
    now, waits = [0.0], iter(answers_after)
    monkeypatch.setattr("bezpieczna_strona.verifying_agent.time.monotonic", lambda: now[0])

    def slow_fetch(url, **options):
        now[0] += next(waits)
        return fetch(url, **options)

    attack = "1; SELECT pg_sleep(5)"
    check = check_place("40022", _place(f"{shop}/safe?id={quote(attack)}", "id", attack), slow_fetch)
    assert (check.result, check.reason) == (result, reason)


def test_only_the_places_where_the_attack_works_stay(shop):
    false_alarm = _place(f"{shop}/api%27/version", "api", "api'", SERVER_ERROR)
    real = _place(f"{shop}/search?q=%27", "q", "'", SERVER_ERROR)
    [finding] = verify([_finding(false_alarm, real)], fetch)
    assert finding.instances == (real,)
    assert (finding.location, finding.attack, finding.occurrences) == (real.location, "'", 1)
    assert (finding.check.places, finding.check.refuted_places) == (2, 1)


def test_finding_with_an_unchecked_place_is_not_refuted(shop):
    false_alarm = _place(f"{shop}/api%27/version", "api", "api'", SERVER_ERROR)
    form = Instance(Location(f"{shop}/login", "POST", "email"), "'", SERVER_ERROR)
    [finding] = verify([_finding(false_alarm, form)], fetch)
    assert finding.instances == (form,)
    assert finding.check.result is UNCERTAIN


def test_site_that_stopped_answering_proves_nothing():
    place = _place("http://127.0.0.1:9/search?q=%27", "q", "'", SERVER_ERROR)
    [finding] = verify([_finding(place)], lambda url, **options: None)
    assert (finding.check.result, finding.check.reason) == (UNCERTAIN, "no_answer")


def test_findings_without_an_attack_are_left_alone(shop):
    header = _finding(Instance(Location(f"{shop}/"), "", ""), rule="10038")
    assert verify([header], fetch) == [header]


def test_agent_proof_beats_the_classifier(shop):
    """ML must not dismiss a dangerous attack on its own. The agent can, because it checked."""
    class _Unsure:
        def classify_with_reason(self, finding):
            return (Verdict.NOISE if "search" in finding.location.uri else Verdict.REAL), "a guess"

    real = _finding(_place(f"{shop}/search?q=%27", "q", "'", SERVER_ERROR))
    false_alarm = _finding(_place(f"{shop}/api%27/version", "api", "api'", SERVER_ERROR))
    assessment = assess(verify([real, false_alarm], fetch), _Unsure())
    assert [finding.location.uri for finding in assessment.real] == [real.location.uri]
    assert [finding.location.uri for finding in assessment.false_positives] == [false_alarm.location.uri]


def test_agent_steps_survive_the_database_and_the_pdf(shop, tmp_path):
    [finding] = verify([_finding(_place(f"{shop}/search?q=%27", "q", "'", SERVER_ERROR))], fetch)
    assert [step.kind for step in finding.check.steps] == ["attack", "ordinary", "doubled"]
    with Storage(tmp_path / "test.db") as db:
        scan_id = db.save_scan(shop, [finding])
        assert db.load_findings(scan_id) == [finding]
    assert parse_scan_pdf(render_scan_pdf(shop, [finding])).findings == [finding]


@pytest.mark.parametrize("change", [
    {"result": "maybe"}, {"reason": "<img src=x>"}, {"steps": [{"kind": "x", "sent": "", "status": 200, "seen": ""}]},
])
def test_pdf_with_an_invented_agent_result_is_rejected(shop, change, monkeypatch):
    check = Check(UNCERTAIN, "unclear", (CheckStep("attack", "'", 200),))
    finding = replace(_finding(_place(f"{shop}/", "q", "'")), check=check)
    monkeypatch.setattr("bezpieczna_strona.scan_pdf_data.asdict", lambda check: {**asdict(check), **change})
    with pytest.raises(InvalidScanPdf):
        parse_scan_pdf(render_scan_pdf(shop, [finding]))


def test_database_from_before_the_agent_is_upgraded(tmp_path):
    path = tmp_path / "old.db"
    with Storage(path) as db:
        scan_id = db.save_scan("http://example.test", [_finding(_place("http://example.test/", "q", "'"))])
    with sqlite3.connect(path) as raw:
        raw.execute("ALTER TABLE findings DROP COLUMN agent_check")
    with Storage(path) as db:
        assert db.load_findings(scan_id)[0].check is None


def test_old_database_can_be_opened_by_many_requests_at_once(tmp_path):
    for attempt in range(10):
        path = tmp_path / f"old-{attempt}.db"
        with Storage(path):
            pass
        with sqlite3.connect(path) as raw:
            raw.execute("ALTER TABLE findings DROP COLUMN agent_check")
        together = Barrier(8)

        def open_it(_, path=path, together=together):
            together.wait()
            with Storage(path) as db:
                return db.list_scans()

        with ThreadPoolExecutor(8) as pool:
            assert list(pool.map(open_it, range(8))) == [[]] * 8


@pytest.mark.parametrize("severities, level", [
    ([], "bardzo dobra"), ([Severity.LOW], "dobra"), ([Severity.LOW] * 9 + [Severity.MEDIUM], "średnia"),
    ([Severity.HIGH], "słaba"),
])
def test_the_most_urgent_problem_decides_about_protection(severities, level):
    place = _place("http://example.test/", "", "")
    assert protection_level([_finding(place, severity=severity) for severity in severities]) == level


def test_problem_of_the_whole_site_is_not_assigned_to_single_pages():
    def real(rank, *paths):
        places = [_place(f"http://example.test{path}", "", "") for path in paths]
        return replace(_finding(*places), verdict=Verdict.REAL, rank=rank)

    refuted = replace(real(3, "//made/up"), check=Check(REFUTED, "not_sent"), verdict=Verdict.FALSE_POSITIVE, rank=None)
    result = problem_map([real(1, "/", "/a", "/b", "/c"), real(2, "/a//x%20y"), refuted])
    assert result["everywhere"] == [1]
    assert {page["path"]: page["ranks"] for page in result["list"]} == {"/": [], "/a": [], "/a/x y": [2], "/b": [], "/c": []}


def test_files_guessed_by_the_scanner_are_not_pages_of_the_site():
    places = [_place(f"http://example.test{path}", "", "") for path in ("/kontakt", "/.git/index", "/robots.txt")]
    result = problem_map([replace(_finding(*places), verdict=Verdict.REAL, rank=1)])
    assert result["list"] == [{"path": "/kontakt", "ranks": [1]}]
    only_guessed = _finding(*places[1:])
    assert problem_map([replace(only_guessed, verdict=Verdict.FALSE_POSITIVE)])["list"] == []
    assert len(problem_map([replace(only_guessed, verdict=Verdict.REAL, rank=1)])["list"]) == 2
