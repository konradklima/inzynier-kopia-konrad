"""An address that moves visitors to another one, usually firma.pl to https://www.firma.pl."""

import json
import time
from dataclasses import replace
from email.message import Message

import pytest

from bezpieczna_strona import http_client, passive_audit, scan_job
from bezpieczna_strona.addresses import same_site
from bezpieczna_strona.domain import Confidence, Finding, Instance, Location, Severity, Verdict
from bezpieczna_strona.http_client import HttpResponse, fetch, plain_address
from bezpieczna_strona.scan_job import ScanJob, recheck_request
from bezpieczna_strona.scan_view import scan_to_json
from bezpieczna_strona.scanner import ScanRun, _Progress
from bezpieczna_strona.storage import Storage

TYPED, REAL = "http://firma.pl", "https://www.firma.pl"


def _internet(monkeypatch, final):
    """Every address of the typed site moves to the same path on `final`. Returns the list of what was asked."""
    asked = []

    def fetch(url, **options):
        asked.append(url)
        opened = url.replace(TYPED, final)
        return HttpResponse(url, opened, 200 if url.endswith((".pl/", ".com/")) else 404, "text/html", "<h1>ok</h1>", {})

    monkeypatch.setattr(passive_audit, "fetch_for", lambda target: (fetch, None))
    monkeypatch.setattr(passive_audit, "read_mail_domain", lambda host: None)
    return asked


def _problem(uri):
    place = Location(uri, "GET", "")
    return Finding("10020", "Missing Anti-clickjacking Header", Severity.MEDIUM, Confidence.MEDIUM, place,
                   verdict=Verdict.REAL, rank=1, occurrences=1, instances=(Instance(place),))


def _scan(tmp_path, monkeypatch, final):
    _internet(monkeypatch, final)
    requests = []

    def fake_zap(request, report_path, **options):
        requests.append(request)
        alert = {"pluginid": "10020", "alert": "Missing Anti-clickjacking Header", "riskcode": "2", "confidence": "2",
                 "instances": [{"uri": f"{final}/oferta", "method": "GET", "param": "x-frame-options"}]}
        report_path.write_text(json.dumps({"site": [{"@name": final, "alerts": [alert]}]}))
        return ScanRun(addresses=53)

    monkeypatch.setattr(scan_job, "run_zap_scan", fake_zap)
    job = ScanJob(str(tmp_path / "test.db"), tmp_path)
    job.start(scan_job.ScanRequest(TYPED))
    while (state := job.snapshot())["state"] == "running":
        time.sleep(0.01)
    return state, requests


def test_scanner_gets_the_address_where_the_site_really_is(tmp_path, monkeypatch):
    state, [request] = _scan(tmp_path, monkeypatch, REAL)
    assert request.target == REAL
    with Storage(tmp_path / "test.db") as db:
        scan = scan_to_json(db, state["scan_id"])
    assert scan["target"] == TYPED  # the history of the site stays under the address the user knows
    assert scan["options"]["addresses"] == 53
    assert "/oferta" in {page["path"] for page in scan["pages"]["list"]}


def test_audit_asks_the_real_address_too(monkeypatch):
    asked = _internet(monkeypatch, REAL)
    site = passive_audit.visit(TYPED)
    assert site.url == REAL
    assert asked[0] == f"{TYPED}/"
    assert all(url.startswith(REAL) for url in asked[1:])


def test_another_site_is_not_scanned_by_accident(tmp_path, monkeypatch):
    state, requests = _scan(tmp_path, monkeypatch, "https://innafirma.com")
    assert (state["state"], requests) == ("error", [])
    assert "innafirma.com" in state["error"]


@pytest.mark.parametrize("first, second, same", [
    ("http://firma.pl", "https://www.firma.pl/start", True),
    ("http://firma.pl", "https://sklep.firma.pl", True),
    ("http://jan.github.io", "https://jan.github.io", True),
    ("http://jan.github.io", "https://ewa.github.io", False),
    ("http://firma.pl", "https://firma.com", False),
    ("http://10.0.0.5", "https://10.0.0.6", False),
])
def test_same_site(first, second, same):
    assert same_site(first, second) is same


@pytest.mark.parametrize("address, plain", [
    ("https://www.Firma.pl:443/a?b=C", "https://www.firma.pl/a?b=C"),
    ("http://firma.pl:80", "http://firma.pl"),
    ("http://firma.pl:8080/", "http://firma.pl:8080/"),
    ("http://firma.pl:443/", "http://firma.pl:443/"),
    ("http://Jan:Haslo@Firma.pl:80/", "http://Jan:Haslo@firma.pl/"),
    ("http://[::1]:80/", "http://[::1]/"),
])
def test_default_port_is_not_a_part_of_the_address(address, plain):
    assert plain_address(address) == plain


def test_default_port_from_a_redirect_is_dropped(monkeypatch):
    """The scanner writes links without it, so with the port it would take every page for another site."""
    class Response:
        status, headers = 200, Message()

        def geturl(self):
            return f"{REAL}:443/"

        def read(self, *size):
            return b""

        __enter__, __exit__ = (lambda self: self), (lambda self, *exc: None)

    monkeypatch.setattr(http_client, "open_url", lambda *args, **options: Response())
    assert fetch(f"{TYPED}/").final_url == f"{REAL}/"


def test_older_scan_of_the_redirects_is_still_comparable(tmp_path):
    with Storage(tmp_path / "test.db") as db:
        db.save_scan(TYPED, [_problem(f"{TYPED}/oferta")], "baseline")
        latest = db.save_scan(TYPED, [_problem(f"{REAL}/oferta")], "baseline")
        scan = scan_to_json(db, latest)
    assert (scan["real"][0]["is_new"], scan["resolved"]) == (False, [])


def test_recheck_opens_the_page_with_the_problem():
    problem = _problem(f"{REAL}/oferta?strona=2")
    assert recheck_request(TYPED, "baseline", problem).known_paths == ["/oferta?strona=2"]
    domain = replace(problem, location=Location("dns:firma.pl", "GET", ""), instances=())
    assert recheck_request(TYPED, "baseline", domain).known_paths == []


def test_addresses_found_by_the_browser_are_not_counted_twice():
    progress = _Progress(lambda text: None, 0, 60)
    for line in ("Job spider found 40 URLs", "Job spider found 13 URLs", "Job spiderAjax found 31 URLs"):
        progress.on_line(line)
    assert (progress.addresses, progress.crawl_cut) == (53, False)


def test_large_site_is_counted_and_marked_as_not_fully_opened():
    """ZAP writes a separator in large numbers. Once it was read as no pages at all."""
    statuses = []
    progress = _Progress(statuses.append, 0, 60)
    for line in ("Job spider terminated", "Job spider found 11,383 URLs"):
        progress.on_line(line)
    assert (progress.addresses, progress.crawl_cut) == (11383, True)
    assert statuses == ["Szukanie podstron, znalezione linki: 11383…"]
