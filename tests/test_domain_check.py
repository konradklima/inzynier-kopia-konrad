"""The registers are replaced with answers given here, nothing is asked over the network."""

import json

import pytest
from test_web import PANEL, _request

from bezpieczna_strona import web
from bezpieczna_strona.dns_names import registered_domain
from bezpieczna_strona.domain_check import DomainCheckFailed, check_domain, domain_news, similar_names
from bezpieczna_strona.scan_job import ScanJob
from bezpieczna_strona.scan_view import scan_to_json
from bezpieczna_strona.site_watch import SiteWatch
from bezpieczna_strona.storage import Storage

RECORDS = {
    ("kwiaciarnia.pl", "A"): ["10.0.0.1"],
    ("kwiaciarnia.com", "NS"): ["ns.obcy.pl"], ("kwiaciarnia.com", "A"): ["10.9.9.9"], ("kwiaciarnia.com", "MX"): ["mx.obcy.pl"],
    ("kwiaciarnia.eu", "SOA"): ["ns.moj.pl"], ("kwiaciarnia.eu", "A"): ["10.0.0.1"],
}


def check(target="https://www.kwiaciarnia.pl", listed="zla-kwiaciarnia.shop\n", **more):
    options = {
        "lookup": lambda name, kind: RECORDS.get((name, kind), []),
        "download": lambda url: listed if "cert.pl" in url else None,
        "whois": lambda domain: "renewal date:   2027.05.12 13:00:00",
    }
    return check_domain(target, **{**options, **more})


@pytest.mark.parametrize("host, domain", [
    ("www.firma.pl", "firma.pl"), ("sklep.firma.com.pl", "firma.com.pl"), ("kwiaty.krakow.pl", "kwiaty.krakow.pl"),
    ("firma.github.io", ""), ("localhost", ""), ("127.0.0.1", ""),
])
def test_registered_domain(host, domain):
    assert registered_domain(host) == domain


def test_similar_names_say_how_they_differ():
    names = similar_names("sklep-lodz.pl")
    assert names["sklep-lodz.com"] == "inna końcówka"
    assert names["skelp-lodz.pl"] == "zamienione litery"
    assert names["sklep-lódz.pl".encode("idna").decode()] == "polska litera"
    assert "sklep-lodz.pl" not in names


def test_foreign_own_and_free_addresses_are_told_apart():
    result = check()
    assert [(a["name"], a["mail"], a["same_server"]) for a in result["similar"]] == [
        ("kwiaciarnia.com", True, False), ("kwiaciarnia.eu", False, True),
    ]
    assert result["free"] == ["kwiaciarnia.com.pl"]
    assert (result["expires"], result["listed"], result["impostors"]) == ("2027-05-12", False, ["zla-kwiaciarnia.shop"])


def test_expiry_of_other_domains_comes_from_rdap():
    answers = {"dns.json": {"services": [[["com"], ["https://rdap.test/"]]]},
               "kwiaciarnia.com": {"events": [{"eventAction": "expiration", "eventDate": "2028-01-02T00:00:00Z"}]}}
    download = lambda url: json.dumps(answers.get(url.rsplit("/", 1)[1])) if "cert.pl" not in url else None  # noqa: E731
    result = check("https://kwiaciarnia.com", download=download)
    assert (result["expires"], result["listed"]) == ("2028-01-02", None)


def test_incomplete_answers_are_not_shown_as_a_result():
    with pytest.raises(DomainCheckFailed, match="DNS"):
        check(lookup=lambda name, kind: None)
    with pytest.raises(DomainCheckFailed, match="publicznego"):
        check("http://localhost:3000")


def test_news_only_about_changes():
    before = {**check(), "similar": [], "checked_at": "2027-04-01T00:00:00+00:00"}
    after = {**check(), "checked_at": "2027-04-20T00:00:00+00:00"}
    assert domain_news(before, after) == "Ktoś zarejestrował podobny adres: kwiaciarnia.com"
    assert domain_news({**after, "checked_at": before["checked_at"]}, after).startswith("Domena wygasa 12.05.2027")
    assert domain_news(after, after) == ""


def test_result_is_kept_with_the_site_and_deleted_with_its_last_scan(tmp_path, monkeypatch):
    db_path, site = str(tmp_path / "test.db"), "https://www.kwiaciarnia.pl"
    with Storage(db_path) as db:
        scans = [db.save_scan(site, [], "baseline"), db.save_scan(site, [], "baseline")]
    handler = web.make_handler(db_path, ScanJob(db_path, tmp_path))
    monkeypatch.setattr(web, "check_domain", check)

    def send(scan_id, **headers):
        headers = {"Host": PANEL, "Content-Type": "application/json", **headers}
        return _request(handler, "POST", f"/api/scans/{scan_id}/domain", headers, b"{}")

    status, result = send(scans[0])
    assert (status, result["domain"]) == (200, "kwiaciarnia.pl")
    assert send(99)[0] == 404
    assert send(scans[0], Origin="https://zla-strona.pl")[0] == 403
    with Storage(db_path) as db:
        assert scan_to_json(db, scans[1])["domain"] == {"name": "kwiaciarnia.pl", "check": result}
        db.delete_scan(scans[0])
        assert db.load_domain_check(site) == result
        db.delete_scan(scans[1])
        assert db.load_domain_check(site) is None


def test_failed_check_says_why_and_keeps_the_last_result(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test.db")
    with Storage(db_path) as db:
        scan_id = db.save_scan("http://localhost:3000", [], "baseline")
        assert scan_to_json(db, scan_id)["domain"] == {"name": "", "check": None}
    monkeypatch.setattr(web, "check_domain", check)
    handler = web.make_handler(db_path, ScanJob(db_path, tmp_path))
    status, answer = _request(handler, "POST", f"/api/scans/{scan_id}/domain",
                              {"Host": PANEL, "Content-Type": "application/json"}, b"{}")
    assert status == 502 and "publicznego" in answer["error"]


def test_automatic_scan_checks_a_domain_only_when_the_user_did_it_before(tmp_path):
    site, asked = "https://www.kwiaciarnia.pl", []

    def look(target):
        asked.append(target)
        return check(target)

    with Storage(str(tmp_path / "test.db")) as db:
        watch = SiteWatch("unused", ScanJob("unused", tmp_path), check_domain=look)
        assert watch._domain_news(db, site) == "" and asked == []
        db.save_domain_check(site, {**check(), "similar": []})
        assert watch._domain_news(db, site) == "Ktoś zarejestrował podobny adres: kwiaciarnia.com"
        assert watch._domain_news(db, site) == ""
