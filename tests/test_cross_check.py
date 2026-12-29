"""Warnings that our own audit or another warning already explains."""

from dataclasses import replace
from types import SimpleNamespace

import pytest

from bezpieczna_strona import audit_rules
from bezpieczna_strona.audit_checks import INFRASTRUCTURE_COOKIE
from bezpieczna_strona.cross_check import refute_known, without_repeats
from bezpieczna_strona.domain import CheckResult, Confidence, Finding, Instance, Location, Severity
from bezpieczna_strona.scan_job import still_present

HOME = "https://example.test/"
PAGE = SimpleNamespace(status=200, content_type="text/html", headers={"permissions-policy": "camera=()"})
SITE = SimpleNamespace(uses_https=True, pages={"/": PAGE, "/brak": None})


def _at(path, rule="10063"):
    place = Location(f"https://example.test{path}", "GET", "")
    return replace(_finding(rule, ("", "")), location=place, instances=(Instance(place),))


def _finding(rule, *places, name="Alert"):
    instances = tuple(Instance(Location(HOME, "GET", param), "", evidence) for param, evidence in places)
    first = instances[0]
    return Finding(
        rule, name, Severity.LOW, Confidence.MEDIUM, first.location,
        evidence=first.evidence, occurrences=len(instances), instances=instances,
    )


def _all_real(finding):
    return True


@pytest.mark.parametrize("finding, reason", [
    (_finding("10106", ("", "")), "has_https"),
    (_finding("10054", ("cookiesession1", "Set-Cookie: cookiesession1")), "firewall_cookie"),
    (_finding("10202", ("", '<form action="/" method="post" class="form-inline" role="search">')), "search_form"),
    (_finding("10202", ("", '<form id="searchform" method="post">')), "search_form"),
    (_finding("10096", ("", "1674496808")), "timestamp"),
    (_finding("10003", ("", "/*! jQuery v1.12.4-joomla")), "patched_library"),
    (_at("/en/.git/index"), "header_set"),
])
def test_warning_explained_by_the_audit_is_refuted(finding, reason):
    [refuted] = refute_known([finding], SITE)
    assert (refuted.check.result, refuted.check.reason) == (CheckResult.REFUTED, reason)


@pytest.mark.parametrize("finding, site", [
    (_finding("10106", ("", "")), SimpleNamespace(uses_https=False)),
    (_finding("10054", ("PHPSESSID", "Set-Cookie: PHPSESSID")), SITE),
    (_finding("10202", ("", '<form action="/login" method="post">')), SITE),
    (_finding("10202", ("", '<form action="/research" method="post">')), SITE),
    (_finding("10003", ("", "/*! jQuery v1.12.4 ")), SITE),
    (_finding("10003", ("", "/*! jQuery UI - v1.9.2")), SITE),
    (_at("/kontakt"), SITE),
    (_at("/.git/index", rule="10038"), SITE),  # the pages do not have this one either
    (_at("/.git/index"), SimpleNamespace(uses_https=True, pages={})),
])
def test_other_warnings_are_left_alone(finding, site):
    assert refute_known([finding], site) == [finding]


def test_only_the_search_form_is_dropped():
    login = ("", '<form action="/login" method="post">')
    [left] = refute_known([_finding("10202", ("", '<form role="search">'), login)], SITE)
    assert left.check is None
    assert (left.evidence, left.occurrences) == (login[1], 1)


@pytest.mark.parametrize("name, infrastructure", [
    ("cookiesession1", True), ("__cf_bm", True), ("TS01a2b3c4", True), ("PHPSESSID", False), ("session", False),
])
def test_cookies_of_a_firewall_are_recognised(name, infrastructure):
    assert bool(INFRASTRUCTURE_COOKIE.fullmatch(name)) is infrastructure


def test_header_reported_by_zap_is_not_repeated():
    csp = _finding("10038", ("", ""), name="Content Security Policy (CSP) Header Not Set")
    both = _finding(audit_rules.MISSING_HEADERS.id, ("", "Brakuje nagłówków: content-security-policy, referrer-policy"))
    only_csp = _finding(audit_rules.MISSING_HEADERS.id, ("", "Brakuje nagłówków: content-security-policy"))
    assert without_repeats([csp, both], _all_real)[1].evidence == "Brakuje nagłówków: referrer-policy"
    assert without_repeats([csp, only_csp], _all_real) == [csp]
    assert without_repeats([csp, only_csp], lambda finding: finding is only_csp) == [csp, only_csp]


def test_cookie_reported_by_the_audit_is_not_repeated():
    audit = _finding(audit_rules.WEAK_SESSION_COOKIE.id, ("PHPSESSID", "Ciasteczko PHPSESSID bez flag: SameSite"))
    zap = _finding("10054", ("PHPSESSID", ""), ("theme", ""))
    left = without_repeats([zap, audit], _all_real)
    assert [[place.location.param for place in finding.instances] for finding in left] == [["theme"], ["PHPSESSID"]]


def test_isolation_headers_are_one_problem():
    names = ("Cross-Origin-Embedder-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy")
    zap = [_finding("90004", (name, ""), name=f"{name} Header Missing or Invalid") for name in names]
    [joined] = without_repeats(zap, _all_real)
    assert joined.occurrences == 3
    assert still_present(joined, zap[1:]) == 2
    assert still_present(joined, []) == 0
