"""SPF and DMARC are judged from DNS answers given here, without asking a real DNS server."""

from dataclasses import replace

import pytest

from bezpieczna_strona import audit_rules as rules
from bezpieczna_strona.audit_checks import Site
from bezpieczna_strona.catalog import categorize
from bezpieczna_strona.domain import Confidence, Finding, Location, Severity, Verdict
from bezpieczna_strona.mail_checks import DNS_URI, NO_MAIL, mail_problems, read_mail_domain
from bezpieczna_strona.passive_audit import audit_site
from bezpieczna_strona.problem_map import problem_map
from bezpieczna_strona.scan_pdf_data import _location_from_dict
from bezpieczna_strona.scan_view import finding_to_json
from bezpieczna_strona.server_config import server_config

GOOD_DMARC = "v=DMARC1; p=reject"


def _dns(records):
    return lambda name, kind: records.get((name, kind), [])


def _company(spf="v=spf1 mx -all", dmarc=GOOD_DMARC, **more):
    records = {("firma.pl", "NS"): ["ns.firma.pl"], ("firma.pl", "MX"): ["mail.firma.pl"]}
    records[("firma.pl", "TXT")] = ["google-site-verification=abc", *([spf] if isinstance(spf, str) else spf)]
    records[("_dmarc.firma.pl", "TXT")] = [dmarc] if dmarc else []
    return _dns(records | {(name, "TXT"): [text] for name, text in more.items()})


def _problems(lookup, host="www.firma.pl"):
    return {rule.id: (rule.severity, label) for rule, _, label in mail_problems(read_mail_domain(host, lookup))}


def test_protected_domain_has_no_problems():
    assert _problems(_company()) == {}


def test_domain_without_records():
    assert _problems(_company(spf=(), dmarc="")) == {
        rules.NO_DMARC.id: (Severity.MEDIUM, ""), rules.NO_SPF.id: (Severity.MEDIUM, ""),
    }


def test_domain_that_receives_no_mail_is_a_smaller_problem():
    lookup = _dns({("firma.pl", "NS"): ["ns.firma.pl"]})
    assert {severity for severity, _ in _problems(lookup).values()} == {Severity.LOW}


@pytest.mark.parametrize("spf, rule, label", [
    ("v=spf1 +all", rules.SPF_ALLOWS_EVERYONE, ""),
    ("v=spf1 mx all", rules.SPF_ALLOWS_EVERYONE, ""),
    ("v=spf1 mx ?all", rules.SPF_BROKEN, "nie odrzuca"),
    ("v=spf1 mx", rules.SPF_BROKEN, "nie odrzuca"),
    (["v=spf1 mx -all", "v=spf1 a -all"], rules.SPF_BROKEN, "więcej niż jeden"),
    ("v=spf1 include:stary-newsletter.pl -all", rules.SPF_BROKEN, "stary-newsletter.pl"),
    ("v=spf1 " + " ".join(f"a:s{n}.firma.pl" for n in range(11)) + " -all", rules.SPF_BROKEN, "10 zapytań"),
])
def test_spf_that_does_not_protect(spf, rule, label):
    problems = _problems(_company(spf=spf))
    assert list(problems) == [rule.id]
    assert label in problems[rule.id][1]


def test_included_records_are_followed():
    more = {"_spf.poczta.pl": "v=spf1 include:a.poczta.pl ~all", "a.poczta.pl": "v=spf1 ip4:192.0.2.1 ~all"}
    domain = read_mail_domain("firma.pl", _company(spf="v=spf1 include:_spf.poczta.pl ~all", **more))
    assert (domain.spf_lookups, domain.missing_include) == (2, "")


def test_records_that_include_each_other_do_not_loop():
    more = {"a.pl": "v=spf1 include:b.pl ~all", "b.pl": "v=spf1 include:a.pl ~all"}
    assert read_mail_domain("firma.pl", _company(spf="v=spf1 include:a.pl ~all", **more)).spf_lookups == 3


@pytest.mark.parametrize("dmarc, expected", [
    ("v=DMARC1; p=none; rua=mailto:x@firma.pl", [rules.DMARC_ONLY_WATCHES.id]),
    ("v=DMARC1; sp=reject", [rules.DMARC_ONLY_WATCHES.id]),
    ("v=DMARC1;p=quarantine", []),
])
def test_dmarc_policy(dmarc, expected):
    assert list(_problems(_company(dmarc=dmarc))) == expected


def test_shop_in_a_subdomain_is_judged_by_the_mail_domain_of_the_company():
    assert read_mail_domain("sklep.firma.pl", _company()).name == "firma.pl"


@pytest.mark.parametrize("host", [
    "localhost", "127.0.0.1", "[::1]", "host.docker.internal", "sklep.test", "drukarka.lan",
    "sklep.hosting.pl", "nie-istnieje.pl",
])
def test_no_answer_for_names_without_their_own_public_domain(host):
    assert read_mail_domain(host, _dns({("hosting.pl", "NS"): ["ns.hosting.pl"]})) is None


def test_no_answer_when_dns_does_not_work():
    assert read_mail_domain("firma.pl", lambda name, kind: None) is None


def test_problem_belongs_to_the_domain_and_not_to_a_page():
    site = Site("https://www.firma.pl", fetch=lambda url, **kwargs: None)
    site.mail = read_mail_domain("www.firma.pl", _company(dmarc=""))
    finding = next(finding for finding in audit_site(site) if finding.rule_id == rules.NO_DMARC.id)
    finding = replace(finding, rank=1, verdict=Verdict.REAL)
    data = finding_to_json(finding)
    assert (categorize(finding).key, data["path"], data["uri"]) == ("mail", "firma.pl", "dns:firma.pl")
    assert problem_map([finding]) == {"everywhere": [1], "list": []}


def _mail_finding(rule, evidence, domain="firma.pl"):
    return Finding(rule.id, rule.name, rule.severity, Confidence.HIGH, Location(f"{DNS_URI}{domain}", "DNS"), evidence=evidence)


@pytest.mark.parametrize("rule, evidence, name, value", [
    (rules.NO_SPF, "Serwery poczty: aspmx.l.google.com", "firma.pl", "v=spf1 include:_spf.google.com ~all"),
    (rules.NO_SPF, "Serwery poczty: mail.firma.pl", "firma.pl", "v=spf1 mx ~all"),
    (rules.NO_SPF, NO_MAIL, "firma.pl", "v=spf1 -all"),
    (rules.NO_DMARC, "Serwery poczty: mail.firma.pl", "_dmarc.firma.pl", "v=DMARC1; p=none; rua=mailto:dmarc@firma.pl"),
    (rules.NO_DMARC, NO_MAIL, "_dmarc.firma.pl", "v=DMARC1; p=reject"),
    (rules.DMARC_ONLY_WATCHES, "v=DMARC1; p=none; sp=none", "_dmarc.firma.pl", "v=DMARC1; p=quarantine; sp=none"),
    (rules.SPF_ALLOWS_EVERYONE, "v=spf1 mx +all", "firma.pl", "v=spf1 mx ~all"),
])
def test_ready_dns_record(rule, evidence, name, value):
    [record] = server_config(_mail_finding(rule, evidence)).dns
    assert (record["name"], record["value"]) == (name, value)


def test_broken_spf_has_no_ready_record_because_only_the_owner_knows_the_senders():
    assert server_config(_mail_finding(rules.SPF_BROKEN, "v=spf1 a -all | v=spf1 mx -all")) is None


def test_imported_report_cannot_carry_a_strange_domain():
    assert _location_from_dict({"uri": "dns:firma.pl"}, "").uri == "dns:firma.pl"
    for uri in ("dns:<b>firma.pl</b>", "dns:", "javascript:alert(1)"):
        with pytest.raises(ValueError):
            _location_from_dict({"uri": uri}, "")
    assert server_config(_mail_finding(rules.NO_SPF, "", domain="firma.pl\nzły wpis")) is None
