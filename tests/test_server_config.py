"""Settings the user pastes into a server have to be complete and safe to paste."""

import pytest

from bezpieczna_strona import audit_rules
from bezpieczna_strona.domain import Confidence, Finding, Instance, Location, Severity
from bezpieczna_strona.server_config import server_config

SITE = "https://firma.pl"


def _finding(rule_id, name="Header Not Set", *, path="/", param="", evidence="", site=SITE):
    return Finding(rule_id, name, Severity.LOW, Confidence.HIGH, Location(site + path, "GET", param), evidence=evidence)


def test_missing_header_gets_an_entry_for_both_servers():
    config = server_config(_finding("10021", "X-Content-Type-Options Header Missing"))
    assert config.nginx == ['add_header X-Content-Type-Options "nosniff" always;']
    assert config.apache == ['Header always set X-Content-Type-Options "nosniff"']


def test_wrong_header_does_not_get_a_second_one():
    assert server_config(_finding("10038", "CSP: script-src unsafe-inline")) is None


def test_only_the_headers_missing_in_the_audit_are_added():
    evidence = "Brakuje nagłówków: referrer-policy, permissions-policy"
    config = server_config(_finding("INZ-019", audit_rules.MISSING_HEADERS.name, evidence=evidence))
    assert [line.split()[1] for line in config.nginx] == ["Referrer-Policy", "Permissions-Policy"]


@pytest.mark.parametrize("site, flags", [
    ("https://firma.pl", "httponly samesite=lax secure"),
    ("http://firma.pl", "httponly samesite=lax"),  # over HTTP a Secure cookie would stop working
])
def test_cookie_entry_has_all_flags_because_nginx_uses_only_the_first_one(site, flags):
    entries = [
        server_config(_finding(rule, "Cookie", param="PHPSESSID", site=site)).nginx for rule in ("10010", "10054")
    ]
    assert entries == [[f"proxy_cookie_flags PHPSESSID {flags};"]] * 2


@pytest.mark.parametrize("name", ["a; } evil {", 'x"', "a b", "", "a\nb"])
def test_cookie_name_from_the_scanned_site_cannot_add_directives(name):
    assert server_config(_finding("10010", "Cookie", param=name)) is None


@pytest.mark.parametrize("path, blocked", [("/.git/config", "/.git/"), ("/phpmyadmin/", "/phpmyadmin/")])
def test_private_files_are_blocked(path, blocked):
    config = server_config(_finding("INZ-022", "Plik", path=path))
    assert config.nginx == [f"location ^~ {blocked} {{ return 404; }}"]
    assert f'<Location "{blocked}">' in config.apache[0]


def test_path_with_special_characters_is_not_pasted():
    places = (Instance(Location(f"{SITE}/a;}}%20evil")), Instance(Location(f"{SITE}/dump.sql")))
    finding = Finding("INZ-016", "Kopia", Severity.HIGH, Confidence.HIGH, places[0].location, instances=places)
    assert server_config(finding).nginx == ["location ^~ /dump.sql { return 404; }"]


def test_problem_in_the_code_has_no_server_entry():
    assert server_config(_finding("40018", "SQL Injection", param="q")) is None


def test_https_redirect_is_not_offered_for_a_local_address():
    name = audit_rules.NO_HTTPS.name
    assert "301" in server_config(_finding("INZ-013", name, site="http://firma.pl")).nginx[0]
    assert server_config(_finding("INZ-013", name, site="http://localhost:3000")) is None
