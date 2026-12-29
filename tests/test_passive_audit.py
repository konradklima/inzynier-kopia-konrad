"""Unit tests for the read-only passive exposure auditor (no network required)."""

import pytest

from bezpieczna_strona import passive_audit
from bezpieczna_strona.domain import Confidence, Finding, Location, Severity
from bezpieczna_strona.http_client import Certificate, HttpResponse
from bezpieczna_strona.passive_audit import audit_site, merge_findings, visit


def _audit(target: str) -> list[Finding]:
    return audit_site(visit(target))


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(passive_audit, "check_certificate", lambda url: None)


def _resp(url, status=200, ct="text/html; charset=utf-8", body="", headers=None, set_cookies=(), final_url=None):
    return HttpResponse(
        url=url,
        final_url=final_url or url,
        status=status,
        content_type=ct,
        body=body,
        headers=headers or {},
        set_cookies=set_cookies,
    )


def test_passive_audit_detects_exposures_and_suppresses_spa_fallback(monkeypatch):
    spa_html = "<!doctype html><html><head><title>App</title></head><body><app-root></app-root></body></html>"
    protected = dict.fromkeys(
        ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"),
        "set",
    )
    responses = {
        "http://127.0.0.1:3000/": _resp("http://127.0.0.1:3000/", body=spa_html, headers=protected),
        "http://127.0.0.1:3000/__bezpieczna_strona_nonexistent_path_check__": _resp(
            "http://127.0.0.1:3000/__bezpieczna_strona_nonexistent_path_check__", body=spa_html
        ),
        "http://127.0.0.1:3000/metrics": _resp(
            "http://127.0.0.1:3000/metrics",
            ct="text/plain; version=0.0.4",
            body="# HELP http_requests_total Total HTTP requests\n# TYPE http_requests_total counter\n",
        ),
        "http://127.0.0.1:3000/ftp": _resp(
            "http://127.0.0.1:3000/ftp",
            body='<title>listing directory /ftp</title><ul id="files"><a href="ftp/secret.bak">secret.bak</a></ul>',
        ),
        "http://127.0.0.1:3000/api-docs": _resp(
            "http://127.0.0.1:3000/api-docs",
            body="<html><div id='swagger-ui'></div></html>",
        ),
        "http://127.0.0.1:3000/robots.txt": _resp(
            "http://127.0.0.1:3000/robots.txt",
            ct="text/plain",
            body="User-agent: *\nDisallow: /ftp\nDisallow: /fake-spa-route\n",
        ),
        "http://127.0.0.1:3000/fake-spa-route": _resp(
            "http://127.0.0.1:3000/fake-spa-route", body=spa_html
        ),
    }

    monkeypatch.setattr(passive_audit, "fetch", lambda url, **kw: responses.get(url))
    found = _audit("http://host.docker.internal:3000")
    by_id = {f.rule_id: f for f in found}

    assert set(by_id) == {"INZ-001", "INZ-002", "INZ-004", "INZ-007"}
    assert by_id["INZ-002"].severity is Severity.HIGH
    assert by_id["INZ-001"].location.uri == "http://host.docker.internal:3000/metrics"
    assert [i.location.uri for i in by_id["INZ-007"].instances] == ["http://host.docker.internal:3000/ftp"]


def test_passive_audit_detects_wordpress_transport_cookie_and_db_admin(monkeypatch):
    responses = {
        "http://example.test/": _resp(
            "http://example.test/",
            body="<html><body>WordPress site</body></html>",
            set_cookies=("PHPSESSID=abc123; path=/",),
        ),
        "http://example.test/wp-json/wp/v2/users": _resp(
            "http://example.test/wp-json/wp/v2/users",
            ct="application/json",
            body='[{"id": 1, "slug": "admin"}]',
        ),
        "http://example.test/xmlrpc.php": _resp(
            "http://example.test/xmlrpc.php",
            status=405,
            ct="text/plain",
            body="XML-RPC server accepts POST requests only.",
        ),
        "http://example.test/wp-content/debug.log": _resp(
            "http://example.test/wp-content/debug.log",
            ct="text/plain",
            body="[04-Dec-2026] PHP Warning: Undefined array key in /var/www/html/wp-content/themes/x.php",
        ),
        "http://example.test/phpmyadmin/": _resp(
            "http://example.test/phpmyadmin/",
            body="<html><title>phpMyAdmin</title><form></form></html>",
        ),
    }

    monkeypatch.setattr(passive_audit, "fetch", lambda url, **kw: responses.get(url))
    found = _audit("http://example.test")
    by_id = {f.rule_id: f for f in found}

    assert {"INZ-010", "INZ-011", "INZ-012", "INZ-013", "INZ-014", "INZ-015"}.issubset(by_id)
    assert by_id["INZ-014"].location.param == "PHPSESSID"


def test_merge_findings_deduplicates_by_rule_and_uri():
    f1 = Finding("INZ-001", "Metrics", Severity.MEDIUM, Confidence.HIGH, Location("http://t/metrics", "GET"))
    f2 = Finding("40018", "SQLi", Severity.HIGH, Confidence.MEDIUM, Location("http://t/search", "GET"))
    merged = merge_findings([f2, f1], [f1])
    assert len(merged) == 2


def test_passive_audit_detects_extended_checks_inz016_to_inz022(monkeypatch):
    responses = {
        "https://example.test/": _resp(
            "https://example.test/",
            body=(
                "<html><script src='http://cdn.example.test/app.js'></script>"
                "<script src='/app.js'></script>"
                "<!-- AKIA1234567890ABCDEF --></html>"
            ),
            headers={"server": "nginx/1.22.1", "x-powered-by": "PHP/8.1.0"},
        ),
        "https://example.test/backup.sql": _resp(
            "https://example.test/backup.sql",
            ct="application/sql",
            body="-- MySQL dump\nCREATE TABLE users (id INT);",
        ),
        "https://example.test/app.js.map": _resp(
            "https://example.test/app.js.map",
            ct="application/json",
            body='{"version":3,"sources":["src/index.js"],"mappings":"AAAA"}',
        ),
        "https://example.test/.git/config": _resp(
            "https://example.test/.git/config",
            ct="text/plain",
            body="[core]\n\trepositoryformatversion = 0\n",
        ),
        "https://example.test/docker-compose.yml": _resp(
            "https://example.test/docker-compose.yml",
            ct="text/yaml",
            body="services:\n  web:\n    image: nginx\n",
        ),
    }
    monkeypatch.setattr(passive_audit, "fetch", lambda url, **kw: responses.get(url))
    found = _audit("https://example.test")
    by_id = {f.rule_id: f for f in found}

    assert {"INZ-016", "INZ-017", "INZ-018", "INZ-019", "INZ-020", "INZ-021", "INZ-022"}.issubset(by_id)
    assert by_id["INZ-016"].severity == Severity.HIGH
    assert by_id["INZ-018"].severity == Severity.HIGH
    assert "nginx/1.22.1" in by_id["INZ-020"].evidence


def test_passive_audit_detects_installers_debug_errors_eol_and_both_dir_rules(monkeypatch):
    responses = {
        "http://example.test/": _resp(
            "http://example.test/",
            body="<html><body>App</body></html>",
            headers={"server": "Apache/2.4.7 (Ubuntu)", "x-powered-by": "PHP/5.5.9"},
            set_cookies=("PHPSESSID=aaa; path=/", "PHPSESSID=bbb; path=/"),
        ),
        "http://example.test/passwords/": _resp(
            "http://example.test/passwords/",
            body="<title>Index of /passwords</title><a href='wp-config.bak'>wp-config.bak</a>",
        ),
        "http://example.test/documents/": _resp(
            "http://example.test/documents/",
            body="<title>Index of /documents</title><a href='readme.pdf'>readme.pdf</a>",
        ),
        "http://example.test/setup.php": _resp(
            "http://example.test/setup.php",
            body="<html><title>Setup :: App</title><button name='create_db'>Create / Reset Database</button></html>",
        ),
        "http://example.test/instructions.php": _resp(
            "http://example.test/instructions.php",
            body="<br /><b>Deprecated</b>: Parsedown::blockList(): Implicitly marking parameter",
        ),
    }
    monkeypatch.setattr(passive_audit, "fetch", lambda url, **kw: responses.get(url))
    found = _audit("http://example.test")
    by_id = {f.rule_id: f for f in found}

    assert {"INZ-002", "INZ-003", "INZ-014", "INZ-023", "INZ-024", "INZ-025"}.issubset(by_id)
    assert by_id["INZ-003"].location.uri == "http://example.test/documents/"
    assert "/documents/" in by_id["INZ-003"].evidence
    assert by_id["INZ-014"].occurrences == 1  # deduplicated by cookie name
    assert by_id["INZ-023"].severity == Severity.HIGH
    assert by_id["INZ-024"].severity == Severity.MEDIUM
    assert by_id["INZ-025"].severity == Severity.HIGH
    assert "PHP/5.5.9" in by_id["INZ-025"].evidence and "Apache/2.4.7" in by_id["INZ-025"].evidence


def test_audit_stops_when_the_site_does_not_answer(monkeypatch):
    asked = []
    monkeypatch.setattr(passive_audit, "fetch", lambda url, **kw: asked.append(url))
    site = passive_audit.visit("http://example.test")

    assert site.home is None
    assert asked == ["http://example.test/"]
    assert passive_audit.audit_site(site) == []


def test_live_paths_skip_missing_pages_and_the_catch_all_page(monkeypatch):
    spa_html = "<!doctype html><title>App</title><app-root></app-root>"
    real = {"/admin": "<h1>Panel</h1>", "/api": "{}"}

    def fake_fetch(url, **kw):
        return _resp(url, body=real.get(url.removeprefix("http://example.test"), spa_html))

    monkeypatch.setattr(passive_audit, "fetch", fake_fetch)

    assert sorted(passive_audit.visit("http://example.test").live_paths()) == ["/admin", "/api"]


@pytest.mark.parametrize(
    ("certificate", "severity", "text"),
    [
        (Certificate(problem_code=10, problem="certificate has expired"), Severity.HIGH, "stracił ważność"),
        (Certificate(problem_code=62, problem="Hostname mismatch"), Severity.HIGH, "innej domeny"),
        (Certificate(days_left=5), Severity.MEDIUM, "wkrótce wygaśnie"),
    ],
)
def test_certificate_problems_are_reported(monkeypatch, certificate, severity, text):
    verified = []
    monkeypatch.setattr(passive_audit, "check_certificate", lambda url: certificate)
    monkeypatch.setattr(passive_audit, "fetch", lambda url, verify=True, **kw: verified.append(verify) or _resp(url))
    found = {finding.rule_id: finding for finding in _audit("https://example.test")}

    assert found["INZ-026"].severity is severity
    assert text in found["INZ-026"].name
    # The rest of the audit has to work also when the certificate is broken.
    assert set(verified) == {certificate.problem_code == 0}


def test_valid_certificate_is_not_a_finding(monkeypatch):
    monkeypatch.setattr(passive_audit, "check_certificate", lambda url: Certificate(days_left=60))
    monkeypatch.setattr(passive_audit, "fetch", lambda url, **kw: _resp(url))

    assert "INZ-026" not in {finding.rule_id for finding in _audit("https://example.test")}
