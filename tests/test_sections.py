"""Testy wyszukiwania działów strony (site_map) i ograniczania skanu do wybranych działów."""

from __future__ import annotations

import gzip
import io
import json
import re
import time

import pytest

from bezpieczna_strona import site_map
from bezpieczna_strona.addresses import InvalidAddress, clean_sections, normalize_address
from bezpieczna_strona.zap_plan import ScanRequest, build_plan, section_scope_regex


def test_section_scope_regex_matches_only_selected_section():
    pat_rekrutacja = re.compile(section_scope_regex("https://uczelnia.pl/rekrutacja/"))
    assert pat_rekrutacja.match("https://uczelnia.pl/rekrutacja")
    assert pat_rekrutacja.match("https://uczelnia.pl/rekrutacja/")
    assert pat_rekrutacja.match("https://uczelnia.pl/rekrutacja/terminy?rok=2026")
    assert not pat_rekrutacja.match("https://uczelnia.pl/rekrutacja-archiwum")
    assert not pat_rekrutacja.match("https://uczelnia.pl/studenci/")

    pat_home = re.compile(section_scope_regex("https://uczelnia.pl/"))
    assert pat_home.match("https://uczelnia.pl/")
    assert pat_home.match("https://uczelnia.pl/?lang=pl")
    assert not pat_home.match("https://uczelnia.pl/rekrutacja")


def test_plan_stays_inside_the_chosen_sections():
    chosen = ["https://uczelnia.pl/rekrutacja/", "https://uczelnia.pl/kontakt"]
    plan = json.loads(build_plan(ScanRequest("https://uczelnia.pl", sections=chosen, spider_minutes=4, depth=2)))
    [context] = plan["env"]["contexts"]
    spiders = [job["parameters"] for job in plan["jobs"] if job["type"] == "spider"]

    assert context["includePaths"] == [section_scope_regex(url) for url in chosen]
    assert [spider["url"] for spider in spiders] == chosen
    assert {spider["maxDepth"] for spider in spiders} == {2}
    assert {spider["maxDuration"] for spider in spiders} == {2}  # the time is shared
    assert "activeScan" not in [job["type"] for job in plan["jobs"]]


def test_discover_sections_groups_menu_and_sitemap(monkeypatch):
    html = b"""
    <html><body>
      <nav>
        <a href="/rekrutacja/">Rekrutacja</a>
        <a href="/kontakt">KONTAKT</a>
      </nav>
      <a href="/aktualnosci/wpis-1">Wpis</a>
    </body></html>
    """
    sitemap = b"""<?xml version="1.0" encoding="UTF-8"?>
    <urlset>
      <url><loc>https://uczelnia.pl/rekrutacja/studia-i-stopnia</loc></url>
      <url><loc>https://uczelnia.pl/rekrutacja/oplaty</loc></url>
      <url><loc>https://uczelnia.pl/aktualnosci/wpis-2</loc></url>
    </urlset>
    """

    def fake_fetch(url: str, deadline: float, max_bytes: int = 0, error_status=None):
        if url == "https://uczelnia.pl":
            return "https://uczelnia.pl/", "text/html; charset=utf-8", html
        if url.endswith("/robots.txt"):
            return url, "text/plain", b"Sitemap: https://uczelnia.pl/sitemap.xml"
        if url.endswith("/sitemap.xml"):
            return url, "application/xml", sitemap
        return None

    monkeypatch.setattr(site_map, "_fetch", fake_fetch)
    result = site_map.discover_sections("https://uczelnia.pl")

    assert result["from_sitemap"] is True
    by_path = {s["path"]: s for s in result["sections"]}
    assert "/" in by_path
    assert by_path["/rekrutacja"]["label"] == "Rekrutacja"
    assert by_path["/rekrutacja"]["count"] == 3
    assert by_path["/rekrutacja"]["in_menu"] is True
    assert by_path["/kontakt"]["label"] == "Kontakt"
    assert by_path["/aktualnosci"]["count"] == 2


def test_clean_sections_validates_origin():
    origin, sections = clean_sections(
        ["https://www.uczelnia.pl/rekrutacja/", "https://www.uczelnia.pl/rekrutacja/"],
        "http://uczelnia.pl",
    )
    assert origin == "https://www.uczelnia.pl"
    assert sections == ["https://www.uczelnia.pl/rekrutacja/"]

    with pytest.raises(InvalidAddress):
        clean_sections(["https://inna-strona.pl/admin"], "https://uczelnia.pl")


def test_site_map_reads_only_web_addresses(tmp_path):
    secret = tmp_path / "secret.xml"
    secret.write_text("<loc>http://uczelnia.pl/x</loc>")

    assert site_map._fetch(secret.as_uri(), time.monotonic() + 5) is None


def test_packed_site_map_is_unpacked_only_up_to_the_limit(monkeypatch):
    monkeypatch.setattr(site_map, "_MAX_SITEMAP_BYTES", 1_000)

    assert len(site_map._unpack(gzip.compress(b"a" * 1_000_000))) == 1_000


def test_mistyped_links_do_not_hide_the_other_sections(monkeypatch):
    pages = {
        "https://uczelnia.pl": b'<a href="http://[blad/">x</a><a href="http://uczelnia.pl:port/">y</a><a href="/kontakt">Kontakt</a>',
        "https://uczelnia.pl/robots.txt": b"Sitemap: http://[blad/sitemap.xml",
    }

    def open_url(request, timeout, *handlers, verify=True):
        response = io.BytesIO(pages.get(request.full_url, b""))
        response.headers, response.geturl = {}, lambda: request.full_url
        return response

    monkeypatch.setattr(site_map, "open_url", open_url)
    found = site_map.discover_sections("https://uczelnia.pl")
    assert [section["label"] for section in found["sections"]] == ["Strona główna", "Kontakt"]


@pytest.mark.parametrize("address", ["http://[blad/", "http://uczelnia.pl:port", "http://uczelnia.pl:99999", "[", "http://"])
def test_mistyped_address_is_rejected_with_a_message(address):
    with pytest.raises(InvalidAddress, match="Nieprawidłowy adres"):
        normalize_address(address)
    with pytest.raises(InvalidAddress):
        clean_sections([address], "https://uczelnia.pl")
