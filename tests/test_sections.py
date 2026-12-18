"""Testy wyszukiwania działów strony (site_map) i ograniczania skanu do wybranych działów."""

from __future__ import annotations

import re

import pytest

from bezpieczna_strona import scanner, site_map, web
from bezpieczna_strona.scanner import ScanMode


def test_section_scope_regex_matches_only_selected_section():
    pat_rekrutacja = re.compile(scanner.section_scope_regex("https://uczelnia.pl/rekrutacja/"))
    assert pat_rekrutacja.match("https://uczelnia.pl/rekrutacja")
    assert pat_rekrutacja.match("https://uczelnia.pl/rekrutacja/")
    assert pat_rekrutacja.match("https://uczelnia.pl/rekrutacja/terminy?rok=2026")
    assert not pat_rekrutacja.match("https://uczelnia.pl/rekrutacja-archiwum")
    assert not pat_rekrutacja.match("https://uczelnia.pl/studenci/")

    pat_home = re.compile(scanner.section_scope_regex("https://uczelnia.pl/"))
    assert pat_home.match("https://uczelnia.pl/")
    assert pat_home.match("https://uczelnia.pl/?lang=pl")
    assert not pat_home.match("https://uczelnia.pl/rekrutacja")


def test_build_passive_plan_scopes_to_sections():
    plan = scanner.build_passive_plan(
        "https://uczelnia.pl",
        sections=["https://uczelnia.pl/rekrutacja/", "https://uczelnia.pl/kontakt"],
        spider_minutes=4,
        max_depth=2,
    )
    assert "type: activeScan" not in plan
    assert "https://uczelnia.pl/rekrutacja/" in plan
    assert "https://uczelnia.pl/kontakt" in plan
    assert "maxDepth: 2" in plan
    assert "maxDuration: 2" in plan

    cmd = scanner.build_docker_command(
        "https://uczelnia.pl",
        ScanMode.BASELINE,
        "/tmp/zap",
        use_plan=True,
    )
    assert "-autorun" in cmd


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
    origin, sections = web.clean_sections(
        ["https://www.uczelnia.pl/rekrutacja/", "https://www.uczelnia.pl/rekrutacja/"],
        "http://uczelnia.pl",
    )
    assert origin == "https://www.uczelnia.pl"
    assert sections == ["https://www.uczelnia.pl/rekrutacja/"]

    with pytest.raises(web.InvalidAddress):
        web.clean_sections(["https://inna-strona.pl/admin"], "https://uczelnia.pl")
