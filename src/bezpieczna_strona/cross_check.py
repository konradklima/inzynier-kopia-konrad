"""Compares the scanner's warnings with each other and with what our own audit knows. Sends nothing.

ZAP judges every answer on its own. It reports a site without encryption when a firewall refused one
connection, asks for the protection of a search box and does not know which cookies belong to the site.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import replace
from urllib.parse import urlsplit

from bezpieczna_strona import audit_rules
from bezpieczna_strona.audit_checks import INFRASTRUCTURE_COOKIE, Site
from bezpieczna_strona.domain import Check, CheckResult, Finding, Instance
from bezpieczna_strona.server_config import HEADER_OF_RULE, missing_headers
from bezpieczna_strona.verifying_agent import is_guessed_by_spider

_HTTP_ONLY, _FORM_WITHOUT_TOKEN, _TIMESTAMP, _OLD_LIBRARY = "10106", "10202", "10096", "10003"
ISOLATION_HEADERS = "90004"
_COOKIE_RULES = {"10010", "10011", "10054"}
# Joomla 3.9.19 and later: https://github.com/joomla/joomla-cms/pull/28948
_PATCHED_BY_JOOMLA = re.compile(r"jQuery v1\.12\.4-joomla\b")
_SEARCH_FORM = re.compile(
    r"""<form\b[^>]*\b(?:role|id|name|class|action)\s*=\s*["']?[^"'>]*(?<![a-z])(?:search|szukaj|wyszuk)""", re.IGNORECASE
)


def refute_known(findings: list[Finding], site: Site) -> list[Finding]:
    """The same findings, without the places that the audit or the report itself explains."""
    return [_refute(finding, site) for finding in findings]


def _refute(finding: Finding, site: Site) -> Finding:
    places = finding.instances or (Instance(finding.location, finding.attack, finding.evidence),)
    reasons = [_explanation(finding.rule_id, place, site) for place in places]
    left = [place for place, reason in zip(places, reasons, strict=True) if not reason]
    if len(left) == len(places):
        return finding
    if not left:
        check = Check(CheckResult.REFUTED, reasons[0], places=len(places), refuted_places=len(places))
        return replace(finding, check=check)
    return _with_places(finding, left)


def _explanation(rule_id: str, place: Instance, site: Site) -> str:
    if rule_id == _HTTP_ONLY and site.uses_https:
        return "has_https"
    if rule_id in _COOKIE_RULES and INFRASTRUCTURE_COOKIE.fullmatch(place.location.param):
        return "firewall_cookie"
    if rule_id == _TIMESTAMP:
        return "timestamp"
    if rule_id == _OLD_LIBRARY and _PATCHED_BY_JOOMLA.search(place.evidence):
        return "patched_library"
    if rule_id in HEADER_OF_RULE and is_guessed_by_spider(urlsplit(place.location.uri).path):
        return "header_set" if _pages_have(site, HEADER_OF_RULE[rule_id]) else ""
    if rule_id == _FORM_WITHOUT_TOKEN and _SEARCH_FORM.search(place.evidence):
        return "search_form"
    return ""


def _pages_have(site: Site, header: str) -> bool:
    pages = [page for page in site.pages.values() if page and page.status == 200 and "text/html" in page.content_type]
    return bool(pages) and all(header.lower() in page.headers for page in pages)


def without_repeats(findings: list[Finding], is_real: Callable[[Finding], bool]) -> list[Finding]:
    """One problem seen by both ZAP and the audit stays once. What was rejected does not hide anything."""
    real = [finding for finding in findings if is_real(finding)]
    cookies = {
        place.location.param.lower()
        for finding in real if finding.rule_id == audit_rules.WEAK_SESSION_COOKIE.id for place in finding.instances
    }
    headers = {
        name for finding in real if finding.rule_id != audit_rules.MISSING_HEADERS.id for name in missing_headers(finding)
    }
    isolation = [finding for finding in real if finding.rule_id == ISOLATION_HEADERS]
    kept = []
    for finding in findings:
        if finding.rule_id in _COOKIE_RULES and finding.instances:
            left = [place for place in finding.instances if place.location.param.lower() not in cookies]
            kept += [_with_places(finding, left)] if left else []
        elif finding.rule_id == audit_rules.MISSING_HEADERS.id:
            kept += _without_headers(finding, headers)
        elif not any(finding is other for other in isolation[1:]):
            kept.append(_joined(isolation) if isolation and finding is isolation[0] else finding)
    return kept


def _without_headers(finding: Finding, reported: set[str]) -> list[Finding]:
    left = [name.lower() for name in missing_headers(finding) if name not in reported]
    if not left:
        return []
    evidence = f"Brakuje nagłówków: {', '.join(left)}"
    return [replace(finding, evidence=evidence, instances=tuple(replace(p, evidence=evidence) for p in finding.instances))]


def _joined(findings: list[Finding]) -> Finding:
    """ZAP has a separate warning for each of the three isolation headers, but it is one change on the server."""
    first = findings[0]
    if len(findings) == 1:
        return first
    return replace(
        first,
        name="Cross-Origin Isolation Headers Missing or Invalid",
        location=replace(first.location, param=""),
        instances=tuple(place for finding in findings for place in finding.instances),
        occurrences=sum(finding.occurrences for finding in findings),
    )


def _with_places(finding: Finding, left: list[Instance]) -> Finding:
    dropped = len(finding.instances) - len(left)
    return replace(
        finding,
        location=left[0].location,
        attack=left[0].attack,
        evidence=left[0].evidence,
        instances=tuple(left),
        occurrences=max(len(left), finding.occurrences - dropped),
    )
