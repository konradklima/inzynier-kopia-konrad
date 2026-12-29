"""Which pages of the site have which problems, for the map on the dashboard."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from bezpieczna_strona.domain import CheckResult, Finding, Instance, Verdict, location_before_attack
from bezpieczna_strona.mail_checks import DNS_URI
from bezpieczna_strona.verifying_agent import CHECKED_RULES, FILE_RULES

# A problem of the whole site, like a missing header, is not a problem of any single page.
_WHOLE_SITE_SHARE = 0.4
_WHOLE_SITE_PAGES = 4
# ZAP asks every site for these files, so a missing header "found" there does not mean that they exist.
_GUESSED_BY_ZAP = frozenset({"/robots.txt", "/sitemap.xml", "/.DS_Store", "/.git/index", "/.svn/entries", "/.svn/wc.db"})


def page_path(place: Instance | Finding) -> str:
    path = urlsplit(location_before_attack(place).uri).path or "/"
    return re.sub(r"/{2,}", "/", unquote(path))


def _about_domain(finding: Finding) -> bool:
    return finding.location.uri.startswith(DNS_URI)


def _made_up(finding: Finding) -> bool:
    """The scanner guessed the address, so without a real problem there is no such page."""
    refuted = finding.check is not None and finding.check.result is CheckResult.REFUTED
    if finding.rule_id in FILE_RULES:
        return refuted or finding.verdict != Verdict.REAL
    return refuted and finding.rule_id in CHECKED_RULES


def pages_with_warnings(findings: list[Finding]) -> dict[str, set[int]]:
    """Every page from the warnings with the ranks of its problems, without the addresses made up by the scanner."""
    pages: dict[str, set[int]] = {}
    for finding in findings:
        if _about_domain(finding) or _made_up(finding):
            continue
        places = finding.instances or (finding,)
        for place in [place for place in places if page_path(place) not in _GUESSED_BY_ZAP] or places:
            ranks = pages.setdefault(page_path(place), set())
            if finding.verdict == Verdict.REAL and finding.rank is not None:
                ranks.add(finding.rank)
    return pages


def problem_map(findings: list[Finding]) -> dict:
    pages = pages_with_warnings(findings)
    limit = max(_WHOLE_SITE_PAGES, len(pages) * _WHOLE_SITE_SHARE)
    all_ranks = set().union(*pages.values())
    everywhere = {rank for rank in all_ranks if sum(rank in ranks for ranks in pages.values()) >= limit}
    everywhere |= {f.rank for f in findings if _about_domain(f) and f.verdict == Verdict.REAL and f.rank is not None}
    return {
        "everywhere": sorted(everywhere),
        "list": [{"path": path, "ranks": sorted(ranks - everywhere)} for path, ranks in sorted(pages.items())],
    }
