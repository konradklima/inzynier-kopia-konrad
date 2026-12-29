"""Our own quick audit: finds common mistakes that ZAP does not report, in a few seconds.

It only reads pages and DNS records that anybody can open (plus one OPTIONS and one GraphQL query)
and never attacks. The pages it found are later given to ZAP as a starting point.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from functools import partial
from urllib.parse import urlsplit

from bezpieczna_strona.audit_checks import CHECKS, Fetch, Site, download_site
from bezpieczna_strona.domain import Finding
from bezpieczna_strona.http_client import Certificate, check_certificate, fetch, from_this_computer
from bezpieczna_strona.mail_checks import read_mail_domain


def visit(target: str) -> Site:
    """Downloads the pages the audit needs. `Site.home` is None when the site does not answer."""
    fetch_page, certificate = fetch_for(target)
    with ThreadPoolExecutor(max_workers=1) as pool:
        mail = pool.submit(read_mail_domain, urlsplit(target).hostname or "")
        site = download_site(target, fetch_page, certificate)
        site.mail = mail.result()
    return site


def fetch_for(target: str) -> tuple[Fetch, Certificate | None]:
    """With a broken certificate the other checks still make sense, so they skip its verification."""
    certificate = check_certificate(from_this_computer(target))
    trusted = not (certificate and certificate.problem_code)
    return (fetch if trusted else partial(fetch, verify=False)), certificate


def audit_site(site: Site) -> list[Finding]:
    return [finding for check in CHECKS for finding in check(site)]


def merge_findings(zap_findings: list[Finding], audit_findings: list[Finding]) -> list[Finding]:
    """Adds the audit findings, skipping those already reported for the same rule and address."""
    seen = {(finding.rule_id, finding.location.uri) for finding in zap_findings}
    merged = list(zap_findings)
    for finding in audit_findings:
        key = (finding.rule_id, finding.location.uri)
        if key not in seen:
            seen.add(key)
            merged.append(finding)
    return merged
