"""SPF and DMARC: can a stranger send e-mails that look like they come from the company?

Only public DNS records are read, with the resolver of this computer. DKIM is not checked: its records
are stored under a name that only the sender knows.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace

from bezpieczna_strona import audit_rules as rules
from bezpieczna_strona.audit_rules import LOW, Rule
from bezpieczna_strona.dns_names import Lookup, company_names, public_dns

# These problems are in the records of the domain, not on a page (RFC 4501).
DNS_URI = "dns:"
NO_MAIL = "Domena nie odbiera poczty"
_MAX_SPF_LOOKUPS = 10
_SPF = re.compile(r"v=spf1(?:\s|$)", re.IGNORECASE)
_DMARC = re.compile(r"v\s*=\s*DMARC1\s*(?:;|$)")
_POLICY = re.compile(r";\s*p\s*=\s*(\w+)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class MailDomain:
    name: str
    mail_servers: tuple[str, ...] = ()
    spf: tuple[str, ...] = ()
    dmarc: tuple[str, ...] = ()
    spf_lookups: int = 0
    missing_include: str = ""


class _DnsFailed(Exception):
    pass


def read_mail_domain(host: str, lookup: Lookup | None = None) -> MailDomain | None:
    """None when the host has no public domain of its own or DNS does not answer."""
    names = company_names(host)
    if not names or not (lookup := lookup or public_dns()):
        return None

    def records(name: str, kind: str) -> list[str]:
        found = lookup(name, kind)
        if found is None:
            raise _DnsFailed(name)
        return found

    try:
        # The shop may be at sklep.firma.pl, but the e-mails come from firma.pl.
        servers = {name: [server for server in records(name, "MX") if server] for name in names}
        name = next((name for name in names if servers[name]), names[0])
        # A name known only in the office network, or a subdomain of a hosting company.
        if not servers[name] and (len(names) > 1 or not records(name, "NS")):
            return None
        spf = [text for text in records(name, "TXT") if _SPF.match(text)]
        # RFC 9989: without its own record a domain uses the one of the nearest parent.
        policies = ([text for text in records(f"_dmarc.{parent}", "TXT") if _DMARC.match(text)]
                    for parent in names[names.index(name):])
        dmarc = next(filter(None, policies), [])
        lookups, missing = _follow_spf(spf[0], records) if len(spf) == 1 else (0, "")
    except _DnsFailed:
        return None
    return MailDomain(name, tuple(servers[name]), tuple(spf), tuple(dmarc), lookups, missing)


def _follow_spf(record: str, records: Callable[[str, str], list[str]]) -> tuple[int, str]:
    """How many DNS queries the record needs, and the first included domain that has no SPF."""
    waiting, seen, lookups = [record], set(), 0
    while waiting and lookups <= _MAX_SPF_LOOKUPS:
        for term in waiting.pop().split()[1:]:
            name, _, value = re.sub(r"^[+?~-]", "", term.lower()).replace("redirect=", "redirect:").partition(":")
            if name.split("/")[0] in ("include", "a", "mx", "ptr", "exists", "redirect"):
                lookups += 1
            # A macro (%{i}) depends on the message, so it cannot be followed.
            if name not in ("include", "redirect") or "%" in value or value in seen:
                continue
            seen.add(value)
            included = [text for text in records(value, "TXT") if _SPF.match(text)]
            if not included:
                return lookups, value
            waiting.append(included[0])
    return lookups, ""


def mail_problems(domain: MailDomain) -> Iterator[tuple[Rule, str, str]]:
    """Rule, evidence and the detail for the name of the problem."""
    servers = f"Serwery poczty: {', '.join(domain.mail_servers)}" if domain.mail_servers else NO_MAIL

    def missing(rule: Rule) -> Rule:
        # A domain that is not used for e-mail makes a less convincing sender.
        return rule if domain.mail_servers else replace(rule, severity=LOW)

    if len(domain.dmarc) != 1:
        yield missing(rules.NO_DMARC), servers, ""
    elif not (policy := _POLICY.search(domain.dmarc[0])) or policy[1].lower() not in ("quarantine", "reject"):
        yield rules.DMARC_ONLY_WATCHES, domain.dmarc[0], ""

    if not domain.spf:
        yield missing(rules.NO_SPF), servers, ""
    elif _allows_everyone(domain.spf[0]):
        yield rules.SPF_ALLOWS_EVERYONE, domain.spf[0], ""
    elif problem := _spf_problem(domain):
        yield rules.SPF_BROKEN, " | ".join(domain.spf), problem


def _allows_everyone(record: str) -> bool:
    return any(term in ("all", "+all") for term in record.lower().split())


def _spf_problem(domain: MailDomain) -> str:
    if len(domain.spf) > 1:
        return "jest więcej niż jeden, a wtedy żaden nie działa"
    if domain.missing_include:
        return f"powołuje się na {domain.missing_include}, a tam nie ma SPF"
    if domain.spf_lookups > _MAX_SPF_LOOKUPS:
        return f"wymaga więcej niż {_MAX_SPF_LOOKUPS} zapytań DNS"
    if not re.search(r"\s[~-]all\b|\sredirect=", domain.spf[0], re.IGNORECASE):
        return "nie odrzuca obcych serwerów"
    return ""
