"""Domain names: who owns which part of an address, and questions to the DNS resolver of this computer."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable

# The records of a name. An empty list means there are none, None that it was not possible to ask.
Lookup = Callable[[str, str], "list[str] | None"]

_TIMEOUT = 4.0
_SERVER_TIMEOUT = 0.8
# Names that never leave this computer or the local network, and the ones reserved for examples.
_LOCAL_ENDINGS = ("localhost", "local", "internal", "lan", "test", "example", "invalid", "home.arpa")
# "com.pl" is not a company. Two letters at the end mean a country.
_SHARED = re.compile(r"(?:com|co|org|net|edu|gov|ac|info|biz)\.[a-z]{2}")
# Endings under .pl that NASK or cities give to anyone, the most common ones.
_SHARED_PL = frozenset(
    ["agro", "aid", "art", "atm", "auto", "gmina", "gsm", "mail", "malopolska", "mazowsze", "mazury", "media", "miasta", "mil", "nieruchomosci", "nom", "pc", "powiat", "priv", "realestate", "rel", "sklep", "shop", "slask", "sos", "szkola", "targi", "tm", "tourism", "travel", "turystyka", "bialystok", "bydgoszcz", "czest", "gda", "gdansk", "gdynia", "gliwice", "katowice", "kielce", "krakow", "lodz", "lublin", "olsztyn", "opole", "poznan", "radom", "rzeszow", "sosnowiec", "szczecin", "torun", "warszawa", "waw", "wroc", "wroclaw", "zgora"]
)
# Companies that give their customers an address under their own domain.
_HOSTING = (
    "azurewebsites.net", "blogspot.com", "cba.pl", "cloudfront.net", "firebaseapp.com", "github.io", "gitlab.io",
    "herokuapp.com", "myshopify.com", "netlify.app", "onrender.com", "pages.dev", "prv.pl", "shoparena.pl",
    "shoper.pl", "vercel.app", "web.app", "weebly.com", "wixsite.com", "wordpress.com",
)


def is_shared(name: str) -> bool:
    """An ending under which anyone can register a name, for example com.pl."""
    first, _, rest = name.partition(".")
    return bool(_SHARED.fullmatch(name)) or (rest == "pl" and first in _SHARED_PL)


def company_names(host: str) -> list[str]:
    """The host without www and its parents: sklep.firma.pl, firma.pl."""
    host = host.lower().rstrip(".").removeprefix("www.")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return []
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or any(f".{host}".endswith(f".{ending}") for ending in _LOCAL_ENDINGS):
        return []
    parents = [".".join(labels[start:]) for start in range(len(labels) - 1)]
    return [name for name in parents if name == host or not is_shared(name)]


def registered_domain(host: str) -> str:
    """firma.pl for sklep.firma.pl. Empty for a local address and for one that belongs to a hosting company."""
    names = company_names(host)
    if not names or any(f".{names[0]}".endswith(f".{owner}") for owner in _HOSTING):
        return ""
    return names[-1]


def public_dns() -> Lookup | None:
    try:
        import dns.exception
        import dns.resolver
    except ImportError:  # `python run.py` works without installing anything, just without these checks
        return None
    try:
        resolver = dns.resolver.Resolver()
    except dns.exception.DNSException:
        return None
    resolver.timeout = _SERVER_TIMEOUT

    def lookup(name: str, kind: str) -> list[str] | None:
        try:
            answer = resolver.resolve(name, kind, lifetime=_TIMEOUT, search=False, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return []
        except dns.exception.DNSException:
            return None
        # A dead server at the top of the system list would delay every question.
        resolver.nameservers = sorted(resolver.nameservers, key=lambda server: str(server) != answer.nameserver)
        if kind == "TXT":
            return [b"".join(record.strings).decode("utf-8", errors="replace") for record in answer]
        return [str(getattr(record, "exchange", record)).rstrip(".").lower() for record in answer]

    return lookup
