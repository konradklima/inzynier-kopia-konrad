"""Looks at the name of the site from outside: addresses that a customer could mistake for it,
the warning list of CERT Polska and the day when the domain expires.

Only public registers are asked (DNS, WHOIS or RDAP, the list at hole.cert.pl). No page under
a similar address is opened.
"""

from __future__ import annotations

import json
import re
import socket
import urllib.request
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime
from urllib.parse import urlsplit

from bezpieczna_strona.dns_names import Lookup, public_dns, registered_domain
from bezpieczna_strona.http_client import USER_AGENT, open_url

Download = Callable[[str], "str | None"]

_WARNING_LIST = "https://hole.cert.pl/domains/v2/domains.txt"
_RDAP_SERVERS = "https://data.iana.org/rdap/dns.json"
_WHOIS_PL = ("whois.dns.pl", 43)
_MAX_DOWNLOAD = 12 * 1024 * 1024
_WORKERS = 24
_MAX_IMPOSTORS = 12
# With fewer letters almost every variant is somebody's old, honest domain.
_MIN_LETTERS = 5
_MOST_ANSWERED = 0.75

_ENDINGS = ("pl", "com", "com.pl", "eu", "net", "org", "info", "net.pl", "shop", "store", "online", "site", "biz")
_WORTH_BUYING = ("pl", "com", "com.pl", "eu")
_WORDS = ("www{}", "{}pl", "{}-pl", "sklep-{}", "{}-sklep", "{}sklep", "{}-online", "{}-platnosci", "{}-logowanie", "moje-{}")
_LOOKS_LIKE = (
    ("o", "0"), ("0", "o"), ("l", "1"), ("l", "i"), ("i", "l"), ("i", "1"), ("1", "l"), ("m", "rn"), ("rn", "m"), ("m", "nn"),
    ("w", "vv"), ("vv", "w"), ("d", "cl"), ("cl", "d"), ("u", "v"), ("s", "5"), ("e", "3"), ("g", "q"),
)
_POLISH = {"a": "ą", "c": "ć", "e": "ę", "l": "ł", "n": "ń", "o": "ó", "s": "ś", "z": "żź"}
_KEYBOARD = ("qwertyuiop", "asdfghjkl", "zxcvbnm")


class DomainCheckFailed(Exception):
    pass


def check_domain(
    target: str,
    *,
    lookup: Lookup | None = None,
    download: Download | None = None,
    whois: Callable[[str], str] | None = None,
) -> dict:
    """The result as it is stored and shown."""
    domain = registered_domain(urlsplit(target).hostname or "")
    if not domain:
        raise DomainCheckFailed("To sprawdzenie działa tylko dla publicznego adresu z własną domeną.")
    lookup, download, whois = lookup or public_dns(), download or _download, whois or _whois_pl
    if lookup is None:
        raise DomainCheckFailed("Brakuje biblioteki do pytań DNS. Połącz się z internetem i uruchom program ponownie, a zainstaluje się sama.")
    with ThreadPoolExecutor(2) as pool:
        warnings = pool.submit(_warning_list, download)
        expires = pool.submit(_expiry_date, domain, download, whois)
        similar, free, checked = _similar_addresses(domain, lookup)
        listed = warnings.result()
        impostors = _impostors(domain, listed or frozenset())
        return {
            "domain": domain,
            "shown": _readable(domain),
            "checked_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "expires": expires.result(),
            "listed": None if listed is None else _is_listed(domain, listed),
            "impostors": impostors[:_MAX_IMPOSTORS],
            "impostors_total": len(impostors),
            "similar": [{**address, "warned": _is_listed(address["name"], listed or frozenset())} for address in similar],
            "free": free,
            "checked": checked,
        }


def similar_names(domain: str) -> dict[str, str]:
    """Names that are easy to mistake for `domain`, each with the way it differs."""
    label, ending = _readable(domain).split(".", 1)
    found: dict[str, str] = {}
    for name, trick in _variants(label, ending):
        try:
            encoded = name.encode("idna").decode()
        except UnicodeError:  # a label too long or with a hyphen at its end
            continue
        if encoded != domain and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+", encoded):
            found.setdefault(encoded, trick)
    return found


def _variants(label: str, ending: str) -> Iterator[tuple[str, str]]:
    for other in _ENDINGS:
        yield f"{label}.{other}", "inna końcówka"
    for changed, trick in _changed_labels(label):
        yield f"{changed}.{ending}", trick


def _changed_labels(label: str) -> Iterator[tuple[str, str]]:
    for word in _WORDS:
        yield word.format(label), "dopisane słowo"
    if "-" in label:
        yield label.replace("-", ""), "bez łącznika"
    for place, letter in enumerate(label):
        for polish in _POLISH.get(letter, ""):
            yield label[:place] + polish + label[place + 1:], "polska litera"
    if len(label) < _MIN_LETTERS:
        return
    for original, replacement in _LOOKS_LIKE:
        for match in re.finditer(original, label):
            yield label[:match.start()] + replacement + label[match.end():], "podobny znak"
    for place, letter in enumerate(label):
        before, after = label[:place], label[place + 1:]
        yield before + after, "brak litery"
        yield before + letter * 2 + after, "podwójna litera"
        if after:
            yield before + after[0] + letter + after[1:], "zamienione litery"
            yield f"{before}{letter}-{after}", "dodany łącznik"
        for neighbour in _neighbours(letter):
            yield before + neighbour + after, "litera obok na klawiaturze"


def _neighbours(letter: str) -> str:
    row = next((row for row in _KEYBOARD if letter in row), "")
    place = row.find(letter)
    return row[max(0, place - 1):place] + row[place + 1:place + 2]


def _similar_addresses(domain: str, lookup: Lookup) -> tuple[list[dict], list[str], int]:
    """The registered ones, the free ones worth buying, and how many names were checked."""
    names = similar_names(domain)
    own_servers = {*(lookup(domain, "A") or ()), *(lookup(f"www.{domain}", "A") or ())}

    def look(name: str) -> dict | None:
        """None when DNS did not answer, an empty one when nobody has registered the name."""
        # Some registered names hide their NS records, but every one has SOA.
        records = [lookup(name, "NS")]
        records += [] if records[0] else [lookup(name, "SOA")]
        if None in records:
            return None
        if not any(records):
            return {}
        servers = lookup(name, "A") or []
        return {
            "name": name,
            "shown": _readable(name),
            "trick": names[name],
            "site": bool(servers),
            "mail": any(lookup(name, "MX") or ()),
            "same_server": not own_servers.isdisjoint(servers),
        }

    with ThreadPoolExecutor(_WORKERS) as pool:
        answers = dict(zip(names, pool.map(look, names), strict=True))
    answered = {name: answer for name, answer in answers.items() if answer is not None}
    if len(answered) < len(names) * _MOST_ANSWERED:
        raise DomainCheckFailed("Serwer DNS nie odpowiada na część pytań, więc wynik byłby niepełny. Spróbuj jeszcze raz.")
    label = domain.split(".", 1)[0]
    free = [f"{label}.{ending}" for ending in _WORTH_BUYING if answered.get(f"{label}.{ending}") == {}]
    registered = [address for address in answered.values() if address]
    registered.sort(key=lambda address: (address["same_server"], -address["mail"] - address["site"], address["name"]))
    return registered, free, len(answered)


def _warning_list(download: Download) -> frozenset[str] | None:
    text = download(_WARNING_LIST)
    return frozenset(line.strip().lower() for line in text.splitlines() if line.strip()) if text else None


def _is_listed(name: str, listed: frozenset[str]) -> bool:
    """A subdomain of a dangerous domain is dangerous too."""
    labels = name.split(".")
    return any(".".join(labels[start:]) in listed for start in range(len(labels) - 1))


def _impostors(domain: str, listed: frozenset[str]) -> list[str]:
    """Dangerous addresses with the name of the company inside."""
    label = domain.split(".", 1)[0]
    if len(label) < _MIN_LETTERS:
        return []
    return sorted(name for name in listed if label in name and not f".{name}".endswith(f".{domain}"))


def _expiry_date(domain: str, download: Download, whois: Callable[[str], str]) -> str | None:
    """The registry of .pl gives the date only in WHOIS, and some others (.eu, .de) give none."""
    if domain.endswith(".pl"):
        renewal = re.search(r"renewal date:\s*(\d{4})\.(\d\d)\.(\d\d)", whois(domain))
        return "-".join(renewal.groups()) if renewal else None
    try:
        services = json.loads(download(_RDAP_SERVERS) or "{}").get("services", [])
        ending = domain.rsplit(".", 1)[1]
        server = next((servers[0] for endings, servers in services if ending in endings), None)
        events = json.loads(download(f"{server.rstrip('/')}/domain/{domain}") or "{}").get("events", []) if server else []
        day = next((event["eventDate"][:10] for event in events if event.get("eventAction") == "expiration"), None)
        return date.fromisoformat(day).isoformat() if day else None
    except (ValueError, KeyError, TypeError, AttributeError):  # an answer in another shape than RFC 9083
        return None


def _whois_pl(domain: str) -> str:
    try:
        with socket.create_connection(_WHOIS_PL, 8) as connection:
            connection.sendall(f"{domain}\r\n".encode())
            answer = b""
            while len(answer) < 64 * 1024 and (part := connection.recv(4096)):
                answer += part
    except OSError:
        return ""
    return answer.decode("utf-8", errors="replace")


def _download(url: str) -> str | None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with open_url(request, 20) as response:
            return response.read(_MAX_DOWNLOAD).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def _readable(name: str) -> str:
    """xn--kawiarnia-lodz... as people see it."""
    try:
        return name.encode("ascii").decode("idna")
    except UnicodeError:
        return name


def domain_news(before: dict, after: dict) -> str:
    """What changed since the last check, empty when there is nothing to tell."""
    if after["listed"] and not before["listed"]:
        return "Twoja domena jest na liście ostrzeżeń CERT Polska."
    known = {address["name"] for address in before["similar"]}
    new = [address["shown"] for address in after["similar"] if address["name"] not in known and not address["same_server"]]
    if new:
        return f"Ktoś zarejestrował podobny adres: {', '.join(new[:3])}"
    if after["expires"] and any(_days_left(after) <= limit < _days_left({**after, "checked_at": before["checked_at"]})
                                for limit in (30, 7, 1)):
        return f"Domena wygasa {date.fromisoformat(after['expires']):%d.%m.%Y}. Sprawdź, czy jest opłacona."
    return ""


def _days_left(result: dict) -> int:
    return (date.fromisoformat(result["expires"]) - datetime.fromisoformat(result["checked_at"]).date()).days
