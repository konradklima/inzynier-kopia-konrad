"""Checks and normalizes the addresses typed in the panel."""

from __future__ import annotations

import re
from urllib.parse import SplitResult, urlsplit

from bezpieczna_strona.dns_names import registered_domain
from bezpieczna_strona.http_client import LOCAL_HOSTS, plain_address
from bezpieczna_strona.zap_plan import MAX_SECTIONS


class InvalidAddress(ValueError):
    pass


def split_url(text: str) -> SplitResult | None:
    """None when the text cannot be an address, like http://[example. Pages contain such links."""
    try:
        parts = urlsplit(text)
        _ = parts.port  # read only now, and may be wrong too
    except ValueError:
        return None
    return parts


def normalize_address(raw: str) -> str:
    """Zamienia dowolny wpis użytkownika na adres, który ZAP (w Dockerze) potrafi otworzyć.

    "przyklad.pl" -> "http://przyklad.pl"; "localhost:3000" -> "http://host.docker.internal:3000".
    """
    text = (raw or "").strip()
    if not text:
        raise InvalidAddress("Wpisz adres strony.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "http://" + text
    parts = split_url(text)
    if parts and parts.scheme not in ("http", "https"):
        raise InvalidAddress("Obsługiwane są tylko adresy http:// i https://.")
    if not parts or not parts.hostname:
        raise InvalidAddress("Nieprawidłowy adres.")
    if parts.hostname in LOCAL_HOSTS:
        netloc = "host.docker.internal" + (f":{parts.port}" if parts.port else "")
        text = parts._replace(netloc=netloc).geturl()
    return plain_address(text)


def same_site(first: str, second: str) -> bool:
    """Do both addresses belong to one site, like firma.pl and www.firma.pl?"""
    hosts = [(urlsplit(url).hostname or "").lower() for url in (first, second)]
    domains = [registered_domain(host) for host in hosts]
    return _bare_host(hosts[0]) == _bare_host(hosts[1]) or domains[0] == domains[1] != ""


def _bare_host(host: str | None) -> str:
    host = (host or "").lower()
    return host[4:] if host.startswith("www.") else host


def clean_sections(raw, target: str) -> tuple[str, list[str]]:
    """Sprawdza listę wybranych działów z przeglądarki.

    Zwraca (adres_bazowy, działy). Przyjmuje tylko adresy http(s) z tej samej strony co `target`
    (z www albo bez). Adres bazowy to origin działów, bo strona mogła przekierować np. z http
    na https://www. Wtedy wyniki ZAP-a są zapisane pod tym adresem.
    """
    if raw in (None, [], ""):
        return target, []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise InvalidAddress("Nieprawidłowa lista działów strony.")
    if len(raw) > MAX_SECTIONS:
        raise InvalidAddress(f"Wybierz najwyżej {MAX_SECTIONS} działów naraz.")
    target_host = _bare_host(urlsplit(target).hostname)
    sections: list[str] = []
    origin: str | None = None
    for item in raw:
        parts = split_url(item.strip())
        if not parts or parts.scheme not in ("http", "https") or _bare_host(parts.hostname) != target_host:
            raise InvalidAddress("Wybrane działy muszą należeć do skanowanej strony.")
        item_origin = f"{parts.scheme}://{parts.netloc}"
        origin = origin or item_origin
        if item_origin != origin:
            raise InvalidAddress("Wybrane działy muszą należeć do skanowanej strony.")
        url = f"{item_origin}{parts.path or '/'}"
        if url not in sections:
            sections.append(url)
    return origin or target, sections
