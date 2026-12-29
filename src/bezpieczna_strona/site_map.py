"""Szybkie wyszukiwanie działów strony (bez ataków), żeby użytkownik mógł wybrać, co skanować.

Duże strony (np. uczelni) mają tysiące podstron, więc pełny skan trwa godzinami. Ten moduł
w kilka sekund zbiera adresy podstron z:
  * linków na stronie głównej (szczególnie z menu),
  * mapy strony (sitemap.xml, także wskazanej w robots.txt).
Następnie grupuje je w działy według początku adresu (np. /rekrutacja/..., /studenci/...).

Wysyła tylko kilka zwykłych zapytań GET, tak jak przeglądarka. Niczego nie atakuje.
"""

from __future__ import annotations

import contextlib
import gzip
import http.client
import io
import re
import ssl
import time
import urllib.error
import urllib.request
import zlib
from collections import Counter
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

from bezpieczna_strona.addresses import split_url
from bezpieczna_strona.http_client import from_this_computer, open_url, plain_address

USER_AGENT = "Mozilla/5.0 (compatible; BezpiecznaStrona-Mapa/1.0)"
_TIME_BUDGET_SEC = 20.0
_REQUEST_TIMEOUT_SEC = 6.0
_MAX_PAGE_BYTES = 3_000_000
_MAX_SITEMAP_BYTES = 15_000_000
_MAX_CHILD_SITEMAPS = 10
_MAX_URLS = 30_000
_MAX_SECTIONS = 80
_STATIC_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|ico|webp|avif|svg|bmp|tiff?|woff2?|ttf|eot|otf|mp4|mp3|webm|ogg|wav|avi|mov|"
    r"pdf|docx?|xlsx?|pptx?|odt|ods|odp|rtf|zip|rar|7z|gz|tar|css|js|json|xml|txt|csv|ics)$",
    re.IGNORECASE,
)
_DOCKER_HOST = "host.docker.internal"


class DiscoveryError(Exception):
    """Nie udało się odczytać strony (zły adres, brak internetu, strona nie odpowiada)."""


@dataclass
class _Link:
    url: str
    text: str
    in_menu: bool


@dataclass
class _Group:
    path: str  # np. "/rekrutacja" albo "" dla strony głównej
    urls: list[str] = field(default_factory=list)


class _LinkParser(HTMLParser):
    """Zbiera linki <a href> razem z tekstem i informacją, czy leżą w menu (<nav>/<header>)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str, bool]] = []
        self._menu_depth = 0
        self._current: list | None = None  # [href, text_parts, in_menu]

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        role = (attrs.get("role") or "").lower()
        if tag in ("nav", "header") or role in ("navigation", "menubar", "menu"):
            self._menu_depth += 1
        if tag == "a" and attrs.get("href"):
            if self._current is not None:
                self._finish()
            self._current = [attrs["href"], [attrs.get("title") or ""], self._menu_depth > 0]

    def handle_endtag(self, tag):
        if tag == "a" and self._current is not None:
            self._finish()
        if tag in ("nav", "header") and self._menu_depth > 0:
            self._menu_depth -= 1

    def handle_data(self, data):
        if self._current is not None:
            self._current[1].append(data)

    def _finish(self) -> None:
        href, parts, in_menu = self._current
        text_parts = parts[1:] if "".join(parts[1:]).strip() else parts[:1]
        text = " ".join(" ".join(text_parts).split())
        self.links.append((href, text, in_menu))
        self._current = None


def _to_docker(url: str, docker_local: bool) -> str:
    if not docker_local:
        return url
    return re.sub(r"^(https?://)(?:127\.0\.0\.1|localhost)", rf"\g<1>{_DOCKER_HOST}", url, flags=re.IGNORECASE)


def _bare_host(host: str) -> str:
    host = (host or "").lower()
    return host[4:] if host.startswith("www.") else host


def _fetch(
    url: str,
    deadline: float,
    max_bytes: int = _MAX_PAGE_BYTES,
    error_status: list[int] | None = None,
) -> tuple[str, str, bytes] | None:
    """GET z limitem czasu i rozmiaru. Zwraca (adres_po_przekierowaniach, content_type, treść)."""
    remaining = deadline - time.monotonic()
    # Adresy map strony podaje skanowana strona. Bez tego mogłaby wskazać plik na tym komputerze (file://).
    parts = split_url(url)
    if remaining <= 0.5 or not parts or parts.scheme not in ("http", "https"):
        return None
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    for verify in (True, False):  # część stron uczelni ma niepełny łańcuch certyfikatów
        try:
            with open_url(request, min(_REQUEST_TIMEOUT_SEC, remaining), verify=verify) as response:
                content_type = (response.headers.get("Content-Type") or "").lower()
                return plain_address(response.geturl()), content_type, response.read(max_bytes)
        except urllib.error.HTTPError as error:
            if error_status is not None:
                error_status.append(error.code)
            return None
        except urllib.error.URLError as error:
            if not isinstance(error.reason, ssl.SSLError):
                return None
        except (OSError, ValueError, http.client.HTTPException):
            return None
    return None


def _unpack(body: bytes) -> bytes:
    """Rozpakowuje najwyżej tyle, ile wolno pobrać. Mały plik gzip może mieć w środku gigabajty."""
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as packed:
        return packed.read(_MAX_SITEMAP_BYTES)


def _decode(body: bytes, content_type: str) -> str:
    match = re.search(r"charset=([\w-]+)", content_type)
    for encoding in ([match.group(1)] if match else []) + ["utf-8", "iso-8859-2", "latin-1"]:
        try:
            return body.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="ignore")


def _clean_url(raw: str, base: str, host: str) -> str | None:
    raw = (raw or "").strip()
    if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    parts = split_url(raw) and split_url(urljoin(base, raw))
    if not parts or parts.scheme not in ("http", "https") or _bare_host(parts.hostname or "") != host:
        return None
    path = parts.path or "/"
    if _STATIC_EXT.search(path):
        return None
    return f"{parts.scheme}://{parts.netloc}{path}"


def _sitemap_locs(text: str) -> list[str]:
    return [unquote_amp(m) for m in re.findall(r"<loc>\s*(.*?)\s*</loc>", text, flags=re.IGNORECASE | re.DOTALL)]


def unquote_amp(value: str) -> str:
    return value.replace("&amp;", "&").strip()


def _read_sitemaps(origin_local: str, robots_text: str, deadline: float) -> list[str]:
    candidates = [line.split(":", 1)[1].strip() for line in robots_text.splitlines()
                  if line.lower().startswith("sitemap:")]
    candidates += [origin_local + p for p in ("/sitemap.xml", "/sitemap_index.xml", "/wp-sitemap.xml")]
    seen_maps: set[str] = set()
    found: list[str] = []
    queue = [from_this_computer(c) for c in candidates]
    children_fetched = 0
    while queue and time.monotonic() < deadline and len(found) < _MAX_URLS:
        sitemap_url = queue.pop(0)
        if sitemap_url in seen_maps:
            continue
        seen_maps.add(sitemap_url)
        fetched = _fetch(sitemap_url, deadline, _MAX_SITEMAP_BYTES)
        if not fetched:
            continue
        _, content_type, body = fetched
        if sitemap_url.endswith(".gz") or body[:2] == b"\x1f\x8b":
            try:
                body = _unpack(body)
            except (OSError, EOFError, zlib.error):
                continue
        text = _decode(body, content_type)
        locs = _sitemap_locs(text)
        if "<sitemapindex" in text.lower():
            for loc in locs:
                if children_fetched < _MAX_CHILD_SITEMAPS:
                    queue.append(from_this_computer(loc))
                    children_fetched += 1
            continue
        found.extend(locs)
        if found and len(seen_maps) >= 1 and not queue:
            break
    return found[:_MAX_URLS]


def _segments(url: str) -> list[str]:
    return [s for s in urlsplit(url).path.split("/") if s]


def _group(urls: list[str], level: int, prefix: list[str]) -> dict[str, _Group]:
    groups: dict[str, _Group] = {}
    for url in urls:
        segs = _segments(url)
        if segs[: len(prefix)] != prefix:
            continue
        key_segs = segs[: level] if len(segs) >= level else segs
        path = "/" + "/".join(key_segs) if key_segs else ""
        groups.setdefault(path, _Group(path)).urls.append(url)
    return groups


def _build_groups(urls: list[str]) -> dict[str, _Group]:
    """Grupuje po pierwszym członie adresu; jeśli jeden dział zawiera prawie wszystko
    (np. /pl/... na stronach wielojęzycznych), rozbija go o poziom głębiej."""
    groups = _group(urls, 1, [])
    total = max(1, len(urls))
    for _ in range(2):
        dominant = max(groups.values(), key=lambda g: len(g.urls), default=None)
        if not dominant or not dominant.path or len(dominant.urls) < 8 or len(dominant.urls) / total < 0.6:
            break
        prefix = _segments(dominant.path + "/x")[:-1]
        sub = _group(dominant.urls, len(prefix) + 1, prefix)
        if len([g for g in sub.values() if g.path != dominant.path]) < 2:
            break
        del groups[dominant.path]
        groups.update(sub)
    return groups


def _pretty_slug(path: str) -> str:
    last = unquote(path.rstrip("/").rsplit("/", 1)[-1])
    last = re.sub(r"\.(?:html?|php|aspx?|jsp)$", "", last, flags=re.IGNORECASE)
    words = re.sub(r"[-_+]+", " ", last).strip()
    return (words[:1].upper() + words[1:]) if words else path


def discover_sections(target: str, *, time_budget_sec: float = _TIME_BUDGET_SEC) -> dict:
    """The parts of the site to choose from, found in its links and sitemap.

    Result: {"base": "https://www.uczelnia.pl", "total": 1234, "from_sitemap": True,
             "sections": [{"url", "path", "label", "count", "in_menu", "examples"}, ...], "more": 0}
    The addresses are ready for the scanner (local sites as host.docker.internal).
    """
    deadline = time.monotonic() + time_budget_sec
    final_url, content_type, body = _home_page(target, deadline)
    final = urlsplit(final_url)
    origin = f"{final.scheme}://{final.netloc}"
    host = _bare_host(final.hostname or "")

    def on_this_site(address: str) -> str | None:
        """The same page may be linked with and without www. The version of the home page is kept."""
        cleaned = _clean_url(address, final_url, host)
        return f"{origin}{urlsplit(cleaned).path or '/'}" if cleaned else None

    links = [
        _Link(url, text, in_menu)
        for href, text, in_menu in _read_links(_decode(body, content_type))
        if (url := on_this_site(href))
    ]
    robots = _fetch(origin + "/robots.txt", deadline)
    robots_text = _decode(robots[2], robots[1]) if robots else ""
    from_sitemap = [
        url for loc in _read_sitemaps(origin, robots_text, deadline)
        if (url := on_this_site(from_this_computer(loc)))
    ]
    home = f"{origin}{final.path or '/'}"
    pages = list(dict.fromkeys([home, *(link.url for link in links), *from_sitemap]))
    groups = _build_groups(pages)
    names = _names_from_links(links)
    menu_order = _menu_order(links, groups)

    def order(group: _Group) -> tuple:
        """The home page, then the menu in its own order, then the biggest groups."""
        if not group.path:
            return 0, 0, ""
        if group.path in menu_order:
            return 1, menu_order[group.path], ""
        return 2, -len(group.urls), group.path

    docker_local = (urlsplit(target).hostname or "") == _DOCKER_HOST
    sections = [
        _section(group, origin, names, in_menu=group.path in menu_order, docker_local=docker_local)
        for group in sorted(groups.values(), key=order)
    ]
    return {
        "base": _to_docker(origin, docker_local),
        "total": len(pages),
        "from_sitemap": bool(from_sitemap),
        "sections": sections[:_MAX_SECTIONS],
        "more": max(0, len(sections) - _MAX_SECTIONS),
    }


def _home_page(target: str, deadline: float) -> tuple[str, str, bytes]:
    error_status: list[int] = []
    home = _fetch(from_this_computer(target), deadline, error_status=error_status)
    if home:
        return home
    if any(code in (401, 403, 429) for code in error_status):
        raise DiscoveryError(
            "Ta strona blokuje automatyczne podglądanie listy działów. "
            "Możesz bez problemu przeskanować ją w całości."
        )
    raise DiscoveryError(
        "Nie udało się teraz pobrać listy działów tej strony. "
        "Sprawdź adres albo przeskanuj całą stronę."
    )


def _read_links(html: str) -> list[tuple[str, str, bool]]:
    parser = _LinkParser()
    # Broken HTML must not stop the search. The links read so far are kept.
    with contextlib.suppress(Exception):
        parser.feed(html)
    return parser.links


def _names_from_links(links: list[_Link]) -> dict[str, str]:
    """Path -> the text most often used to link to it. A link in the menu counts three times."""
    votes: dict[str, Counter] = {}
    for link in links:
        if 1 < len(link.text) <= 60:
            path = urlsplit(link.url).path.rstrip("/")
            votes.setdefault(path, Counter())[link.text] += 3 if link.in_menu else 1
    return {path: texts.most_common(1)[0][0] for path, texts in votes.items()}


def _menu_order(links: list[_Link], groups: dict[str, _Group]) -> dict[str, int]:
    """Group -> its place in the menu of the site."""
    longest_first = sorted(filter(None, groups), key=len, reverse=True)
    order: dict[str, int] = {}
    for index, link in enumerate(links):
        path = urlsplit(link.url).path.rstrip("/")
        owner = next((group for group in longest_first if f"{path}/".startswith(f"{group}/")), None)
        if link.in_menu and owner:
            order.setdefault(owner, index)
    return order


def _section(group: _Group, origin: str, names: dict[str, str], *, in_menu: bool, docker_local: bool) -> dict:
    paths = {urlsplit(url).path for url in group.urls}
    with_slash = group.path + "/"
    path = group.path if group.path in paths and with_slash not in paths else with_slash
    label = (names.get(group.path) or _pretty_slug(group.path)) if group.path else "Strona główna"
    if label.isupper() and len(label) > 3:
        label = label.capitalize()
    return {
        "url": _to_docker(origin + path, docker_local),
        "path": group.path or "/",
        "label": label,
        "count": len(group.urls),
        "in_menu": in_menu,
        "examples": sorted(paths - {group.path, with_slash})[:3],
    }
