"""What the audit learns about a site besides its problems: what already works well and which
other companies are present on its pages. Shown on the dashboard, saved with the scan."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from html.parser import HTMLParser
from urllib.parse import urlsplit

from bezpieczna_strona.addresses import split_url
from bezpieczna_strona.audit_checks import Site
from bezpieczna_strona.dns_names import is_shared
from bezpieczna_strona.domain import Finding, Verdict

_MAX_COMPANIES = 24
_MAX_LINKED_PAGES = 8
_ENOUGH_ANSWERS = 0.8
_LOADED_LINKS = frozenset({"stylesheet", "preload", "modulepreload", "preconnect", "icon"})
_NOT_PAGES = re.compile(r"\.(?!html?$|php$|aspx?$)\w{2,5}$|log-?out|wylog", re.IGNORECASE)

# Address of a well-known service (the end of a host, or a host with a path), its name and what it is for.
_SERVICES: tuple[tuple[str, str, str], ...] = (
    ("google.com/maps", "Mapy Google", "mapa"),
    ("google.com/recaptcha", "Google reCAPTCHA", "ochrona formularzy"),
    ("maps.googleapis.com", "Mapy Google", "mapa"),
    ("fonts.googleapis.com", "Google Fonts", "czcionki"),
    ("fonts.gstatic.com", "Google Fonts", "czcionki"),
    ("googletagmanager.com", "Google Tag Manager", "statystyki"),
    ("google-analytics.com", "Google Analytics", "statystyki"),
    ("doubleclick.net", "Google Ads", "reklamy"),
    ("googlesyndication.com", "Google Ads", "reklamy"),
    ("googleadservices.com", "Google Ads", "reklamy"),
    ("connect.facebook.net", "Facebook Pixel", "reklamy"),
    ("facebook.com/tr", "Facebook Pixel", "reklamy"),
    ("facebook.com", "Facebook", "media społecznościowe"),
    ("instagram.com", "Instagram", "media społecznościowe"),
    ("platform.twitter.com", "X (Twitter)", "media społecznościowe"),
    ("licdn.com", "LinkedIn", "reklamy"),
    ("analytics.tiktok.com", "TikTok", "reklamy"),
    ("hotjar.com", "Hotjar", "statystyki"),
    ("clarity.ms", "Microsoft Clarity", "statystyki"),
    ("cloudflareinsights.com", "Cloudflare", "statystyki"),
    ("matomo.cloud", "Matomo", "statystyki"),
    ("plausible.io", "Plausible", "statystyki"),
    ("hs-scripts.com", "HubSpot", "statystyki"),
    ("youtube.com", "YouTube", "filmy"),
    ("youtube-nocookie.com", "YouTube", "filmy"),
    ("vimeo.com", "Vimeo", "filmy"),
    ("stripe.com", "Stripe", "płatności"),
    ("paypal.com", "PayPal", "płatności"),
    ("payu.com", "PayU", "płatności"),
    ("przelewy24.pl", "Przelewy24", "płatności"),
    ("tpay.com", "Tpay", "płatności"),
    ("tawk.to", "tawk.to", "czat"),
    ("livechatinc.com", "LiveChat", "czat"),
    ("tidio.co", "Tidio", "czat"),
    ("intercom.io", "Intercom", "czat"),
    ("crisp.chat", "Crisp", "czat"),
    ("cookiebot.com", "Cookiebot", "zgody na cookies"),
    ("cookielaw.org", "OneTrust", "zgody na cookies"),
    ("hcaptcha.com", "hCaptcha", "ochrona formularzy"),
    ("typekit.net", "Adobe Fonts", "czcionki"),
    ("fontawesome.com", "Font Awesome", "ikony"),
    ("jsdelivr.net", "jsDelivr", "gotowe elementy strony"),
    ("cdnjs.cloudflare.com", "cdnjs", "gotowe elementy strony"),
    ("unpkg.com", "unpkg", "gotowe elementy strony"),
    ("ajax.googleapis.com", "Biblioteki Google", "gotowe elementy strony"),
    ("code.jquery.com", "jQuery", "gotowe elementy strony"),
    ("bootstrapcdn.com", "Bootstrap", "gotowe elementy strony"),
)

# Statistics and ads are usually added by a short script that loads the real one.
_LOADED_BY_SCRIPT = frozenset({"statystyki", "reklamy", "czat", "zgody na cookies"})
_ADDRESS_IN_SCRIPT = re.compile(r"""["'`]((?:https?:)?//[^"'`\s]+)["'`]""")

_CERTIFICATE_RULES = frozenset({"INZ-026"})
_TRANSPORT_RULES = frozenset({"INZ-013", "INZ-021", "10035", "10040", "10041", "10047", "10106"})
_FRAME_RULES = frozenset({"10020"})
_CSP_RULES = frozenset({"10038", "10055"})
_COOKIE_RULES = frozenset({"INZ-014", "10010", "10011", "10054"})
_FILE_RULES = frozenset({"INZ-002", "INZ-003", "INZ-005", "INZ-012", "INZ-016", "INZ-022", "10033", "10095", "40034", "40035"})
_PANEL_RULES = frozenset({"INZ-015", "INZ-023"})
_VERSION_RULES = frozenset({"INZ-020", "INZ-025", "10036", "10037", "10061"})
_ERROR_RULES = frozenset({"INZ-024", "10023", "90022"})
_MAIL_RULES = frozenset({"INZ-027", "INZ-028", "INZ-029", "INZ-030", "INZ-031"})


def add_linked_pages(site: Site) -> None:
    """A map or a chat is often on a subpage, so the first pages from the menu are read too."""
    if not site.home:
        return
    page = _Page.read(site.home.body)
    host = urlsplit(site.home.final_url).netloc
    paths = []
    for link in page.links:
        parts = split_url(link)
        if parts and parts.scheme in ("", "http", "https") and parts.netloc in ("", host) and not parts.query:
            path = "/" + parts.path.lstrip("/")
            if path != "/" and not _NOT_PAGES.search(path):
                paths.append(path)
    site.download(list(dict.fromkeys(paths))[:_MAX_LINKED_PAGES])


def site_profile(site: Site, findings: list[Finding]) -> dict:
    return {"good": list(_working_well(site, findings)), "companies": _companies(site)}


def _working_well(site: Site, findings: list[Finding]) -> Iterator[str]:
    home = site.home
    if not home:
        return
    reported = {finding.rule_id for finding in findings if finding.verdict == Verdict.REAL}
    policy = home.headers.get("content-security-policy", "")

    def clean(rules: Iterable[str]) -> bool:
        return reported.isdisjoint(rules)

    if site.uses_https and clean(_TRANSPORT_RULES | _CERTIFICATE_RULES):
        yield "Połączenie ze stroną jest szyfrowane"
    if site.certificate and site.certificate.days_left and clean(_CERTIFICATE_RULES):
        yield f"Certyfikat jest ważny, zostało dni: {site.certificate.days_left}"
    if policy and clean(_CSP_RULES):
        yield "Strona mówi przeglądarce, jakie programy wolno uruchamiać"
    if ("frame-ancestors" in policy or "x-frame-options" in home.headers) and clean(_FRAME_RULES):
        yield "Obca strona nie może wyświetlić Twojej w ukryciu"
    if home.set_cookies and clean(_COOKIE_RULES):
        yield "Ciasteczka ze strony głównej są zabezpieczone"
    answered = sum(page is not None for page in site.pages.values()) / len(site.pages)
    if clean(_FILE_RULES) and answered > _ENOUGH_ANSWERS:
        yield "Pod typowymi adresami nie ma kopii zapasowych ani plików z hasłami"
    if clean(_PANEL_RULES) and answered > _ENOUGH_ANSWERS:
        yield "Panel bazy danych i instalator nie są dostępne z internetu"
    if clean(_VERSION_RULES):
        yield "Strona nie podaje wersji programów, na których działa"
    if clean(_ERROR_RULES):
        yield "Odwiedzający nie widzą technicznych komunikatów o błędach"
    if site.mail and site.mail.spf and site.mail.dmarc and clean(_MAIL_RULES):
        yield "Domena mówi, kto może wysyłać z niej e-maile"


class _Page(HTMLParser):
    """Links and everything the page loads."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.loaded: list[tuple[str, str]] = []
        self._script: list[str] | None = None

    @classmethod
    def read(cls, html: str) -> _Page:
        page = cls()
        page.feed(html)
        return page

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        self._script = [] if tag == "script" else None
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "link" and _LOADED_LINKS & set(values.get("rel", "").lower().split()):
            self.loaded.append((tag, values.get("href", "")))
        elif tag in ("script", "iframe", "img", "source", "video", "embed"):
            self.loaded.append((tag, values.get("src", "")))

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._script is not None:
            self.loaded += [("script", address) for address in _loaded_by("".join(self._script))]
            self._script = None


def _loaded_by(script: str) -> Iterator[str]:
    if "createElement" not in script:
        return
    for address in _ADDRESS_IN_SCRIPT.findall(script.replace("\\/", "/")):
        parts = split_url(address)
        if parts and _known_service((parts.hostname or "").lower(), parts.path)[1] in _LOADED_BY_SCRIPT:
            yield address


def _companies(site: Site) -> list[dict]:
    own = _own_domain(urlsplit(site.home.final_url).hostname or "") if site.home else ""
    found: dict[str, dict] = {}
    for path, page in site.pages.items():
        if not page or page.status != 200 or "text/html" not in page.content_type or (path != "/" and site.is_catch_all(page)):
            continue
        for tag, address in _Page.read(page.body).loaded:
            parts = split_url(address)
            host = (parts.hostname or "").lower() if parts else ""
            if not host or host == own or host.endswith("." + own):
                continue
            name, purpose = _known_service(host, parts.path)
            company = found.setdefault(name, {"name": name, "purpose": purpose, "host": host, "runs_code": False, "pages": []})
            company["runs_code"] = company["runs_code"] or tag == "script"
            if path not in company["pages"]:
                company["pages"].append(path)
    ordered = sorted(found.values(), key=lambda company: (not company["runs_code"], company["name"].lower()))
    return [{**company, "pages": len(company["pages"])} for company in ordered[:_MAX_COMPANIES]]


def _known_service(host: str, path: str) -> tuple[str, str]:
    for address, name, purpose in _SERVICES:
        service, _, prefix = address.partition("/")
        if (host == service or host.endswith("." + service)) and path.startswith("/" + prefix):
            return name, purpose
    return host, ""


def _own_domain(host: str) -> str:
    """The part shared by www, shop and static addresses of one company, for example firma.com.pl."""
    labels = host.lower().split(".")
    if re.fullmatch(r"[\d.:]*", host) or len(labels) < 3:
        return host.lower()
    return ".".join(labels[-3 if is_shared(".".join(labels[-2:])) else -2:])
