"""Detection part of our own audit: one short function per problem. Texts: audit_rules.py.

Every check gets the already downloaded pages (`Site`) and yields findings. Nothing here
attacks the site: the audit only reads pages that anybody can open.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
from urllib.parse import urlsplit, urlunsplit

from bezpieczna_strona import audit_rules as rules
from bezpieczna_strona.addresses import same_site, split_url
from bezpieczna_strona.audit_rules import HIGH, LOW, MEDIUM, Rule
from bezpieczna_strona.domain import Finding, Instance, Location, Severity
from bezpieczna_strona.http_client import Certificate, HttpResponse, from_this_computer, is_local
from bezpieczna_strona.mail_checks import DNS_URI, MailDomain, mail_problems

Fetch = Callable[..., HttpResponse | None]

_WORKERS = 16
_TIME_LIMIT = 25.0
_MISSING_PATH = "/__bezpieczna_strona_nonexistent_path_check__"
_FOREIGN_ORIGIN = "https://example.invalid"
_EVIDENCE_LENGTH = 220
_CERTIFICATE_WARNING_DAYS = 14


@dataclass
class Site:
    """The pages downloaded from the audited site, by path."""

    url: str
    fetch: Fetch
    pages: dict[str, HttpResponse | None] = field(default_factory=dict)
    graphql: HttpResponse | None = None
    options: HttpResponse | None = None
    foreign_origin: HttpResponse | None = None
    certificate: Certificate | None = None
    mail: MailDomain | None = None

    @property
    def home(self) -> HttpResponse | None:
        return self.pages.get("/")

    @property
    def uses_https(self) -> bool:
        return self.home is not None and urlsplit(self.home.final_url).scheme.lower() == "https"

    def download(self, paths: list[str]) -> None:
        missing = [path for path in dict.fromkeys(paths) if path not in self.pages]
        base = from_this_computer(self.url)
        self.pages.update(_in_parallel({path: (lambda p=path: self.fetch(base + p)) for path in missing}))

    def existing(self, path: str) -> HttpResponse | None:
        """The page, or None when it is missing. Single-page apps answer 200 with index.html to any path."""
        page = self.pages.get(path)
        return page if page and page.status == 200 and not self.is_catch_all(page) else None

    def is_catch_all(self, page: HttpResponse) -> bool:
        sample = self.pages.get(_MISSING_PATH)
        if not sample or sample.status != 200 or "text/html" not in sample.content_type:
            return False
        return (
            "text/html" in page.content_type
            and page.body[:200] == sample.body[:200]
            and abs(len(page.body) - len(sample.body)) < 120
        )

    def live_paths(self) -> list[str]:
        """Paths worth handing over to the scanner. Guessing them again would only waste its time."""
        return [path for path in self.pages if path not in ("/", _MISSING_PATH) and self.existing(path)]


def download_site(target: str, fetch: Fetch, certificate: Certificate | None = None) -> Site:
    site = Site(url=target.rstrip("/"), fetch=fetch, certificate=certificate)
    site.download(["/"])
    if site.home is None:
        return site
    site.url = _after_redirect(site.url, site.home.final_url)
    home = from_this_computer(site.url) + "/"
    query = json.dumps({"query": "{__schema{types{name}}}"}).encode()
    extra = _in_parallel({
        "graphql": lambda: fetch(
            home + "graphql", method="POST", data=query, headers={"Content-Type": "application/json"}
        ),
        "options": lambda: fetch(home, method="OPTIONS"),
        "foreign_origin": lambda: fetch(home, headers={"Origin": _FOREIGN_ORIGIN}),
    })
    site.graphql, site.options, site.foreign_origin = extra["graphql"], extra["options"], extra["foreign_origin"]
    site.download([_MISSING_PATH, *_PATHS])
    site.download([*_robots_paths(site), *_source_map_paths(site)])
    return site


def _after_redirect(typed: str, opened: str) -> str:
    """firma.pl usually moves everybody to https://www.firma.pl. For the scanner that is another site, so it would
    stay at the redirects and never open a single page."""
    if is_local(typed) or not same_site(typed, opened):
        return typed
    final = urlsplit(opened)
    return urlunsplit(urlsplit(typed)._replace(scheme=final.scheme, netloc=final.netloc))


def _in_parallel(jobs: dict[str, Callable[[], HttpResponse | None]]) -> dict[str, HttpResponse | None]:
    """Runs all jobs at once. A job that does not finish in the time limit counts as no answer."""
    pool = ThreadPoolExecutor(max_workers=_WORKERS)
    futures = {name: pool.submit(job) for name, job in jobs.items()}
    done, _ = wait(futures.values(), timeout=_TIME_LIMIT)
    pool.shutdown(wait=False, cancel_futures=True)
    return {name: future.result() if future in done else None for name, future in futures.items()}


def _place(site: Site, path: str, evidence: str, *, method: str = "GET", param: str = "") -> Instance:
    location = Location(uri=site.url + path, method=method, param=param)
    return Instance(location=location, evidence=evidence[:_EVIDENCE_LENGTH])


def _finding(rule: Rule, *places: Instance, label: str = "") -> Finding:
    first = places[0]
    texts = {"path": urlsplit(first.location.uri).path, "label": label}
    return Finding(
        rule_id=rule.id,
        name=rule.name.format(**texts),
        severity=rule.severity,
        confidence=rule.confidence,
        location=first.location,
        cwe_id=rule.cwe,
        occurrences=len(places),
        description=rule.description.format(**texts),
        solution=rule.solution.format(**texts),
        evidence=first.evidence,
        instances=places,
    )


_BACKUP_LINK = re.compile(
    r'href=["\']([^"\']+\.(?:bak|backup|old|orig|sql|sqlite|db|kdbx|zip|tar\.gz|tgz|yml|yaml|env|'
    r'log(?:\.\d{4}-\d{2}-\d{2})?|key|pem|pub|crt|pfx|p12|md|xml|conf|ini))["\']',
    re.IGNORECASE,
)
_DIRECTORY_INDEX = re.compile(
    r"<title>\s*(?:Index of|listing directory|Directory listing)|<ul[^>]+id=[\"']files[\"']",
    re.IGNORECASE,
)
_SESSION_COOKIE = re.compile(
    r"(?:phpsessid|jsessionid|connect\.sid|session|sessid|wordpress_logged_in|auth|token|sid)",
    re.IGNORECASE,
)

# Left by a firewall or a load balancer in front of the site, for example FortiWeb, Cloudflare, Imperva, F5, Akamai
# and AWS. They recognise a browser. Stealing one does not log anybody in, and the site cannot change its flags.
INFRASTRUCTURE_COOKIE = re.compile(
    r"cookiesession1|__cf_bm|cf_clearance|__cflb|visid_incap_\d+|incap_ses_[\d_]+|nlbi_[\d_]+|ak_bmsc|bm_s[vz]"
    r"|AWSALB\w*|TS[0-9a-f]{8,}",
    re.IGNORECASE,
)

_DIRECTORIES = (
    "/ftp", "/encryptionkeys", "/passwords/", "/documents/", "/images/", "/backup", "/backups", "/logs",
    "/support/logs", "/files", "/uploads", "/wp-content/uploads/",
)
_API_DOCS = ("/api-docs", "/swagger-ui.html", "/swagger.json", "/openapi.json", "/v3/api-docs", "/v2/api-docs")

# path, text that proves it is the real file, severity, title, CWE
_INTERNAL_FILES: tuple[tuple[str, str, Severity, str, int], ...] = (
    ("/.env", "APP_", HIGH, "Plik konfiguracyjny .env jest dostępny publicznie", 538),
    ("/.git/HEAD", "ref: refs/", HIGH, "Repozytorium Git (.git/HEAD) jest dostępne publicznie", 538),
    ("/wp-config.php.bak", "DB_PASSWORD", HIGH, "Kopia zapasowa wp-config.php jest dostępna publicznie", 538),
    ("/wp-config.php~", "DB_PASSWORD", HIGH, "Kopia zapasowa wp-config.php jest dostępna publicznie", 538),
    ("/wp-config.php.save", "DB_PASSWORD", HIGH, "Kopia zapasowa wp-config.php jest dostępna publicznie", 538),
    ("/phpinfo.php", "PHP Version", HIGH, "Strona diagnostyczna phpinfo() jest dostępna publicznie", 200),
    ("/info.php", "PHP Version", HIGH, "Strona diagnostyczna phpinfo() jest dostępna publicznie", 200),
    ("/actuator/env", '"propertySources"', HIGH, "Endpoint Spring Actuator /actuator/env jest dostępny publicznie", 200),
    ("/actuator/mappings", '"dispatcherServlets"', MEDIUM, "Endpoint Spring Actuator /actuator/mappings ujawnia trasy API", 200),
    ("/actuator/health", '"components"', MEDIUM, "Endpoint Spring Actuator /actuator/health ujawnia szczegóły bazy i środowiska", 200),
    ("/actuator/beans", '"contexts"', MEDIUM, "Endpoint Spring Actuator /actuator/beans ujawnia komponenty aplikacji", 200),
    ("/actuator/configprops", '"contexts"', HIGH, "Endpoint Spring Actuator /actuator/configprops ujawnia konfigurację aplikacji", 200),
    ("/actuator/metrics", '"names"', LOW, "Endpoint Spring Actuator /actuator/metrics jest dostępny publicznie", 200),
    ("/actuator", '"_links"', MEDIUM, "Panel diagnostyczny Spring Actuator jest dostępny publicznie", 200),
    ("/server-status", "Apache Server Status", MEDIUM, "Panel diagnostyczny Apache server-status jest dostępny publicznie", 200),
    ("/package.json", '"dependencies"', LOW, "Plik package.json ujawnia zależności aplikacji", 200),
    ("/composer.json", '"require"', LOW, "Plik composer.json ujawnia zależności PHP", 200),
    ("/debug/vars", '"cmdline"', MEDIUM, "Endpoint diagnostyczny Go (/debug/vars) jest dostępny publicznie", 200),
    ("/rest/admin/application-configuration", '"config"', MEDIUM, "Publicznie dostępna konfiguracja aplikacji (bez uwierzytelniania)", 200),
    ("/rest/admin/application-version", '"version"', LOW, "Publiczny endpoint API ujawnia dokładną wersję aplikacji", 200),
    ("/README.md", "# ", LOW, "Publiczny plik README.md ujawnia opis i szczegóły aplikacji", 200),
    ("/CHANGELOG.md", "v", LOW, "Publiczny plik CHANGELOG.md ujawnia historię wersji aplikacji", 200),
)
# path, any of these texts proves it is the real file, severity, title
_CONFIG_FILES: tuple[tuple[str, tuple[str, ...], Severity, str], ...] = (
    ("/.git/config", ("[core]",), HIGH, "Plik konfiguracyjny repozytorium Git (/.git/config) jest dostępny publicznie"),
    ("/.svn/entries", ("dir\n", "svn://"), HIGH, "Metadane repozytorium SVN (/.svn/entries) są dostępne publicznie"),
    ("/.htpasswd", (":$apr1$", ":{SHA}", ":$2y$"), HIGH, "Plik haseł /.htpasswd jest dostępny publicznie"),
    ("/docker-compose.yml", ("services:",), HIGH, "Plik docker-compose.yml jest dostępny publicznie"),
    ("/Dockerfile", ("FROM ",), MEDIUM, "Plik Dockerfile ujawnia budowę obrazu aplikacji"),
    ("/web.config", ("<configuration",), HIGH, "Plik konfiguracyjny IIS / ASP.NET (web.config) jest dostępny publicznie"),
    ("/appsettings.json", ('"ConnectionStrings"',), HIGH, "Plik konfiguracyjny appsettings.json ujawnia połączenia do bazy danych"),
)
_INSTALLERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("/setup.php", ("create / reset database", "create_db", "setup ::", "database setup", "setup wizard")),
    ("/install.php", ("installation", "install.php?install=yes", "install database", "setup wizard")),
    ("/wp-admin/install.php", ("wordpress", "wp-config", "installation")),
)
_DATABASE_PANELS = (
    ("/phpmyadmin/", "phpmyadmin", "phpMyAdmin"),
    ("/pma/", "phpmyadmin", "phpMyAdmin"),
    ("/adminer.php", "adminer", "Adminer"),
)
_BACKUP_ARCHIVES = (
    ("/backup.sql", "sql"), ("/dump.sql", "sql"), ("/db.sql", "sql"), ("/database.sql", "sql"),
    ("/backup.zip", "zip"), ("/site.zip", "zip"), ("/backup.tar.gz", "gz"),
)
_ERROR_LOGS = ("/wp-content/debug.log", "/error_log", "/debug.log")
_PAGES_WITH_ERRORS = ("/", "/instructions.php", "/about.php", "/login.php")
# Not checked by us, but if they exist, the scanner should start from them.
_SCANNER_ENTRY_POINTS = (
    "/sitemap.xml", "/.well-known/security.txt", "/.well-known/openid-configuration", "/graphql", "/admin",
    "/login", "/register", "/search", "/wp-login.php", "/health", "/status", "/api", "/api/v1", "/portal.php",
    "/rest/products/search?q=test", "/rest/user/login", "/redirect?to=https://example.com",
)
_PATHS = (
    "/metrics", "/robots.txt", "/crossdomain.xml", "/wp-json/wp/v2/users", "/xmlrpc.php", "/readme.html",
    "/main.js.map",
    *_DIRECTORIES, *_API_DOCS, *_ERROR_LOGS, *_PAGES_WITH_ERRORS,
    *(row[0] for table in (_INTERNAL_FILES, _CONFIG_FILES, _INSTALLERS, _DATABASE_PANELS, _BACKUP_ARCHIVES) for row in table),
    *_SCANNER_ENTRY_POINTS,
)

_SECRETS = (
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[0-9a-zA-Z]{30,}\b")),
    ("Klucz prywatny PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
_SECURITY_HEADERS = (
    "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
)
_SQL_DUMP = re.compile(r"(?:CREATE\s+TABLE|INSERT\s+INTO|--\s*MySQL\s+dump|PGDMP)", re.IGNORECASE)
_SCRIPT_SRC = re.compile(r'<script\b[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', re.IGNORECASE)
_MIXED_CONTENT = re.compile(
    r'<(?:script|iframe)\b[^>]+src=["\'](http://[^"\']+)["\']|<form\b[^>]+action=["\'](http://[^"\']+)["\']',
    re.IGNORECASE,
)
_ERROR_MESSAGE = re.compile(
    r"(?:<b>(?:Deprecated|Warning|Notice|Fatal error|Parse error)</b>:\s+[^\n<]{8,120}"
    r"|Stack trace:\s*#0\s"
    r"|SQLSTATE\[[0-9A-Z]+\]"
    r"|Connection failed:\s+Unknown database"
    r"|Traceback \(most recent call last\):"
    r"|Whitelabel Error Page)",
    re.IGNORECASE,
)
_OLD_PHP = re.compile(r"\bPHP/([45]\.\d+|7\.[0-4])(?:\.\d+)?\b", re.IGNORECASE)
_OLD_APACHE = re.compile(r"\bApache/(1\.|2\.[02]\.|2\.4\.(?:[0-9]|[1-4]\d)(?:\D|$))", re.IGNORECASE)
# OpenSSL verify codes: https://docs.openssl.org/master/man1/openssl-verification-options/
_CERTIFICATE_PROBLEMS = {
    10: "stracił ważność",
    18: "nie został wystawiony przez zaufany urząd",
    19: "nie został wystawiony przez zaufany urząd",
    62: "został wystawiony dla innej domeny",
}


def _metrics(site: Site) -> Iterator[Finding]:
    page = site.existing("/metrics")
    if page and "# HELP " in page.body and "# TYPE " in page.body:
        first = next(line.strip() for line in page.body.splitlines() if "# HELP " in line)
        yield _finding(rules.METRICS, _place(site, "/metrics", first))


def _directories(site: Site) -> Iterator[Finding]:
    backups, plain = [], []
    for path in _DIRECTORIES:
        page = site.existing(path)
        if not page or not _DIRECTORY_INDEX.search(page.body):
            continue
        files = _BACKUP_LINK.findall(page.body)
        if files:
            backups.append(_place(site, path, "Widoczne pliki: " + ", ".join(files[:5])))
        else:
            plain.append(_place(site, path, f"Publiczne listowanie katalogu pod {path}"))
    if backups:
        yield _finding(rules.BACKUPS_IN_DIRECTORY, *backups)
    if plain:
        yield _finding(rules.DIRECTORY_LISTING, *plain)


def _api_docs(site: Site) -> Iterator[Finding]:
    for path in _API_DOCS:
        page = site.existing(path)
        if not page:
            continue
        text = page.body.lower()
        if (
            any(mark in text for mark in ("swagger-ui", '"openapi"', '"swagger"'))
            or text.lstrip().startswith(("openapi:", "swagger:"))
        ):
            yield _finding(rules.API_DOCS, _place(site, path, f"Wykryto interfejs/specyfikację OpenAPI pod {path}"))
            return


def _internal_files(site: Site) -> Iterator[Finding]:
    for path, signature, severity, title, cwe in _INTERNAL_FILES:
        page = site.existing(path)
        if page and _is_internal_file(path, signature, page):
            evidence = f"HTTP 200 na {path} (dopasowano sygnaturę konfiguracji)"
            rule = replace(rules.INTERNAL_FILE, severity=severity, cwe=cwe)
            yield _finding(rule, _place(site, path, evidence), label=title)


def _is_internal_file(path: str, signature: str, page: HttpResponse) -> bool:
    if path.endswith(".md") and "text/html" in page.content_type:
        return False
    if path == "/CHANGELOG.md" and not re.search(r"\bv?\d+\.\d+", page.body):
        return False
    if path == "/README.md" and len(page.body.strip()) < 40:
        return False
    if path == "/.env" and re.search(r"^[A-Z0-9_]{3,}=.+", page.body, re.MULTILINE):
        return True
    return signature in page.body


def _graphql(site: Site) -> Iterator[Finding]:
    if site.graphql and site.graphql.status == 200 and '"__schema"' in site.graphql.body:
        evidence = 'Odpowiedź zawiera "__schema" z definicją typów GraphQL'
        yield _finding(rules.GRAPHQL_INTROSPECTION, _place(site, "/graphql", evidence, method="POST"))


def _robots_paths(site: Site) -> list[str]:
    robots = site.pages.get("/robots.txt")
    if not robots or robots.status != 200:
        return []
    listed = re.findall(r"^\s*Disallow:\s*(/\S+)", robots.body, re.IGNORECASE | re.MULTILINE)
    return [path for path in dict.fromkeys(listed) if "*" not in path][:10]


def _robots(site: Site) -> Iterator[Finding]:
    open_paths = [path for path in _robots_paths(site) if (page := site.existing(path)) and len(page.body.strip()) > 30]
    if open_paths:
        yield _finding(rules.ROBOTS_PATHS, *(
            _place(site, path, f"Ścieżka ukryta w robots.txt ({path}) jest publicznie dostępna (HTTP 200)")
            for path in open_paths
        ))


def _cors(site: Site) -> Iterator[Finding]:
    headers = site.foreign_origin.headers if site.foreign_origin else {}
    origin = headers.get("access-control-allow-origin", "").strip()
    credentials = headers.get("access-control-allow-credentials", "").strip().lower()
    if credentials == "true" and origin in ("*", _FOREIGN_ORIGIN):
        evidence = f"Access-Control-Allow-Origin: {origin}; Access-Control-Allow-Credentials: true"
        yield _finding(rules.CORS_WITH_CREDENTIALS, _place(site, "/", evidence))


def _crossdomain(site: Site) -> Iterator[Finding]:
    page = site.existing("/crossdomain.xml")
    if page and re.search(r'<allow-access-from[^>]+domain=["\']\*["\']', page.body, re.IGNORECASE):
        yield _finding(
            rules.CROSSDOMAIN_WILDCARD, _place(site, "/crossdomain.xml", '<allow-access-from domain="*"/>')
        )


def _trace_method(site: Site) -> Iterator[Finding]:
    if not site.options or site.options.status not in (200, 204):
        return
    allowed = site.options.headers.get("allow") or site.options.headers.get("access-control-allow-methods") or ""
    if {"TRACE", "TRACK"} & {method.strip().upper() for method in allowed.split(",")}:
        yield _finding(rules.TRACE_METHOD, _place(site, "/", f"Nagłówek Allow: {allowed}", method="OPTIONS"))


def _wordpress_users(site: Site) -> Iterator[Finding]:
    path = "/wp-json/wp/v2/users"
    page = site.existing(path)
    if not page or "json" not in page.content_type:
        return
    try:
        users = json.loads(page.body)
    except ValueError:
        return
    if isinstance(users, list):
        names = [str(user["slug"]) for user in users[:5] if isinstance(user, dict) and user.get("slug")]
        if names:
            yield _finding(rules.WORDPRESS_USERS, _place(site, path, "Ujawnione konta: " + ", ".join(names)))


def _wordpress_xmlrpc(site: Site) -> Iterator[Finding]:
    page = site.pages.get("/xmlrpc.php")
    message = "XML-RPC server accepts POST requests only."
    if page and page.status in (200, 405) and message[:-1].lower() in page.body.lower():
        yield _finding(rules.WORDPRESS_XMLRPC, _place(site, "/xmlrpc.php", message))


def _error_logs(site: Site) -> Iterator[Finding]:
    for path in _ERROR_LOGS:
        page = site.existing(path)
        if page and re.search(r"PHP (?:Notice|Warning|Fatal error|Deprecated)|Stack trace:", page.body):
            yield _finding(rules.ERROR_LOG, _place(site, path, f"Wykryto wpisy błędów PHP w {path}"))
            return


def _wordpress_version(site: Site) -> Iterator[Finding]:
    page = site.existing("/readme.html")
    if page and "wordpress" in page.body.lower() and re.search(r"version\s+\d+\.\d+", page.body, re.IGNORECASE):
        evidence = "Publiczny plik WordPress /readme.html z numerem wersji"
        yield _finding(rules.WORDPRESS_VERSION, _place(site, "/readme.html", evidence))


def _transport(site: Site) -> Iterator[Finding]:
    if not site.home:
        return
    if not site.uses_https:
        if not is_local(site.url):
            yield _finding(
                rules.NO_HTTPS, _place(site, "/", f"Końcowy adres po żądaniu GET /: {site.home.final_url}")
            )
    elif "strict-transport-security" not in site.home.headers:
        yield _finding(rules.NO_HSTS, _place(site, "/", "Brak nagłówka Strict-Transport-Security w odpowiedzi HTTPS"))


def _certificate(site: Site) -> Iterator[Finding]:
    certificate = site.certificate
    if not certificate:
        return
    if certificate.problem_code:
        label = _CERTIFICATE_PROBLEMS.get(certificate.problem_code, "nie udało się go potwierdzić")
        yield _finding(rules.BAD_CERTIFICATE, _place(site, "/", certificate.problem), label=label)
    elif certificate.days_left is not None and certificate.days_left < _CERTIFICATE_WARNING_DAYS:
        evidence = f"Dni do wygaśnięcia: {certificate.days_left}"
        yield _finding(rules.CERTIFICATE_EXPIRES, _place(site, "/", evidence))


def _session_cookies(site: Site) -> Iterator[Finding]:
    weak: dict[str, Instance] = {}
    for cookie in site.home.set_cookies if site.home else ():
        name = cookie.split("=", 1)[0].strip()
        if INFRASTRUCTURE_COOKIE.fullmatch(name):
            continue
        flags = cookie.lower()
        required = ["HttpOnly", "SameSite", *(["Secure"] if site.uses_https else [])]
        missing = [flag for flag in required if flag.lower() not in flags]
        if missing and _SESSION_COOKIE.search(name) and name.lower() not in weak:
            evidence = f"Ciasteczko {name} bez flag: {', '.join(missing)}"
            weak[name.lower()] = _place(site, "/", evidence, param=name)
    if weak:
        yield _finding(rules.WEAK_SESSION_COOKIE, *weak.values())


def _database_panels(site: Site) -> Iterator[Finding]:
    for path, signature, label in _DATABASE_PANELS:
        page = site.existing(path)
        text = page.body.lower() if page else ""
        if signature in text and ("<form" in text or "<title>" in text):
            yield _finding(rules.DATABASE_PANEL, _place(site, path, f"Wykryto interfejs {label} pod {path}"), label=label)
            return


def _backup_archives(site: Site) -> Iterator[Finding]:
    found = [
        _place(site, path, f"Wykryto publicznie dostępne archiwum/kopię ({kind.upper()}) pod {path}")
        for path, kind in _BACKUP_ARCHIVES
        if (page := site.existing(path)) and _is_archive(kind, page)
    ]
    if found:
        yield _finding(rules.BACKUP_ARCHIVE, *found)


def _is_archive(kind: str, page: HttpResponse) -> bool:
    if kind == "sql":
        return "text/html" not in page.content_type and bool(_SQL_DUMP.search(page.body))
    if kind == "zip":
        return page.raw_head.startswith(b"PK\x03\x04") or "application/zip" in page.content_type
    return page.raw_head.startswith(b"\x1f\x8b") or "gzip" in page.content_type


def _source_map_paths(site: Site) -> list[str]:
    paths = ["/main.js.map"]
    for source in _SCRIPT_SRC.findall(site.home.body)[:4] if site.home else ():
        parts = split_url(source)
        if not parts or (parts.hostname and parts.hostname != urlsplit(site.url).hostname):
            continue
        paths.append("/" + parts.path.lstrip("/") + ".map")
    return list(dict.fromkeys(paths))


def _source_maps(site: Site) -> Iterator[Finding]:
    found = [
        _place(site, path, f"Mapa kodu źródłowego dostępna pod {path}")
        for path in _source_map_paths(site)
        if (page := site.existing(path)) and '"sources"' in page.body and '"mappings"' in page.body
    ]
    if found:
        yield _finding(rules.SOURCE_MAP, *found)


def _secrets(site: Site) -> Iterator[Finding]:
    found = [
        _place(site, "/", f"Wykryto wzorzec {label}: {_masked(match.group(0))}")
        for label, pattern in _SECRETS
        if site.home and (match := pattern.search(site.home.body))
    ]
    if found:
        yield _finding(rules.SECRET_IN_HTML, *found)


def _masked(secret: str) -> str:
    return f"{secret[:6]}…{secret[-4:]}" if len(secret) > 12 else f"{secret[:4]}…"


def _security_headers(site: Site) -> Iterator[Finding]:
    if site.home and "text/html" in site.home.content_type:
        missing = [name for name in _SECURITY_HEADERS if name not in site.home.headers]
        if missing:
            yield _finding(rules.MISSING_HEADERS, _place(site, "/", "Brakuje nagłówków: " + ", ".join(missing)))


def _versions(site: Site) -> Iterator[Finding]:
    headers = site.home.headers if site.home else {}
    server = headers.get("server", "")
    shown = [f"Server: {server}"] if re.search(r"\d+\.\d+", server) else []
    shown += [f"{name}: {headers[name]}" for name in ("x-powered-by", "x-aspnet-version", "x-generator") if headers.get(name)]
    if shown:
        yield _finding(rules.VERSION_IN_HEADERS, _place(site, "/", "; ".join(shown)))


def _mixed_content(site: Site) -> Iterator[Finding]:
    if site.uses_https and "text/html" in site.home.content_type:
        match = _MIXED_CONTENT.search(site.home.body)
        if match:
            address = match.group(1) or match.group(2)
            yield _finding(rules.MIXED_CONTENT, _place(site, "/", f"Przykładowy zasób HTTP: {address}"))


def _config_files(site: Site) -> Iterator[Finding]:
    for path, signatures, severity, title in _CONFIG_FILES:
        page = site.existing(path)
        if page and any(signature in page.body for signature in signatures):
            evidence = f"Wykryto sygnaturę pliku konfiguracyjnego pod {path}"
            yield _finding(replace(rules.CONFIG_FILE, severity=severity), _place(site, path, evidence), label=title)


def _installers(site: Site) -> Iterator[Finding]:
    found = []
    for path, signatures in _INSTALLERS:
        page = site.existing(path)
        # A redirect, for example to the login page, means the script is protected.
        if page and path in urlsplit(page.final_url).path.lower() and any(s in page.body.lower() for s in signatures):
            found.append(_place(site, path, f"Dostępny publicznie skrypt instalacyjny/konfiguracyjny: {path}"))
    if found:
        yield _finding(rules.INSTALLER, *found)


def _error_messages(site: Site) -> Iterator[Finding]:
    found = []
    for path in _PAGES_WITH_ERRORS:
        page = site.pages.get(path)
        match = _ERROR_MESSAGE.search(page.body) if page and not site.is_catch_all(page) else None
        if match:
            text = re.sub(r"<[^>]+>", "", match.group(0)).strip()[:160]
            found.append(_place(site, path, f"Komunikat błędu na {path}: {text}"))
    if found:
        yield _finding(rules.ERROR_MESSAGES, *found)


def _end_of_life(site: Site) -> Iterator[Finding]:
    headers = site.home.headers if site.home else {}
    old = []
    if _OLD_PHP.search(headers.get("x-powered-by", "")):
        old.append(f"X-Powered-By: {headers['x-powered-by']} (niewspierana wersja PHP)")
    if _OLD_APACHE.search(headers.get("server", "")):
        old.append(f"Server: {headers['server']} (przestarzała wersja Apache ze znanymi CVE)")
    if old:
        yield _finding(rules.END_OF_LIFE, _place(site, "/", "; ".join(old)))


def _mail(site: Site) -> Iterator[Finding]:
    for rule, evidence, label in mail_problems(site.mail) if site.mail else ():
        yield _finding(rule, Instance(Location(f"{DNS_URI}{site.mail.name}", "DNS"), evidence=evidence), label=label)


CHECKS: tuple[Callable[[Site], Iterator[Finding]], ...] = (
    _metrics, _directories, _api_docs, _internal_files, _graphql, _robots, _cors, _crossdomain, _trace_method,
    _wordpress_users, _wordpress_xmlrpc, _error_logs, _wordpress_version, _transport, _certificate,
    _session_cookies, _database_panels, _backup_archives, _source_maps, _secrets, _security_headers, _versions,
    _mixed_content, _config_files, _installers, _error_messages, _end_of_life, _mail,
)
