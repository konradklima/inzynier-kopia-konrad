"""Ready to paste nginx, Apache and DNS entries for the problems that a few lines of configuration solve."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from bezpieczna_strona import audit_rules
from bezpieczna_strona.domain import Finding
from bezpieczna_strona.http_client import is_local
from bezpieczna_strona.mail_checks import DNS_URI, NO_MAIL

_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    "X-Frame-Options": "SAMEORIGIN",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Strict-Transport-Security": "max-age=31536000",
}
_HEADER_OF_RULE = {
    "10038": "Content-Security-Policy",
    "10020": "X-Frame-Options",
    "10021": "X-Content-Type-Options",
    "10035": "Strict-Transport-Security",
    "10063": "Permissions-Policy",
}
_COOKIE_RULES = {"10010", "10011", "10054", audit_rules.WEAK_SESSION_COOKIE.id}
_VERSION_RULES = {"10036", "10037", audit_rules.VERSION_IN_HEADERS.id}
_LISTING_RULES = {"0", "10033", audit_rules.DIRECTORY_LISTING.id}
# Files and panels that nobody from outside should open.
BLOCKED_RULES = {
    rule.id for rule in (
        audit_rules.METRICS, audit_rules.INTERNAL_FILE, audit_rules.WORDPRESS_XMLRPC, audit_rules.ERROR_LOG,
        audit_rules.DATABASE_PANEL, audit_rules.BACKUP_ARCHIVE, audit_rules.CONFIG_FILE, audit_rules.INSTALLER,
    )
}
_CSP_NOTE = (
    "Ta polityka blokuje skrypty wpisane w HTML i pliki z innych domen. Najpierw użyj nazwy nagłówka "
    "Content-Security-Policy-Report-Only: przeglądarka pokaże w konsoli, co by zablokowała."
)
_HSTS_NOTE = "Włącz dopiero wtedy, gdy cała strona działa po HTTPS. Przeglądarki pamiętają to ustawienie przez rok."
_HTTPS_NOTE = "Najpierw zainstaluj certyfikat, np. bezpłatny z Let's Encrypt."
_POLICY = re.compile(r"(;\s*p\s*=\s*)\w+", re.IGNORECASE)
_MAIL_SERVICES = {"google.com": "include:_spf.google.com", "outlook.com": "include:spf.protection.outlook.com"}
_SPF_NOTE = (
    "Dopisz do SPF każdą usługę, która wysyła e-maile za Ciebie, np. newsletter albo sklep. "
    "Dostawca podaje w pomocy gotowy wpis include."
)
_DMARC_NOTE = (
    "Załóż skrzynkę z pola rua, bo na nią przychodzą raporty. Polityka p=none niczego jeszcze nie blokuje. "
    "Po kilku tygodniach bez błędów zmień ją na p=quarantine, a potem na p=reject."
)
_QUARANTINE_NOTE = "Zmień politykę dopiero wtedy, gdy w raportach widać, że Twoje własne wiadomości przechodzą."
_NO_MAIL_NOTE = "Ten rekord zabrania wysyłania poczty z tej domeny. Dodaj go tylko, jeśli nic z niej nie wysyłasz."
_COOKIE_NOTE = "Jeśli skrypt strony sam odczytuje to ciasteczko, usuń z wpisu HttpOnly."


@dataclass(slots=True)
class ServerConfig:
    nginx: list[str] = field(default_factory=list)
    apache: list[str] = field(default_factory=list)
    dns: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, nginx: str, apache: str, note: str = "") -> None:
        self.nginx.append(nginx)
        self.apache.append(apache)
        if note:
            self.notes.append(note)


def server_config(finding: Finding) -> ServerConfig | None:
    """None when the problem has to be fixed in the code of the application."""
    config = ServerConfig()
    for name in _missing_headers(finding):
        value = _HEADERS[name]
        note = {"Content-Security-Policy": _CSP_NOTE, "Strict-Transport-Security": _HSTS_NOTE}.get(name, "")
        config.add(f'add_header {name} "{value}" always;', f'Header always set {name} "{value}"', note)
    _add_cookie_flags(config, finding)
    if finding.rule_id in _VERSION_RULES:
        _hide_versions(config, f"{finding.evidence} {finding.name}".lower())
    if finding.name == audit_rules.NO_HTTPS.name and not is_local(finding.location.uri):
        config.add(
            "if ($scheme = http) { return 301 https://$host$request_uri; }",
            "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]",
            _HTTPS_NOTE,
        )
    if finding.rule_id in _LISTING_RULES:
        config.add("autoindex off;", "Options -Indexes")
    if finding.rule_id in BLOCKED_RULES:
        _block_paths(config, finding)
    config.dns = _dns_records(finding)
    return config if config.nginx or config.dns else None


def _missing_headers(finding: Finding) -> list[str]:
    if finding.rule_id == audit_rules.MISSING_HEADERS.id:
        return [name for name in _HEADERS if name.lower() in finding.evidence.lower()]
    if finding.name == audit_rules.NO_HSTS.name:
        return ["Strict-Transport-Security"]
    # The same ZAP rules also report headers that are present but wrong. Those need a look, not a second header.
    is_missing = re.search(r"not set|missing", finding.name, re.IGNORECASE)
    header = _HEADER_OF_RULE.get(finding.rule_id)
    return [header] if header and is_missing else []


def _add_cookie_flags(config: ServerConfig, finding: Finding) -> None:
    """All flags at once: nginx applies only the first entry that matches a cookie."""
    if finding.rule_id not in _COOKIE_RULES:
        return
    flags = ["HttpOnly", "SameSite=Lax"]
    if finding.location.uri.startswith("https://"):
        flags.append("Secure")
    for name in dict.fromkeys(place.location.param for place in finding.instances or (finding,)):
        # The name comes from the scanned site, so it must not be able to add its own directives.
        if re.fullmatch(r"[\w-]+", name, re.ASCII):
            edit = f'edit Set-Cookie "^({name}=.*)$" "$1; {"; ".join(flags)}"'
            config.add(f"proxy_cookie_flags {name} {' '.join(flags).lower()};", _both_tables(edit), _COOKIE_NOTE)


def _dns_records(finding: Finding) -> list[dict[str, str]]:
    domain, unused = finding.location.uri.removeprefix(DNS_URI), finding.evidence == NO_MAIL
    # An imported report could carry anything here.
    if not re.fullmatch(r"[a-z0-9.-]+", domain):
        return []
    name, value, note = domain, "", _NO_MAIL_NOTE if unused else _SPF_NOTE
    match finding.rule_id:
        case audit_rules.NO_SPF.id:
            sender = next((entry for ending, entry in _MAIL_SERVICES.items() if ending in finding.evidence), "mx")
            value = "v=spf1 -all" if unused else f"v=spf1 {sender} ~all"
        case audit_rules.SPF_ALLOWS_EVERYONE.id:
            value = re.sub(r"\s\+?all\b", " ~all", finding.evidence, flags=re.IGNORECASE)
        case audit_rules.NO_DMARC.id:
            name = f"_dmarc.{domain}"
            value = "v=DMARC1; p=reject" if unused else f"v=DMARC1; p=none; rua=mailto:dmarc@{domain}"
            note = _NO_MAIL_NOTE if unused else _DMARC_NOTE
        case audit_rules.DMARC_ONLY_WATCHES.id if _POLICY.search(finding.evidence):
            name, note = f"_dmarc.{domain}", _QUARANTINE_NOTE
            value = _POLICY.sub(r"\1quarantine", finding.evidence, count=1)
    return [{"name": name, "value": value, "note": note}] if value else []


def _both_tables(change: str) -> str:
    """Apache keeps the headers of PHP-FPM and CGI apart from those of mod_php and a proxied server."""
    return f"Header {change}\nHeader always {change}"


def _hide_versions(config: ServerConfig, evidence: str) -> None:
    if "x-powered-by" in evidence:
        nginx = "proxy_hide_header X-Powered-By;\nfastcgi_hide_header X-Powered-By;"
        config.add(nginx, _both_tables("unset X-Powered-By"))
    if "server" in evidence:
        config.add("server_tokens off;", "ServerTokens Prod\nServerSignature Off")


def _block_paths(config: ServerConfig, finding: Finding) -> None:
    for place in finding.instances or (finding,):
        path = place.location.short_path().split(" ")[0].split("?")[0]
        hidden_folder = re.match(r"/\.(?:git|svn)/", path)
        path = hidden_folder[0] if hidden_folder else path
        if re.fullmatch(r"/[\w./~-]+", path, re.ASCII):
            config.add(
                f"location ^~ {path} {{ return 404; }}",
                f'<Location "{path}">\n  Require all denied\n</Location>',
                "" if hidden_folder else "Zanim zablokujesz adres, sprawdź, czy strona sama z niego nie korzysta.",
            )
