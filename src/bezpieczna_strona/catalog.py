"""Kategorie zagrożeń z tytułami prostym językiem.

The scanner reports technical names such as "SQL Injection - SQLite" (CWE-89).
This module maps every finding to a category with a title a non-specialist can
understand. Matching order: ZAP rule id, then CWE id, then "other". CWE ids are
scanner-independent, so the mapping keeps working if the scanner changes.
"""

from __future__ import annotations

from dataclasses import dataclass

from bezpieczna_strona.domain import Finding


def categorize(finding: Finding) -> Category:
    if finding.rule_id in _CATEGORY_BY_RULE:
        return _CATEGORY_BY_RULE[finding.rule_id]
    if finding.cwe_id is not None and finding.cwe_id in _CATEGORY_BY_CWE:
        return _CATEGORY_BY_CWE[finding.cwe_id]
    return OTHER


def problem_title(finding: Finding) -> str:
    """The title of the category is too general where one category has many different problems."""
    return _TITLE_BY_RULE.get(finding.rule_id) or categorize(finding).title


def focused_scan_rules() -> list[str]:
    """All active-scan rules from the catalog, sorted numerically."""
    return sorted({rule for category in CATEGORIES for rule in category.active_rules}, key=int)


def needs_attack(finding: Finding) -> bool:
    """True when only a scan that sends attacks can find this problem again."""
    return bool(finding.attack) or finding.rule_id in focused_scan_rules()


@dataclass(frozen=True, slots=True)
class Category:
    key: str
    title: str
    owasp: str
    cwes: frozenset[int] = frozenset()
    # ZAP rules whose alerts belong to this category.
    alert_rules: frozenset[str] = frozenset()
    # Active-scan rules that look for this category. --mode focused runs only these.
    active_rules: frozenset[str] = frozenset()


CATEGORIES: tuple[Category, ...] = (
    Category(
        key="injection",
        title="Ktoś może włamać się do Twojej bazy danych",
        owasp="A03:2021 Injection",
        cwes=frozenset({89, 90, 78, 94, 611, 643, 917, 943, 1336}),
        alert_rules=frozenset({
            "40018", "40019", "40020", "40021", "40022", "40024", "40027",
            "40033", "90017", "90018", "90019", "90020", "90021", "90023",
            "90035", "90036", "40003", "40009", "40043", "40045", "20018",
        }),
        # Thorough injection coverage: SQLi (generic + DB-specific), NoSQLi, OS cmd,
        # server-side code, XXE, SSTI, XSLT, CRLF, SSI, Log4Shell, Spring4Shell, RCE.
        active_rules=frozenset({
            "40018", "40019", "40020", "40021", "40022", "40027",
            "40033", "90017", "90019", "90020", "90021", "90023",
            "90035", "90036", "40003", "40009", "40043", "40045", "20018",
        }),
    ),
    Category(
        key="xss",
        title="Ktoś może uruchomić złośliwy kod w przeglądarkach Twoich odwiedzających",
        owasp="A03:2021 Injection",
        cwes=frozenset({79, 80}),
        alert_rules=frozenset({"40012", "40014", "40016", "40017", "40026"}),
        active_rules=frozenset({"40012", "40014", "40016", "40017", "40026"}),  # reflected, persistent, DOM
    ),
    Category(
        key="files",
        title="Ktoś może odczytać pliki, które powinny być prywatne",
        owasp="A01:2021 Broken Access Control",
        cwes=frozenset({22, 23, 36, 98, 527, 528, 530, 538, 548}),
        alert_rules=frozenset({
            "0", "6", "7", "20017", "40008", "40032", "40034", "40035", "40042",
            "10045", "10095", "10099",
            "INZ-002", "INZ-003", "INZ-007", "INZ-016", "INZ-017", "INZ-022", "INZ-023",
        }),
        active_rules=frozenset({"0", "6", "7", "20017", "40008", "40032", "40034", "40035", "40042"}),
    ),
    Category(
        key="redirect",
        title="Ktoś może przekierować Twoich odwiedzających na fałszywą stronę",
        owasp="A01:2021 Broken Access Control",
        cwes=frozenset({601, 918}),
        alert_rules=frozenset({"20019", "10028", "40046", "90034"}),
        active_rules=frozenset({"20019", "40046", "90034"}),
    ),
    Category(
        key="clickjacking",
        title="Ktoś może nakłonić odwiedzających do kliknięcia ukrytych przycisków",
        owasp="A05:2021 Security Misconfiguration",
        cwes=frozenset({1021}),
        alert_rules=frozenset({"10020"}),
    ),
    Category(
        key="cookies",
        title="Logowanie użytkowników jest słabo chronione",
        owasp="A07:2021 Identification and Authentication Failures",
        cwes=frozenset({614, 1004, 1275, 565, 315, 598, 384, 613}),
        alert_rules=frozenset({"10010", "10011", "10054", "90033", "3", "INZ-014"}),
    ),
    Category(
        key="cross_site",
        title="Inna strona może działać w imieniu Twoich odwiedzających",
        owasp="A01:2021 Broken Access Control",
        cwes=frozenset({352, 942, 264, 346}),
        alert_rules=frozenset({"10098", "40040", "10202", "20012", "20014", "INZ-008"}),
        active_rules=frozenset({"20012", "20014", "40040"}),
    ),
    Category(
        key="outdated",
        title="Strona używa przestarzałych składników ze znanymi lukami",
        owasp="A06:2021 Vulnerable and Outdated Components",
        cwes=frozenset({1395, 1104, 937, 1035}),
        alert_rules=frozenset({"10003", "20020", "INZ-025"}),
    ),
    Category(
        key="headers",
        title="Zabezpieczenia przeglądarki nie są włączone",
        owasp="A05:2021 Security Misconfiguration",
        cwes=frozenset({693, 16}),
        alert_rules=frozenset({"10038", "10055", "10021", "10063", "90004", "INZ-009", "INZ-011", "INZ-019"}),
    ),
    Category(
        key="info_leak",
        title="Strona ujawnia zbyt wiele informacji o sobie",
        owasp="A05:2021 Security Misconfiguration",
        cwes=frozenset({200, 209, 359, 497, 532, 550, 615, 540, 541}),
        alert_rules=frozenset({
            "10036", "10037", "10096", "10027", "10023", "90022", "10024", "10062", "2",
            "INZ-001", "INZ-004", "INZ-005", "INZ-006", "INZ-010", "INZ-012", "INZ-015",
            "INZ-018", "INZ-020", "INZ-024",
        }),
    ),
    Category(
        key="third_party",
        title="Strona ufa skryptom z innych serwerów",
        owasp="A08:2021 Software and Data Integrity Failures",
        cwes=frozenset({829, 830, 345, 353}),
        alert_rules=frozenset({"10017", "90003"}),
    ),
    Category(
        key="transport",
        title="Ruch do strony nie jest w pełni szyfrowany",
        owasp="A02:2021 Cryptographic Failures",
        cwes=frozenset({295, 298, 311, 319, 326, 523}),
        alert_rules=frozenset({"10035", "10040", "10047", "INZ-013", "INZ-021", "INZ-026"}),
    ),
    Category(
        key="mail",
        title="Ktoś może wysyłać e-maile w imieniu Twojej firmy",
        owasp="A05:2021 Security Misconfiguration",
        cwes=frozenset({290}),
        alert_rules=frozenset({"INZ-027", "INZ-028", "INZ-029", "INZ-030", "INZ-031"}),
    ),
)

OTHER = Category(key="other", title="Inny problem z konfiguracją", owasp="-")

_TITLE_BY_RULE = {
    "10038": "Obcy program może uruchomić się na Twojej stronie",
    "10055": "Obcy program może uruchomić się na Twojej stronie",
    "10021": "Fałszywe zdjęcie może uruchomić się jako program",
    "10063": "Obca reklama może poprosić klienta o kamerę",
    "90004": "Obca strona może wczytać pliki z Twojej",
    "10058": "Formularz przyjmuje dane wpisane w adresie strony",
    "10036": "Strona podaje nazwę i wersję serwera",
    "10037": "Strona podaje, na jakim programie działa",
    "10023": "Strona pokazuje techniczne komunikaty o błędach",
    "90022": "Strona pokazuje techniczne komunikaty o błędach",
    "10027": "W kodzie strony zostały notatki programisty",
}

_CATEGORY_BY_RULE = {rule: category for category in CATEGORIES for rule in category.alert_rules}
_CATEGORY_BY_CWE = {cwe: category for category in CATEGORIES for cwe in category.cwes}
