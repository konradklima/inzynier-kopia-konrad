"""Groups problems by the change that removes them, because ten problems are often three jobs."""

from __future__ import annotations

from dataclasses import dataclass

from bezpieczna_strona.catalog import categorize
from bezpieczna_strona.domain import Finding, Severity
from bezpieczna_strona.server_config import BLOCKED_RULES, server_config


@dataclass(frozen=True, slots=True)
class Change:
    title: str
    who: str
    note: str


@dataclass(frozen=True, slots=True)
class Step:
    key: str
    change: Change
    findings: list[Finding]


# When two changes are equally urgent and remove as many problems, the easier one goes first.
CHANGES = {
    "server": Change(
        "Dodaj wpisy w ustawieniach serwera", "Informatyk albo hosting", "Kod strony zostaje bez zmian."),
    "dns": Change(
        "Popraw rekordy poczty w ustawieniach domeny", "Osoba z dostępem do panelu domeny",
        "Dzięki nim poczta innych firm rozpozna fałszywe e-maile."),
    "files": Change(
        "Zablokuj pliki i panele, które nie są dla wszystkich", "Informatyk albo hosting",
        "Teraz otworzy je każdy, kto zna adres."),
    "https": Change(
        "Włącz szyfrowane połączenie na całej stronie", "Informatyk albo hosting",
        "Bez niego hasła i dane z formularzy widać w sieci."),
    "update": Change(
        "Zaktualizuj program, na którym działa strona", "Informatyk albo hosting",
        "Błędy starych wersji są opisane w internecie."),
    "third_party": Change(
        "Zabezpiecz dodatki z innych firm", "Osoba, która robi stronę",
        "Podmieniony dodatek działałby też u Twoich klientów."),
    "hide": Change(
        "Ukryj informacje techniczne", "Programista", "Podpowiadają oszustowi, czego próbować."),
    "forms": Change(
        "Zabezpiecz formularze przed obcymi stronami", "Programista", "To zmiana w kodzie strony."),
    "input": Change(
        "Popraw miejsca, w których strona ufa wpisanym danym", "Programista", "To zmiana w kodzie strony."),
    "other": Change(
        "Popraw pozostałe ustawienia", "Informatyk", "Opis każdego problemu mówi, co zmienić."),
}
_ORDER = list(CHANGES)
_CHANGE_OF_RULE = {
    "10058": "forms", "10202": "forms", "20012": "forms", "40038": "files",
    "10098": "server", "40040": "server", "INZ-008": "server",
}
_CHANGE_OF_CATEGORY = {
    "injection": "input", "xss": "input", "redirect": "input", "files": "files", "clickjacking": "server",
    "cookies": "server", "headers": "server", "cross_site": "forms", "outdated": "update", "third_party": "third_party",
    "transport": "https", "mail": "dns",
}


def change_key(finding: Finding) -> str:
    if finding.rule_id in BLOCKED_RULES:
        return "files"
    category = categorize(finding).key
    if category == "info_leak":
        return "server" if server_config(finding) else "hide"
    return _CHANGE_OF_RULE.get(finding.rule_id) or _CHANGE_OF_CATEGORY.get(category, "other")


def fix_plan(real: list[Finding]) -> list[Step]:
    """The most urgent change first."""
    groups: dict[str, list[Finding]] = {}
    for finding in real:
        groups.setdefault(change_key(finding), []).append(finding)

    def urgency(key: str) -> tuple[Severity, int, int]:
        return max(finding.severity for finding in groups[key]), len(groups[key]), -_ORDER.index(key)

    return [Step(key, CHANGES[key], groups[key]) for key in sorted(groups, key=urgency, reverse=True)]
