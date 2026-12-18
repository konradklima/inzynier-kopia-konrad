"""OWASP ZAP adapter: ZAP JSON report -> list of Finding.

This is the only module that knows the ZAP report format. Supporting another
scanner means adding another adapter next to this one.

Report layout ("traditional JSON", the -J option of the ZAP scripts):
    {"site": [{"@name": "http://host:3000", "alerts": [{...}, ...]}, ...]}

One alert is one issue type on one site, with sample `instances` and a total `count`.
"""

from __future__ import annotations
import html
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from bezpieczna_strona.domain import Confidence, Finding, Instance, Location, Severity


def parse_report(report: dict[str, Any], target: str | None = None) -> list[Finding]:
    """Convert a loaded ZAP report into findings.

    If `target` is given, only alerts for that origin are kept. ZAP also lists other
    sites that its browser loaded while crawling (links to GitHub, Facebook and so on),
    and those are not the site we were asked to scan.
    """
    findings = []
    for site in _sites(report):
        site_name = site.get("@name", "")
        if target and not same_origin(site_name, target):
            continue
        for alert in site.get("alerts") or []:
            findings.append(_parse_alert(alert, site_name))
    return findings


def parse_report_file(path: str | Path, target: str | None = None) -> list[Finding]:
    return parse_report(load_report(path), target)


def load_report(path: str | Path) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as report_file:
            return json.load(report_file)
    except json.JSONDecodeError as error:
        raise ZapReportError(f"{path} nie jest poprawnym plikiem JSON: {error}") from error


def guess_target(report: dict[str, Any]) -> str:
    """Guess the scanned site: the one with the most alerts.

    The report does not store the scan target, and the site order is not reliable
    (a third-party site can come first).
    """
    sites = _sites(report)
    if not sites:
        return "unknown target"
    busiest_site = max(sites, key=lambda site: len(site.get("alerts") or []))
    return busiest_site.get("@name", "unknown target")


def foreign_sites(report: dict[str, Any], target: str) -> dict[str, int]:
    """Sites in the report other than the target, with their alert counts."""
    return {
        site.get("@name", ""): len(site.get("alerts") or [])
        for site in _sites(report)
        if not same_origin(site.get("@name", ""), target)
    }


def same_origin(first_url: str, second_url: str) -> bool:
    """Same scheme, host and port (default ports filled in)."""
    return _origin(first_url) == _origin(second_url)


def strip_html(text: str) -> str:
    """ZAP writes descriptions as HTML. Keep the paragraphs, drop the tags."""
    if not text:
        return ""
    text = html.unescape(_HTML_TAGS.sub("", _PARAGRAPH_BREAKS.sub("\n", text)))
    lines = (" ".join(line.split()) for line in text.splitlines())
    return "\n".join(line for line in lines if line)


class ZapReportError(ValueError):
    """The file does not look like a ZAP JSON report."""


def _sites(report: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(report, dict) or "site" not in report:
        raise ZapReportError("Brak klucza 'site' - to nie jest raport JSON z ZAP-a.")
    sites = report["site"]
    # Older ZAP versions wrote a single site as an object instead of a list.
    return [sites] if isinstance(sites, dict) else list(sites)


def _parse_alert(alert: dict[str, Any], site_name: str) -> Finding:
    raw_instances = alert.get("instances") or []
    instances = tuple(_parse_instance(raw, site_name) for raw in raw_instances)
    first = instances[0] if instances else Instance(Location(uri=site_name))
    return Finding(
        rule_id=str(alert.get("pluginid", "")),
        name=alert.get("name") or alert.get("alert") or "Unknown alert",
        severity=_to_enum(Severity, alert.get("riskcode"), "riskcode"),
        confidence=_to_enum(Confidence, alert.get("confidence"), "confidence"),
        location=first.location,
        cwe_id=_positive_int(alert.get("cweid")),
        wasc_id=_positive_int(alert.get("wascid")),
        description=strip_html(alert.get("desc", "")),
        solution=strip_html(alert.get("solution", "")),
        occurrences=_positive_int(alert.get("count")) or max(len(instances), 1),
        attack=first.attack,
        evidence=first.evidence,
        instances=instances,
    )


def _parse_instance(raw: dict[str, Any], site_name: str) -> Instance:
    return Instance(
        location=Location(
            uri=raw.get("uri") or site_name,
            method=raw.get("method") or "GET",
            param=raw.get("param") or "",
        ),
        attack=_truncate(raw.get("attack")),
        evidence=_truncate(raw.get("evidence")),
        other_info=_truncate(strip_html(raw.get("otherinfo") or "")),
    )


def _to_enum(enum_class, raw_value: Any, field: str):
    try:
        return enum_class(int(raw_value))
    except (TypeError, ValueError) as error:
        raise ZapReportError(f"Nieprawidłowa wartość pola '{field}': {raw_value!r}") from error


def _positive_int(raw_value: Any) -> int | None:
    # ZAP uses "-1" or "0" when there is no CWE / WASC id.
    try:
        value = int(raw_value)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def _truncate(text: str | None, limit: int = 500) -> str:
    # Evidence can be a large chunk of the response body.
    text = (text or "").strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").lower(), parts.port or _DEFAULT_PORTS.get(scheme)


_DEFAULT_PORTS = {"http": 80, "https": 443}
_PARAGRAPH_BREAKS = re.compile(r"</p>\s*<p>|<br\s*/?>|</li>\s*<li>", re.IGNORECASE)
_HTML_TAGS = re.compile(r"<[^>]+>")
