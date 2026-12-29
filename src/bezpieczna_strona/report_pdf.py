"""PDF report for people, with the complete scan inside, so that it can be imported back into the panel."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from bezpieczna_strona import catalog, pl_texts
from bezpieczna_strona.domain import CheckResult, Finding, Severity, Verdict
from bezpieczna_strona.fix_plan import fix_plan
from bezpieczna_strona.pdf_document import CONTENT_WIDTH, LINE, MARGIN, MUTED, WIDTH, Color, Document
from bezpieczna_strona.problem_map import pages_with_warnings
from bezpieczna_strona.report_html import format_duration_pl, format_options_pl
from bezpieczna_strona.risk_rules import Untested, judge, protection_level
from bezpieczna_strona.scan_pdf_data import ImportedScan, encode_scan

_MAX_FILTERED = 40
_BADGE_WIDTH = 82.0

_WHITE: Color = (1.0, 1.0, 1.0)
_PALE: Color = (0.80, 0.87, 0.83)
_INK: Color = (0.075, 0.095, 0.085)
_GREEN: Color = (0.10, 0.45, 0.24)
_RED: Color = (0.78, 0.12, 0.12)
_CARD: Color = (0.973, 0.98, 0.976)
_TIERS: dict[Severity, tuple[str, Color, Color]] = {
    Severity.HIGH: ("Pilne", (0.99, 0.92, 0.92), _RED),
    Severity.MEDIUM: ("Ważne", (1.0, 0.95, 0.88), (0.62, 0.29, 0.04)),
    Severity.LOW: ("Mniej ważne", (0.925, 0.94, 0.933), (0.29, 0.34, 0.32)),
    Severity.INFO: ("Mniej ważne", (0.925, 0.94, 0.933), (0.29, 0.34, 0.32)),
}


def render_scan_pdf(
    target: str,
    findings: list[Finding],
    *,
    mode: str | None = None,
    created_at: str | None = None,
    scan_id: int | None = None,
    duration_sec: int | None = None,
    options: dict | None = None,
    untested: Untested | None = None,
) -> bytes:
    created_at = created_at or datetime.now(UTC).isoformat(timespec="seconds")
    scan = ImportedScan(target, findings, mode, created_at, duration_sec, options)
    real = sorted((f for f in findings if f.verdict == Verdict.REAL), key=lambda f: f.rank or 0)
    filtered = [f for f in findings if f.verdict != Verdict.REAL]

    host = _clean_host(target)
    document = Document(
        f"Raport ze skanu: {host}", "Bezpieczna Strona. Ten plik można zaimportować z powrotem do programu."
    )
    _header(document, host, scan, scan_id)
    _summary(document, real, filtered, len(pages_with_warnings(findings)), untested)
    if real:
        _plan(document, real)
    _heading(document, f"Do naprawy ({len(real)})", _GREEN)
    if not real:
        document.text(MARGIN, document.y, "Skaner nie znalazł nic do naprawy.", color=_GREEN)
        document.y -= 24
    for number, finding in enumerate(real, start=1):
        _problem(document, number, finding)
    if filtered:
        document.y -= 18
        document.make_room(46)
        _heading(document, f"Odrzucone ({len(filtered)})", LINE)
        _filtered_list(document, filtered)
    return document.finish(encode_scan(scan))


def _clean_host(url: str) -> str:
    host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).rstrip("/")
    return re.sub(r"^host\.docker\.internal", "localhost", host, flags=re.IGNORECASE)


def _local_date(created_at: str) -> str:
    try:
        return datetime.fromisoformat(created_at).astimezone().strftime("%d.%m.%Y, %H:%M")
    except ValueError:
        return created_at


def _header(document: Document, host: str, scan: ImportedScan, scan_id: int | None) -> None:
    duration = format_duration_pl(scan.duration_sec)
    facts = [
        f"Skan #{scan_id}" if scan_id is not None else "",
        _local_date(scan.created_at or ""),
        f"Czas: {duration}" if duration else "",
    ]
    details = [" · ".join(filter(None, facts)), " · ".join(format_options_pl(scan.options, mode=scan.mode))]
    width = CONTENT_WIDTH - 36
    lines = [line for text in details if text for line in document.regular.wrap(text, 9, width, max_lines=2)]
    height = 58 + 13 * len(lines)
    document.box(MARGIN, document.y - height + 4, CONTENT_WIDTH, height, fill=_INK)
    document.text(MARGIN + 18, document.y - 19, "Raport ze skanu strony", size=14.5, bold=True, color=_WHITE)
    document.text(MARGIN + 18, document.y - 37, host, size=11, bold=True, color=_PALE)
    for index, line in enumerate(lines):
        document.text(MARGIN + 18, document.y - 53 - 13 * index, line, size=9, color=_PALE)
    document.y -= height + 10


def _summary(
    document: Document, real: list[Finding], filtered: list[Finding], pages: int, untested: Untested | None
) -> None:
    problems = [*real, *(untested.problems if untested else [])]
    urgency = max((finding.severity for finding in problems), default=None)
    tiles: list[tuple[str, str, Color]] = [
        ("Ochrona", protection_level(problems).capitalize(), _TIERS[urgency][2] if urgency is not None else _GREEN),
        ("Do naprawy", str(len(real)), _RED if real else _GREEN),
        ("Odrzucone", str(len(filtered)), _GREEN),
        ("Podstrony", str(pages), _INK),
    ]
    gap = 10.0
    width = (CONTENT_WIDTH - gap * (len(tiles) - 1)) / len(tiles)
    for index, (label, value, color) in enumerate(tiles):
        x = MARGIN + index * (width + gap)
        document.box(x, document.y - 50, width, 50, fill=_CARD, stroke=LINE)
        document.text(x + 10, document.y - 17, label, size=8.5, color=MUTED)
        document.text(x + 10, document.y - 38, value, size=14, bold=True, color=color)
    if untested:
        for line in document.regular.wrap(untested.note, 9, CONTENT_WIDTH, max_lines=2):
            document.text(MARGIN, document.y - 66, line, size=9, color=MUTED)
            document.y -= 13
    document.y -= 78


def _plan(document: Document, real: list[Finding]) -> None:
    """Who should change what. The numbers point to the list of problems below."""
    numbers = {id(finding): number for number, finding in enumerate(real, start=1)}
    _heading(document, "Plan naprawy", _GREEN)
    document.y -= 6
    for place, step in enumerate(fix_plan(real), start=1):
        document.make_room(32)
        count = len(step.findings)
        problems = ", ".join(str(numbers[id(finding)]) for finding in step.findings)
        document.text(MARGIN, document.y, f"{place}. {step.change.title}", size=10, bold=True)
        details = f"{step.change.who}. {'Problem' if count == 1 else 'Problemy'}: {problems}"
        document.text(MARGIN + 14, document.y - 13, document.regular.wrap(details, 9, CONTENT_WIDTH - 14, max_lines=1)[0],
                      size=9, color=MUTED)
        document.y -= 32
    document.y -= 12


def _heading(document: Document, text: str, color: Color) -> None:
    document.text(MARGIN, document.y, text, size=12.5, bold=True)
    document.line(document.y - 8, color=color, thickness=1.1)
    document.y -= 22


def _problem(document: Document, number: int, finding: Finding) -> None:
    category = catalog.categorize(finding)
    alert = pl_texts.alert_name(finding.rule_id, finding.name)
    title = alert if category.key == "other" else catalog.problem_title(finding)
    proven = finding.check is not None and finding.check.result is CheckResult.CONFIRMED
    facts = [
        "" if title == alert else alert,
        f"Gdzie: {finding.location.short_path()}",
        f"CWE-{finding.cwe_id}" if finding.cwe_id else "",
        "Potwierdzone próbą" if proven else f"Pewność: {finding.confidence.pl}",
    ]
    # Our own audit knows exactly what to change on this site.
    advice = finding.solution if finding.rule_id.startswith("INZ-") else pl_texts.category_texts(category.key)[1]
    width = CONTENT_WIDTH - 20
    title_lines = document.bold.wrap(f"{number}. {title}", 10.2, width - _BADGE_WIDTH - 10, max_lines=3)
    fact_lines = document.regular.wrap(" · ".join(filter(None, facts)), 8.8, width, max_lines=3)
    advice_lines = document.regular.wrap(f"Jak naprawić: {advice}", 8.8, width, max_lines=4)

    height = 14 + 13 * len(title_lines) + 11.5 * (len(fact_lines) + len(advice_lines)) + 4
    document.make_room(height + 8)
    document.box(MARGIN, document.y - height, CONTENT_WIDTH, height, fill=_CARD, stroke=LINE)
    _badge(document, finding.severity)
    y = document.y - 17
    for line in title_lines:
        document.text(MARGIN + 10, y, line, size=10.2, bold=True)
        y -= 13
    for line in fact_lines + advice_lines:
        document.text(MARGIN + 10, y, line, size=8.8, color=MUTED if line in fact_lines else _GREEN)
        y -= 11.5
    document.y -= height + 8


def _badge(document: Document, severity: Severity) -> None:
    label, background, color = _TIERS[severity]
    x = WIDTH - MARGIN - _BADGE_WIDTH - 8
    document.box(x, document.y - 20.5, _BADGE_WIDTH, 14, fill=background)
    text_x = x + (_BADGE_WIDTH - document.bold.width(label, 8)) / 2
    document.text(text_x, document.y - 16.5, label, size=8, bold=True, color=color)


def _filtered_list(document: Document, filtered: list[Finding]) -> None:
    for finding in filtered[:_MAX_FILTERED]:
        _, reason = judge(finding)
        verdict = finding.verdict.pl if finding.verdict is not None else "szum"
        alert = pl_texts.alert_name(finding.rule_id, finding.name)
        text = f"{alert} · {finding.location.short_path()} · {verdict}: {reason}"
        lines = document.regular.wrap(text, 8.5, CONTENT_WIDTH, max_lines=2)
        document.make_room(11 * len(lines) + 6)
        for line in lines:
            document.text(MARGIN, document.y, line, size=8.5, color=MUTED)
            document.y -= 11
        document.y -= 4
    if len(filtered) > _MAX_FILTERED:
        document.text(MARGIN, document.y, f"i {len(filtered) - _MAX_FILTERED} więcej", size=8.5, color=MUTED)
