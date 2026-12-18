"""HTML report: one self-contained file with a summary and two tables.

Temporary: the dashboard will replace this module.
"""

from __future__ import annotations
from datetime import datetime
from html import escape
from pathlib import Path
from bezpieczna_strona import catalog
from bezpieczna_strona.domain import Finding
from bezpieczna_strona.risk_rules import Assessment, Classifier, classify_with_reason


_MODE_LABELS = {
    "baseline": "Szybki przegląd",
    "focused": "Dokładny przegląd",
    "full": "Pełny przegląd",
}


def format_duration_pl(duration_sec: int | None) -> str | None:
    if duration_sec is None or duration_sec < 0:
        return None
    sec = int(duration_sec)
    hours, rem = divmod(sec, 3600)
    minutes, seconds = divmod(rem, 60)
    if hours:
        return f"{hours} godz. {minutes} min {seconds} s"
    if minutes:
        return f"{minutes} min {seconds} s"
    return f"{seconds} s"


def format_options_pl(options: dict | None, *, mode: str | None = None) -> list[str]:
    parts: list[str] = []
    if mode and mode in _MODE_LABELS:
        parts.append(f"Tryb: {_MODE_LABELS[mode]}")
    if isinstance(options, dict):
        if "ajax" in options:
            parts.append(f"Dynamiczne zakładki (AJAX): {'Tak' if options.get('ajax') else 'Nie'}")
        clf = options.get("classifier")
        if clf == "ml":
            parts.append("Klasyfikator: Model ML (XAI)")
        elif clf == "rules":
            parts.append("Klasyfikator: Reguły")
        spider_min = options.get("spider_minutes")
        if spider_min:
            parts.append(f"Limit szukania podstron: {spider_min} min")
        elif "spider_minutes" in options:
            parts.append("Limit szukania podstron: domyślny")
        scan_min = options.get("max_scan_minutes")
        if scan_min:
            parts.append(f"Limit czasu skanu: {scan_min} min")
        elif "max_scan_minutes" in options and mode in ("focused", "full"):
            parts.append("Limit czasu skanu: domyślny")
        sections = options.get("sections")
        if isinstance(sections, list) and sections:
            shown = ", ".join(str(s) for s in sections[:8]) + (f" i {len(sections) - 8} więcej" if len(sections) > 8 else "")
            parts.append(f"Zakres: tylko wybrane działy ({len(sections)}): {shown}")
            depth = options.get("depth")
            if depth:
                parts.append(f"Głębokość w działach: {depth}")
        elif isinstance(options, dict) and options:
            parts.append("Zakres: cała strona")
    return parts


def write_html_report(
    path: str | Path,
    target: str,
    assessment: Assessment,
    *,
    source: str = "",
    scope_note: str = "",
    classifier: Classifier | None = None,
    mode: str | None = None,
    duration_sec: int | None = None,
    options: dict | None = None,
) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    html = render_html(
        target,
        assessment,
        source=source,
        scope_note=scope_note,
        classifier=classifier,
        mode=mode,
        duration_sec=duration_sec,
        options=options,
    )
    path.write_text(html, encoding="utf-8")
    return path


def render_html(
    target: str,
    assessment: Assessment,
    *,
    source: str = "",
    generated_at: datetime | None = None,
    scope_note: str = "",
    classifier: Classifier | None = None,
    mode: str | None = None,
    duration_sec: int | None = None,
    options: dict | None = None,
) -> str:
    generated_at = generated_at or datetime.now()
    meta = [f"Cel: {escape(target)}", f"Wygenerowano: {generated_at:%Y-%m-%d %H:%M}"]
    if source:
        meta.insert(1, f"Źródło: {escape(source)}")
    dur_text = format_duration_pl(duration_sec)
    if dur_text:
        meta.append(f"Czas trwania skanu: {escape(dur_text)}")
    opt_parts = format_options_pl(options, mode=mode)
    options_html = (
        f'<p class="note"><strong>Parametry skanu:</strong> {escape(" · ".join(opt_parts))}</p>'
        if opt_parts else ""
    )
    return _PAGE_TEMPLATE.format(
        css=_CSS,
        title=escape(target),
        meta=" &middot; ".join(meta),
        options=options_html,
        summary=_summary(assessment),
        scope=f'<p class="note">{escape(scope_note)}</p>' if scope_note else "",
        findings=_findings_table(assessment.real),
        filtered=_filtered_table([*assessment.noise, *assessment.false_positives],
                                 classifier.classify_with_reason if classifier else classify_with_reason),
    )


def _summary(assessment: Assessment) -> str:
    counts = [
        f"{count} {severity.pl}"
        for severity, count in assessment.count_by_severity().items() if count
    ]
    issues = f"<strong>{len(assessment.real)}</strong> do naprawienia"
    if counts:
        issues += f" ({', '.join(counts)})"
    return (f"{issues}. Odrzucono {assessment.filtered_out} z {assessment.total} alertów skanera "
            f"({assessment.filtered_out_pct:.0f}%).")


def _findings_table(findings: list[Finding]) -> str:
    if not findings:
        return '<p class="note">Nie ma nic do naprawienia.</p>'
    rows = "".join(_finding_row(finding) for finding in findings)
    return (
        '<div class="wrap"><table><thead><tr>'
        '<th class="num">#</th><th>Ryzyko</th><th>Problem</th><th>Gdzie</th><th class="num">Liczba</th>'
        f"</tr></thead><tbody>{rows}</tbody></table></div>"
    )


def _finding_row(finding: Finding) -> str:
    category = catalog.categorize(finding)
    technical_details = [finding.name]
    if finding.cwe_id:
        technical_details.append(f"CWE-{finding.cwe_id}")
    if category.owasp != "-":
        technical_details.append(category.owasp)
    severity = finding.severity.label
    severity_pl = finding.severity.pl
    return (
        '<tr class="finding">'
        f'<td class="num">{finding.rank}</td>'
        f'<td><span class="risk risk-{severity}">{severity_pl}</span></td>'
        f"<td><strong>{escape(category.title)}</strong>"
        f'<div class="tech">{escape(" | ".join(technical_details))}</div></td>'
        f"<td><code>{escape(finding.location.short_path())}</code></td>"
        f'<td class="num">{finding.occurrences}</td>'
        "</tr>"
    )


def _filtered_table(findings: list[Finding], reason) -> str:
    if not findings:
        return '<p class="note">Nic nie zostało odrzucone.</p>'
    rows = "".join(
        f"<tr><td>{escape(finding.name)}</td><td>{finding.verdict.pl}</td>"
        f"<td>{escape(reason(finding)[1])}</td></tr>"
        for finding in findings
    )
    return (
        '<div class="wrap"><table><thead><tr><th>Alert</th><th>Werdykt</th><th>Powód</th>'
        f"</tr></thead><tbody>{rows}</tbody></table></div>"
    )


_PAGE_TEMPLATE = """<!doctype html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bezpieczna Strona — Raport ze skanu: {title}</title>
<style>{css}</style>
</head>
<body>
<main>
<p class="note" style="margin:0 0 6px;font-weight:600">Bezpieczna Strona — Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej.</p>
<h1>Raport ze skanu</h1>
<p class="note">{meta}</p>
{options}
<p class="summary">{summary}</p>
{scope}
<h2>Do naprawienia</h2>
{findings}
<h2>Odrzucone</h2>
{filtered}
</main>
</body>
</html>
"""

_CSS = """
:root {
  --bg: #ffffff; --fg: #1d1d1f; --muted: #6e6e73; --line: #e5e5ea;
  --high: #c62828; --medium: #a65f00; --low: #1565c0;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #1c1c1e; --fg: #f5f5f7; --muted: #a1a1a6; --line: #3a3a3c;
    --high: #ff6b6b; --medium: #ffb340; --low: #64b5f6;
  }
}
body {
  margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
main { max-width: 980px; margin: 0 auto; padding: 32px 16px 48px; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 18px; margin: 32px 0 8px; }
.note, .tech { color: var(--muted); font-size: 13px; }
.summary { font-size: 17px; margin: 16px 0 4px; }
.wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 10px 8px; border-bottom: 1px solid var(--line); }
th { font-size: 12px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
code { font: 13px ui-monospace, SFMono-Regular, Consolas, monospace; word-break: break-all; }
.risk {
  font-size: 12px; font-weight: 600; text-transform: capitalize; white-space: nowrap;
  padding: 1px 8px; border: 1px solid currentColor; border-radius: 999px;
}
.risk-high { color: var(--high); }
.risk-medium { color: var(--medium); }
.risk-low { color: var(--low); }
"""
