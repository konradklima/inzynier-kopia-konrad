"""Generowanie raportów PDF oraz bezstratny import skanów z plików PDF (tylko biblioteka standardowa).

Wygenerowany plik PDF zawiera czytelny, wielostronicowy raport bezpieczeństwa strony
oraz osadzony, skompresowany strumień JSON z pełnymi danymi skanu (`BEZPIECZNA-STRONA-SCAN-V1`),
dzięki czemu każdy raport PDF z aplikacji można później bezstratnie zaimportować z powrotem.
"""

from __future__ import annotations
import base64
import json
import re
import textwrap
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit
from bezpieczna_strona import catalog, pl_texts
from bezpieczna_strona.domain import Confidence, Finding, Instance, Location, Severity, Verdict
from bezpieczna_strona.risk_rules import classify_with_reason

_PAYLOAD_MARKER = b"BEZPIECZNA-STRONA-SCAN-V1:"
_MAX_PDF_BYTES = 10 * 1024 * 1024
_MAX_JSON_BYTES = 10 * 1024 * 1024
_VALID_MODES = {None, "baseline", "focused", "full"}

_MODE_NAMES = {
    "baseline": "Szybki przeglad",
    "focused": "Dokladny przeglad",
    "full": "Pelny przeglad",
}

_PL_ASCII = str.maketrans({
    "ą": "a", "ć": "c", "ę": "e", "ł": "l", "ń": "n", "ó": "o", "ś": "s", "ź": "z", "ż": "z",
    "Ą": "A", "Ć": "C", "Ę": "E", "Ł": "L", "Ń": "N", "Ó": "O", "Ś": "S", "Ź": "Z", "Ż": "Z",
    "—": "-", "–": "-", "„": '"', "”": '"', "’": "'", "…": "...", "•": "*", "·": "|", "\u00a0": " ",
})


class InvalidScanPdf(ValueError):
    """Plik nie jest poprawnym raportem PDF wygenerowanym przez aplikację Bezpieczna Strona."""


@dataclass(frozen=True, slots=True)
class ImportedScan:
    target: str
    findings: list[Finding]
    mode: str | None = None
    created_at: str | None = None
    duration_sec: int | None = None
    options: dict | None = None


def _format_duration_ascii(duration_sec: int | None) -> str | None:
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


def _format_options_ascii(options: dict | None, *, mode: str | None = None) -> str:
    if not isinstance(options, dict):
        return ""
    parts: list[str] = []
    if "ajax" in options:
        parts.append(f"AJAX: {'Tak' if options.get('ajax') else 'Nie'}")
    clf = options.get("classifier")
    if clf == "ml":
        parts.append("Klasyfikator: Model ML (XAI)")
    elif clf == "rules":
        parts.append("Klasyfikator: Reguly")
    spider_min = options.get("spider_minutes")
    if spider_min:
        parts.append(f"Limit podstron: {spider_min} min")
    elif "spider_minutes" in options:
        parts.append("Limit podstron: domyslny")
    scan_min = options.get("max_scan_minutes")
    if scan_min:
        parts.append(f"Limit skanu: {scan_min} min")
    elif "max_scan_minutes" in options and mode in ("focused", "full"):
        parts.append("Limit skanu: domyslny")
    sections = options.get("sections")
    if isinstance(sections, list) and sections:
        shown = ", ".join(str(s) for s in sections[:4]) + (" ..." if len(sections) > 4 else "")
        parts.append(f"Dzialy ({len(sections)}): {shown}")
    return " | ".join(parts)


def _pdf_text(text: str) -> str:
    """Konwertuje tekst na bezpieczny ciąg dla standardowych czcionek PDF Type1."""
    cleaned = " ".join(str(text or "").translate(_PL_ASCII).split())
    ascii_only = cleaned.encode("latin-1", errors="ignore").decode("latin-1")
    return ascii_only.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _clean_host(url: str) -> str:
    host = re.sub(r"^https?://", "", str(url or ""), flags=re.IGNORECASE).rstrip("/")
    return re.sub(r"^host\.docker\.internal", "localhost", host, flags=re.IGNORECASE)


def _health_score(real_findings: list[Finding]) -> tuple[int, str]:
    high = sum(1 for f in real_findings if f.severity == Severity.HIGH)
    med = sum(1 for f in real_findings if f.severity == Severity.MEDIUM)
    low = sum(1 for f in real_findings if f.severity <= Severity.LOW)
    score = max(8, min(100, 100 - high * 22 - med * 9 - low * 4))
    if score >= 92:
        return score, "A+"
    if score >= 80:
        return score, "A"
    if score >= 65:
        return score, "B"
    if score >= 45:
        return score, "C"
    return score, "D"


def _encode_payload(
    target: str,
    findings: list[Finding],
    mode: str | None,
    created_at: str | None,
    duration_sec: int | None = None,
    options: dict | None = None,
) -> bytes:
    payload = {
        "version": 1,
        "app": "Bezpieczna Strona",
        "target": target,
        "mode": mode,
        "created_at": created_at,
        "duration_sec": duration_sec,
        "options": options,
        "findings": [
            {
                "rule_id": f.rule_id,
                "name": f.name,
                "severity": int(f.severity),
                "confidence": int(f.confidence),
                "location": {
                    "uri": f.location.uri,
                    "method": f.location.method,
                    "param": f.location.param,
                },
                "cwe_id": f.cwe_id,
                "wasc_id": f.wasc_id,
                "description": f.description,
                "solution": f.solution,
                "occurrences": f.occurrences,
                "attack": f.attack,
                "evidence": f.evidence,
                "verdict": None if f.verdict is None else int(f.verdict),
                "rank": f.rank,
                "instances": [
                    {
                        "uri": inst.location.uri,
                        "method": inst.location.method,
                        "param": inst.location.param,
                        "attack": inst.attack,
                        "evidence": inst.evidence,
                        "other_info": inst.other_info,
                    }
                    for inst in f.instances
                ],
            }
            for f in findings
        ],
    }
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(raw, level=9)
    return _PAYLOAD_MARKER + base64.b64encode(compressed)


def _decode_payload_b64(encoded_b64: bytes) -> ImportedScan:
    try:
        compressed = base64.b64decode(encoded_b64, validate=True)
    except Exception as err:
        raise InvalidScanPdf("Dane skanu osadzone w pliku PDF są uszkodzone.") from err

    try:
        decomp = zlib.decompressobj()
        raw = decomp.decompress(compressed, _MAX_JSON_BYTES + 1)
        if len(raw) > _MAX_JSON_BYTES or decomp.unconsumed_tail:
            raise InvalidScanPdf("Plik PDF zawiera zbyt duży ładunek danych skanu.")
        data = json.loads(raw.decode("utf-8"))
    except InvalidScanPdf:
        raise
    except Exception as err:
        raise InvalidScanPdf("Nie udało się odczytać danych skanu z pliku PDF.") from err

    if not isinstance(data, dict) or data.get("version") != 1:
        raise InvalidScanPdf("Nieobsługiwana wersja danych skanu w pliku PDF.")

    target = str(data.get("target") or "").strip()
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise InvalidScanPdf("Plik PDF zawiera nieprawidłowy adres skanowanej strony.")

    mode = data.get("mode")
    if mode not in _VALID_MODES:
        mode = None

    created_at_raw = data.get("created_at")
    created_at = str(created_at_raw).strip() if created_at_raw else None

    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list) or len(raw_findings) > 5000:
        raise InvalidScanPdf("Nieprawidłowa lista wyników w pliku PDF.")

    findings: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            raise InvalidScanPdf("Uszkodzony wpis znaleziska w pliku PDF.")
        loc_raw = item.get("location") or {}
        if not isinstance(loc_raw, dict):
            raise InvalidScanPdf("Uszkodzona lokalizacja znaleziska w pliku PDF.")
        location = Location(
            uri=str(loc_raw.get("uri") or target),
            method=str(loc_raw.get("method") or "GET"),
            param=str(loc_raw.get("param") or ""),
        )
        instances_list: list[Instance] = []
        for inst in item.get("instances") or []:
            if not isinstance(inst, dict):
                continue
            instances_list.append(
                Instance(
                    location=Location(
                        uri=str(inst.get("uri") or location.uri),
                        method=str(inst.get("method") or location.method),
                        param=str(inst.get("param") or ""),
                    ),
                    attack=str(inst.get("attack") or ""),
                    evidence=str(inst.get("evidence") or ""),
                    other_info=str(inst.get("other_info") or ""),
                )
            )
        try:
            severity = Severity(int(item["severity"]))
            confidence = Confidence(int(item["confidence"]))
            verdict_raw = item.get("verdict")
            verdict = None if verdict_raw is None else Verdict(int(verdict_raw))
        except (KeyError, TypeError, ValueError) as err:
            raise InvalidScanPdf("Nieprawidłowe wartości oceny zagrożenia w pliku PDF.") from err

        rank_raw = item.get("rank")
        rank = None if rank_raw is None else int(rank_raw)
        occurrences = max(1, int(item.get("occurrences") or 1))
        findings.append(
            Finding(
                rule_id=str(item.get("rule_id") or ""),
                name=str(item.get("name") or ""),
                severity=severity,
                confidence=confidence,
                location=location,
                cwe_id=str(item.get("cwe_id") or ""),
                wasc_id=str(item.get("wasc_id") or ""),
                description=str(item.get("description") or ""),
                solution=str(item.get("solution") or ""),
                occurrences=occurrences,
                attack=str(item.get("attack") or ""),
                evidence=str(item.get("evidence") or ""),
                instances=tuple(instances_list),
                verdict=verdict,
                rank=rank,
            )
        )

    duration_raw = data.get("duration_sec")
    duration_sec = int(duration_raw) if isinstance(duration_raw, (int, float)) and duration_raw >= 0 else None
    options_raw = data.get("options")
    options = options_raw if isinstance(options_raw, dict) else None
    return ImportedScan(
        target=target,
        findings=findings,
        mode=mode,
        created_at=created_at,
        duration_sec=duration_sec,
        options=options,
    )


def parse_scan_pdf(pdf_bytes: bytes) -> ImportedScan:
    """Wyciąga i waliduje zapisany skan z pliku PDF wygenerowanego przez aplikację Bezpieczna Strona."""
    if not pdf_bytes or len(pdf_bytes) > _MAX_PDF_BYTES:
        raise InvalidScanPdf("Plik PDF jest pusty albo przekracza dopuszczalny rozmiar 10 MB.")
    if not pdf_bytes.lstrip().startswith(b"%PDF-"):
        raise InvalidScanPdf("Wybrany plik nie jest poprawnym dokumentem PDF.")

    # 1. Bezpośredni znacznik w strumieniu / komentarzu PDF (szybka ścieżka)
    match = re.search(rb"BEZPIECZNA-STRONA-SCAN-V1:([A-Za-z0-9+/=]+)", pdf_bytes)
    if match:
        return _decode_payload_b64(match.group(1))

    # 2. Fallback: skompresowane strumienie FlateDecode (np. po ponownym zapisie pliku PDF)
    for stream_match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, flags=re.S):
        chunk = stream_match.group(1)
        try:
            unpacked = zlib.decompress(chunk, _MAX_JSON_BYTES + 1)
        except zlib.error:
            continue
        inner = re.search(rb"BEZPIECZNA-STRONA-SCAN-V1:([A-Za-z0-9+/=]+)", unpacked)
        if inner:
            return _decode_payload_b64(inner.group(1))

    raise InvalidScanPdf(
        "Ten plik PDF nie zawiera danych skanu z aplikacji Bezpieczna Strona. "
        "Pobierz raport przyciskiem „PDF” w aplikacji, a następnie go zaimportuj."
    )


class _PageBuilder:
    """Prosty skład wielostronicowego raportu PDF (A4 595x842 pt)."""

    WIDTH = 595.0
    HEIGHT = 842.0
    MARGIN_X = 44.0
    TOP_Y = 796.0
    BOTTOM_Y = 58.0

    def __init__(self, header_label: str) -> None:
        self._header_label = header_label
        self.pages: list[list[str]] = []
        self._cmds: list[str] = []
        self.y = self.TOP_Y
        self._new_page(first=True)

    def _new_page(self, *, first: bool = False) -> None:
        if self._cmds:
            self.pages.append(self._cmds)
        self._cmds = []
        self.y = self.TOP_Y
        if not first:
            self.text(self.MARGIN_X, 814, self._header_label, size=8.5, color=(0.40, 0.46, 0.55))
            self.line(self.MARGIN_X, 806, self.WIDTH - self.MARGIN_X, 806, color=(0.86, 0.89, 0.93))
            self.y = 786.0

    def ensure(self, height: float) -> None:
        if self.y - height < self.BOTTOM_Y:
            self._new_page()

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        *,
        fill: tuple[float, float, float] | None = None,
        stroke: tuple[float, float, float] | None = None,
        line_width: float = 0.8,
    ) -> None:
        parts = ["q"]
        if fill:
            parts.append(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg")
        if stroke:
            parts.append(f"{stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG {line_width:.2f} w")
        op = "B" if (fill and stroke) else ("f" if fill else "S")
        parts.append(f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re {op} Q")
        self._cmds.append(" ".join(parts))

    def line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        color: tuple[float, float, float] = (0.85, 0.88, 0.92),
        width: float = 0.7,
    ) -> None:
        self._cmds.append(
            f"q {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG {width:.2f} w "
            f"{x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S Q"
        )

    def text(
        self,
        x: float,
        y: float,
        value: str,
        *,
        size: float = 10.0,
        bold: bool = False,
        color: tuple[float, float, float] = (0.06, 0.09, 0.16),
    ) -> None:
        font = "F2" if bold else "F1"
        self._cmds.append(
            f"BT /{font} {size:.1f} Tf {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg "
            f"{x:.1f} {y:.1f} Td ({_pdf_text(value)}) Tj ET"
        )

    def finalize(self) -> list[bytes]:
        if self._cmds:
            self.pages.append(self._cmds)
            self._cmds = []
        total = len(self.pages)
        streams: list[bytes] = []
        for idx, cmds in enumerate(self.pages, start=1):
            footer = [
                f"q 0.86 0.89 0.93 RG 0.7 w {self.MARGIN_X:.1f} 42 m {self.WIDTH - self.MARGIN_X:.1f} 42 l S Q",
                f"BT /F1 8.5 Tf 0.40 0.46 0.55 rg {self.MARGIN_X:.1f} 28 Td "
                f"({_pdf_text('Bezpieczna Strona - Raport bezpieczenstwa (mozna zaimportowac ponownie w aplikacji)')}) Tj ET",
                f"BT /F1 8.5 Tf 0.40 0.46 0.55 rg {self.WIDTH - self.MARGIN_X - 58:.1f} 28 Td "
                f"({_pdf_text(f'Strona {idx} / {total}')}) Tj ET",
            ]
            streams.append("\n".join(cmds + footer).encode("latin-1"))
        return streams


def render_scan_pdf(
    target: str,
    findings: list[Finding],
    *,
    mode: str | None = None,
    created_at: str | None = None,
    scan_id: int | None = None,
    duration_sec: int | None = None,
    options: dict | None = None,
) -> bytes:
    """Renderuje czytelny raport PDF z osadzonymi pełnymi danymi skanu do ponownego importu."""
    created_iso = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    real = sorted((f for f in findings if f.verdict == Verdict.REAL), key=lambda f: f.rank or 0)
    filtered = [f for f in findings if f.verdict != Verdict.REAL]
    host = _clean_host(target)
    score, grade = _health_score(real)
    unique_paths = len(
        {urlsplit(i.location.uri).path or "/" for f in findings for i in (f.instances or (Instance(f.location),))}
    )
    mode_pl = _MODE_NAMES.get(mode or "", "Standardowy")
    date_label = created_iso.replace("T", " ").replace("+00:00", " UTC")
    scan_tag = f"Skan #{scan_id} | " if scan_id is not None else ""
    dur_label = _format_duration_ascii(duration_sec)
    dur_part = f" | Czas: {dur_label}" if dur_label else ""
    opts_line = _format_options_ascii(options, mode=mode)

    doc = _PageBuilder(f"Bezpieczna Strona - Raport bezpieczenstwa: {host}")
    content_w = doc.WIDTH - 2 * doc.MARGIN_X

    # Nagłówek tytułowy z niebieskim akcentem
    header_h = 86 if opts_line else 72
    doc.rect(doc.MARGIN_X, doc.y - (header_h - 4), content_w, header_h, fill=(0.11, 0.16, 0.27))
    doc.rect(doc.MARGIN_X, doc.y - (header_h - 4), 6, header_h, fill=(0.18, 0.36, 1.0))
    doc.text(doc.MARGIN_X + 18, doc.y - 18, "Bezpieczna Strona - Raport bezpieczenstwa strony WWW", size=14.5, bold=True, color=(1.0, 1.0, 1.0))
    doc.text(doc.MARGIN_X + 18, doc.y - 36, f"Strona: {host}", size=10.5, bold=True, color=(0.82, 0.89, 1.0))
    doc.text(doc.MARGIN_X + 18, doc.y - 52, f"{scan_tag}Tryb: {mode_pl} | Data: {date_label}{dur_part}", size=9.0, color=(0.74, 0.80, 0.90))
    if opts_line:
        doc.text(doc.MARGIN_X + 18, doc.y - 67, f"Opcje skanu: {opts_line}", size=8.7, color=(0.74, 0.80, 0.90))
    doc.y -= (header_h + 14)

    # Pasek podsumowania (4 kafelki KPI)
    box_gap = 10.0
    box_w = (content_w - 3 * box_gap) / 4.0
    kpis = [
        ("Ocena", f"{grade} ({score}/100)", (0.18, 0.36, 1.0)),
        ("Do naprawy", str(len(real)), (0.85, 0.23, 0.25) if real else (0.10, 0.56, 0.29)),
        ("Odrzucone", str(len(filtered)), (0.10, 0.56, 0.29)),
        ("Podstrony", str(unique_paths), (0.27, 0.34, 0.46)),
    ]
    for idx, (lbl, val, col) in enumerate(kpis):
        bx = doc.MARGIN_X + idx * (box_w + box_gap)
        doc.rect(bx, doc.y - 50, box_w, 50, fill=(0.96, 0.97, 0.99), stroke=(0.84, 0.87, 0.92))
        doc.text(bx + 10, doc.y - 17, lbl, size=8.5, color=(0.39, 0.45, 0.54))
        doc.text(bx + 10, doc.y - 38, val, size=14.0, bold=True, color=col)
    doc.y -= 68

    # Sekcja 1: Wykryte zagrożenia do naprawy
    doc.text(doc.MARGIN_X, doc.y, f"Wykryte zagrozenia do naprawy ({len(real)})", size=12.5, bold=True)
    doc.y -= 8
    doc.line(doc.MARGIN_X, doc.y, doc.WIDTH - doc.MARGIN_X, doc.y, color=(0.18, 0.36, 1.0), width=1.1)
    doc.y -= 14

    if not real:
        doc.text(doc.MARGIN_X, doc.y, "Nie wykryto zadnych realnych zagrozen wymagajacych naprawy.", size=10.0, color=(0.10, 0.56, 0.29))
        doc.y -= 24
    else:
        tier_style = {
            Severity.HIGH: ("PILNE", (0.99, 0.92, 0.92), (0.78, 0.12, 0.12)),
            Severity.MEDIUM: ("WAZNE", (1.0, 0.95, 0.88), (0.71, 0.33, 0.04)),
            Severity.LOW: ("WARTO POPRAWIC", (0.99, 0.98, 0.88), (0.52, 0.30, 0.05)),
            Severity.INFO: ("INFO", (0.95, 0.96, 0.98), (0.35, 0.41, 0.50)),
        }
        for idx, finding in enumerate(real, start=1):
            cat = catalog.categorize(finding)
            badge_lbl, bg_col, fg_col = tier_style.get(finding.severity, tier_style[Severity.LOW])
            alert_pl = pl_texts.alert_name(finding.rule_id, finding.name)
            _, solution_pl = pl_texts.category_texts(cat.key)
            meta_parts = [f"Gdzie: {finding.location.short_path()}"]
            if finding.location.param:
                meta_parts.append(f"Parametr: {finding.location.param}")
            if finding.cwe_id:
                meta_parts.append(f"CWE-{finding.cwe_id}")
            meta_parts.append(f"Pewnosc: {finding.confidence.pl}")

            title_lines = textwrap.wrap(f"{idx}. {cat.title}", width=66) or [f"{idx}. {cat.title}"]
            sub_lines = textwrap.wrap(f"{alert_pl} | {' | '.join(meta_parts)}", width=86)[:2]
            sol_lines = textwrap.wrap(f"Jak naprawic: {solution_pl}", width=86)[:2] if solution_pl else []
            card_h = 16 + len(title_lines) * 13 + len(sub_lines) * 11 + len(sol_lines) * 11 + 8

            doc.ensure(card_h + 10)
            card_bottom = doc.y - card_h
            doc.rect(doc.MARGIN_X, card_bottom, content_w, card_h, fill=(0.985, 0.99, 1.0), stroke=(0.86, 0.89, 0.93))
            # Etykieta priorytetu w prawym górnym rogu karty
            bw = 88.0
            doc.rect(doc.WIDTH - doc.MARGIN_X - bw - 10, doc.y - 22, bw, 15, fill=bg_col)
            doc.text(doc.WIDTH - doc.MARGIN_X - bw - 4, doc.y - 17.5, badge_lbl, size=7.8, bold=True, color=fg_col)

            cy = doc.y - 17
            for line in title_lines:
                doc.text(doc.MARGIN_X + 10, cy, line, size=10.2, bold=True)
                cy -= 13
            for line in sub_lines:
                doc.text(doc.MARGIN_X + 10, cy, line, size=8.6, color=(0.35, 0.42, 0.52))
                cy -= 11
            for line in sol_lines:
                doc.text(doc.MARGIN_X + 10, cy, line, size=8.6, color=(0.11, 0.45, 0.24))
                cy -= 11
            doc.y = card_bottom - 8

    # Sekcja 2: Odrzucone alarmy
    if filtered:
        doc.ensure(46)
        doc.y -= 6
        doc.text(doc.MARGIN_X, doc.y, f"Odrzucone alarmy ({len(filtered)})", size=12.0, bold=True)
        doc.y -= 8
        doc.line(doc.MARGIN_X, doc.y, doc.WIDTH - doc.MARGIN_X, doc.y, color=(0.76, 0.81, 0.88), width=0.9)
        doc.y -= 14
        for finding in filtered[:40]:
            _, reason = classify_with_reason(finding)
            alert_pl = pl_texts.alert_name(finding.rule_id, finding.name)
            verdict_pl = finding.verdict.pl if finding.verdict is not None else "szum"
            line_text = f"- {alert_pl} ({verdict_pl}) | {finding.location.short_path()} | {reason}"
            wrapped = textwrap.wrap(line_text, width=92)[:2]
            doc.ensure(len(wrapped) * 11 + 6)
            for wline in wrapped:
                doc.text(doc.MARGIN_X + 4, doc.y, wline, size=8.5, color=(0.38, 0.44, 0.53))
                doc.y -= 11
            doc.y -= 3

    page_streams = doc.finalize()
    payload_bytes = _encode_payload(
        target,
        findings,
        mode,
        created_iso,
        duration_sec=duration_sec,
        options=options,
    )
    return _assemble_pdf(page_streams, payload_bytes, title=f"Bezpieczna Strona - {host}")


def _assemble_pdf(page_streams: list[bytes], payload_bytes: bytes, *, title: str) -> bytes:
    """Składa poprawny binarny plik PDF 1.4 z tablicą xref i osadzonym obiektem danych."""
    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    # Obiekty 1, 2, 3, 4: Catalog, Pages, Font Helvetica, Font Helvetica-Bold
    catalog_id = add_obj(b"")  # placeholder
    pages_id = add_obj(b"")    # placeholder
    font_reg_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    font_bold_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

    # Dedykowany obiekt strumienia z danymi skanu (zachowany przy ponownym zapisie PDF)
    compressed_payload = zlib.compress(payload_bytes, level=9)
    data_obj_id = add_obj(
        f"<< /Type /BezpiecznaStronaScanData /Filter /FlateDecode /Length {len(compressed_payload)} >>\nstream\n".encode("ascii")
        + compressed_payload
        + b"\nendstream"
    )

    page_ids: list[int] = []
    for stream in page_streams:
        comp = zlib.compress(stream, level=9)
        content_id = add_obj(
            f"<< /Filter /FlateDecode /Length {len(comp)} >>\nstream\n".encode("ascii")
            + comp
            + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 {font_reg_id} 0 R /F2 {font_bold_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    info_id = add_obj(
        f"<< /Title ({_pdf_text(title)}) /Producer (Bezpieczna Strona) >>".encode("latin-1")
    )

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    objects[catalog_id - 1] = (
        f"<< /Type /Catalog /Pages {pages_id} 0 R /BezpiecznaStronaScanData {data_obj_id} 0 R >>".encode("ascii")
    )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for idx, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R /Info {info_id} 0 R >>\n"
        f"startxref\n{xref_pos}\n".encode("ascii")
    )
    out.extend(b"%" + payload_bytes + b"\n%%EOF\n")
    return bytes(out)
