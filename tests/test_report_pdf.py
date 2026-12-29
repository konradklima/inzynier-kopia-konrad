"""PDF report: readable Polish text for people and the complete scan for the program."""

import base64
import json
import re
import zlib

import pytest

from bezpieczna_strona.domain import Confidence, Finding, Location, Severity, Verdict
from bezpieczna_strona.pdf_font import load_font
from bezpieczna_strona.report_pdf import render_scan_pdf
from bezpieczna_strona.scan_pdf_data import InvalidScanPdf, parse_scan_pdf

TARGET = "http://example.test"


def _finding(**changes) -> Finding:
    values = {
        "rule_id": "INZ-019", "name": "Brak nagłówków", "severity": Severity.LOW, "confidence": Confidence.HIGH,
        "location": Location(f"{TARGET}/"), "solution": "Zażółć gęślą jaźń", "verdict": Verdict.REAL, "rank": 1,
    }
    return Finding(**{**values, **changes})


def _streams(pdf: bytes) -> list[bytes]:
    return [zlib.decompress(packed) for packed in re.findall(rb"stream\n(.*?)\nendstream", pdf, re.DOTALL)]


def _pdf_with(payload: dict) -> bytes:
    packed = base64.b64encode(zlib.compress(json.dumps(payload).encode()))
    return b"%PDF-1.4\n%BEZPIECZNA-STRONA-SCAN-V1:" + packed + b"\n%%EOF\n"


def test_polish_letters_are_written_with_the_embedded_font():
    pdf = render_scan_pdf(TARGET, [_finding()])
    font = load_font("RaportSans-Regular")
    assert font.encode("Jak naprawić: Zażółć gęślą jaźń").encode() in b"".join(_streams(pdf))
    assert all(ord(letter) in font._glyphs for letter in "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ„”…·")


def test_file_ends_the_way_strict_readers_expect():
    pdf = render_scan_pdf(TARGET, [_finding()])
    table = int(re.search(rb"startxref\n(\d+)\n%%EOF\n$", pdf).group(1))
    assert pdf[table:].startswith(b"xref\n")
    offsets = [int(offset) for offset in re.findall(rb"(\d{10}) 00000 n", pdf)]
    assert all(pdf[offset:].startswith(f"{number} 0 obj".encode()) for number, offset in enumerate(offsets, start=1))


def test_long_report_has_more_pages_and_keeps_every_finding():
    findings = [_finding(rank=rank, name=f"Problem {rank} " + "x" * 300) for rank in range(1, 41)]
    pdf = render_scan_pdf(TARGET, findings, mode="full", duration_sec=75)
    assert pdf.count(b"/Type /Page /Parent") > 3
    assert parse_scan_pdf(pdf).findings == findings


def test_text_is_broken_to_fit_and_long_addresses_are_cut():
    font = load_font("RaportSans-Regular")
    lines = font.wrap("krótki tekst /" + "a" * 200, 9, 200, max_lines=3)
    assert len(lines) == 3
    assert lines[-1].endswith("…")
    assert all(font.width(line.rstrip("…"), 9) <= 200 for line in lines)


@pytest.mark.parametrize("changes", [
    {"target": "javascript:alert(1)"},
    {"findings": "x"},
    {"findings": [1]},
    {"findings": [{"severity": 99, "confidence": 1}]},
    {"findings": [{"severity": 1, "confidence": 1, "occurrences": "wiele"}]},
    {"findings": [{"severity": 1, "confidence": 1, "rank": "pierwszy"}]},
    {"findings": [{"severity": 1, "confidence": 1, "location": {"uri": "javascript:alert(1)"}}]},
    {"findings": [{"severity": 1, "confidence": 1, "instances": ["x"]}]},
    {"duration_sec": "długo"},
])
def test_damaged_or_malicious_file_is_rejected(changes):
    with pytest.raises(InvalidScanPdf):
        parse_scan_pdf(_pdf_with({"version": 1, "target": TARGET, "findings": [], **changes}))


def test_packed_data_cannot_fill_the_memory():
    bomb = base64.b64encode(zlib.compress(b" " * (11 * 1024 * 1024)))
    with pytest.raises(InvalidScanPdf):
        parse_scan_pdf(b"%PDF-1.4\n%BEZPIECZNA-STRONA-SCAN-V1:" + bomb)


def test_imported_options_cannot_carry_html():
    options = {"ajax": True, "spider_minutes": None, "outages": 2, "sections": ["/a"], "classifier": "ml"}
    assert parse_scan_pdf(_pdf_with({"version": 1, "target": TARGET, "findings": [], "options": options})).options == options
    evil = dict.fromkeys([*options, "depth", "other"], "<img src=x onerror=alert(1)>")
    assert parse_scan_pdf(_pdf_with({"version": 1, "target": TARGET, "findings": [], "options": evil})).options == {}
