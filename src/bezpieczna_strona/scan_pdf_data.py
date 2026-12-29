"""The complete scan hidden in a PDF report, so that a report can be imported back into the panel."""

from __future__ import annotations

import base64
import json
import re
import zlib
from dataclasses import asdict, dataclass

from bezpieczna_strona.addresses import split_url
from bezpieczna_strona.domain import (
    Check,
    CheckResult,
    CheckStep,
    Confidence,
    Finding,
    Instance,
    Location,
    Severity,
    Verdict,
)
from bezpieczna_strona.mail_checks import DNS_URI
from bezpieczna_strona.verifying_agent import REASONS, SEEN, STEP_KINDS

MAX_PDF_BYTES = 10 * 1024 * 1024
_PAYLOAD_MARKER = b"BEZPIECZNA-STRONA-SCAN-V1:"
_PAYLOAD = re.compile(re.escape(_PAYLOAD_MARKER) + rb"([A-Za-z0-9+/=]+)")
_MAX_JSON_BYTES = 10 * 1024 * 1024
_MAX_FINDINGS = 5000
_DNS_NAME = re.compile(rf"{DNS_URI}[a-z0-9.-]+")
_MAX_STEPS = 10
_MODES = ("baseline", "focused", "full")
_NUMBERS = ("spider_minutes", "max_scan_minutes", "depth", "outages", "out_of_time", "refused_pct", "addresses", "crawl_cut")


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


def encode_scan(scan: ImportedScan) -> bytes:
    payload = {
        "version": 1,
        "app": "Bezpieczna Strona",
        "target": scan.target,
        "mode": scan.mode,
        "created_at": scan.created_at,
        "duration_sec": scan.duration_sec,
        "options": scan.options,
        "findings": [_finding_to_dict(finding) for finding in scan.findings],
    }
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    return _PAYLOAD_MARKER + base64.b64encode(zlib.compress(raw, level=9))


def _finding_to_dict(finding: Finding) -> dict:
    return {
        "rule_id": finding.rule_id,
        "name": finding.name,
        "severity": int(finding.severity),
        "confidence": int(finding.confidence),
        "location": _location_to_dict(finding.location),
        "cwe_id": finding.cwe_id,
        "wasc_id": finding.wasc_id,
        "description": finding.description,
        "solution": finding.solution,
        "occurrences": finding.occurrences,
        "attack": finding.attack,
        "evidence": finding.evidence,
        "verdict": None if finding.verdict is None else int(finding.verdict),
        "rank": finding.rank,
        "check": asdict(finding.check) if finding.check else None,
        "instances": [
            {
                **_location_to_dict(place.location),
                "attack": place.attack,
                "evidence": place.evidence,
                "other_info": place.other_info,
            }
            for place in finding.instances
        ],
    }


def _location_to_dict(location: Location) -> dict:
    return {"uri": location.uri, "method": location.method, "param": location.param}


def parse_scan_pdf(content: bytes) -> ImportedScan:
    """The file may come from anyone, so every value is checked."""
    if not content or len(content) > MAX_PDF_BYTES:
        raise InvalidScanPdf("Plik PDF jest pusty albo przekracza dopuszczalny rozmiar 10 MB.")
    if not content.lstrip().startswith(b"%PDF-"):
        raise InvalidScanPdf("Wybrany plik nie jest poprawnym dokumentem PDF.")
    # Older reports have the data also as a comment.
    payload = _PAYLOAD.search(content) or _payload_in_streams(content)
    if not payload:
        raise InvalidScanPdf(
            "Ten plik PDF nie zawiera danych skanu z aplikacji Bezpieczna Strona. "
            "Pobierz raport przyciskiem „Pobierz PDF” w aplikacji, a następnie go zaimportuj."
        )
    return _scan_from_dict(_unpack(payload.group(1)))


def _payload_in_streams(content: bytes) -> re.Match[bytes] | None:
    for stream in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", content, flags=re.DOTALL):
        try:
            unpacked = zlib.decompressobj().decompress(stream.group(1), _MAX_JSON_BYTES)
        except zlib.error:
            continue
        if payload := _PAYLOAD.search(unpacked):
            return payload
    return None


def _unpack(encoded: bytes) -> dict:
    try:
        unpacker = zlib.decompressobj()
        raw = unpacker.decompress(base64.b64decode(encoded, validate=True), _MAX_JSON_BYTES)
        if unpacker.unconsumed_tail:
            raise InvalidScanPdf("Plik PDF zawiera zbyt duży ładunek danych skanu.")
        data = json.loads(raw)
    except (ValueError, zlib.error) as error:
        if isinstance(error, InvalidScanPdf):
            raise
        raise InvalidScanPdf("Dane skanu osadzone w pliku PDF są uszkodzone.") from error
    if not isinstance(data, dict) or data.get("version") != 1:
        raise InvalidScanPdf("Nieobsługiwana wersja danych skanu w pliku PDF.")
    return data


def _scan_from_dict(data: dict) -> ImportedScan:
    target = _text(data, "target").strip()
    if not _is_web_address(target):
        raise InvalidScanPdf("Plik PDF zawiera nieprawidłowy adres skanowanej strony.")
    findings = data.get("findings")
    if not isinstance(findings, list) or len(findings) > _MAX_FINDINGS:
        raise InvalidScanPdf("Nieprawidłowa lista wyników w pliku PDF.")
    try:
        return ImportedScan(
            target=target,
            findings=[_finding_from_dict(item, target) for item in findings],
            mode=data.get("mode") if data.get("mode") in _MODES else None,
            created_at=_text(data, "created_at").strip() or None,
            duration_sec=max(0, int(data["duration_sec"])) if data.get("duration_sec") is not None else None,
            options=_options(data.get("options")),
        )
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise InvalidScanPdf("Wyniki zapisane w pliku PDF są uszkodzone.") from error


def _options(raw: object) -> dict | None:
    """Only the settings we save ourselves, with values of the right type."""
    if not isinstance(raw, dict):
        return None
    options = {name: raw[name] for name in _NUMBERS if name in raw and isinstance(raw[name], int | None)}
    if isinstance(raw.get("ajax"), bool):
        options["ajax"] = raw["ajax"]
    if raw.get("classifier") in ("ml", "rules"):
        options["classifier"] = raw["classifier"]
    if isinstance(raw.get("sections"), list):
        options["sections"] = [str(section) for section in raw["sections"]]
    return options


def _finding_from_dict(item: dict, target: str) -> Finding:
    location = _location_from_dict(item.get("location") or {}, target)
    return Finding(
        rule_id=_text(item, "rule_id"),
        name=_text(item, "name"),
        severity=Severity(item["severity"]),
        confidence=Confidence(item["confidence"]),
        location=location,
        cwe_id=int(item["cwe_id"]) if item.get("cwe_id") else None,
        wasc_id=int(item["wasc_id"]) if item.get("wasc_id") else None,
        description=_text(item, "description"),
        solution=_text(item, "solution"),
        occurrences=max(1, int(item.get("occurrences") or 1)),
        attack=_text(item, "attack"),
        evidence=_text(item, "evidence"),
        instances=tuple(
            Instance(
                _location_from_dict(place, location.uri),
                _text(place, "attack"),
                _text(place, "evidence"),
                _text(place, "other_info"),
            )
            for place in item.get("instances") or []
        ),
        verdict=None if item.get("verdict") is None else Verdict(item["verdict"]),
        rank=None if item.get("rank") is None else int(item["rank"]),
        check=_check_from_dict(item["check"]) if item.get("check") else None,
    )


def _check_from_dict(item: dict) -> Check:
    def known(value: object, names: frozenset[str]) -> str:
        if value not in names:
            raise ValueError(value)
        return str(value)

    return Check(
        result=CheckResult(item["result"]),
        reason=known(item["reason"], REASONS),
        steps=tuple(
            CheckStep(known(step["kind"], STEP_KINDS), _text(step, "sent"), int(step["status"]), known(step["seen"], SEEN))
            for step in item["steps"][:_MAX_STEPS]
        ),
        places=max(1, int(item["places"])),
        refuted_places=max(0, int(item["refuted_places"])),
    )


def _location_from_dict(item: dict, default_uri: str) -> Location:
    uri = _text(item, "uri") or default_uri
    if not (_is_web_address(uri) or _DNS_NAME.fullmatch(uri)):
        raise ValueError(uri)
    return Location(uri, _text(item, "method") or "GET", _text(item, "param"))


def _is_web_address(uri: str) -> bool:
    parts = split_url(uri)
    return bool(parts and parts.scheme in ("http", "https") and parts.hostname)


def _text(item: dict, key: str) -> str:
    return str(item.get(key) or "")
