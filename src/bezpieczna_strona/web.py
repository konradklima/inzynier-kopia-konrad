"""Centrum sterowania: prosty pulpit w przeglądarce (tylko biblioteka standardowa).

    bezpieczna-strona-web            # http://127.0.0.1:8000
    bezpieczna-strona-web --port 9000 --db scans.db

Pole adresu przyjmuje dowolny adres strony. Skan działa w tle (ZAP w Dockerze),
wyniki trafiają do tej samej bazy SQLite co z linii poleceń.
"""

from __future__ import annotations
import argparse
import gzip
import json
import math
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from bezpieczna_strona import catalog, pl_texts, report_html, report_pdf
from bezpieczna_strona.domain import Confidence, Finding, Instance, Severity, Verdict
from bezpieczna_strona.passive_audit import audit_target, merge_findings
from bezpieczna_strona.risk_rules import Assessment, assess, classify_with_reason
from bezpieczna_strona.scanner import (
    FOCUSED_AJAX_MINUTES,
    FOCUSED_SCAN_MINUTES,
    FOCUSED_SPIDER_MINUTES,
    FULL_AJAX_MINUTES,
    FULL_SCAN_MINUTES,
    FULL_SPIDER_MINUTES,
    MAX_SECTIONS,
    ZAP_IMAGE,
    ScanCancelled,
    ScanError,
    ScanMode,
    _docker_env,
    _subprocess_no_window_kwargs,
    ensure_docker_ready,
    find_docker,
    run_zap_scan,
    start_docker_in_background,
)
from bezpieczna_strona.site_map import DiscoveryError, discover_sections
from bezpieczna_strona.storage import Storage
from bezpieczna_strona.web_icons import FAVICON_ICO, FAVICON_PNG, FAVICON_SVG
from bezpieczna_strona.web_page import PAGE
from bezpieczna_strona.zap_parser import ZapReportError, load_report, parse_report

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
# Nazwy, pod którymi przeglądarka otwiera panel, gdy słucha tylko na tym komputerze.
PANEL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class InvalidAddress(ValueError):
    pass


def normalize_address(raw: str) -> str:
    """Zamienia dowolny wpis użytkownika na adres, który ZAP (w Dockerze) potrafi otworzyć.

    "przyklad.pl" -> "http://przyklad.pl"; "localhost:3000" -> "http://host.docker.internal:3000".
    """
    text = (raw or "").strip()
    if not text:
        raise InvalidAddress("Wpisz adres strony.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "http://" + text
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https"):
        raise InvalidAddress("Obsługiwane są tylko adresy http:// i https://.")
    try:
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise InvalidAddress("Nieprawidłowy numer portu.") from None
    if not host:
        raise InvalidAddress("Nieprawidłowy adres.")
    if host in _LOCAL_HOSTS:
        netloc = "host.docker.internal" + (f":{parts.port}" if parts.port else "")
        text = parts._replace(netloc=netloc).geturl()
    return text


def _bare_host(host: str | None) -> str:
    host = (host or "").lower()
    return host[4:] if host.startswith("www.") else host


def clean_sections(raw, target: str) -> tuple[str, list[str]]:
    """Sprawdza listę wybranych działów z przeglądarki.

    Zwraca (adres_bazowy, działy). Przyjmuje tylko adresy http(s) z tej samej strony co `target`
    (z www albo bez). Adres bazowy to origin działów, bo strona mogła przekierować np. z http
    na https://www. — wtedy wyniki ZAP-a są zapisane pod tym adresem.
    """
    if raw in (None, [], ""):
        return target, []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise InvalidAddress("Nieprawidłowa lista działów strony.")
    if len(raw) > MAX_SECTIONS:
        raise InvalidAddress(f"Wybierz najwyżej {MAX_SECTIONS} działów naraz.")
    target_host = _bare_host(urlsplit(target).hostname)
    sections: list[str] = []
    origin: str | None = None
    for item in raw:
        parts = urlsplit(item.strip())
        if parts.scheme not in ("http", "https") or _bare_host(parts.hostname) != target_host:
            raise InvalidAddress("Wybrane działy muszą należeć do skanowanej strony.")
        item_origin = f"{parts.scheme}://{parts.netloc}"
        origin = origin or item_origin
        if item_origin != origin:
            raise InvalidAddress("Wybrane działy muszą należeć do skanowanej strony.")
        url = f"{item_origin}{parts.path or '/'}"
        if url not in sections:
            sections.append(url)
    return origin or target, sections


def _optional_depth(raw) -> int | None:
    if raw in (None, ""):
        return None
    depth = int(raw)
    if not 1 <= depth <= 10:
        raise ValueError("depth")
    return depth


def _stage_meta(text: str, mode: ScanMode) -> tuple[int, int, int, int, int | None]:
    """Return (step, total_steps, pct_floor, pct_ceil, explicit_stage_pct) for a status message."""
    low = (text or "").lower()
    m_pct = re.search(r"\((\d{1,3})%\)", text or "")
    explicit = min(100, int(m_pct.group(1))) if m_pct else None

    if mode is ScanMode.BASELINE:
        total = 4
        if any(k in low for k in ("generowanie raportu", "dodatkowa analiza", "klasyfikacja", "zapisywanie")):
            return 4, total, 85, 99, explicit
        if any(k in low for k in ("analiza odpowiedzi", "analiza nagłówków", "zbieranie wykrytych")):
            return 3, total, 62, 85, explicit
        if any(k in low for k in ("szukanie podstron", "znaleziono ", "dynamicznych zakładek", "zakładek ajax", "zakończono szukanie", "zakończono sprawdzanie")):
            return 2, total, 18, 62, explicit
        return 1, total, 4, 18, explicit

    total = 5
    if any(k in low for k in ("generowanie raportu", "dodatkowa analiza", "klasyfikacja", "zapisywanie")):
        return 5, total, 90, 99, explicit
    if any(k in low for k in ("testowanie", "podatności", "sql", "xss", "plików serwera", "przekierowań", "formularzy i sesji", "kończenie testów")):
        return 4, total, 42, 90, explicit
    if any(k in low for k in ("analiza odpowiedzi", "analiza nagłówków", "zbieranie wykrytych")):
        return 3, total, 32, 42, explicit
    if any(k in low for k in ("szukanie podstron", "znaleziono ", "dynamicznych zakładek", "zakładek ajax", "zakończono szukanie", "zakończono sprawdzanie")):
        return 2, total, 12, 32, explicit
    return 1, total, 3, 12, explicit


class ScanJob:
    """Jeden skan naraz. Stan jest czytany przez przeglądarkę co sekundę."""

    def __init__(self, db_path: str, reports_dir: Path) -> None:
        self.db_path = db_path
        self.reports_dir = reports_dir
        self._lock = threading.Lock()
        self._state: dict = {"state": "idle"}
        self._cancel_event: threading.Event | None = None
        self._run_id = 0
        self._mode: ScanMode = ScanMode.BASELINE
        self._started_ts: float = 0.0
        self._stage_ts: float = 0.0
        self._stage_budget_sec: float = 60.0
        self._active_budget_sec: float = 900.0
        self._pct_floor: int = 0
        self._pct_ceil: int = 10
        self._max_progress: int = 0

    def snapshot(self) -> dict:
        with self._lock:
            snap = dict(self._state)
            if snap.get("state") == "running" and self._started_ts > 0:
                now = time.time()
                elapsed = max(0, int(now - self._started_ts))
                stage_elapsed = max(0.0, now - self._stage_ts)
                tau = max(20.0, self._stage_budget_sec * 0.45)
                frac = 1.0 - math.exp(-stage_elapsed / tau)
                span = max(1, self._pct_ceil - self._pct_floor)
                est = self._pct_floor + int(span * 0.94 * frac)
                progress = min(99, max(self._max_progress, est))
                self._max_progress = progress
                snap["elapsed_sec"] = elapsed
                snap["progress"] = progress
            return snap

    def start(
        self,
        target: str,
        mode: ScanMode,
        ajax: bool,
        *,
        spider_minutes: int | None = None,
        max_scan_minutes: int | None = None,
        sections: list[str] | None = None,
        max_depth: int | None = None,
    ) -> bool:
        with self._lock:
            if self._state.get("state") == "running":
                return False
            self._run_id += 1
            run_id = self._run_id
            cancel_event = threading.Event()
            self._cancel_event = cancel_event
            self._mode = mode
            now = time.time()
            self._started_ts = now
            self._stage_ts = now
            total_steps = 4 if mode is ScanMode.BASELINE else 5
            if mode is ScanMode.BASELINE:
                expected_min = (spider_minutes or 2) + (2 if ajax else 1)
                if sections:
                    # Każdy wybrany dział ma własnego pająka (min. 1 minuta na dział).
                    expected_min = max(spider_minutes or 3, len(sections)) * (2 if ajax else 1) + 1
                self._active_budget_sec = 90.0
            elif mode is ScanMode.FOCUSED:
                expected_min = (spider_minutes or FOCUSED_SPIDER_MINUTES) + (FOCUSED_AJAX_MINUTES if ajax else 0) + (max_scan_minutes or FOCUSED_SCAN_MINUTES)
                self._active_budget_sec = float((max_scan_minutes or FOCUSED_SCAN_MINUTES) * 60)
            else:
                expected_min = (spider_minutes or FULL_SPIDER_MINUTES) + (FULL_AJAX_MINUTES if ajax else 0) + (max_scan_minutes or FULL_SCAN_MINUTES)
                self._active_budget_sec = float((max_scan_minutes or FULL_SCAN_MINUTES) * 60)
            self._stage_budget_sec = 30.0
            self._pct_floor = 3
            self._pct_ceil = 12
            self._max_progress = 3
            self._state = {
                "state": "running",
                "target": target,
                "mode": mode.value,
                "started": datetime.now().isoformat(timespec="seconds"),
                "started_ts": int(now),
                "expected_sec": int(expected_min * 60),
                "step": 1,
                "total_steps": total_steps,
                "progress": 3,
                "elapsed_sec": 0,
                "cancelling": False,
                "sections": len(sections or []),
            }
        threading.Thread(
            target=self._run,
            args=(run_id, cancel_event, target, mode, ajax, spider_minutes, max_scan_minutes, sections, max_depth),
            daemon=True,
        ).start()
        return True

    def cancel(self) -> bool:
        """Przerywa obecnie uruchomiony skan. Zwraca False, jeśli żaden skan nie trwa."""
        with self._lock:
            if self._state.get("state") != "running":
                return False
            self._state["cancelling"] = True
            self._state["status"] = "Przerywanie skanowania…"
            event = self._cancel_event
        if event is not None:
            event.set()
        return True

    def _set_status(self, run_id: int, text: str) -> None:
        with self._lock:
            if self._run_id == run_id and self._state.get("state") == "running" and not self._state.get("cancelling"):
                step, total_steps, floor, ceil, explicit = _stage_meta(text, self._mode)
                prev_step = self._state.get("step", 1)
                if step >= prev_step:
                    if step > prev_step:
                        self._stage_ts = time.time()
                    self._state["step"] = step
                    self._state["total_steps"] = total_steps
                    self._pct_floor = floor
                    self._pct_ceil = ceil
                    if step == 4 and total_steps == 5:
                        self._stage_budget_sec = self._active_budget_sec
                    elif step == 2:
                        self._stage_budget_sec = 180.0
                    elif step == total_steps:
                        self._stage_budget_sec = 15.0
                    else:
                        self._stage_budget_sec = 45.0
                    if explicit is not None:
                        computed = floor + int((ceil - floor) * (explicit / 100.0))
                        self._max_progress = min(99, max(self._max_progress, computed))
                    else:
                        self._max_progress = min(99, max(self._max_progress, floor))
                self._state["status"] = text
                self._state["progress"] = self._max_progress

    def _run(
        self,
        run_id: int,
        cancel_event: threading.Event,
        target: str,
        mode: ScanMode,
        ajax: bool,
        spider_minutes: int | None = None,
        max_scan_minutes: int | None = None,
        sections: list[str] | None = None,
        max_depth: int | None = None,
    ) -> None:
        try:
            self.reports_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            report_path = self.reports_dir / f"zap-{mode.value}-{stamp}.json"
            pool = ThreadPoolExecutor(max_workers=1)
            audit_future = pool.submit(audit_target, target)
            try:
                run_zap_scan(
                    target,
                    report_path,
                    mode,
                    ajax=ajax,
                    spider_minutes=spider_minutes,
                    max_scan_minutes=max_scan_minutes,
                    sections=sections or None,
                    max_depth=max_depth,
                    on_status=lambda text: self._set_status(run_id, text),
                    cancel_event=cancel_event,
                )
                if cancel_event.is_set():
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
                self._set_status(run_id, "Dodatkowa analiza konfiguracji i ujawnionych zasobów…")
                zap_findings = parse_report(load_report(report_path), target)
                try:
                    audit_findings = audit_future.result(timeout=20)
                except Exception:
                    audit_findings = []
            finally:
                try:
                    report_path.unlink(missing_ok=True)
                except OSError:
                    pass
                pool.shutdown(wait=False, cancel_futures=True)
            if cancel_event.is_set():
                raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
            self._set_status(run_id, "Klasyfikacja zagrożeń i odfiltrowywanie szumu…")
            ml_clf = _get_ml_classifier()
            used_classifier = "ml" if ml_clf is not None else "rules"
            assessment = assess(merge_findings(zap_findings, audit_findings), classifier=ml_clf)
            if cancel_event.is_set():
                raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
            self._set_status(run_id, "Zapisywanie wyników skanu…")
            elapsed_sec = max(1, int(time.time() - self._started_ts)) if self._started_ts > 0 else None
            scan_options = {
                "ajax": bool(ajax),
                "spider_minutes": spider_minutes,
                "max_scan_minutes": max_scan_minutes,
                "classifier": used_classifier,
            }
            if sections:
                scan_options["sections"] = [urlsplit(s).path or "/" for s in sections]
                scan_options["depth"] = max_depth
            with Storage(self.db_path) as db:
                scan_id = db.save_scan(
                    target,
                    assessment.all_findings(),
                    mode.value,
                    duration_sec=elapsed_sec,
                    options=scan_options,
                )
            _invalidate_scan_cache()
            result = {"state": "done", "scan_id": scan_id, "cancelling": False}
        except ScanCancelled:
            result = {"state": "cancelled", "cancelling": False}
        except (ScanError, ZapReportError, OSError) as error:
            if cancel_event.is_set():
                result = {"state": "cancelled", "cancelling": False}
            else:
                result = {"state": "error", "error": str(error), "cancelling": False}
        except Exception as error:  # wątek w tle nie może zginąć po cichu
            if cancel_event.is_set():
                result = {"state": "cancelled", "cancelling": False}
            else:
                result = {"state": "error", "error": f"Nieoczekiwany błąd: {error}", "cancelling": False}
        with self._lock:
            if self._run_id == run_id:
                self._state = {**self._state, **result}
                self._cancel_event = None


_TIER = {
    Severity.HIGH: ("Pilne", "high"),
    Severity.MEDIUM: ("Ważne", "medium"),
    Severity.LOW: ("Warto poprawić", "low"),
    Severity.INFO: ("Warto poprawić", "low"),
}

_CONFIDENCE_PCT = {
    Confidence.CONFIRMED: 98,
    Confidence.HIGH: 94,
    Confidence.MEDIUM: 76,
    Confidence.LOW: 52,
    Confidence.FALSE_POSITIVE: 15,
}


_VERDICT_KEY = {Verdict.REAL: "real", Verdict.NOISE: "noise", Verdict.FALSE_POSITIVE: "fp"}
_MAX_PLACES = 20
_MAX_SNIPPET = 220
_HISTORY_LENGTH = 8


def _snippet(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= _MAX_SNIPPET else text[:_MAX_SNIPPET] + "…"


def place_to_json(instance: Instance) -> dict:
    return {
        "method": instance.location.method,
        "path": instance.location.short_path(),
        "param": instance.location.param,
        "attack": _snippet(instance.attack),
        "evidence": _snippet(instance.evidence),
    }


def _finding_key(finding: Finding) -> tuple[str, str, str]:
    return finding.rule_id, finding.location.uri, finding.location.param


_DOCKER_STATUS_LOCK = threading.Lock()
_DOCKER_STATUS_TTL = 60.0
_docker_status_cache: tuple[float, dict] | None = None
_docker_refreshing = False

_ML_LOCK = threading.Lock()
_ml_clf_cache: tuple[str, float, object] | None = None
_ml_info_cache: tuple[str, dict] | None = None
_SCAN_CACHE_LOCK = threading.Lock()
_scan_json_cache: dict[tuple[str, int, str], dict] = {}
_REPO_ROOT = Path(__file__).resolve().parents[2]


def _resolve_asset_path(rel: str) -> Path:
    cwd_path = Path(rel)
    if cwd_path.exists():
        return cwd_path
    repo_path = _REPO_ROOT / rel
    if repo_path.exists():
        return repo_path
    return cwd_path


def _invalidate_docker_status_cache() -> None:
    global _docker_status_cache
    with _DOCKER_STATUS_LOCK:
        _docker_status_cache = None


def _invalidate_scan_cache() -> None:
    with _SCAN_CACHE_LOCK:
        _scan_json_cache.clear()


def _invalidate_ml_caches() -> None:
    global _ml_clf_cache, _ml_info_cache
    with _ML_LOCK:
        _ml_clf_cache = None
        _ml_info_cache = None
    _invalidate_scan_cache()


def _get_ml_classifier(model_path: str | Path | None = None):
    global _ml_clf_cache
    resolved = Path(model_path) if model_path is not None else _resolve_asset_path("models/classifier.joblib")
    if not resolved.is_file():
        return None
    try:
        mtime = resolved.stat().st_mtime
    except OSError:
        return None
    key = str(resolved.resolve())
    with _ML_LOCK:
        if _ml_clf_cache and _ml_clf_cache[0] == key and _ml_clf_cache[1] == mtime:
            return _ml_clf_cache[2]
    try:
        from bezpieczna_strona.ml.model import MlClassifier

        clf = MlClassifier.load(resolved)
    except Exception:
        return None
    with _ML_LOCK:
        _ml_clf_cache = (key, mtime, clf)
    return clf


def _scores_metrics(scores) -> dict:
    real_p, real_r, real_f1 = scores.precision_recall_f1(Verdict.REAL)
    noise_p, noise_r, noise_f1 = scores.precision_recall_f1(Verdict.NOISE)
    return {
        "accuracy": round(scores.accuracy() * 100, 1),
        "macro_f1": round(scores.macro_f1(), 3),
        "real_f1": round(real_f1, 3),
        "noise_f1": round(noise_f1, 3),
    }


def _get_ml_info(
    model_path: str | Path | None = None,
    reports_dir: str | Path | None = None,
    labels_dir: str | Path | None = None,
    *,
    force: bool = False,
) -> dict:
    global _ml_info_cache
    resolved_model = Path(model_path) if model_path is not None else _resolve_asset_path("models/classifier.joblib")
    resolved_reports = Path(reports_dir) if reports_dir is not None else _resolve_asset_path("reports")
    resolved_labels = Path(labels_dir) if labels_dir is not None else _resolve_asset_path("data/labels")
    cache_key = f"{resolved_model}|{resolved_reports}|{resolved_labels}|{resolved_model.stat().st_mtime if resolved_model.is_file() else 0}"
    if not force:
        with _ML_LOCK:
            if _ml_info_cache and _ml_info_cache[0] == cache_key:
                return dict(_ml_info_cache[1])

    clf = _get_ml_classifier(resolved_model)
    try:
        import sklearn  # noqa: F401
        sklearn_ok = True
    except ImportError:
        sklearn_ok = False

    info: dict = {
        "model_ready": clf is not None,
        "sklearn_available": sklearn_ok,
        "algorithm": "Drzewo decyzyjne (DecisionTreeClassifier, głębokość 4)",
        "model_path": str(resolved_model),
        "known_rules_count": len(clf.known_rules) if clf is not None else 0,
        "labeled_count": 0,
        "train_apps": [],
        "cv": None,
        "test": None,
    }
    if sklearn_ok and resolved_reports.is_dir() and resolved_labels.is_dir():
        try:
            from bezpieczna_strona.ml import dataset, model as ml_model

            samples = dataset.load_samples(resolved_reports)
            labels = dataset.read_labels(resolved_labels)
            labeled = dataset.labeled_samples(samples, labels)
            info["labeled_count"] = len(labeled)
            info["train_apps"] = sorted({i.sample.app for i in labeled})
            dev = [i for i in labeled if i.sample.app not in ml_model.TEST_APPS]
            if len({i.sample.app for i in dev}) >= 2:
                ev = ml_model.evaluate(labeled)
                info["cv"] = {
                    "apps": ev.apps,
                    "count": len(ev.model.pairs),
                    "model": _scores_metrics(ev.model),
                    "rules": _scores_metrics(ev.rules),
                }
                if ev.test_model.pairs:
                    info["test"] = {
                        "apps": ev.test_apps,
                        "count": len(ev.test_model.pairs),
                        "model": _scores_metrics(ev.test_model),
                        "rules": _scores_metrics(ev.test_rules),
                    }
        except Exception as err:
            info["eval_error"] = str(err)

    with _ML_LOCK:
        _ml_info_cache = (cache_key, info)
    return dict(info)


def _train_ml_model(
    model_path: str | Path | None = None,
    reports_dir: str | Path | None = None,
    labels_dir: str | Path | None = None,
) -> dict:
    from bezpieczna_strona.ml import dataset, model as ml_model

    resolved_model = Path(model_path) if model_path is not None else _resolve_asset_path("models/classifier.joblib")
    resolved_reports = Path(reports_dir) if reports_dir is not None else _resolve_asset_path("reports")
    resolved_labels = Path(labels_dir) if labels_dir is not None else _resolve_asset_path("data/labels")
    labeled = dataset.labeled_samples(
        dataset.load_samples(resolved_reports),
        dataset.read_labels(resolved_labels),
    )
    if not labeled:
        raise ValueError("Brak oznaczonych próbek do wytrenowania modelu ML.")
    clf = ml_model.train_production(labeled)
    clf.save(resolved_model)
    _invalidate_ml_caches()
    return _get_ml_info(resolved_model, resolved_reports, resolved_labels, force=True)


def finding_to_json(finding: Finding, *, ml_explanation: dict | None = None) -> dict:
    category = catalog.categorize(finding)
    label, tier = _TIER[finding.severity]
    # Skany zapisane przed dodaniem tabeli instances mają tylko pierwsze miejsce.
    instances = finding.instances or (Instance(finding.location, finding.attack, finding.evidence),)
    data = {
        "id": f"A-{finding.rule_id}",
        "rule_id": finding.rule_id,
        "rank": finding.rank,
        "category": category.key,
        "title": category.title,
        "name": pl_texts.alert_name(finding.rule_id, finding.name),
        "owasp": pl_texts.owasp(category.owasp),
        "cwe": finding.cwe_id,
        "path": finding.location.short_path(),
        "uri": finding.location.uri,
        "method": finding.location.method,
        "param": finding.location.param,
        "severity": finding.severity.pl,
        "tier": tier,
        "tier_label": label,
        "confidence": finding.confidence.pl,
        "confidence_pct": _CONFIDENCE_PCT.get(finding.confidence, 75),
        "occurrences": finding.occurrences,
        "attack": finding.attack,
        "evidence": finding.evidence,
        "description": pl_texts.category_texts(category.key)[0],
        "solution": pl_texts.category_texts(category.key)[1],
        "verdict": finding.verdict.pl if finding.verdict is not None else "",
        "verdict_key": _VERDICT_KEY.get(finding.verdict, ""),
        "places": [place_to_json(instance) for instance in instances[:_MAX_PLACES]],
        "places_total": max(finding.occurrences, len(instances)),
    }
    if ml_explanation is not None:
        data["ml_explanation"] = ml_explanation
    return data


def filtered_to_json(finding: Finding, *, ml_explanation: dict | None = None) -> dict:
    """Odrzucone znalezisko z powodem, żeby było widać, dlaczego nie ma go na liście."""
    rule_verdict, reason = classify_with_reason(finding)
    if rule_verdict != finding.verdict:
        if ml_explanation and ml_explanation.get("reasons_pl"):
            reason = f"Model ML ({ml_explanation.get('confidence_pct') or '?'}%): {ml_explanation['reasons_pl'][0]}"
        else:
            reason = "ocena modelu ML"
    # Werdykt inny niż reguł oznacza skan oceniony modelem ML (bezpieczna-strona --classifier ml).
    return {**finding_to_json(finding, ml_explanation=ml_explanation), "reason": reason}


def _probe_docker_status_sync() -> dict:
    global _docker_status_cache
    docker = find_docker()
    if not docker:
        probe = {
            "docker_found": False,
            "docker_path": None,
            "docker_running": False,
            "zap_image_ready": False,
            "zap_image": ZAP_IMAGE,
        }
    else:
        env = _docker_env(docker)
        no_win = _subprocess_no_window_kwargs()
        try:
            running = (
                subprocess.run(
                    [docker, "info"], env=env, capture_output=True, timeout=4, check=False, **no_win
                ).returncode
                == 0
            )
        except (subprocess.TimeoutExpired, OSError):
            running = False
        image_ready = False
        if running:
            try:
                image_ready = (
                    subprocess.run(
                        [docker, "image", "inspect", ZAP_IMAGE],
                        env=env,
                        capture_output=True,
                        timeout=4,
                        check=False,
                        **no_win,
                    ).returncode
                    == 0
                )
            except (subprocess.TimeoutExpired, OSError):
                image_ready = False
        probe = {
            "docker_found": True,
            "docker_path": docker,
            "docker_running": running,
            "zap_image_ready": image_ready,
            "zap_image": ZAP_IMAGE,
        }
    with _DOCKER_STATUS_LOCK:
        _docker_status_cache = (time.monotonic(), probe)
    return dict(probe)


def _refresh_docker_status_bg() -> None:
    global _docker_refreshing
    try:
        _probe_docker_status_sync()
    finally:
        with _DOCKER_STATUS_LOCK:
            _docker_refreshing = False


def _probe_docker_status(*, force: bool = False) -> dict:
    global _docker_refreshing
    now = time.monotonic()
    if not force:
        with _DOCKER_STATUS_LOCK:
            if _docker_status_cache is not None:
                age = now - _docker_status_cache[0]
                if age < _DOCKER_STATUS_TTL:
                    return dict(_docker_status_cache[1])
                if not _docker_refreshing:
                    _docker_refreshing = True
                    threading.Thread(target=_refresh_docker_status_bg, daemon=True).start()
                return dict(_docker_status_cache[1])
    return _probe_docker_status_sync()


def _engine_status(db_path: str, *, force: bool = False) -> dict:
    scans_count = 0
    findings_count = 0
    try:
        with Storage(db_path) as db:
            all_scans = db.list_scans()
            scans_count = len(all_scans)
            findings_count = sum(s.finding_count for s in all_scans)
    except Exception:
        pass

    probe = _probe_docker_status(force=force)
    return {
        **probe,
        "db_path": db_path,
        "scans_count": scans_count,
        "findings_count": findings_count,
        "ml_ready": _get_ml_classifier() is not None,
    }


def _optional_minutes(raw) -> int | None:
    if raw in (None, "", 0, "0"):
        return None
    val = int(raw)
    if val < 1 or val > 60:
        raise ValueError("Limit czasu musi mieścić się w przedziale 1–60 minut.")
    return val


def _send_os_notification(title: str, message: str) -> bool:
    """Wysyła nieblokujące powiadomienie systemowe (Windows / macOS / Linux) jako fallback dla przeglądarki."""
    clean_title = (title or "Bezpieczna Strona").replace("\r", " ").replace("\n", " ").strip()[:80]
    clean_msg = (message or "").replace("\r", " ").replace("\n", " ").strip()[:240]
    if not clean_msg:
        return False

    try:
        if sys.platform == "win32":
            ps_title = clean_title.replace("'", "''")
            ps_msg = clean_msg.replace("'", "''")
            script = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "Add-Type -AssemblyName System.Drawing; "
                "$n = New-Object System.Windows.Forms.NotifyIcon; "
                "$n.Icon = [System.Drawing.SystemIcons]::Information; "
                "$n.BalloonTipIcon = 'Info'; "
                f"$n.BalloonTipTitle = '{ps_title}'; "
                f"$n.BalloonTipText = '{ps_msg}'; "
                "$n.Visible = $true; "
                "$n.ShowBalloonTip(5000); "
                "Start-Sleep -Seconds 6; "
                "$n.Dispose()"
            )
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                **_subprocess_no_window_kwargs(),
            )
            return True
        if sys.platform == "darwin":
            esc_t = clean_title.replace("\\", "\\\\").replace('"', '\\"')
            esc_m = clean_msg.replace("\\", "\\\\").replace('"', '\\"')
            subprocess.Popen(
                ["osascript", "-e", f'display notification "{esc_m}" with title "{esc_t}"'],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        if shutil.which("notify-send"):
            subprocess.Popen(
                ["notify-send", clean_title, clean_msg],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
    except OSError:
        return False
    return False


def _scan_report_html(db: Storage, scan_id: int) -> str | None:
    target = db.scan_target(scan_id)
    if target is None:
        return None
    findings = db.load_findings(scan_id)
    summary = next((s for s in db.list_scans() if s.id == scan_id), None)
    real = [f for f in findings if f.verdict == Verdict.REAL]
    noise = [f for f in findings if f.verdict == Verdict.NOISE]
    fps = [f for f in findings if f.verdict == Verdict.FALSE_POSITIVE]
    assessment = Assessment(real=real, noise=noise, false_positives=fps)
    return report_html.render_html(
        target,
        assessment,
        source=f"Skan #{scan_id} (baza SQLite)",
        mode=summary.mode if summary else None,
        duration_sec=summary.duration_sec if summary else None,
        options=summary.options if summary else None,
    )


def _scan_report_pdf(db: Storage, scan_id: int) -> tuple[bytes, str] | None:
    target = db.scan_target(scan_id)
    if target is None:
        return None
    findings = db.load_findings(scan_id)
    summary = next((s for s in db.list_scans() if s.id == scan_id), None)
    pdf_bytes = report_pdf.render_scan_pdf(
        target,
        findings,
        mode=summary.mode if summary else None,
        created_at=summary.created_at if summary else None,
        scan_id=scan_id,
        duration_sec=summary.duration_sec if summary else None,
        options=summary.options if summary else None,
    )
    host = re.sub(r"^https?://", "", target, flags=re.IGNORECASE).rstrip("/")
    host = re.sub(r"^host\.docker\.internal", "localhost", host, flags=re.IGNORECASE)
    safe_host = re.sub(r"[^a-zA-Z0-9._-]+", "-", host).strip("-") or "strona"
    return pdf_bytes, f"bezpieczna-strona-raport-{safe_host}-skan-{scan_id}.pdf"


def scan_to_json(db: Storage, scan_id: int) -> dict | None:
    target = db.scan_target(scan_id)
    if target is None:
        return None
    findings = db.load_findings(scan_id)
    real = sorted((f for f in findings if f.verdict == Verdict.REAL), key=lambda f: f.rank or 0)
    filtered = [f for f in findings if f.verdict != Verdict.REAL]
    scans = db.list_scans()
    summary = next((s for s in scans if s.id == scan_id), None)
    # Historia i porównanie tylko z tą samą stroną, bo liczby z różnych stron nic nie mówią.
    same_target = [s for s in scans if s.target == target]
    position = next((i for i, s in enumerate(same_target) if s.id == scan_id), 0)
    previous = same_target[position + 1] if position + 1 < len(same_target) else None
    prev_real = (
        sorted((f for f in db.load_findings(previous.id) if f.verdict == Verdict.REAL), key=lambda f: f.rank or 0)
        if previous else []
    )
    known = {_finding_key(f) for f in prev_real}
    current_keys = {_finding_key(f) for f in real}
    resolved = [finding_to_json(f) for f in prev_real if _finding_key(f) not in current_keys]
    ml_clf = _get_ml_classifier()
    explanations = {id(f): ml_clf.explain_finding(f) for f in findings} if ml_clf is not None else {}

    rules_real = sum(1 for f in findings if classify_with_reason(f)[0] == Verdict.REAL)
    if ml_clf is not None:
        ml_real = sum(1 for f in findings if explanations[id(f)]["verdict_key"] == "real")
        disagreed_count = sum(1 for f in findings if not explanations[id(f)]["agrees_with_rules"])
    else:
        ml_real = rules_real
        disagreed_count = 0
    used_classifier = (summary.options or {}).get("classifier") if summary and summary.options else None
    if used_classifier not in ("ml", "rules"):
        used_classifier = "rules"
    ml_summary = {
        "classifier_used": used_classifier,
        "model_ready": ml_clf is not None,
        "rules_real": rules_real,
        "rules_filtered": len(findings) - rules_real,
        "ml_real": ml_real,
        "ml_filtered": len(findings) - ml_real,
        "disagreed_count": disagreed_count,
        "extra_noise_filtered": rules_real - ml_real,
    }

    return {
        "id": scan_id,
        "target": target,
        "created_at": summary.created_at if summary else "",
        "mode": summary.mode if summary else None,
        "duration_sec": summary.duration_sec if summary else None,
        "options": summary.options if summary else None,
        "latest_id": same_target[0].id if same_target else scan_id,
        "total_alerts": len(findings),
        "unique_paths_count": len({urlsplit(i.location.uri).path or "/" for f in findings
                                   for i in (f.instances or (Instance(f.location),))}),
        "ml_summary": ml_summary,
        "real": [
            {
                **finding_to_json(f, ml_explanation=explanations.get(id(f))),
                "is_new": _finding_key(f) not in known if previous else None,
            }
            for f in real
        ],
        "resolved": resolved,
        "filtered": [filtered_to_json(f, ml_explanation=explanations.get(id(f))) for f in filtered],
        "noise_count": len(filtered),
        "previous": {"id": previous.id, "created_at": previous.created_at, "real": previous.real_count}
        if previous else None,
        "history": [
            {"id": s.id, "target": s.target, "created_at": s.created_at, "real": s.real_count, "mode": s.mode}
            for s in reversed(same_target[:_HISTORY_LENGTH])
        ],
    }


def _get_cached_scan_json(db_path: str, scan_id: int) -> dict | None:
    if db_path != ":memory:":
        model_path = _resolve_asset_path("models/classifier.joblib")
        try:
            model_ver = str(model_path.stat().st_mtime) if model_path.is_file() else "none"
        except OSError:
            model_ver = "none"
        key = (db_path, scan_id, model_ver)
        with _SCAN_CACHE_LOCK:
            cached = _scan_json_cache.get(key)
            if cached is not None:
                return cached
    with Storage(db_path) as db:
        data = scan_to_json(db, scan_id)
    if data is not None and db_path != ":memory:":
        with _SCAN_CACHE_LOCK:
            if len(_scan_json_cache) > 64:
                _scan_json_cache.clear()
            _scan_json_cache[key] = data
    return data


def _hostname(host_header: str) -> str | None:
    try:
        return urlsplit("//" + host_header).hostname
    except ValueError:
        return None


def make_handler(db_path: str, job: ScanJob, allowed_hosts: frozenset[str] | None = PANEL_HOSTS):
    """`allowed_hosts=None` wyłącza sprawdzanie nagłówka Host (panel udostępniony w sieci)."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            pass

        def _allowed(self, changes_data: bool) -> bool:
            """Odrzuca żądania, które przeglądarka wysłała na polecenie obcej strony.

            Panel słucha tylko na tym komputerze, ale każda otwarta w przeglądarce strona może
            wysłać do niego żądanie. Bez tej kontroli mogłaby zlecić skan albo usunąć wyniki.
            Host chroni przed DNS rebinding, a Origin przed CSRF.
            """
            host = self.headers.get("Host", "")
            if allowed_hosts is not None and host and _hostname(host) not in allowed_hosts:
                self._json({"error": "Nieznany adres panelu."}, 403)
                return False
            origin = self.headers.get("Origin")
            if changes_data and origin and urlsplit(origin).netloc != host:
                self._json({"error": "Żądanie z innej strony zostało odrzucone."}, 403)
                return False
            return True

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            accept = (self.headers.get("Accept-Encoding", "") if self.headers else "").lower()
            use_gzip = (
                "gzip" in accept
                and len(body) >= 1024
                and content_type.startswith(("text/", "application/json", "image/svg+xml"))
            )
            payload = gzip.compress(body, compresslevel=6) if use_gzip else body
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def _json(self, payload, status: int = 200) -> None:
            self._send(status, json.dumps(payload, ensure_ascii=False).encode(),
                       "application/json; charset=utf-8")

        def do_GET(self) -> None:
            if not self._allowed(changes_data=False):
                return
            path = urlsplit(self.path).path
            if path == "/":
                self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            elif path == "/favicon.ico":
                self._send(200, FAVICON_ICO, "image/x-icon")
            elif path in ("/favicon.png", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
                self._send(200, FAVICON_PNG, "image/png")
            elif path == "/favicon.svg":
                self._send(200, FAVICON_SVG, "image/svg+xml; charset=utf-8")
            elif path == "/api/job":
                self._json(job.snapshot())
            elif path == "/api/status":
                qs = parse_qs(urlsplit(self.path).query)
                force_fresh = qs.get("fresh", ["0"])[0] in ("1", "true", "yes")
                self._json(_engine_status(db_path, force=force_fresh))
            elif path == "/api/ml/info":
                qs = parse_qs(urlsplit(self.path).query)
                force_fresh = qs.get("fresh", ["0"])[0] in ("1", "true", "yes")
                self._json(_get_ml_info(force=force_fresh))
            elif path == "/api/scans/export":
                with Storage(db_path) as db:
                    scans = db.list_scans()
                    exported = [scan_to_json(db, s.id) for s in scans]
                payload = json.dumps(
                    {"exported_at": datetime.now().isoformat(timespec="seconds"), "scans": exported},
                    ensure_ascii=False,
                    indent=2,
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="bezpieczna-strona-historia-skanow.json"')
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)
            elif path == "/api/scans":
                with Storage(db_path) as db:
                    scans = db.list_scans()
                self._json([{"id": s.id, "target": s.target, "created_at": s.created_at,
                             "real": s.real_count, "total": s.finding_count, "mode": s.mode,
                             "options": s.options} for s in scans])
            elif m := re.fullmatch(r"/api/scans/(\d+)/report\.html", path):
                with Storage(db_path) as db:
                    html = _scan_report_html(db, int(m.group(1)))
                if html is None:
                    self._json({"error": "Nie ma takiego skanu."}, 404)
                else:
                    self._send(200, html.encode(), "text/html; charset=utf-8")
            elif m := re.fullmatch(r"/api/scans/(\d+)/report\.pdf", path):
                with Storage(db_path) as db:
                    pdf_result = _scan_report_pdf(db, int(m.group(1)))
                if pdf_result is None:
                    self._json({"error": "Nie ma takiego skanu."}, 404)
                else:
                    pdf_bytes, filename = pdf_result
                    self.send_response(200)
                    self.send_header("Content-Type", "application/pdf")
                    self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                    self.send_header("Content-Length", str(len(pdf_bytes)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(pdf_bytes)
            elif m := re.fullmatch(r"/api/scans/(\d+)", path):
                data = _get_cached_scan_json(db_path, int(m.group(1)))
                self._json(data, 200) if data else self._json({"error": "Nie ma takiego skanu."}, 404)
            else:
                self._json({"error": "Nie znaleziono."}, 404)

        def do_POST(self) -> None:
            if not self._allowed(changes_data=True):
                return
            path = urlsplit(self.path).path
            if path == "/api/docker/start":
                try:
                    ensure_docker_ready(wait_seconds=120)
                    _invalidate_docker_status_cache()
                    return self._json(_engine_status(db_path, force=True), 200)
                except ScanError as error:
                    return self._json({"error": str(error)}, 500)
            if path == "/api/ml/train":
                try:
                    info = _train_ml_model()
                    return self._json(info, 200)
                except Exception as error:
                    return self._json({"error": f"Nie udało się wytrenować modelu ML: {error}"}, 500)
            if path == "/api/notify":
                content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
                if content_type != "application/json":
                    return self._json({"error": "Dane powiadomienia muszą być w formacie JSON."}, 415)
                try:
                    length = int(self.headers.get("Content-Length", 0))
                    body = json.loads(self.rfile.read(length) or b"{}")
                except (ValueError, json.JSONDecodeError):
                    return self._json({"error": "Nieprawidłowe dane powiadomienia."}, 400)
                title = str(body.get("title") or "Bezpieczna Strona")
                message = str(body.get("body") or "Powiadomienia systemowe są aktywne.")
                sent = _send_os_notification(title, message)
                return self._json({"sent": sent}, 200)
            if path == "/api/scan/cancel":
                if not job.cancel():
                    return self._json({"error": "Żaden skan nie jest obecnie uruchomiony."}, 409)
                return self._json({"cancelled": True}, 200)
            if path == "/api/discover":
                # Szybkie (bez ataków) wyszukanie działów strony do wyboru przed skanem.
                content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
                if content_type != "application/json":
                    return self._json({"error": "Dane muszą być w formacie JSON."}, 415)
                try:
                    length = int(self.headers.get("Content-Length", 0))
                    body = json.loads(self.rfile.read(length) or b"{}")
                    target = normalize_address(body.get("url", ""))
                except InvalidAddress as error:
                    return self._json({"error": str(error)}, 400)
                except (ValueError, json.JSONDecodeError):
                    return self._json({"error": "Nieprawidłowe dane."}, 400)
                try:
                    return self._json(discover_sections(target), 200)
                except DiscoveryError as error:
                    return self._json({"error": str(error)}, 502)
            if path == "/api/scans/import-pdf":
                content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
                if content_type != "application/pdf":
                    return self._json({"error": "Wybierz poprawny plik PDF (application/pdf)."}, 415)
                try:
                    length = int(self.headers.get("Content-Length", 0))
                except ValueError:
                    return self._json({"error": "Nieprawidłowy rozmiar pliku PDF."}, 400)
                if length <= 0 or length > report_pdf._MAX_PDF_BYTES:
                    return self._json({"error": "Plik PDF jest pusty albo przekracza 10 MB."}, 400)
                raw_pdf = self.rfile.read(length)
                try:
                    imported = report_pdf.parse_scan_pdf(raw_pdf)
                except report_pdf.InvalidScanPdf as error:
                    return self._json({"error": str(error)}, 400)
                with Storage(db_path) as db:
                    existing_id = db.find_duplicate_scan(
                        imported.target,
                        imported.findings,
                        imported.mode,
                        created_at=imported.created_at,
                    )
                    if existing_id is not None:
                        scan_id = existing_id
                        duplicate = True
                    else:
                        scan_id = db.save_scan(
                            imported.target,
                            imported.findings,
                            imported.mode,
                            created_at=imported.created_at,
                            duration_sec=imported.duration_sec,
                            options=imported.options,
                        )
                        duplicate = False
                        _invalidate_scan_cache()
                real_count = sum(1 for f in imported.findings if f.verdict == Verdict.REAL)
                return self._json(
                    {
                        "scan_id": scan_id,
                        "target": imported.target,
                        "mode": imported.mode,
                        "real_count": real_count,
                        "total_count": len(imported.findings),
                        "duplicate": duplicate,
                    },
                    200 if duplicate else 201,
                )
            if path != "/api/scan":
                return self._json({"error": "Nie znaleziono."}, 404)
            # Obca strona może bez pytania wysłać tylko formularz albo zwykły tekst. JSON wymaga
            # zgody serwera (preflight CORS), której ten panel nigdy nie daje.
            content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if content_type != "application/json":
                return self._json({"error": "Dane skanu muszą być w formacie JSON."}, 415)
            try:
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length) or b"{}")
                target = normalize_address(body.get("url", ""))
                mode = ScanMode(body.get("mode", "baseline"))
                spider_minutes = _optional_minutes(body.get("spider_minutes"))
                max_scan_minutes = _optional_minutes(body.get("max_scan_minutes"))
                target, sections = clean_sections(body.get("sections"), target)
                max_depth = _optional_depth(body.get("depth"))
            except InvalidAddress as error:
                return self._json({"error": str(error)}, 400)
            except (ValueError, json.JSONDecodeError):
                return self._json({"error": "Nieprawidłowe dane skanu."}, 400)
            if body.get("consent") is not True:
                return self._json({"error": "Potwierdź, że strona należy do Ciebie albo masz zgodę jej właściciela."}, 400)
            if not job.start(
                target,
                mode,
                bool(body.get("ajax")),
                spider_minutes=spider_minutes,
                max_scan_minutes=max_scan_minutes,
                sections=sections,
                max_depth=max_depth,
            ):
                return self._json({"error": "Inny skan jest jeszcze w toku."}, 409)
            self._json({"target": target}, 202)

        def do_DELETE(self) -> None:
            if not self._allowed(changes_data=True):
                return
            path = urlsplit(self.path).path
            if path == "/api/scans":
                with Storage(db_path) as db:
                    ids = [s.id for s in db.list_scans()]
                    for sid in ids:
                        db.delete_scan(sid)
                _invalidate_scan_cache()
                return self._json({"deleted_count": len(ids)}, 200)
            if m := re.fullmatch(r"/api/scans/(\d+)", path):
                scan_id = int(m.group(1))
                with Storage(db_path) as db:
                    deleted = db.delete_scan(scan_id)
                if deleted:
                    _invalidate_scan_cache()
                return self._json({"deleted": scan_id}, 200) if deleted else self._json({"error": "Nie ma takiego skanu."}, 404)
            self._json({"error": "Nie znaleziono."}, 404)

    return Handler


APP_SHORT_NAME = "Bezpieczna Strona"
APP_FULL_NAME = (
    "Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych "
    "z wykorzystaniem architektury wieloagentowej."
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bezpieczna-strona-web", description=f"{APP_SHORT_NAME} — {APP_FULL_NAME}")
    parser.add_argument("--host", default="127.0.0.1", help="adres nasłuchu (domyślnie tylko ten komputer)")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--db", default="scans.db")
    parser.add_argument("--reports-dir", default="reports")
    parser.add_argument(
        "--no-autostart-docker",
        action="store_true",
        help="nie próbuj automatycznie uruchamiać Docker Desktop przy starcie panelu",
    )
    args = parser.parse_args(argv)
    if not args.no_autostart_docker:
        threading.Thread(target=start_docker_in_background, daemon=True).start()
    def _warmup() -> None:
        _probe_docker_status()
        info = _get_ml_info(reports_dir=args.reports_dir)
        if not info.get("model_ready") and info.get("sklearn_available") and info.get("labeled_count", 0) > 0:
            try:
                _train_ml_model(reports_dir=args.reports_dir)
            except Exception:
                pass

    threading.Thread(target=_warmup, daemon=True).start()
    job = ScanJob(args.db, Path(args.reports_dir))
    allowed_hosts = PANEL_HOSTS if args.host in PANEL_HOSTS else None
    server = ThreadingHTTPServer((args.host, args.port), make_handler(args.db, job, allowed_hosts))
    print(f"{APP_SHORT_NAME} — {APP_FULL_NAME}")
    print(f"Panel WWW: http://{args.host}:{args.port}  (Ctrl+C kończy)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
