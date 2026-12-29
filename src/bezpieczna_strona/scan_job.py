"""One scan at a time, run in the background. The browser asks for its state every second."""

from __future__ import annotations

import contextlib
import math
import re
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from bezpieczna_strona import catalog
from bezpieczna_strona.addresses import same_site
from bezpieczna_strona.audit_checks import Site
from bezpieczna_strona.cross_check import ISOLATION_HEADERS, refute_known, without_repeats
from bezpieczna_strona.domain import CheckResult, Finding, Verdict, location_before_attack, path_and_query
from bezpieczna_strona.http_client import is_local
from bezpieczna_strona.mail_checks import DNS_URI
from bezpieczna_strona.ml_service import get_classifier
from bezpieczna_strona.passive_audit import audit_site, fetch_for, merge_findings, visit
from bezpieczna_strona.risk_rules import assess, judge
from bezpieczna_strona.scanner import ScanCancelled, ScanError, ScanRun, prepare_target, run_zap_scan
from bezpieczna_strona.site_profile import add_linked_pages, site_profile
from bezpieczna_strona.stay_awake import stay_awake
from bezpieczna_strona.storage import Storage
from bezpieczna_strona.verifying_agent import check_place, verify
from bezpieczna_strona.zap_parser import load_report, parse_report
from bezpieczna_strona.zap_plan import ScanMode, ScanRequest

_LOG_LENGTH = 40
_RECHECK_MINUTES = 4
_MAX_REPEATED = 20
_WORTH_SAYING_PCT = 5
_AUDIT_RULE_PREFIX = "INZ-"
# How much of the bar each stage takes: connecting, crawling, reading headers, (attacks), report.
_QUICK_STAGES = ((4, 38), (38, 85), (85, 90), (90, 99))
_ATTACK_STAGES = ((2, 5), (5, 12), (12, 15), (15, 96), (96, 99))


@dataclass(frozen=True, slots=True)
class Recheck:
    """One problem from a saved scan that the user says is fixed."""

    scan_id: int
    finding: Finding


def _is_open(site: Site) -> bool:
    """Did everyone see the main page before the scan?"""
    return site.home is not None and site.home.status < 400


def _stage(status: str, mode: ScanMode) -> tuple[int, tuple[int, int]]:
    """The stage a status belongs to and its part of the progress bar."""
    ranges = _QUICK_STAGES if mode is ScanMode.BASELINE else _ATTACK_STAGES
    if re.search("raportu|agent sprawdza|klasyfikacja|zapisywanie", status, re.IGNORECASE):
        stage = len(ranges)
    elif status.startswith("Testowanie"):
        stage = 4
    elif status.startswith("Analiza"):
        stage = 3
    elif re.match("Szukanie|Sprawdzanie dynamicznych", status):
        stage = 2
    else:
        stage = 1
    return stage, ranges[stage - 1]


class ScanJob:
    def __init__(
        self, db_path: str, reports_dir: Path, on_saved: Callable[[], None] = lambda: None, owner: str = "panel"
    ) -> None:
        self.db_path = db_path
        self.reports_dir = reports_dir
        self.owner = owner
        self._on_saved = on_saved
        self._lock = threading.Lock()
        self._state: dict = {"state": "idle"}
        self._cancel_event = threading.Event()
        self._mode = ScanMode.BASELINE
        self._started_at = 0.0
        self._stage_started_at = 0.0
        self._stage_seconds = 60.0
        self._attack_seconds = 900.0
        self._progress_range = (0, 10)
        self._progress = 0
        self._log: deque[dict] = deque(maxlen=_LOG_LENGTH)

    def snapshot(self) -> dict:
        with self._lock:
            state = {**self._state, "log": list(self._log)}
            if state["state"] == "running":
                self._progress = min(99, max(self._progress, self._estimated_progress()))
                state["elapsed_sec"] = max(0, int(time.time() - self._started_at))
                state["progress"] = self._progress
            return state

    def _estimated_progress(self) -> int:
        """ZAP does not always say how far it is, so within a stage the bar slows down with time."""
        low, high = self._progress_range
        passed = max(0.0, time.time() - self._stage_started_at)
        share = 1.0 - math.exp(-passed / max(20.0, self._stage_seconds * 0.45))
        return low + int(max(1, high - low) * 0.94 * share)

    def start(self, request: ScanRequest, on_finish: Callable[[dict], None] | None = None) -> bool:
        """False when another scan is still running. `on_finish` gets the final state of an automatic scan."""
        return self._start(
            request, _expected_minutes(request), lambda: self._scan(request), on_finish, automatic=on_finish is not None
        )

    def start_recheck(self, request: ScanRequest, recheck: Recheck) -> bool:
        details = {"scan_id": recheck.scan_id, "rank": recheck.finding.rank}
        return self._start(request, 1, lambda: self._check_again(request, recheck), recheck=details)

    def _start(
        self, request: ScanRequest, minutes: int, work: Callable[[], dict],
        on_finish: Callable[[dict], None] | None = None, **details,
    ) -> bool:
        with self._lock:
            if self._state["state"] == "running":
                return False
            self._cancel_event = threading.Event()
            self._mode = request.mode
            self._started_at = self._stage_started_at = time.time()
            self._stage_seconds = 30.0
            self._attack_seconds = request.attack_limit * 60.0
            self._progress_range = _stage("", request.mode)[1]
            self._progress = 2
            self._log.clear()
            self._state = {
                "state": "running",
                "target": request.target,
                "mode": request.mode.value,
                "started": datetime.now().isoformat(timespec="seconds"),
                "started_ts": int(self._started_at),
                "expected_sec": minutes * 60,
                "step": 1,
                "total_steps": 5 if request.attacks else 4,
                "progress": 2,
                "elapsed_sec": 0,
                "cancelling": False,
                "sections": len(request.sections),
                **details,
            }
        threading.Thread(target=self._run, args=(work, on_finish), daemon=True).start()
        return True

    def cancel(self) -> bool:
        """Przerywa obecnie uruchomiony skan. Zwraca False, jeśli żaden skan nie trwa."""
        with self._lock:
            if self._state["state"] != "running":
                return False
            self._state["cancelling"] = True
            self._state["status"] = "Przerywanie skanowania…"
            self._cancel_event.set()
        return True

    def _run(self, work: Callable[[], dict], on_finish: Callable[[dict], None] | None = None) -> None:
        try:
            with stay_awake():
                result = {"state": "done", **work()}
        except Exception as error:  # wątek w tle nie może zginąć po cichu
            if self._cancel_event.is_set():
                result = {"state": "cancelled"}
            elif isinstance(error, (ScanError, ValueError, OSError)):
                result = {"state": "error", "error": str(error)}
            else:
                result = {"state": "error", "error": f"Nieoczekiwany błąd: {error}"}
        with self._lock:
            self._state = {**self._state, **result, "cancelling": False}
        if on_finish:
            on_finish(result)

    def _scan(self, request: ScanRequest) -> dict:
        site, findings, run = self._find_problems(request)
        self._set_status("Klasyfikacja zagrożeń i odfiltrowywanie szumu…")
        classifier = get_classifier()
        findings = without_repeats(findings, lambda finding: judge(finding, classifier)[0] is Verdict.REAL)
        assessment = assess(findings, classifier=classifier)
        self._stop_if_cancelled()
        self._set_status("Zapisywanie wyników skanu…")
        options = {
            "ajax": request.ajax,
            "spider_minutes": request.spider_minutes,
            "max_scan_minutes": request.attack_minutes,
            "classifier": "ml" if classifier else "rules",
            "addresses": run.addresses,
        }
        if request.sections:
            options["sections"] = [urlsplit(section).path or "/" for section in request.sections]
            options["depth"] = request.depth
        if run.outages:
            options["outages"] = run.outages
        if run.crawl_cut:
            options["crawl_cut"] = request.crawl_limit
        if run.out_of_time:
            options["out_of_time"] = request.attack_limit
        if run.refused_pct >= _WORTH_SAYING_PCT and _is_open(site):
            options["refused_pct"] = run.refused_pct
        with Storage(self.db_path) as db:
            scan_id = db.save_scan(
                request.target,
                assessment.all_findings(),
                request.mode.value,
                duration_sec=max(1, int(time.time() - self._started_at)),
                options=options,
                profile=site_profile(site, assessment.all_findings()),
            )
        self._on_saved()
        return {"scan_id": scan_id}

    def _check_again(self, request: ScanRequest, recheck: Recheck) -> dict:
        self._set_status("Agent powtarza atak, który wcześniej się udał…")
        left = 0
        fetch, _ = fetch_for(request.target)
        for place in recheck.finding.instances[:_MAX_REPEATED]:
            self._stop_if_cancelled()
            check = check_place(recheck.finding.rule_id, place, fetch)
            left += check is not None and check.result is CheckResult.CONFIRMED
        if not left:
            _, findings, run = self._find_problems(request, only=recheck.finding)
            left = still_present(recheck.finding, findings)
            if run.outages and not left:
                raise ScanError("Strona przestała na chwilę odpowiadać, więc wynik byłby niepewny. Spróbuj jeszcze raz.")
            if run.refused_pct >= _WORTH_SAYING_PCT and not left:
                raise ScanError("Zapora strony zablokowała skaner, więc wynik byłby niepewny. Spróbuj później.")
        with Storage(self.db_path) as db:
            db.save_recheck(recheck.scan_id, recheck.finding.rank, places_left=left)
        self._on_saved()
        return {"scan_id": recheck.scan_id, "places_left": left}

    def _find_problems(self, request: ScanRequest, only: Finding | None = None) -> tuple[Site, list[Finding], ScanRun]:
        """Our audit goes first: it takes seconds and tells ZAP which pages exist. The agent goes last.
        """
        prepare_target(request.target, on_status=self._set_status, cancel_event=self._cancel_event)
        self._set_status("Sprawdzanie, czy strona odpowiada…")
        site = visit(request.target)
        self._stop_if_cancelled()
        if site.home is None:
            raise ScanError(_no_answer(request.target))
        if not is_local(site.url) and not same_site(site.url, site.home.final_url):
            raise ScanError(_moved(site))
        request = replace(request, target=site.url)
        audit_findings = audit_site(site)
        if only and only.location.uri.startswith(DNS_URI) and site.mail is None:
            raise ScanError("Serwer DNS nie odpowiedział, więc nie wiadomo, czy wpis się zmienił. Spróbuj jeszcze raz.")
        if only and only.rule_id.startswith(_AUDIT_RULE_PREFIX):
            return site, audit_findings, ScanRun()
        if not only:
            add_linked_pages(site)
            request = replace(request, known_paths=site.live_paths())

        report_path = self.reports_dir / f"zap-{uuid.uuid4().hex}.json"
        try:
            run = run_zap_scan(
                request, report_path, on_status=self._set_status, cancel_event=self._cancel_event, owner=self.owner
            )
            self._stop_if_cancelled()
            zap_findings = parse_report(load_report(report_path), request.target)
        finally:
            with contextlib.suppress(OSError):
                report_path.unlink(missing_ok=True)
        home = site.url if _is_open(site) else ""
        zap_findings = verify(zap_findings, site.fetch, self._set_status, self._stop_if_cancelled, home)
        return site, merge_findings(refute_known(zap_findings, site), audit_findings), run

    def _stop_if_cancelled(self) -> None:
        if self._cancel_event.is_set():
            raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")

    def _set_status(self, text: str) -> None:
        with self._lock:
            if self._state["state"] != "running" or self._state["cancelling"]:
                return
            step, (low, high) = _stage(text, self._mode)
            if step >= self._state["step"]:
                if step > self._state["step"]:
                    self._stage_started_at = time.time()
                self._state["step"] = step
                self._progress_range = (low, high)
                self._stage_seconds = self._usual_stage_seconds(step)
                percent = re.search(r"\((\d+)%\)", text)
                reached = low + (high - low) * int(percent[1]) // 100 if percent else low
                self._progress = min(99, max(self._progress, reached))
            self._state["status"] = text
            self._log_status(text)

    def _usual_stage_seconds(self, step: int) -> float:
        if step == self._state["total_steps"]:
            return 15.0
        return {1: 45.0, 2: 60.0, 3: 15.0}.get(step, self._attack_seconds)

    def _log_status(self, text: str) -> None:
        """Dziennik na ekranie trwającego skanu. Kolejne procenty tego samego etapu zajmują jeden wpis."""
        def topic(line: str) -> str:
            return re.sub(r"\d+", "", line)

        entry = {"at": max(0, int(time.time() - self._started_at)), "text": text}
        if self._log and topic(self._log[-1]["text"]) == topic(text):
            self._log[-1]["text"] = text
        else:
            self._log.append(entry)


def recheck_request(target: str, mode: str | None, finding: Finding, *, ajax: bool = False) -> ScanRequest:
    """The smallest scan that can answer if `finding` is still there: its rule on its pages."""
    places = finding.instances or (finding,)
    pages = dict.fromkeys(path_and_query(location_before_attack(place).uri) for place in places)
    scan_mode = ScanMode(mode) if mode else ScanMode.BASELINE
    if scan_mode is ScanMode.BASELINE and catalog.needs_attack(finding):
        # An imported report may not say how it was made, and only an attack can find this problem again.
        scan_mode = ScanMode.FOCUSED
    # A form can only be tested after ZAP finds the page it is on.
    crawl = any(place.location.method != "GET" for place in places)
    return ScanRequest(
        target=target,
        mode=scan_mode,
        ajax=ajax and crawl,
        known_paths=[page for page in pages if page.startswith("/") and page != "/"],
        only_rules=[finding.rule_id],
        crawl=crawl,
        spider_minutes=1,
        attack_minutes=_RECHECK_MINUTES,
    )


def still_present(before: Finding, now: list[Finding]) -> int:
    """In how many of the previous places the same problem is still visible."""
    def places(finding: Finding) -> set[tuple[str, str]]:
        return {
            (urlsplit(location_before_attack(place).uri).path or "/", place.location.param)
            for place in finding.instances or (finding,)
        }

    # Variants of a passive rule are separate problems ("CSP not set", "CSP too weak"). The name of an
    # attack only says which trick worked this time. The isolation headers are saved as one problem.
    any_name = before.attack or before.rule_id == ISOLATION_HEADERS
    same = [
        finding for finding in now
        if finding.rule_id == before.rule_id and (any_name or finding.name == before.name)
        and not (finding.check and finding.check.result is CheckResult.REFUTED)
    ]
    found = set().union(*(places(finding) for finding in same))
    return len(places(before) & found)


def _moved(site: Site) -> str:
    here, there = (urlsplit(url).netloc for url in (site.url, site.home.final_url))
    return f"Adres {here} przenosi na inną stronę: {there}. Jeśli to też Twoja strona, wpisz tamten adres."


def _no_answer(target: str) -> str:
    if is_local(target):
        return "Aplikacja pod tym adresem nie odpowiada. Sprawdź, czy jest uruchomiona i czy port się zgadza."
    return "Strona nie odpowiada. Sprawdź, czy adres jest poprawny i czy otwiera się w przeglądarce."


def _expected_minutes(request: ScanRequest) -> int:
    limits = request.limits
    if not request.attacks:
        crawl = max(request.spider_minutes or 1, len(request.sections))
        return crawl * (2 if request.ajax else 1)
    return (
        (request.spider_minutes or limits.spider)
        + (limits.ajax if request.ajax else 0)
        + request.attack_limit
    )
