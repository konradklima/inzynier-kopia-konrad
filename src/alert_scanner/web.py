"""Centrum sterowania: prosty pulpit w przeglądarce (tylko biblioteka standardowa).

    alert-scanner-web            # http://127.0.0.1:8000
    alert-scanner-web --port 9000 --db scans.db

Pole adresu przyjmuje dowolny adres strony. Skan działa w tle (ZAP w Dockerze),
wyniki trafiają do tej samej bazy SQLite co z linii poleceń.
"""

from __future__ import annotations
import argparse
import json
import re
import subprocess
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from alert_scanner import catalog, pl_texts, report_html
from alert_scanner.domain import Confidence, Finding, Instance, Severity, Verdict
from alert_scanner.risk_rules import Assessment, assess, classify_with_reason
from alert_scanner.scanner import (
    ZAP_IMAGE,
    ScanError,
    ScanMode,
    _docker_env,
    _subprocess_no_window_kwargs,
    ensure_docker_ready,
    find_docker,
    run_zap_scan,
    start_docker_in_background,
)
from alert_scanner.storage import Storage
from alert_scanner.web_page import PAGE
from alert_scanner.zap_parser import ZapReportError, load_report, parse_report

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


class ScanJob:
    """Jeden skan naraz. Stan jest czytany przez przeglądarkę co sekundę."""

    def __init__(self, db_path: str, reports_dir: Path) -> None:
        self.db_path = db_path
        self.reports_dir = reports_dir
        self._lock = threading.Lock()
        self._state: dict = {"state": "idle"}

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self._state)

    def start(
        self,
        target: str,
        mode: ScanMode,
        ajax: bool,
        *,
        spider_minutes: int | None = None,
        max_scan_minutes: int | None = None,
    ) -> bool:
        with self._lock:
            if self._state.get("state") == "running":
                return False
            self._state = {"state": "running", "target": target, "mode": mode.value,
                           "started": datetime.now().isoformat(timespec="seconds")}
        threading.Thread(
            target=self._run,
            args=(target, mode, ajax, spider_minutes, max_scan_minutes),
            daemon=True,
        ).start()
        return True

    def _set_status(self, text: str) -> None:
        with self._lock:
            if self._state.get("state") == "running":
                self._state["status"] = text

    def _run(
        self,
        target: str,
        mode: ScanMode,
        ajax: bool,
        spider_minutes: int | None = None,
        max_scan_minutes: int | None = None,
    ) -> None:
        try:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            report_path = self.reports_dir / f"zap-{mode.value}-{stamp}.json"
            run_zap_scan(
                target,
                report_path,
                mode,
                ajax=ajax,
                spider_minutes=spider_minutes,
                max_scan_minutes=max_scan_minutes,
                on_status=self._set_status,
            )
            self._set_status("Analizowanie wyników skanowania…")
            assessment = assess(parse_report(load_report(report_path), target))
            with Storage(self.db_path) as db:
                scan_id = db.save_scan(target, assessment.all_findings(), mode.value)
            result = {"state": "done", "scan_id": scan_id}
        except (ScanError, ZapReportError, OSError) as error:
            result = {"state": "error", "error": str(error)}
        except Exception as error:  # wątek w tle nie może zginąć po cichu
            result = {"state": "error", "error": f"Nieoczekiwany błąd: {error}"}
        with self._lock:
            self._state = {**self._state, **result}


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


def finding_to_json(finding: Finding) -> dict:
    category = catalog.categorize(finding)
    label, tier = _TIER[finding.severity]
    # Skany zapisane przed dodaniem tabeli instances mają tylko pierwsze miejsce.
    instances = finding.instances or (Instance(finding.location, finding.attack, finding.evidence),)
    return {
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


def filtered_to_json(finding: Finding) -> dict:
    """Odrzucone znalezisko z powodem, żeby było widać, dlaczego nie ma go na liście."""
    rule_verdict, reason = classify_with_reason(finding)
    # Werdykt inny niż reguł oznacza skan oceniony modelem ML (alert-scanner --classifier ml).
    return {**finding_to_json(finding), "reason": reason if rule_verdict == finding.verdict else "ocena modelu ML"}


def _engine_status(db_path: str) -> dict:
    scans_count = 0
    findings_count = 0
    try:
        with Storage(db_path) as db:
            all_scans = db.list_scans()
            scans_count = len(all_scans)
            findings_count = sum(s.finding_count for s in all_scans)
    except Exception:
        pass

    docker = find_docker()
    if not docker:
        return {
            "docker_found": False,
            "docker_path": None,
            "docker_running": False,
            "zap_image_ready": False,
            "zap_image": ZAP_IMAGE,
            "db_path": db_path,
            "scans_count": scans_count,
            "findings_count": findings_count,
        }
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
    return {
        "docker_found": True,
        "docker_path": docker,
        "docker_running": running,
        "zap_image_ready": image_ready,
        "zap_image": ZAP_IMAGE,
        "db_path": db_path,
        "scans_count": scans_count,
        "findings_count": findings_count,
    }


def _optional_minutes(raw) -> int | None:
    if raw in (None, "", 0, "0"):
        return None
    val = int(raw)
    if val < 1 or val > 60:
        raise ValueError("Limit czasu musi mieścić się w przedziale 1-60 minut.")
    return val


def _scan_report_html(db: Storage, scan_id: int) -> str | None:
    target = db.scan_target(scan_id)
    if target is None:
        return None
    findings = db.load_findings(scan_id)
    real = [f for f in findings if f.verdict == Verdict.REAL]
    noise = [f for f in findings if f.verdict == Verdict.NOISE]
    fps = [f for f in findings if f.verdict == Verdict.FALSE_POSITIVE]
    assessment = Assessment(real=real, noise=noise, false_positives=fps)
    return report_html.render_html(target, assessment, source=f"Skan #{scan_id} (baza SQLite)")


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
    known = ({_finding_key(f) for f in db.load_findings(previous.id) if f.verdict == Verdict.REAL}
             if previous else set())
    return {
        "id": scan_id,
        "target": target,
        "created_at": summary.created_at if summary else "",
        "mode": summary.mode if summary else None,
        "latest_id": same_target[0].id if same_target else scan_id,
        "total_alerts": len(findings),
        "unique_paths_count": len({urlsplit(i.location.uri).path or "/" for f in findings
                                   for i in (f.instances or (Instance(f.location),))}),
        "real": [{**finding_to_json(f), "is_new": _finding_key(f) not in known if previous else None}
                 for f in real],
        "filtered": [filtered_to_json(f) for f in filtered],
        "noise_count": len(filtered),
        "previous": {"id": previous.id, "created_at": previous.created_at, "real": previous.real_count}
        if previous else None,
        "history": [
            {"id": s.id, "target": s.target, "created_at": s.created_at, "real": s.real_count, "mode": s.mode}
            for s in reversed(same_target[:_HISTORY_LENGTH])
        ],
    }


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
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, payload, status: int = 200) -> None:
            self._send(status, json.dumps(payload, ensure_ascii=False).encode(),
                       "application/json; charset=utf-8")

        def do_GET(self) -> None:
            if not self._allowed(changes_data=False):
                return
            path = urlsplit(self.path).path
            if path == "/":
                self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            elif path == "/api/job":
                self._json(job.snapshot())
            elif path == "/api/status":
                self._json(_engine_status(db_path))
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
                self.send_header("Content-Disposition", 'attachment; filename="agentguard-historia-skanow.json"')
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)
            elif path == "/api/scans":
                with Storage(db_path) as db:
                    scans = db.list_scans()
                self._json([{"id": s.id, "target": s.target, "created_at": s.created_at,
                             "real": s.real_count, "total": s.finding_count, "mode": s.mode} for s in scans])
            elif m := re.fullmatch(r"/api/scans/(\d+)/report\.html", path):
                with Storage(db_path) as db:
                    html = _scan_report_html(db, int(m.group(1)))
                if html is None:
                    self._json({"error": "Nie ma takiego skanu."}, 404)
                else:
                    self._send(200, html.encode(), "text/html; charset=utf-8")
            elif m := re.fullmatch(r"/api/scans/(\d+)", path):
                with Storage(db_path) as db:
                    data = scan_to_json(db, int(m.group(1)))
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
                    return self._json(_engine_status(db_path), 200)
                except ScanError as error:
                    return self._json({"error": str(error)}, 500)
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
                return self._json({"deleted_count": len(ids)}, 200)
            if m := re.fullmatch(r"/api/scans/(\d+)", path):
                scan_id = int(m.group(1))
                with Storage(db_path) as db:
                    deleted = db.delete_scan(scan_id)
                return self._json({"deleted": scan_id}, 200) if deleted else self._json({"error": "Nie ma takiego skanu."}, 404)
            self._json({"error": "Nie znaleziono."}, 404)

    return Handler


APP_SHORT_NAME = "AgentGuard"
APP_FULL_NAME = (
    "Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych "
    "z wykorzystaniem architektury wieloagentowej."
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="alert-scanner-web", description=f"{APP_SHORT_NAME} — {APP_FULL_NAME}")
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
