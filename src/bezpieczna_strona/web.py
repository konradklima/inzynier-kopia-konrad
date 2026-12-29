"""The panel: a small HTTP server on this computer that runs scans and shows their results.

    bezpieczna-strona-web --port 9000 --db scans.db
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import json
import re
import threading
from datetime import UTC, datetime, timedelta
from functools import cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from bezpieczna_strona import docker_status, ml_service, scan_view
from bezpieczna_strona.addresses import InvalidAddress, clean_sections, normalize_address
from bezpieczna_strona.docker_env import ScanError, ensure_docker_ready, start_docker_in_background
from bezpieczna_strona.domain import Verdict
from bezpieczna_strona.domain_check import DomainCheckFailed, check_domain
from bezpieczna_strona.notifications import send_notification
from bezpieczna_strona.scan_job import Recheck, ScanJob, recheck_request
from bezpieczna_strona.scan_pdf_data import MAX_PDF_BYTES, InvalidScanPdf, parse_scan_pdf
from bezpieczna_strona.site_map import DiscoveryError, discover_sections
from bezpieczna_strona.site_watch import EVERY_DAYS, SiteWatch
from bezpieczna_strona.storage import Storage, Watch
from bezpieczna_strona.web_icons import FAVICON_ICO, FAVICON_PNG, FAVICON_SVG
from bezpieczna_strona.web_page import PAGE
from bezpieczna_strona.zap_plan import ScanMode, ScanRequest

PANEL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
APP_SHORT_NAME = "Bezpieczna Strona"
APP_FULL_NAME = (
    "Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych "
    "z wykorzystaniem architektury wieloagentowej."
)
_MAX_JSON_BYTES = 64 * 1024
_HTML = "text/html; charset=utf-8"
_JSON = "application/json; charset=utf-8"
# The same headers our audit expects from other sites.
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
}


class BadRequest(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


_MAX_ATTACK_MINUTES = 240


def _optional_number(raw, name: str, highest: int) -> int | None:
    if raw in (None, "", 0, "0"):
        return None
    try:
        number = int(raw)
    except (TypeError, ValueError):
        raise BadRequest("Nieprawidłowe dane skanu.") from None
    if not 1 <= number <= highest:
        raise BadRequest(f"{name} musi mieścić się w przedziale 1–{highest}.")
    return number


def scan_request(body: dict) -> ScanRequest:
    """The form from the panel, checked."""
    target = normalize_address(body.get("url", ""))
    target, sections = clean_sections(body.get("sections"), target)
    try:
        mode = ScanMode(body.get("mode", "baseline"))
    except ValueError:
        raise BadRequest("Nieprawidłowe dane skanu.") from None
    request = ScanRequest(
        target=target,
        mode=mode,
        ajax=bool(body.get("ajax")),
        spider_minutes=_optional_number(body.get("spider_minutes"), "Limit czasu", 60),
        attack_minutes=_optional_number(body.get("max_scan_minutes"), "Limit czasu", _MAX_ATTACK_MINUTES),
        sections=sections,
        depth=_optional_number(body.get("depth"), "Głębokość", 10),
    )
    if body.get("consent") is not True:
        raise BadRequest("Potwierdź, że strona należy do Ciebie albo masz zgodę jej właściciela.")
    return request


def engine_status(db_path: str, *, fresh: bool = False) -> dict:
    with Storage(db_path) as db:
        scans = db.list_scans()
    return {
        **docker_status.docker_status(fresh=fresh),
        "db_path": db_path,
        "scans_count": len(scans),
        "findings_count": sum(scan.finding_count for scan in scans),
        "ml_ready": ml_service.get_classifier() is not None,
    }


def _hostname(host_header: str) -> str | None:
    try:
        return urlsplit("//" + host_header).hostname
    except ValueError:
        return None


@cache
def _packed_page() -> bytes:
    return gzip.compress(PAGE.encode())


class PanelHandler(BaseHTTPRequestHandler):
    """`make_handler` fills in the class attributes."""

    db_path: str
    job: ScanJob
    allowed_hosts: frozenset[str] | None

    def log_message(self, *args) -> None:
        pass

    def do_GET(self) -> None:
        self._answer("GET")

    def do_POST(self) -> None:
        self._answer("POST")

    def do_DELETE(self) -> None:
        self._answer("DELETE")

    def _answer(self, method: str) -> None:
        try:
            self._reject_foreign_requests(changes_data=method != "GET")
            path = urlsplit(self.path).path
            for route_method, pattern, action in _ROUTES:
                match = re.fullmatch(pattern, path) if route_method == method else None
                if match:
                    return action(self, *(int(number) for number in match.groups()))
            raise BadRequest("Nie znaleziono.", 404)
        except BadRequest as error:
            self._json({"error": str(error)}, error.status)
        except InvalidAddress as error:
            self._json({"error": str(error)}, 400)

    def _reject_foreign_requests(self, changes_data: bool) -> None:
        """Odrzuca żądania, które przeglądarka wysłała na polecenie obcej strony.

        Panel słucha tylko na tym komputerze, ale każda otwarta w przeglądarce strona może
        wysłać do niego żądanie. Bez tej kontroli mogłaby zlecić skan albo usunąć wyniki.
        Host chroni przed DNS rebinding, a Origin przed CSRF.
        """
        host = self.headers.get("Host", "")
        if self.allowed_hosts is not None and host and _hostname(host) not in self.allowed_hosts:
            raise BadRequest("Nieznany adres panelu.", 403)
        origin = self.headers.get("Origin")
        if changes_data and origin and urlsplit(origin).netloc != host:
            raise BadRequest("Żądanie z innej strony zostało odrzucone.", 403)

    def _send(self, body: bytes, content_type: str, status: int = 200, *, packed: bytes = b"", filename: str = "") -> None:
        accepts_gzip = "gzip" in self.headers.get("Accept-Encoding", "").lower()
        is_text = content_type.startswith(("text/", "application/json", "image/svg+xml"))
        headers = {"Content-Type": content_type, "Cache-Control": "no-store", **_SECURITY_HEADERS}
        if accepts_gzip and is_text and len(body) >= 1024:
            body = packed or gzip.compress(body, compresslevel=6)
            headers.update({"Content-Encoding": "gzip", "Vary": "Accept-Encoding"})
        if filename:
            headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        headers["Content-Length"] = str(len(body))
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload, status: int = 200) -> None:
        self._send(json.dumps(payload, ensure_ascii=False).encode(), _JSON, status)

    def _read_body(self, content_type: str, limit: int) -> bytes:
        """Obca strona może bez pytania wysłać tylko formularz albo zwykły tekst.

        Każdy inny typ wymaga zgody serwera (preflight CORS), której ten panel nigdy nie daje.
        """
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != content_type:
            raise BadRequest(f"Dane muszą być typu {content_type}.", 415)
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            raise BadRequest("Nieprawidłowy rozmiar danych.") from None
        if not 0 <= length <= limit:
            raise BadRequest("Za duża ilość danych.", 413)
        return self.rfile.read(length)

    def _read_json(self) -> dict:
        try:
            body = json.loads(self._read_body("application/json", _MAX_JSON_BYTES) or b"{}")
        except ValueError:
            raise BadRequest("Nieprawidłowe dane.") from None
        if not isinstance(body, dict):
            raise BadRequest("Nieprawidłowe dane.")
        return body

    def _wants_fresh(self) -> bool:
        return parse_qs(urlsplit(self.path).query).get("fresh", ["0"])[0] in ("1", "true", "yes")

    # Pages and icons

    def page(self) -> None:
        self._send(PAGE.encode(), _HTML, packed=_packed_page())

    def icon_ico(self) -> None:
        self._send(FAVICON_ICO, "image/x-icon")

    def icon_png(self) -> None:
        self._send(FAVICON_PNG, "image/png")

    def icon_svg(self) -> None:
        self._send(FAVICON_SVG, "image/svg+xml; charset=utf-8")

    # Settings

    def status(self) -> None:
        self._json(engine_status(self.db_path, fresh=self._wants_fresh()))

    def start_docker(self) -> None:
        try:
            ensure_docker_ready()
        except ScanError as error:
            raise BadRequest(str(error), 500) from None
        docker_status.forget_docker_status()
        self._json(engine_status(self.db_path, fresh=True))

    def notify(self) -> None:
        body = self._read_json()
        title = str(body.get("title") or APP_SHORT_NAME)
        message = str(body.get("body") or "Powiadomienia systemowe są aktywne.")
        self._json({"sent": send_notification(title, message)})

    # Running a scan

    def job_state(self) -> None:
        self._json(self.job.snapshot())

    def discover(self) -> None:
        """Szybkie (bez ataków) wyszukanie działów strony do wyboru przed skanem."""
        target = normalize_address(self._read_json().get("url", ""))
        try:
            self._json(discover_sections(target))
        except DiscoveryError as error:
            raise BadRequest(str(error), 502) from None

    def start_scan(self) -> None:
        request = scan_request(self._read_json())
        if not self.job.start(request):
            raise BadRequest("Inny skan jest jeszcze w toku.", 409)
        self._json({"target": request.target}, 202)

    def cancel_scan(self) -> None:
        if not self.job.cancel():
            raise BadRequest("Żaden skan nie jest obecnie uruchomiony.", 409)
        self._json({"cancelled": True})

    def recheck(self, scan_id: int, rank: int) -> None:
        self._read_json()
        with Storage(self.db_path) as db:
            summary = scan_view.find_summary(db, scan_id)
            findings = db.load_findings(scan_id) if summary else []
        finding = next((finding for finding in findings if finding.rank == rank), None)
        if finding is None:
            raise BadRequest("Nie ma takiego problemu.", 404)
        request = recheck_request(
            summary.target, summary.mode, finding, ajax=bool((summary.options or {}).get("ajax"))
        )
        if not self.job.start_recheck(request, Recheck(scan_id, finding)):
            raise BadRequest("Inny skan jest jeszcze w toku.", 409)
        self._json({"target": request.target}, 202)

    # Saved scans

    def list_scans(self) -> None:
        with Storage(self.db_path) as db:
            self._json(scan_view.scan_list_to_json(db))

    def list_watches(self) -> None:
        with Storage(self.db_path) as db:
            watches = db.watches()
        self._json([
            {"target": watch.target, "every_days": watch.every_days, "next_at": watch.next_at.isoformat(),
             "problem": watch.problem}
            for watch in watches
        ])

    def set_watch(self) -> None:
        """Turns the automatic checks of an already scanned site on, or off with `every_days` 0."""
        body = self._read_json()
        target, every_days = body.get("target"), body.get("every_days")
        if every_days not in (0, *EVERY_DAYS):
            raise BadRequest("Nieprawidłowa częstotliwość.")
        with Storage(self.db_path) as db:
            if not isinstance(target, str) or db.latest_scan_id(target) is None:
                raise BadRequest("Najpierw zrób zwykły skan tej strony.", 404)
            if not every_days:
                db.delete_watch(target)
            elif body.get("consent") is not True:
                raise BadRequest("Potwierdź, że strona należy do Ciebie albo masz zgodę jej właściciela.")
            else:
                db.save_watch(Watch(target, every_days, datetime.now(UTC) + timedelta(days=every_days)))
        self.list_watches()

    def check_domain(self, scan_id: int) -> None:
        self._read_json()
        with Storage(self.db_path) as db:
            target = _found(db.scan_target(scan_id))
            try:
                result = check_domain(target)
            except DomainCheckFailed as error:
                raise BadRequest(str(error), 502) from None
            db.save_domain_check(target, result)
        scan_view.forget_scans()
        self._json(result)

    def show_scan(self, scan_id: int) -> None:
        self._json(_found(scan_view.cached_scan_json(self.db_path, scan_id)))

    def report_html(self, scan_id: int) -> None:
        with Storage(self.db_path) as db:
            self._send(_found(scan_view.scan_report_html(db, scan_id)).encode(), _HTML)

    def report_pdf(self, scan_id: int) -> None:
        with Storage(self.db_path) as db:
            content, filename = _found(scan_view.scan_report_pdf(db, scan_id))
        self._send(content, "application/pdf", filename=filename)

    def export_scans(self) -> None:
        with Storage(self.db_path) as db:
            scans = [scan_view.scan_to_json(db, scan.id) for scan in db.list_scans()]
        export = {"exported_at": datetime.now().isoformat(timespec="seconds"), "scans": scans}
        content = json.dumps(export, ensure_ascii=False, indent=2).encode()
        self._send(content, _JSON, filename="bezpieczna-strona-historia-skanow.json")

    def import_pdf(self) -> None:
        content = self._read_body("application/pdf", MAX_PDF_BYTES)
        try:
            scan = parse_scan_pdf(content)
        except InvalidScanPdf as error:
            raise BadRequest(str(error)) from None
        with Storage(self.db_path) as db:
            existing = db.find_duplicate_scan(scan.target, scan.findings, scan.mode, created_at=scan.created_at)
            scan_id = existing or db.save_scan(
                scan.target, scan.findings, scan.mode,
                created_at=scan.created_at, duration_sec=scan.duration_sec, options=scan.options,
            )
        scan_view.forget_scans()
        self._json(
            {
                "scan_id": scan_id,
                "target": scan.target,
                "mode": scan.mode,
                "real_count": sum(finding.verdict == Verdict.REAL for finding in scan.findings),
                "total_count": len(scan.findings),
                "duplicate": existing is not None,
            },
            200 if existing else 201,
        )

    def delete_scan(self, scan_id: int) -> None:
        with Storage(self.db_path) as db:
            if not db.delete_scan(scan_id):
                raise BadRequest("Nie ma takiego skanu.", 404)
        scan_view.forget_scans()
        self._json({"deleted": scan_id})

    def delete_all_scans(self) -> None:
        with Storage(self.db_path) as db:
            deleted = sum(db.delete_scan(scan.id) for scan in db.list_scans())
        scan_view.forget_scans()
        self._json({"deleted_count": deleted})


def _found(result):
    if result is None:
        raise BadRequest("Nie ma takiego skanu.", 404)
    return result


_ROUTES = (
    ("GET", r"/", PanelHandler.page),
    ("GET", r"/favicon\.ico", PanelHandler.icon_ico),
    ("GET", r"/(?:favicon|apple-touch-icon|apple-touch-icon-precomposed)\.png", PanelHandler.icon_png),
    ("GET", r"/favicon\.svg", PanelHandler.icon_svg),
    ("GET", r"/api/status", PanelHandler.status),
    ("POST", r"/api/docker/start", PanelHandler.start_docker),
    ("POST", r"/api/notify", PanelHandler.notify),
    ("GET", r"/api/job", PanelHandler.job_state),
    ("POST", r"/api/discover", PanelHandler.discover),
    ("POST", r"/api/scan", PanelHandler.start_scan),
    ("POST", r"/api/scan/cancel", PanelHandler.cancel_scan),
    ("POST", r"/api/scans/(\d+)/findings/(\d+)/recheck", PanelHandler.recheck),
    ("POST", r"/api/scans/(\d+)/domain", PanelHandler.check_domain),
    ("GET", r"/api/watches", PanelHandler.list_watches),
    ("POST", r"/api/watches", PanelHandler.set_watch),
    ("GET", r"/api/scans", PanelHandler.list_scans),
    ("GET", r"/api/scans/export", PanelHandler.export_scans),
    ("POST", r"/api/scans/import-pdf", PanelHandler.import_pdf),
    ("GET", r"/api/scans/(\d+)", PanelHandler.show_scan),
    ("GET", r"/api/scans/(\d+)/report\.html", PanelHandler.report_html),
    ("GET", r"/api/scans/(\d+)/report\.pdf", PanelHandler.report_pdf),
    ("DELETE", r"/api/scans", PanelHandler.delete_all_scans),
    ("DELETE", r"/api/scans/(\d+)", PanelHandler.delete_scan),
)


def make_handler(
    db_path: str, job: ScanJob, allowed_hosts: frozenset[str] | None = PANEL_HOSTS
) -> type[PanelHandler]:
    """`allowed_hosts=None` wyłącza sprawdzanie nagłówka Host (panel udostępniony w sieci)."""
    return type("Handler", (PanelHandler,), {"db_path": db_path, "job": job, "allowed_hosts": allowed_hosts})


def _warm_up(reports_dir: str) -> None:
    """Fills the caches, so that the first visit does not wait."""
    docker_status.ask_docker()
    with contextlib.suppress(Exception):
        ml_service.train_if_missing(reports_dir)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bezpieczna-strona-web", description=f"{APP_SHORT_NAME}. {APP_FULL_NAME}")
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
    threading.Thread(target=_warm_up, args=(args.reports_dir,), daemon=True).start()
    job = ScanJob(args.db, Path(args.reports_dir), on_saved=scan_view.forget_scans, owner=f"panel-{args.port}")
    SiteWatch(args.db, job).start()
    allowed_hosts = PANEL_HOSTS if args.host in PANEL_HOSTS else None
    server = ThreadingHTTPServer((args.host, args.port), make_handler(args.db, job, allowed_hosts))
    print(f"{APP_SHORT_NAME}. {APP_FULL_NAME}")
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
