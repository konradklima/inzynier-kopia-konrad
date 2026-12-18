import io
import json
import pytest
from bezpieczna_strona.domain import Confidence, Finding, Instance, Location, Severity, Verdict
from bezpieczna_strona.storage import Storage
from bezpieczna_strona.web import InvalidAddress, ScanJob, make_handler, normalize_address, scan_to_json


def _request(handler_cls, method: str, path: str, headers: dict | None = None,
             body: bytes = b"") -> tuple[int, dict]:
    """Wywołuje handler bez prawdziwego gniazda sieciowego."""
    handler = handler_cls.__new__(handler_cls)
    handler.path = path
    handler.headers = {"Content-Length": str(len(body)), **(headers or {})}
    handler.rfile = io.BytesIO(body)
    handler.wfile = io.BytesIO()
    statuses = []
    handler.send_response = statuses.append
    handler.send_header = lambda *args: None
    handler.end_headers = lambda: None
    getattr(handler, f"do_{method}")()
    return statuses[0], json.loads(handler.wfile.getvalue().decode("utf-8"))


@pytest.mark.parametrize("raw, expected", [
    ("przyklad.pl", "http://przyklad.pl"),
    ("  https://moja-strona.com/sklep  ", "https://moja-strona.com/sklep"),
    ("localhost:3000", "http://host.docker.internal:3000"),
    ("http://127.0.0.1:8080/app", "http://host.docker.internal:8080/app"),
])
def test_normalize_address(raw, expected):
    assert normalize_address(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "ftp://example.com", "http://", "example.com:99999"])
def test_normalize_address_rejects_bad_input(raw):
    with pytest.raises(InvalidAddress):
        normalize_address(raw)


def test_delete_scan_via_storage_and_api(tmp_path):
    db_path = tmp_path / "test.db"
    finding = Finding(
        rule_id="40018",
        name="SQL Injection",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(uri="http://example.com/search", param="q"),
        instances=(Instance(location=Location(uri="http://example.com/search", param="q")),),
        verdict=Verdict.REAL,
        rank=1,
    )
    with Storage(db_path) as db:
        scan_id = db.save_scan("http://example.com", [finding])

    handler_cls = make_handler(str(db_path), ScanJob(str(db_path), tmp_path))

    status, body = _request(handler_cls, "DELETE", f"/api/scans/{scan_id}")
    assert status == 200 and body == {"deleted": scan_id}

    status_missing, _ = _request(handler_cls, "DELETE", f"/api/scans/{scan_id}")
    assert status_missing == 404

    with Storage(db_path) as db:
        assert db.list_scans() == []
        assert db.load_findings(scan_id) == []


SCAN_BODY = json.dumps({"url": "example.com", "mode": "baseline", "consent": True}).encode()
PANEL = "127.0.0.1:8000"


def _job_that_records(tmp_path) -> tuple[ScanJob, list]:
    job = ScanJob(str(tmp_path / "test.db"), tmp_path)
    started = []
    job.start = lambda target, mode, ajax, **limits: started.append(target) or True
    return job, started


def test_scan_request_from_the_panel_is_accepted(tmp_path):
    job, started = _job_that_records(tmp_path)
    headers = {"Content-Type": "application/json", "Host": PANEL, "Origin": f"http://{PANEL}"}
    status, _ = _request(make_handler(str(tmp_path / "test.db"), job), "POST", "/api/scan", headers, SCAN_BODY)
    assert status == 202 and started == ["http://example.com"]


@pytest.mark.parametrize("headers, expected", [
    ({"Content-Type": "text/plain", "Host": PANEL}, 415),
    ({"Content-Type": "application/json", "Host": PANEL, "Origin": "https://zla-strona.pl"}, 403),
    ({"Content-Type": "application/json", "Host": "zla-strona.pl:8000"}, 403),
])
def test_scan_request_from_another_site_is_rejected(tmp_path, headers, expected):
    job, started = _job_that_records(tmp_path)
    status, _ = _request(make_handler(str(tmp_path / "test.db"), job), "POST", "/api/scan", headers, SCAN_BODY)
    assert status == expected and started == []


def test_foreign_host_name_cannot_read_scans(tmp_path):
    handler_cls = make_handler(str(tmp_path / "test.db"), ScanJob(str(tmp_path / "test.db"), tmp_path))
    status, _ = _request(handler_cls, "GET", "/api/scans", {"Host": "zla-strona.pl:8000"})
    assert status == 403


def test_another_site_cannot_start_docker(tmp_path):
    handler_cls = make_handler(str(tmp_path / "test.db"), ScanJob(str(tmp_path / "test.db"), tmp_path))
    status, _ = _request(handler_cls, "POST", "/api/docker/start", {"Host": PANEL, "Origin": "https://zla-strona.pl"})
    assert status == 403


def _finding(rule_id: str, severity: Severity, verdict: Verdict, rank: int | None, uri: str,
             evidence: str = "") -> Finding:
    location = Location(uri=uri)
    return Finding(rule_id=rule_id, name=f"rule {rule_id}", severity=severity, confidence=Confidence.MEDIUM,
                   location=location, instances=(Instance(location=location, evidence=evidence),),
                   verdict=verdict, rank=rank, occurrences=1)


def test_scan_json_compares_with_the_previous_scan_of_the_same_site(tmp_path):
    sqli = _finding("40018", Severity.HIGH, Verdict.REAL, 1, "http://a.pl/szukaj", evidence="SQL  syntax\n error")
    xss = _finding("40012", Severity.HIGH, Verdict.REAL, 2, "http://a.pl/komentarz")
    info = _finding("10096", Severity.INFO, Verdict.NOISE, None, "http://a.pl/")
    with Storage(tmp_path / "test.db") as db:
        first = db.save_scan("http://a.pl", [sqli], "baseline")
        db.save_scan("http://inna.pl", [xss])
        latest = db.save_scan("http://a.pl", [sqli, xss, info], "full")
        data = scan_to_json(db, latest)
        oldest = scan_to_json(db, first)

    assert data["total_alerts"] == 3
    assert data["unique_paths_count"] == 3
    assert [(f["rule_id"], f["is_new"]) for f in data["real"]] == [("40018", False), ("40012", True)]
    assert data["real"][0]["places"][0]["evidence"] == "SQL syntax error"
    assert data["filtered"][0]["reason"] == "informacyjne, samo w sobie nie jest zagrożeniem"
    assert data["previous"]["id"] == first
    assert [scan["id"] for scan in data["history"]] == [first, latest]
    assert oldest["previous"] is None and oldest["real"][0]["is_new"] is None
    assert (data["mode"], oldest["mode"]) == ("full", "baseline")
    # Starszy skan widzi też nowsze skany tej strony, żeby dało się do nich wrócić.
    assert oldest["latest_id"] == latest and [scan["id"] for scan in oldest["history"]] == [first, latest]


def test_storage_adds_the_mode_column_to_an_old_database(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as raw:
        raw.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, created_at TEXT NOT NULL)")
        raw.execute("INSERT INTO scans (target, created_at) VALUES ('http://a.pl', '2026-12-01T10:00:00+00:00')")
    with Storage(path) as db:
        db.save_scan("http://a.pl", [], "focused")
        assert [s.mode for s in db.list_scans()] == ["focused", None]


def test_cancel_returns_409_when_no_scan_is_running(tmp_path):
    handler_cls = make_handler(str(tmp_path / "test.db"), ScanJob(str(tmp_path / "test.db"), tmp_path))
    status, _ = _request(handler_cls, "POST", "/api/scan/cancel", {"Host": PANEL, "Origin": f"http://{PANEL}"})
    assert status == 409


def test_another_site_cannot_cancel_a_scan(tmp_path):
    handler_cls = make_handler(str(tmp_path / "test.db"), ScanJob(str(tmp_path / "test.db"), tmp_path))
    status, _ = _request(handler_cls, "POST", "/api/scan/cancel", {"Host": PANEL, "Origin": "https://zla-strona.pl"})
    assert status == 403


def test_running_scan_can_be_cancelled_via_api(tmp_path, monkeypatch):
    import threading
    import time
    from bezpieczna_strona import web as web_mod
    from bezpieczna_strona.scanner import ScanCancelled, ScanMode

    started = threading.Event()
    cancelled_seen = threading.Event()

    def fake_run_zap_scan(target, report_path, mode, **kwargs):
        started.set()
        cancel_event = kwargs.get("cancel_event")
        assert cancel_event is not None
        assert cancel_event.wait(timeout=3.0)
        cancelled_seen.set()
        raise ScanCancelled("Przerwano")

    monkeypatch.setattr(web_mod, "run_zap_scan", fake_run_zap_scan)
    db_path = tmp_path / "test.db"
    job = ScanJob(str(db_path), tmp_path)
    assert job.start("http://example.com", ScanMode.BASELINE, False)
    assert started.wait(timeout=2.0)

    handler_cls = make_handler(str(db_path), job)
    status, body = _request(handler_cls, "POST", "/api/scan/cancel", {"Host": PANEL, "Origin": f"http://{PANEL}"})
    assert status == 200 and body == {"cancelled": True}
    assert cancelled_seen.wait(timeout=2.0)

    for _ in range(30):
        if job.snapshot()["state"] == "cancelled":
            break
        time.sleep(0.05)
    assert job.snapshot()["state"] == "cancelled"
    with Storage(db_path) as db:
        assert db.list_scans() == []


@pytest.mark.parametrize("path, prefix", [
    ("/favicon.png", b"\x89PNG\r\n\x1a\n"),
    ("/apple-touch-icon.png", b"\x89PNG\r\n\x1a\n"),
    ("/favicon.ico", b"\x00\x00\x01\x00"),
    ("/favicon.svg", b"<svg"),
])
def test_favicon_endpoints_serve_shield_icon(tmp_path, path, prefix):
    handler_cls = make_handler(str(tmp_path / "test.db"), ScanJob(str(tmp_path / "test.db"), tmp_path))
    handler = handler_cls.__new__(handler_cls)
    handler.path = path
    handler.headers = {"Host": PANEL}
    handler.wfile = io.BytesIO()
    statuses = []
    handler.send_response = statuses.append
    handler.send_header = lambda *args: None
    handler.end_headers = lambda: None
    handler.do_GET()
    assert statuses == [200]
    assert handler.wfile.getvalue().startswith(prefix)


@pytest.mark.parametrize("line, expected", [
    ("2026-12-03 23:34:00,000 Starting ZAP", "Uruchamianie silnika skanowania…"),
    ("2026-12-03 23:34:12,000 ZAP Version 2.17.0", "Połączono ze skanerem — łączenie ze stroną…"),
    ("Using the Automation Framework", "Połączono ze skanerem — łączenie ze stroną…"),
    ("Job spider started", "Szukanie podstron i linków…"),
    ("Spider http://host.docker.internal:3000", "Szukanie podstron i linków…"),
    ("Spider progress %: 42", "Szukanie podstron (42%)…"),
    ("Job spider found 18 URLs", "Znaleziono 18 podstron — analiza nagłówków…"),
    ("Client Spider progress %: 55", "Sprawdzanie dynamicznych zakładek (55%)…"),
    ("Ajax Spider running, found urls: 28", "Sprawdzanie zakładek AJAX (28 stron)…"),
    ("Job spiderAjax started", "Sprawdzanie dynamicznych zakładek (AJAX)…"),
    ("Job passiveScan-wait started", "Analiza nagłówków, ciasteczek i konfiguracji…"),
    ("Records to passive scan : 7", "Analiza odpowiedzi serwera (pozostało 7)…"),
    ("Job activeScan started", "Testowanie formularzy i podatności…"),
    ("Active Scan progress %: 65", "Testowanie podatności (65%)…"),
    ("Running rule: SQL Injection", "Testowanie ochrony bazy danych (SQL)…"),
    ("Running rule: Cross Site Scripting (Reflected)", "Testowanie ochrony przed skryptami (XSS)…"),
    ("Reading 100 alerts from 0", "Zbieranie wykrytych ostrzeżeń…"),
    ("Job report started", "Generowanie raportu ze skanu…"),
    ("PASS: Cookie No HttpOnly Flag [10010]", "Generowanie raportu ze skanu…"),
    ("just some unrelated log line", None),
])
def test_parse_zap_progress_maps_live_stages(line, expected):
    from bezpieczna_strona.scanner import parse_zap_progress
    assert parse_zap_progress(line) == expected


def test_pdf_export_and_import_round_trip(tmp_path):
    sqli = _finding("40018", Severity.HIGH, Verdict.REAL, 1, "http://sklep.pl/szukaj?q=1", evidence="SQL syntax")
    info = _finding("10096", Severity.INFO, Verdict.NOISE, None, "http://sklep.pl/")
    db_src = tmp_path / "src.db"
    with Storage(db_src) as db:
        src_id = db.save_scan("http://sklep.pl", [sqli, info], "focused", created_at="2026-12-03T12:00:00+00:00")

    src_handler_cls = make_handler(str(db_src), ScanJob(str(db_src), tmp_path))
    h = src_handler_cls.__new__(src_handler_cls)
    h.path = f"/api/scans/{src_id}/report.pdf"
    h.headers = {"Host": PANEL}
    h.wfile = io.BytesIO()
    statuses = []
    h.send_response = statuses.append
    h.send_header = lambda *args: None
    h.end_headers = lambda: None
    h.do_GET()
    pdf_bytes = h.wfile.getvalue()
    assert statuses == [200]
    assert pdf_bytes.startswith(b"%PDF-1.4")

    # Import do zupełnie nowej, pustej bazy SQLite
    db_dst = tmp_path / "dst.db"
    dst_handler_cls = make_handler(str(db_dst), ScanJob(str(db_dst), tmp_path))
    status, body = _request(
        dst_handler_cls,
        "POST",
        "/api/scans/import-pdf",
        {"Content-Type": "application/pdf", "Host": PANEL, "Origin": f"http://{PANEL}"},
        pdf_bytes,
    )
    assert status == 201
    assert body["target"] == "http://sklep.pl"
    assert body["mode"] == "focused"
    assert body["real_count"] == 1
    assert body["total_count"] == 2

    with Storage(db_dst) as db:
        data = scan_to_json(db, body["scan_id"])
    assert data["target"] == "http://sklep.pl"
    assert data["mode"] == "focused"
    assert data["created_at"] == "2026-12-03T12:00:00+00:00"
    assert data["real"][0]["rule_id"] == "40018"
    assert data["real"][0]["places"][0]["evidence"] == "SQL syntax"
    assert len(data["filtered"]) == 1
    assert body["duplicate"] is False

    # Ponowny import tego samego PDF-a do tej samej bazy nie tworzy duplikatu
    status_dup, body_dup = _request(
        dst_handler_cls,
        "POST",
        "/api/scans/import-pdf",
        {"Content-Type": "application/pdf", "Host": PANEL, "Origin": f"http://{PANEL}"},
        pdf_bytes,
    )
    assert status_dup == 200
    assert body_dup["duplicate"] is True
    assert body_dup["scan_id"] == body["scan_id"]
    with Storage(db_dst) as db:
        assert len(db.list_scans()) == 1

    # Import PDF-a z powrotem do bazy źródłowej, w której ten skan już istnieje, też nie dubluje
    status_src_dup, body_src_dup = _request(
        src_handler_cls,
        "POST",
        "/api/scans/import-pdf",
        {"Content-Type": "application/pdf", "Host": PANEL, "Origin": f"http://{PANEL}"},
        pdf_bytes,
    )
    assert status_src_dup == 200
    assert body_src_dup["duplicate"] is True
    assert body_src_dup["scan_id"] == src_id
    with Storage(db_src) as db:
        assert len(db.list_scans()) == 1


def test_pdf_import_rejects_foreign_pdf_and_csrf(tmp_path):
    handler_cls = make_handler(str(tmp_path / "test.db"), ScanJob(str(tmp_path / "test.db"), tmp_path))
    fake_pdf = b"%PDF-1.4\n% zwykly plik pdf bez danych\n%%EOF\n"

    status_bad, body = _request(
        handler_cls,
        "POST",
        "/api/scans/import-pdf",
        {"Content-Type": "application/pdf", "Host": PANEL, "Origin": f"http://{PANEL}"},
        fake_pdf,
    )
    assert status_bad == 400 and "Bezpieczna Strona" in body["error"]

    status_ct, _ = _request(
        handler_cls,
        "POST",
        "/api/scans/import-pdf",
        {"Content-Type": "text/plain", "Host": PANEL, "Origin": f"http://{PANEL}"},
        fake_pdf,
    )
    assert status_ct == 415

    status_csrf, _ = _request(
        handler_cls,
        "POST",
        "/api/scans/import-pdf",
        {"Content-Type": "application/pdf", "Host": PANEL, "Origin": "https://zla-strona.pl"},
        fake_pdf,
    )
    assert status_csrf == 403


def test_imported_older_scan_is_ordered_chronologically_by_created_at(tmp_path):
    f1 = _finding("10038", Severity.MEDIUM, Verdict.REAL, 1, "http://pimex.pl/")
    f2 = _finding("40018", Severity.HIGH, Verdict.REAL, 2, "http://pimex.pl/a")
    with Storage(tmp_path / "test.db") as db:
        newer_id = db.save_scan("http://pimex.pl", [f1, f2], "full", created_at="2026-12-04T01:52:00+00:00")
        older_imported_id = db.save_scan("http://pimex.pl", [f1], "full", created_at="2026-12-03T23:14:00+00:00")

        ordered_ids = [s.id for s in db.list_scans()]
        assert ordered_ids == [newer_id, older_imported_id]

        newer_data = scan_to_json(db, newer_id)
        older_data = scan_to_json(db, older_imported_id)

    assert newer_data["latest_id"] == newer_id
    assert newer_data["previous"]["id"] == older_imported_id
    assert [s["id"] for s in newer_data["history"]] == [older_imported_id, newer_id]
    assert older_data["latest_id"] == newer_id
    assert older_data["previous"] is None
    assert [s["id"] for s in older_data["history"]] == [older_imported_id, newer_id]


def test_scan_to_json_reports_new_and_resolved_findings(tmp_path):
    f_stay = _finding("10038", Severity.MEDIUM, Verdict.REAL, 1, "http://pimex.pl/")
    f_gone = _finding("40018", Severity.HIGH, Verdict.REAL, 2, "http://pimex.pl/login")
    f_new = _finding("40012", Severity.HIGH, Verdict.REAL, 2, "http://pimex.pl/search")
    with Storage(tmp_path / "test.db") as db:
        first_id = db.save_scan("http://pimex.pl", [f_stay, f_gone], "full", created_at="2026-12-04T01:00:00+00:00")
        second_id = db.save_scan("http://pimex.pl", [f_stay, f_new], "full", created_at="2026-12-04T02:00:00+00:00")
        data = scan_to_json(db, second_id)

    assert data["previous"]["id"] == first_id
    assert [f["rule_id"] for f in data["real"] if f["is_new"]] == ["40012"]
    assert [f["rule_id"] for f in data["resolved"]] == ["40018"]


def test_confidence_block_has_no_scanner_certainty_caption():
    from bezpieczna_strona import web_page

    assert "showTrendDiff" in web_page.PAGE
    assert "Skaner jest pewny." not in web_page.PAGE
    assert "Skaner jest dość pewny." not in web_page.PAGE
    assert "Warto sprawdzić ręcznie." not in web_page.PAGE
    assert "requestNotificationPermission" in web_page.PAGE
    assert 'sw("notify",prefs.notify,notifDenied?"disabled":"")' not in web_page.PAGE
    assert "liveScanMetrics" in web_page.PAGE


def test_scan_job_tracks_step_progress_and_elapsed_time(tmp_path):
    from bezpieczna_strona.scanner import ScanMode

    job = ScanJob(str(tmp_path / "test.db"), tmp_path)
    with job._lock:
        job._run_id = 1
        job._mode = ScanMode.FULL
        job._started_ts = 1000.0
        job._stage_ts = 1000.0
        job._active_budget_sec = 600.0
        job._state = {"state": "running", "target": "http://example.test", "mode": "full", "step": 1, "total_steps": 5, "cancelling": False}
    job._set_status(1, "Testowanie formularzy i podatności…")
    snap = job.snapshot()
    assert snap["step"] == 4
    assert snap["total_steps"] == 5
    assert 42 <= snap["progress"] <= 99
    assert snap["elapsed_sec"] >= 0


def test_reports_include_scan_duration_and_user_options_and_preserve_on_pdf_import(tmp_path):
    from bezpieczna_strona import report_pdf
    from bezpieczna_strona.web import _scan_report_html, _scan_report_pdf

    f1 = _finding("40018", Severity.HIGH, Verdict.REAL, 1, "http://example.test/search")
    opts = {"ajax": True, "spider_minutes": 3, "max_scan_minutes": 20}
    with Storage(tmp_path / "test.db") as db:
        scan_id = db.save_scan(
            "http://example.test",
            [f1],
            "focused",
            duration_sec=255,
            options=opts,
        )
        html = _scan_report_html(db, scan_id)
        pdf_bytes, _ = _scan_report_pdf(db, scan_id)

    assert "4 min 15 s" in html
    assert "Dynamiczne zakładki (AJAX): Tak" in html
    assert "Limit szukania podstron: 3 min" in html
    assert "Limit czasu skanu: 20 min" in html

    imported = report_pdf.parse_scan_pdf(pdf_bytes)
    assert imported.duration_sec == 255
    assert imported.options == opts


def test_notify_endpoint_sends_system_notification_and_blocks_csrf(tmp_path, monkeypatch):
    from bezpieczna_strona import web as web_mod

    sent_calls = []
    monkeypatch.setattr(web_mod, "_send_os_notification", lambda t, m: (sent_calls.append((t, m)) or True))

    handler_cls = make_handler(str(tmp_path / "test.db"), ScanJob(str(tmp_path / "test.db"), tmp_path))
    status, body = _request(
        handler_cls,
        "POST",
        "/api/notify",
        {"Content-Type": "application/json", "Host": PANEL, "Origin": f"http://{PANEL}"},
        json.dumps({"title": "Bezpieczna Strona", "body": "Skan zakończony"}).encode("utf-8"),
    )
    assert status == 200
    assert body == {"sent": True}
    assert sent_calls == [("Bezpieczna Strona", "Skan zakończony")]

    # Z obcej domeny (CSRF) musi być odrzucone
    bad_status, _ = _request(
        handler_cls,
        "POST",
        "/api/notify",
        {"Content-Type": "application/json", "Host": PANEL, "Origin": "https://zla-strona.pl"},
        json.dumps({"title": "X", "body": "Y"}).encode("utf-8"),
    )
    assert bad_status == 403


def test_dashboard_responsive_and_toast_css():
    from bezpieczna_strona import web_page

    assert ".msg.info .msg-body{display:flex" not in web_page.PAGE
    assert ".msg.loading .msg-body{display:flex;align-items:center;gap:10px}" in web_page.PAGE
    assert ".agents-grid{\n  display:grid;\n  grid-template-columns:repeat(auto-fit,minmax(min(210px,100%),1fr));" in web_page.PAGE
    assert ".dash-split{\n  display:grid;\n  grid-template-columns:repeat(auto-fit,minmax(min(430px,100%),1fr));" in web_page.PAGE
    assert "openNewScan(current.target, current)" in web_page.PAGE
    assert "rescanHistoryItem(" in web_page.PAGE
    assert "Dlaczego model ML tak ocenił to zagrożenie" not in web_page.PAGE
    assert 'id="xai-card"' not in web_page.PAGE
    assert "conf-ml-meta" in web_page.PAGE
    assert ".rescan-pill svg{width:16px;height:16px;flex:none" in web_page.PAGE
    assert "Klasyfikator regułowy" not in web_page.PAGE
    assert "selectScanClassifier" not in web_page.PAGE
    assert 'id="mobile-menu-btn"' in web_page.PAGE
    assert 'id="nav-backdrop"' in web_page.PAGE
    assert "toggleMobileNav()" in web_page.PAGE
    assert "body::before{" in web_page.PAGE
    assert "Dostawca API animacji" not in web_page.PAGE
    assert "Klucz API użytkownika" not in web_page.PAGE
    assert "anim-api-key" not in web_page.PAGE
    assert "Zazaznacz" not in web_page.PAGE
    assert "Motyw kolorystyczny panelu" not in web_page.PAGE
    assert "Ustawienia wyglądu" not in web_page.PAGE
    assert "Ciemne szkło" not in web_page.PAGE
    assert "backdrop-filter:blur" not in web_page.PAGE
    assert "--inner-card-border" not in web_page.PAGE
    assert "class=\"score-svg\"" in web_page.PAGE
    assert "id=\"threat-list-wrap\"" in web_page.PAGE
    assert "_favCache" in web_page.PAGE

    from bezpieczna_strona.report_html import format_options_pl
    assert "Klasyfikator: Model ML (XAI)" in format_options_pl({"classifier": "ml"})


def test_ml_new_domain_features_detect_transport_and_header_on_non_page():
    from bezpieczna_strona.ml import dataset, features

    loc_sock = Location("http://t:3000/socket.io/?EIO=4&transport=polling")
    f_hdr = Finding("10021", "X-Content-Type-Options Header Missing", Severity.LOW, Confidence.MEDIUM, loc_sock)
    s_sock = dataset.Sample("juiceshop", "full", f_hdr, Instance(loc_sock))
    feat = features.extract(s_sock)
    assert feat["is_transport_path"] == 1.0
    assert feat["is_header_on_non_page"] == 1.0

    # Active SQLi attack on a static-like path must NOT be marked as passive header on non-page
    loc_atk = Location("http://t:3000/rest/products/search?q=1", "GET", "q")
    f_sqli = Finding("40018", "SQL Injection", Severity.HIGH, Confidence.HIGH, loc_atk, attack="' OR 1=1--")
    s_sqli = dataset.Sample("juiceshop", "full", f_sqli, Instance(loc_atk, attack="' OR 1=1--"))
    feat_sqli = features.extract(s_sqli)
    assert feat_sqli["is_transport_path"] == 0.0
    assert feat_sqli["is_header_on_non_page"] == 0.0


def test_status_ttl_cache_and_gzip_compression(tmp_path, monkeypatch):
    import gzip as gzip_mod
    import subprocess as sp
    from bezpieczna_strona import web as web_mod

    web_mod._invalidate_docker_status_cache()
    calls = []
    monkeypatch.setattr(web_mod, "find_docker", lambda: "C:/fake/docker.exe")

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return sp.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(web_mod.subprocess, "run", fake_run)
    handler_cls = make_handler(str(tmp_path / "test.db"), ScanJob(str(tmp_path / "test.db"), tmp_path))

    s1, b1 = _request(handler_cls, "GET", "/api/status", {"Host": PANEL})
    s2, b2 = _request(handler_cls, "GET", "/api/status", {"Host": PANEL})
    assert s1 == 200 and s2 == 200
    assert b1 == b2
    assert len(calls) == 2  # info + inspect tylko przy pierwszym żądaniu

    # Sprawdź gzip na GET /
    h = handler_cls.__new__(handler_cls)
    h.path = "/"
    h.headers = {"Host": PANEL, "Accept-Encoding": "gzip, deflate"}
    h.rfile = io.BytesIO()
    h.wfile = io.BytesIO()
    sent_headers = {}
    h.send_response = lambda *a: None
    h.send_header = lambda k, v: sent_headers.__setitem__(k.lower(), v)
    h.end_headers = lambda: None
    h.do_GET()
    assert sent_headers.get("content-encoding") == "gzip"
    decompressed = gzip_mod.decompress(h.wfile.getvalue()).decode("utf-8")
    assert "Bezpieczna Strona" in decompressed


def test_scan_job_runs_parallel_audit_and_cleans_temp_report(tmp_path, monkeypatch):
    import threading
    from bezpieczna_strona import web as web_mod
    from bezpieczna_strona.scanner import ScanMode

    events = []
    audit_started = threading.Event()

    def fake_audit(target):
        audit_started.set()
        events.append("audit")
        return [_finding("INZ-001", Severity.MEDIUM, Verdict.REAL, 1, target + "/")]

    def fake_run_zap(target, report_path, mode, **kwargs):
        assert audit_started.wait(timeout=2)
        report_path.write_text('{"site":[{"@name":"http://example.test","alerts":[]}]}', encoding="utf-8")
        events.append("zap")
        return report_path

    monkeypatch.setattr(web_mod, "audit_target", fake_audit)
    monkeypatch.setattr(web_mod, "run_zap_scan", fake_run_zap)

    job = ScanJob(str(tmp_path / "test.db"), tmp_path / "reports")
    job._run_id = 1
    cancel_ev = threading.Event()
    job._run(1, cancel_ev, "http://example.test", ScanMode.BASELINE, False)

    assert job.snapshot()["state"] == "done"
    assert set(events) == {"audit", "zap"}
    assert list((tmp_path / "reports").glob("zap-*.json")) == []


def test_ml_info_endpoint_and_storage_wal_indexes(tmp_path):
    db_path = tmp_path / "wal.db"
    with Storage(db_path) as db:
        mode = db._connection.execute("PRAGMA journal_mode").fetchone()[0]
        indexes = {row[1] for row in db._connection.execute("PRAGMA index_list(scans)")}
        f_indexes = {row[1] for row in db._connection.execute("PRAGMA index_list(findings)")}
        scan_id = db.save_scan(
            "http://example.test",
            [_finding("10038", Severity.MEDIUM, Verdict.REAL, 1, "http://example.test/main.js")],
            "baseline",
            options={"ajax": False, "classifier": "ml"},
        )
        data = scan_to_json(db, scan_id)

    assert str(mode).lower() == "wal"
    assert "idx_scans_target_created" in indexes
    assert "idx_findings_scan_verdict" in f_indexes
    assert "ml_summary" in data
    assert data["ml_summary"]["classifier_used"] == "ml"

    handler_cls = make_handler(str(db_path), ScanJob(str(db_path), tmp_path))
    status, info = _request(handler_cls, "GET", "/api/ml/info", {"Host": PANEL})
    assert status == 200
    assert "model_ready" in info and "algorithm" in info


def test_scan_json_cache_and_swr_status(tmp_path, monkeypatch):
    import time as time_mod
    from bezpieczna_strona import web as web_mod

    db_path = tmp_path / "cached.db"
    with Storage(db_path) as db:
        sid = db.save_scan(
            "http://example.test",
            [_finding("10038", Severity.MEDIUM, Verdict.REAL, 1, "http://example.test/")],
            "baseline",
            options={"ajax": False, "classifier": "ml"},
        )
    web_mod._invalidate_scan_cache()
    handler_cls = make_handler(str(db_path), ScanJob(str(db_path), tmp_path))
    s1, b1 = _request(handler_cls, "GET", f"/api/scans/{sid}", {"Host": PANEL})
    s2, b2 = _request(handler_cls, "GET", f"/api/scans/{sid}", {"Host": PANEL})
    assert s1 == 200 and s2 == 200
    assert b1 == b2

    # Expired Docker status cache should return stale immediately without calling sync probe
    stale = {
        "docker_found": True,
        "docker_path": "C:/fake/docker.exe",
        "docker_running": True,
        "zap_image_ready": True,
        "zap_image": "ghcr.io/zaproxy/zaproxy:stable",
    }
    web_mod._docker_status_cache = (time_mod.monotonic() - 120.0, stale)
    monkeypatch.setattr(web_mod, "_refresh_docker_status_bg", lambda: web_mod._invalidate_docker_status_cache())
    probe = web_mod._probe_docker_status(force=False)
    assert probe == stale
