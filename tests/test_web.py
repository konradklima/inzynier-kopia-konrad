import io
import json
import pytest
from alert_scanner.domain import Confidence, Finding, Instance, Location, Severity, Verdict
from alert_scanner.storage import Storage
from alert_scanner.web import InvalidAddress, ScanJob, make_handler, normalize_address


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
