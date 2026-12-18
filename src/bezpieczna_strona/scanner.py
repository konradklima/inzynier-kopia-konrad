"""Run OWASP ZAP in Docker against a live target.

Modes:
  baseline  zap-baseline.py, passive. Crawls the site and only inspects the responses
            (headers, cookies, leaked information). A few minutes, safe for any site.
  full      zap-full-scan.py, active with every attack rule. Slow (about 25 minutes on
            Juice Shop) and runs many tests that do not apply to the target.
  focused   ZAP Automation Framework plan, active but limited to the rules listed in
            catalog.py, with the crawl kept inside the target and time limits per rule.

Active modes send attacks. Run them only against sites you own or have written
permission to test (here: the local Juice Shop container).
"""

from __future__ import annotations
from collections.abc import Callable
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from enum import StrEnum
from pathlib import Path
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from bezpieczna_strona import catalog

# Defined before the functions because they are used as default argument values.
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
FOCUSED_SPIDER_MINUTES = 5
FOCUSED_AJAX_MINUTES = 8
FOCUSED_SCAN_MINUTES = 45
FULL_SPIDER_MINUTES = 8
FULL_AJAX_MINUTES = 12
FULL_SCAN_MINUTES = 90
# Skan wybranych działów: łączny limit szukania podstron i domyślna głębokość wchodzenia w dział.
SECTIONS_SPIDER_MINUTES = 3
DEFAULT_SECTION_DEPTH = 3
MAX_SECTIONS = 40

# Standard RFC/OWASP/CMS discovery endpoints seeded into ZAP's site tree so passive & active
# scanners automatically inspect them if present on the target.
_DISCOVERY_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/metrics",
    "/api-docs",
    "/swagger-ui.html",
    "/swagger.json",
    "/openapi.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/graphql",
    "/ftp",
    "/encryptionkeys",
    "/support/logs",
    "/passwords/",
    "/documents/",
    "/images/",
    "/admin",
    "/login",
    "/register",
    "/search",
    "/phpinfo.php",
    "/wp-json/wp/v2/users",
    "/xmlrpc.php",
    "/wp-login.php",
    "/readme.html",
    "/wp-content/debug.log",
    "/phpmyadmin/",
    "/adminer.php",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/actuator/mappings",
    "/actuator/beans",
    "/actuator/metrics",
    "/server-status",
    "/package.json",
    "/crossdomain.xml",
    "/health",
    "/status",
    "/api",
    "/api/v1",
    "/rest/products/search?q=test",
    "/rest/user/login",
    "/rest/admin/application-version",
    "/rest/admin/application-configuration",
    "/redirect?to=https://example.com",
    "/backup.zip",
    "/backup.sql",
    "/dump.sql",
    "/.env",
    "/.git/HEAD",
    "/.git/config",
    "/config.yml",
    "/web.config",
    "/wp-config.php.bak",
    "/README.md",
    "/CHANGELOG.md",
    "/info.php",
    "/setup.php",
    "/install.php",
    "/instructions.php",
    "/about.php",
    "/portal.php",
    "/login.php",
)
_OPENAPI_CANDIDATES: tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs/swagger.json",
    "/swagger/v1/swagger.json",
)
_STATIC_EXCLUDE_REGEX = (
    r".*\.(?:png|jpe?g|gif|ico|webp|avif|svg|cur|bmp|tiff?|woff2?|ttf|eot|css|map|mp4|mp3|wav|flac|webm|ogg|pdf)(?:\?.*)?$"
)
_TRANSPORT_EXCLUDE_REGEX = (
    r".*(?:/(?:socket\.io|sockjs-node|__webpack_hmr)(?:/|\?|$)|/(?:assets/)?i18n/[^/]+\.json(?:\?.*)?$).*"
)
_LOCAL_TEST_CONTAINERS: dict[int, str] = {
    3000: "bezpieczna-strona-juice-shop",
    4280: "bezpieczna-strona-dvwa",
    8080: "bezpieczna-strona-webgoat",
    8081: "bezpieczna-strona-bwapp",
}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "host.docker.internal", "::1"}


class ScanMode(StrEnum):
    BASELINE = "baseline"
    FULL = "full"
    FOCUSED = "focused"


def run_zap_scan(
    target: str,
    report_path: str | Path,
    mode: ScanMode = ScanMode.BASELINE,
    *,
    ajax: bool = False,
    spider_minutes: int | None = None,
    max_scan_minutes: int | None = None,
    sections: list[str] | None = None,
    max_depth: int | None = None,
    on_status: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> Path:
    """Run ZAP, wait for it to finish and copy the JSON report to `report_path`.

    `sections` (pełne adresy działów, np. https://uczelnia.pl/rekrutacja/) ogranicza skan
    tylko do tych działów; `max_depth` mówi, jak głęboko w nie wchodzić.

    The ZAP scripts exit with a non-zero code when they find warnings, so the exit
    code is not an error signal. A missing report file is.
    """
    docker, env = ensure_docker_ready(on_status=on_status, cancel_event=cancel_event)

    if cancel_event and cancel_event.is_set():
        raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")

    _cleanup_stale_zap_containers(docker, env)
    _reset_local_test_container(target, docker, env, on_status=on_status, cancel_event=cancel_event)

    if cancel_event and cancel_event.is_set():
        raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")

    if on_status:
        on_status("Uruchamianie środowiska skanowania…")

    container_name = f"bezpieczna-strona-zap-{uuid.uuid4().hex[:10]}"

    # A temp dir gives an ASCII-only path. Docker on Windows has trouble mounting
    # folders with non-ASCII names, and the project folder has one.
    with tempfile.TemporaryDirectory(prefix="bezpieczna-strona-zap-") as workdir:
        os.chmod(workdir, 0o777)  # ZAP runs as a different user inside the container
        use_plan = bool(sections)
        if mode in (ScanMode.FOCUSED, ScanMode.FULL) or use_plan:
            # Przy wybranych działach nie importujemy API z całej strony, żeby nie wyjść poza wybór.
            openapi_url = None if sections else _discover_openapi_url(target)
            graphql_url = None if sections else _discover_graphql_url(target)
            depth = max_depth or DEFAULT_SECTION_DEPTH
            if mode is ScanMode.FOCUSED:
                # --spider-minutes caps both spiders in focused mode.
                plan = build_focused_plan(
                    target,
                    ajax=ajax,
                    spider_minutes=spider_minutes or FOCUSED_SPIDER_MINUTES,
                    ajax_minutes=spider_minutes or FOCUSED_AJAX_MINUTES,
                    max_scan_minutes=max_scan_minutes or FOCUSED_SCAN_MINUTES,
                    openapi_url=openapi_url,
                    graphql_url=graphql_url,
                    sections=sections,
                    max_depth=depth if sections else 15,
                )
            elif mode is ScanMode.FULL:
                plan = build_full_plan(
                    target,
                    ajax=ajax,
                    spider_minutes=spider_minutes or FULL_SPIDER_MINUTES,
                    ajax_minutes=spider_minutes or FULL_AJAX_MINUTES,
                    max_scan_minutes=max_scan_minutes or FULL_SCAN_MINUTES,
                    openapi_url=openapi_url,
                    graphql_url=graphql_url,
                    sections=sections,
                    max_depth=depth if sections else 15,
                )
            else:
                plan = build_passive_plan(
                    target,
                    sections=sections or [target],
                    ajax=ajax,
                    spider_minutes=spider_minutes or SECTIONS_SPIDER_MINUTES,
                    ajax_minutes=spider_minutes or FOCUSED_AJAX_MINUTES,
                    max_depth=depth,
                )
            (Path(workdir) / _PLAN_FILE).write_text(plan, encoding="utf-8")
        command = build_docker_command(
            target, mode, workdir,
            ajax=ajax, spider_minutes=spider_minutes, max_scan_minutes=max_scan_minutes,
            container_name=container_name, use_plan=use_plan,
        )
        command[0] = docker
        try:
            returncode = _run_cancellable_docker(
                command, docker, env, container_name, cancel_event, on_status=on_status,
            )
        finally:
            _stop_container(docker, env, container_name)
        if cancel_event and cancel_event.is_set():
            raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
        if returncode == _DOCKER_ERROR_EXIT_CODE:
            raise ScanError(
                "Docker nie mógł uruchomić kontenera skanera (zobacz błąd Dockera powyżej). "
                "Uruchom ponownie Docker Desktop i sprawdź, czy jest wolne miejsce na dysku."
            )

        produced_report = Path(workdir) / _REPORT_FILE
        if not produced_report.exists():
            raise ScanError(
                f"Skaner zakończył działanie z kodem {returncode} i nie zapisał raportu. "
                "Sprawdź, czy kontener może połączyć się ze stroną "
                "(np. http://host.docker.internal:3000)."
            )
        report_path = Path(report_path)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(produced_report, report_path)
    return report_path


def _stop_container(docker: str, env: dict[str, str], container_name: str | None) -> None:
    if not container_name:
        return
    try:
        subprocess.run(
            [docker, "rm", "-f", container_name],
            env=env,
            capture_output=True,
            timeout=15,
            check=False,
            **_subprocess_no_window_kwargs(),
        )
    except (subprocess.TimeoutExpired, OSError):
        pass


def _cleanup_stale_zap_containers(docker: str, env: dict[str, str]) -> None:
    """Usuwa pozostałe kontenery `bezpieczna-strona-zap-*` z poprzednich/zerwanych skanów."""
    try:
        listing = subprocess.run(
            [docker, "ps", "-aq", "--filter", "name=bezpieczna-strona-zap-"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            **_subprocess_no_window_kwargs(),
        )
        ids = [cid.strip() for cid in (listing.stdout or "").splitlines() if cid.strip()]
        if ids:
            subprocess.run(
                [docker, "rm", "-f", *ids],
                env=env,
                capture_output=True,
                timeout=15,
                check=False,
                **_subprocess_no_window_kwargs(),
            )
    except (subprocess.TimeoutExpired, OSError):
        pass


def _local_test_container_for(target: str) -> tuple[str, str] | None:
    """Jeśli cel wskazuje na lokalny kontener testowy (Juice Shop/DVWA/WebGoat/bWAPP), zwraca (kontener, probe_url)."""
    parts = urlsplit(target)
    host = (parts.hostname or "").lower()
    if host not in _LOCAL_HOSTS or parts.port not in _LOCAL_TEST_CONTAINERS:
        return None
    container = _LOCAL_TEST_CONTAINERS[parts.port]
    scheme = parts.scheme or "http"
    probe_url = f"{scheme}://127.0.0.1:{parts.port}{parts.path or '/'}"
    return container, probe_url


def _open_url(req: urllib.request.Request, timeout: float):
    host = (urlsplit(req.full_url).hostname or "").lower()
    if host in _LOCAL_HOSTS:
        return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _wait_http_ready(
    probe_url: str,
    *,
    timeout_sec: float = 45.0,
    cancel_event: threading.Event | None = None,
) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if cancel_event and cancel_event.is_set():
            raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
        try:
            req = urllib.request.Request(probe_url, headers={"User-Agent": "BezpiecznaStrona-HealthCheck"})
            with _open_url(req, timeout=2.0) as resp:
                if resp.status < 500:
                    return True
        except urllib.error.HTTPError as exc:
            if exc.code < 500:
                return True
        except Exception:
            pass
        if cancel_event:
            if cancel_event.wait(1.0):
                raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
        else:
            time.sleep(1.0)
    return False


def _reset_local_test_container(
    target: str,
    docker: str,
    env: dict[str, str],
    *,
    on_status: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> None:
    """Automatycznie restartuje lokalną maszynę testową przed kolejnym skanem i czeka na gotowość HTTP."""
    match = _local_test_container_for(target)
    if not match:
        return
    container, probe_url = match
    try:
        check = subprocess.run(
            [docker, "inspect", "-f", "{{.State.Status}}", container],
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            **_subprocess_no_window_kwargs(),
        )
        if check.returncode != 0:
            return
        if on_status:
            on_status("Resetowanie środowiska testowego przed skanem…")
        subprocess.run(
            [docker, "restart", "-t", "3", container],
            env=env,
            capture_output=True,
            timeout=30,
            check=False,
            **_subprocess_no_window_kwargs(),
        )
        # bWAPP container leaves a stale apache2.pid on restart, causing supervisord Apache startup to exit.
        if container == "bezpieczna-strona-bwapp":
            if not _wait_http_ready(probe_url, timeout_sec=5.0, cancel_event=cancel_event):
                subprocess.run(
                    [
                        docker, "exec", container, "bash", "-c",
                        "rm -f /var/run/apache2/apache2.pid && supervisorctl start apache2",
                    ],
                    env=env,
                    capture_output=True,
                    timeout=15,
                    check=False,
                    **_subprocess_no_window_kwargs(),
                )
            if _wait_http_ready(probe_url, timeout_sec=30.0, cancel_event=cancel_event):
                try:
                    req = urllib.request.Request(
                        "http://127.0.0.1:8081/install.php?install=yes",
                        headers={"User-Agent": "BezpiecznaStrona-HealthCheck"},
                    )
                    with _open_url(req, timeout=5.0):
                        pass
                except Exception:
                    pass
        else:
            _wait_http_ready(probe_url, timeout_sec=45.0, cancel_event=cancel_event)
    except ScanCancelled:
        raise
    except (subprocess.TimeoutExpired, OSError):
        pass


def parse_zap_progress(line: str) -> str | None:
    """Tłumaczy bieżący wiersz z logu skanera na krótki, zrozumiały etap po polsku."""
    text = (line or "").strip()
    if not text:
        return None
    low = text.lower()

    if "sql injection" in low or "sqli" in low:
        return "Testowanie ochrony bazy danych (SQL)…"
    if "cross site scripting" in low or "cross-site scripting" in low or re.search(r"\bxss\b", low):
        return "Testowanie ochrony przed skryptami (XSS)…"
    if "path traversal" in low or "remote file inclusion" in low or "directory browsing" in low or "hidden file" in low:
        return "Sprawdzanie dostępu do plików serwera…"
    if "external redirect" in low or "open redirect" in low:
        return "Sprawdzanie przekierowań i linków…"
    if "anti-csrf" in low or "cross-origin" in low or "cors" in low:
        return "Sprawdzanie ochrony formularzy i sesji…"

    if "job requestor" in low or "requestor" in low:
        return "Sprawdzanie standardowych ścieżek i plików konfiguracyjnych…"
    if "job openapi" in low or "openapi" in low:
        return "Importowanie definicji API (OpenAPI/Swagger)…"
    if "reading " in low and "alerts" in low:
        return "Zbieranie wykrytych ostrzeżeń…"
    if "job report" in low or "generating report" in low or "report written" in low or text.startswith(("PASS:", "WARN-NEW:", "FAIL-NEW:")):
        return "Generowanie raportu ze skanu…"

    if "client spider" in low:
        if m := re.search(r"(?:progress\s*%?\s*[:=]\s*|(\d{1,3})\s*%)(\d{1,3})?", low):
            pct = m.group(2) or m.group(1)
            if pct:
                return f"Sprawdzanie dynamicznych zakładek ({pct}%)…"
        if "complete" in low or "finished" in low:
            return "Zakończono sprawdzanie dynamicznych zakładek…"
        return "Sprawdzanie dynamicznych zakładek…"

    if "spiderajax" in low or "ajax spider" in low or "ajaxspider" in low:
        if m := re.search(r"found\s+urls?\s*[:=]?\s*(\d+)|found\s+(\d+)\s+url", low):
            cnt = m.group(1) or m.group(2)
            return f"Sprawdzanie zakładek AJAX ({cnt} stron)…"
        if "complete" in low or "finished" in low:
            return "Zakończono sprawdzanie zakładek AJAX…"
        return "Sprawdzanie dynamicznych zakładek (AJAX)…"

    if "activescan" in low or "active scan" in low:
        if m := re.search(r"progress\s*%?\s*[:=]\s*(\d{1,3})|(\d{1,3})\s*%", low):
            pct = m.group(1) or m.group(2)
            return f"Testowanie podatności ({pct}%)…"
        if "finished" in low or "complete" in low:
            return "Kończenie testów podatności…"
        return "Testowanie formularzy i podatności…"

    if "passivescan" in low or "passive scan" in low or "records to scan" in low or "records to passive scan" in low or "number of records" in low:
        if m := re.search(r"(?:records to (?:passive )?scan|number of records)\s*[:=]\s*(\d+)", low):
            n = int(m.group(1))
            if n > 0:
                return f"Analiza odpowiedzi serwera (pozostało {n})…"
        if "complete" in low or "finished" in low:
            return "Zakończono analizę nagłówków i odpowiedzi…"
        return "Analiza nagłówków, ciasteczek i konfiguracji…"

    if "job spider" in low or "spidering" in low or "spider progress" in low or re.search(r"\bspider\s+https?://", low) or "spider complete" in low or ("total of" in low and "url" in low):
        if m := re.search(r"progress\s*%?\s*[:=]\s*(\d{1,3})|(\d{1,3})\s*%", low):
            pct = m.group(1) or m.group(2)
            return f"Szukanie podstron ({pct}%)…"
        if m := re.search(r"(?:found|total of)\s+(\d+)\s+url", low):
            return f"Znaleziono {m.group(1)} podstron — analiza nagłówków…"
        if "complete" in low or "finished" in low:
            return "Zakończono szukanie podstron…"
        return "Szukanie podstron i linków…"

    if "-addonupdate" in low or "-addoninstall" in low:
        return "Aktualizacja bazy reguł skanera…"
    if "-autorun" in low:
        return "Skanowanie podstron i analiza zabezpieczeń…"
    if "zap version" in low or "automation framework" in low or "zap is now listening" in low or "zap started" in low:
        return "Połączono ze skanerem — łączenie ze stroną…"
    if "starting zap" in low or "initializing" in low:
        return "Uruchamianie silnika skanowania…"

    return None


def _run_cancellable_docker(
    command: list[str],
    docker: str,
    env: dict[str, str],
    container_name: str | None,
    cancel_event: threading.Event | None,
    *,
    on_status: Callable[[str], None] | None = None,
) -> int:
    if cancel_event is None and on_status is None:
        return subprocess.run(command, env=env, check=False).returncode

    stream_logs = on_status is not None
    proc = subprocess.Popen(
        command,
        env=env,
        stdout=subprocess.PIPE if stream_logs else None,
        stderr=subprocess.STDOUT if stream_logs else None,
        text=True if stream_logs else False,
        encoding="utf-8" if stream_logs else None,
        errors="replace" if stream_logs else None,
        bufsize=1 if stream_logs else -1,
    )

    reader: threading.Thread | None = None
    if stream_logs and proc.stdout is not None:
        def _consume() -> None:
            last_stage: str | None = None
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    try:
                        sys.stdout.write(line)
                        sys.stdout.flush()
                    except OSError:
                        pass
                    stage = parse_zap_progress(line)
                    if stage and stage != last_stage:
                        last_stage = stage
                        on_status(stage)
            except (OSError, ValueError):
                pass

        reader = threading.Thread(target=_consume, daemon=True)
        reader.start()

    while proc.poll() is None:
        if cancel_event is not None:
            if cancel_event.wait(0.25):
                _stop_container(docker, env, container_name)
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except (subprocess.TimeoutExpired, OSError):
                    try:
                        proc.kill()
                        proc.wait(timeout=2)
                    except OSError:
                        pass
                raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
        else:
            time.sleep(0.25)

    if reader is not None:
        reader.join(timeout=2)
    return proc.returncode


def build_docker_command(
    target: str,
    mode: ScanMode,
    workdir: str | Path,
    *,
    ajax: bool = False,
    spider_minutes: int | None = None,
    max_scan_minutes: int | None = None,
    image: str = ZAP_IMAGE,
    container_name: str | None = None,
    use_plan: bool = False,
) -> list[str]:
    command = ["docker", "run", "--rm", "-e", "PYTHONUNBUFFERED=1"]
    if container_name:
        command += ["--name", container_name]
    command += ["-v", f"{workdir}:/zap/wrk/:rw", image]
    if mode in (ScanMode.FOCUSED, ScanMode.FULL) or use_plan:
        # The Automation Framework plan file is written to workdir by run_zap_scan().
        # Install pscanrulesBeta (+ ascanrulesBeta for active modes) so ZAP runs full release+beta
        # passive/active checks (NoSQLi, SSRF, CORS, Anti-CSRF, HPP, Apache/PHP CVE detection).
        # scanner.injectable=31 enables all input vectors (query, POST, URL path, headers, cookies)
        # and addQueryParam=true also tests query parameters on endpoints without existing ones.
        addon_flags = ["-addoninstall", "pscanrulesBeta"]
        if mode in (ScanMode.FOCUSED, ScanMode.FULL):
            addon_flags = ["-addoninstall", "ascanrulesBeta", "-addoninstall", "pscanrulesBeta"]
        return command + [
            "zap.sh",
            "-cmd",
            *addon_flags,
            "-config", "scanner.injectable=31",
            "-config", "scanner.maxResultsToList=2000",
            "-autorun", f"/zap/wrk/{_PLAN_FILE}",
        ]

    command += [_ZAP_SCRIPTS[mode], "-t", target, "-J", _REPORT_FILE, "-d"]
    if ajax:
        command.append("-j")
    if spider_minutes is not None:
        command += ["-m", str(spider_minutes)]
    command += [
        "-z",
        "-config spider.thread=8 -config spider.parseComments=true "
        "-config spider.parseRobotsTxt=true -config spider.parseSitemapXml=true "
        "-config spider.parseGit=true",
    ]
    return command


def _discover_openapi_url(target: str) -> str | None:
    """Fast passive probe for a standard OpenAPI/Swagger JSON/YAML spec on the target."""
    base = target.rstrip("/")
    local_base = re.sub(r"^http(s?)://host\.docker\.internal", r"http\1://127.0.0.1", base, flags=re.IGNORECASE)
    for path in _OPENAPI_CANDIDATES:
        probe_url = local_base + path
        try:
            req = urllib.request.Request(probe_url, headers={"User-Agent": "BezpiecznaStrona-Scanner"})
            with _open_url(req, timeout=1.5) as resp:
                if resp.status != 200:
                    continue
                ct = (resp.headers.get("Content-Type") or "").lower()
                snippet = resp.read(512).decode("utf-8", errors="ignore").lstrip()
                if ("json" in ct or "yaml" in ct or "yml" in ct) and (
                    '"openapi"' in snippet or '"swagger"' in snippet or snippet.startswith(("openapi:", "swagger:"))
                ):
                    return base + path
        except Exception:
            continue
    return None


def _discover_graphql_url(target: str) -> str | None:
    """Fast passive probe for a GraphQL endpoint with introspection enabled."""
    base = target.rstrip("/")
    local_base = re.sub(r"^http(s?)://host\.docker\.internal", r"http\1://127.0.0.1", base, flags=re.IGNORECASE)
    payload = b'{"query":"{__schema{types{name}}}"}'
    for path in ("/graphql", "/api/graphql"):
        try:
            req = urllib.request.Request(
                local_base + path,
                data=payload,
                headers={"User-Agent": "BezpiecznaStrona-Scanner", "Content-Type": "application/json"},
                method="POST",
            )
            with _open_url(req, timeout=1.5) as resp:
                if resp.status == 200 and b'"__schema"' in resp.read(2048):
                    return base + path
        except Exception:
            continue
    return None


def section_scope_regex(url: str) -> str:
    """Regex zakresu dla jednego działu: sam adres działu i wszystko, co leży pod nim.

    https://uczelnia.pl/rekrutacja/ -> pasuje /rekrutacja, /rekrutacja/, /rekrutacja/terminy?x=1,
    ale NIE /rekrutacja-archiwum. Strona główna (/) -> tylko sama strona główna.
    """
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path.rstrip("/")
    if not path:
        return re.escape(origin) + r"/?(?:\?.*)?$"
    return re.escape(origin + path) + r"(?:[/?].*)?$"


def _build_automation_plan(
    target: str,
    *,
    ajax: bool,
    spider_minutes: int,
    ajax_minutes: int,
    max_scan_minutes: int,
    default_strength: str,
    default_threshold: str,
    rules: list[str] | None = None,
    rule_threshold: str = "low",
    max_rule_minutes: int | None = None,
    openapi_url: str | None = None,
    graphql_url: str | None = None,
    sections: list[str] | None = None,
    max_depth: int = 10,
    active: bool = True,
) -> str:
    """Shared ZAP Automation Framework YAML builder for fast, strictly in-scope scans.

    Bez `sections` skanowana jest cała strona `target`. Z `sections` zakres to tylko wybrane
    działy: każdy dział ma własnego pająka startującego z jego adresu, a łączny czas szukania
    podstron (`spider_minutes`) jest dzielony między działy.
    """
    base = target.rstrip("/")
    rule_block = ""
    if rules:
        rule_lines = "\n".join(
            f"        - id: {rule}\n          threshold: {rule_threshold}" for rule in rules
        )
        rule_block = f"\n      rules:\n{rule_lines}"

    openapi_job = f"""
  - type: openapi
    parameters:
      apiUrl: {_yaml_quote(openapi_url)}
      targetUrl: {_yaml_quote(base)}
      context: target""" if openapi_url else ""

    graphql_job = f"""
  - type: graphql
    parameters:
      endpoint: {_yaml_quote(graphql_url)}
      queryGenEnabled: true""" if graphql_url else ""

    if sections:
        context_urls = list(dict.fromkeys(sections))
        include_regexes = [section_scope_regex(u) for u in context_urls]
        request_urls = context_urls
        per_spider = max(1, spider_minutes // len(context_urls))
        per_ajax = max(1, ajax_minutes // len(context_urls))
        spider_starts: list[str | None] = context_urls
    else:
        context_urls = [target]
        include_regexes = [re.escape(base) + ".*"]
        request_urls = [base + path for path in _DISCOVERY_PATHS]
        per_spider, per_ajax = spider_minutes, ajax_minutes
        spider_starts = [None]

    def _url_line(start: str | None) -> str:
        return f"\n      url: {_yaml_quote(start)}" if start else ""

    requestor_items = "\n".join(
        f"        - url: {_yaml_quote(url)}\n          method: GET" for url in request_urls
    )
    spider_jobs = "".join(
        f"""
  - type: spider
    parameters:
      context: target{_url_line(start)}
      maxDuration: {per_spider}
      maxDepth: {max_depth}
      maxChildren: 0
      threadCount: 8
      processForm: true
      postForm: true
      handleParameters: USE_ALL
      handleODataParametersVisited: true
      parseComments: true
      parseRobotsTxt: true
      parseSitemapXml: true
      parseGit: true
      parseDsStore: true
      parseSVNEntries: true"""
        for start in spider_starts
    )
    ajax_jobs = "".join(
        f"""
  - type: spiderAjax
    parameters:
      context: target{_url_line(start)}
      maxDuration: {per_ajax}
      maxCrawlDepth: {min(15, max_depth) if sections else 15}
      maxCrawlStates: 0
      numberOfBrowsers: 4
      eventWait: 600
      reloadWait: 800
      clickDefaultElems: true
      randomInputs: true
      inScopeOnly: true
      browserId: firefox-headless"""
        for start in spider_starts
    ) if ajax else ""

    rule_cap = max_rule_minutes if max_rule_minutes is not None else max(3, max_scan_minutes // 3)
    active_job = f"""
  - type: activeScan
    parameters:
      context: target
      threadPerHost: 16
      delayInMs: 0
      handleAntiCSRFTokens: true
      maxScanDurationInMins: {max_scan_minutes}
      maxRuleDurationInMins: {rule_cap}
      maxAlertsPerRule: 0
    policyDefinition:
      defaultStrength: {default_strength}
      defaultThreshold: "{default_threshold}"{rule_block}""" if active else ""

    url_lines = "\n".join(f"        - {_yaml_quote(u)}" for u in context_urls)
    include_lines = "\n".join(f"        - {_yaml_quote(r)}" for r in include_regexes)
    return f"""env:
  contexts:
    - name: target
      urls:
{url_lines}
      includePaths:
{include_lines}
      excludePaths:
        - {_yaml_quote(_STATIC_EXCLUDE_REGEX)}
        - {_yaml_quote(_TRANSPORT_EXCLUDE_REGEX)}
  parameters:
    failOnError: false
    failOnWarning: false
    progressToStdout: true
jobs:
  - type: passiveScan-config
    parameters:
      scanOnlyInScope: true
      maxAlertsPerRule: 0{openapi_job}{graphql_job}
  - type: requestor
    parameters:
      user: ""
    requests:
{requestor_items}{spider_jobs}{ajax_jobs}
  - type: passiveScan-wait
    parameters:
      maxDuration: 10{active_job}
  - type: report
    parameters:
      template: traditional-json
      reportDir: /zap/wrk
      reportFile: {_REPORT_FILE}
"""


def build_focused_plan(
    target: str,
    *,
    rules: list[str] | None = None,
    ajax: bool = True,
    spider_minutes: int = FOCUSED_SPIDER_MINUTES,
    ajax_minutes: int = FOCUSED_AJAX_MINUTES,
    max_scan_minutes: int = FOCUSED_SCAN_MINUTES,
    openapi_url: str | None = None,
    graphql_url: str | None = None,
    sections: list[str] | None = None,
    max_depth: int = 15,
) -> str:
    """YAML plan for the ZAP Automation Framework (focused high-impact ruleset)."""
    selected = rules if rules is not None else catalog.focused_scan_rules()
    return _build_automation_plan(
        target,
        ajax=ajax,
        spider_minutes=spider_minutes,
        ajax_minutes=ajax_minutes,
        max_scan_minutes=max_scan_minutes,
        default_strength="high",
        default_threshold="off",
        rules=selected,
        rule_threshold="low",
        max_rule_minutes=max(1, min(4, max_scan_minutes // 8)),
        openapi_url=openapi_url,
        graphql_url=graphql_url,
        sections=sections,
        max_depth=max_depth,
    )


def build_full_plan(
    target: str,
    *,
    ajax: bool = True,
    spider_minutes: int = FULL_SPIDER_MINUTES,
    ajax_minutes: int = FULL_AJAX_MINUTES,
    max_scan_minutes: int = FULL_SCAN_MINUTES,
    openapi_url: str | None = None,
    graphql_url: str | None = None,
    sections: list[str] | None = None,
    max_depth: int = 15,
) -> str:
    """YAML plan for the ZAP Automation Framework (all active rules, strictly in-scope)."""
    return _build_automation_plan(
        target,
        ajax=ajax,
        spider_minutes=spider_minutes,
        ajax_minutes=ajax_minutes,
        max_scan_minutes=max_scan_minutes,
        default_strength="insane",
        default_threshold="low",
        rules=None,
        max_rule_minutes=max(1, min(6, max_scan_minutes // 10)),
        openapi_url=openapi_url,
        graphql_url=graphql_url,
        sections=sections,
        max_depth=max_depth,
    )


def build_passive_plan(
    target: str,
    *,
    sections: list[str],
    ajax: bool = False,
    spider_minutes: int = SECTIONS_SPIDER_MINUTES,
    ajax_minutes: int = FOCUSED_AJAX_MINUTES,
    max_depth: int = DEFAULT_SECTION_DEPTH,
) -> str:
    """Szybki przegląd (bez ataków) ograniczony do wybranych działów strony."""
    return _build_automation_plan(
        target,
        ajax=ajax,
        spider_minutes=spider_minutes,
        ajax_minutes=ajax_minutes,
        max_scan_minutes=1,
        default_strength="low",
        default_threshold="off",
        sections=sections,
        max_depth=max_depth,
        active=False,
    )


def _subprocess_no_window_kwargs() -> dict:
    """Ukrywa migające okna konsoli CMD dla poleceń uruchamianych w tle na Windowsie."""
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def _windows_registry_docker_dirs() -> list[Path]:
    """Odczytuje katalog instalacji Docker Desktop z rejestru Windows (również inne dyski)."""
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []

    dirs: list[Path] = []
    wow64_flags = [0]
    for flag_name in ("KEY_WOW64_64KEY", "KEY_WOW64_32KEY"):
        flag = getattr(winreg, flag_name, 0)
        if flag and flag not in wow64_flags:
            wow64_flags.append(flag)

    lookups = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Docker Inc.\Docker\1.0", "AppPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Docker Desktop.exe", ""),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop", "InstallLocation"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop", "DisplayIcon"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop", "InstallLocation"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop", "DisplayIcon"),
    )
    for root, subkey, value_name in lookups:
        for flag in wow64_flags:
            try:
                with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ | flag) as key:
                    raw, _ = winreg.QueryValueEx(key, value_name)
            except OSError:
                continue
            if not isinstance(raw, str):
                continue
            cleaned = raw.strip().strip('"').split(",")[0].strip()
            if not cleaned:
                continue
            path = Path(cleaned)
            candidate = path.parent if path.suffix.lower() == ".exe" else path
            if candidate not in dirs:
                dirs.append(candidate)
    return dirs


def _windows_docker_dirs() -> list[Path]:
    """Zwraca wszystkie prawdopodobne katalogi instalacji Docker Desktop na Windowsie."""
    if sys.platform != "win32":
        return []
    dirs: list[Path] = list(_windows_registry_docker_dirs())
    env_candidates = (
        Path(os.environ["ProgramFiles"]) / "Docker" / "Docker" if os.environ.get("ProgramFiles") else None,
        Path(os.environ["ProgramW6432"]) / "Docker" / "Docker" if os.environ.get("ProgramW6432") else None,
        Path(os.environ["ProgramFiles(x86)"]) / "Docker" / "Docker" if os.environ.get("ProgramFiles(x86)") else None,
        Path(os.environ["LOCALAPPDATA"]) / "Docker" if os.environ.get("LOCALAPPDATA") else None,
        Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Docker" / "Docker" if os.environ.get("LOCALAPPDATA") else None,
        Path(r"C:\Program Files\Docker\Docker"),
        Path.home() / "AppData" / "Local" / "Docker",
        Path.home() / "AppData" / "Local" / "Programs" / "Docker" / "Docker",
    )
    for item in env_candidates:
        if item is not None and item not in dirs:
            dirs.append(item)
    return dirs


def _windows_docker_desktop_candidates(docker_path: str | None = None) -> list[str]:
    """Kandydaci do uruchomienia Docker Desktop na Windowsie (EXE oraz skróty z Menu Start)."""
    candidates: list[str] = []

    def _add(p: Path | None) -> None:
        if p is None:
            return
        text = str(p)
        if text not in candidates:
            candidates.append(text)

    if docker_path:
        dp = Path(docker_path)
        # Typowy układ: <install>\resources\bin\docker.exe -> <install>\Docker Desktop.exe
        for base in (dp.parent.parent.parent, dp.parent.parent, dp.parent):
            _add(base / "Docker Desktop.exe")

    for directory in _windows_docker_dirs():
        _add(directory / "Docker Desktop.exe")

    # Skróty w Menu Start jako ostatnia deska ratunku (os.startfile potrafi uruchamiać .lnk)
    if os.environ.get("ProgramData"):
        sm = Path(os.environ["ProgramData"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
        _add(sm / "Docker Desktop.lnk")
        _add(sm / "Docker" / "Docker Desktop.lnk")
    if os.environ.get("APPDATA"):
        sm_user = Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
        _add(sm_user / "Docker Desktop.lnk")
        _add(sm_user / "Docker" / "Docker Desktop.lnk")

    return candidates


def _is_windows_docker_desktop_running() -> bool:
    """Sprawdza, czy proces Docker Desktop.exe jest już uruchomiony na Windowsie."""
    if sys.platform != "win32":
        return False
    try:
        res = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq Docker Desktop.exe", "/NH"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
            **_subprocess_no_window_kwargs(),
        )
        return "docker desktop.exe" in (res.stdout or "").lower()
    except (OSError, subprocess.SubprocessError):
        return False


def _docker_candidate_paths() -> list[str]:
    home = Path.home()
    candidates = [
        str(home / ".docker" / "bin" / "docker"),
        "/Applications/Docker.app/Contents/Resources/bin/docker",
        str(home / "Applications" / "Docker.app" / "Contents" / "Resources" / "bin" / "docker"),
        "/usr/local/bin/docker",
        "/opt/homebrew/bin/docker",
        str(home / ".orbstack" / "bin" / "docker"),
        str(home / ".rd" / "bin" / "docker"),
    ]
    if sys.platform == "win32":
        for directory in _windows_docker_dirs():
            exe = str(directory / "resources" / "bin" / "docker.exe")
            if exe not in candidates:
                candidates.append(exe)
    return candidates


def find_docker() -> str | None:
    """Ścieżka do Dockera. Programy uruchamiane z edytora lub Findera często nie mają go w PATH."""
    found = shutil.which("docker")
    if found:
        return found
    for path in _docker_candidate_paths():
        if os.path.isfile(path) and (sys.platform == "win32" or os.access(path, os.X_OK)):
            return path
    return None


def _docker_env(docker_path: str) -> dict[str, str]:
    """Zwraca zmienne środowiskowe z dopisanymi ścieżkami Dockera do PATH."""
    env = os.environ.copy()
    extra_dirs = [
        str(Path(docker_path).parent),
        str(Path.home() / ".docker" / "bin"),
        "/Applications/Docker.app/Contents/Resources/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ]
    if sys.platform == "win32":
        for directory in _windows_docker_dirs():
            extra_dirs.append(str(directory / "resources" / "bin"))
    current_path = env.get("PATH", "")
    parts = [p for p in current_path.split(os.pathsep) if p]
    for d in reversed(extra_dirs):
        if os.path.isdir(d) and d not in parts:
            parts.insert(0, d)
    env["PATH"] = os.pathsep.join(parts)
    return env


def _launch_windows_path(target: str) -> bool:
    """Uruchamia plik EXE lub skrót .lnk na Windowsie w odseparowanym procesie GUI."""
    startfile = getattr(os, "startfile", None)
    if callable(startfile):
        try:
            startfile(target)
            return True
        except OSError:
            pass

    detached = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
    new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
    try:
        if target.lower().endswith(".lnk"):
            subprocess.Popen(
                ["cmd", "/c", "start", "", target],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                **_subprocess_no_window_kwargs(),
            )
        else:
            subprocess.Popen(
                [target],
                cwd=os.path.dirname(target) or None,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                creationflags=detached | new_group,
            )
        return True
    except OSError:
        return False


def _try_start_docker_desktop(
    docker_path: str | None = None,
    env: dict[str, str] | None = None,
) -> bool:
    """Próbuje automatycznie uruchomić aplikację Docker Desktop (macOS / Windows)."""
    if sys.platform == "darwin":
        app_candidates = (
            "/Applications/Docker.app",
            str(Path.home() / "Applications" / "Docker.app"),
            "/Applications/OrbStack.app",
            "/Applications/Rancher Desktop.app",
        )
        for app in app_candidates:
            if os.path.exists(app):
                res = subprocess.run(["open", "-a", app], capture_output=True, check=False)
                if res.returncode == 0:
                    return True
        res = subprocess.run(["open", "-a", "Docker"], capture_output=True, check=False)
        return res.returncode == 0

    if sys.platform == "win32":
        # Jeśli Docker Desktop już działa w tle (np. dopiero startuje WSL2 lub silnik jest wstrzymany),
        # spróbuj go wybudzić przez CLI (Docker Desktop 4.37+) i poczekaj na gotowość.
        if _is_windows_docker_desktop_running():
            if docker_path:
                try:
                    subprocess.Popen(
                        [docker_path, "desktop", "start"],
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        close_fds=True,
                        **_subprocess_no_window_kwargs(),
                    )
                except OSError:
                    pass
            return True

        for candidate in _windows_docker_desktop_candidates(docker_path):
            if os.path.exists(candidate) and _launch_windows_path(candidate):
                return True

        # Fallback dla nowszego Docker Desktop (4.37+): polecenie `docker desktop start`
        if docker_path:
            try:
                subprocess.Popen(
                    [docker_path, "desktop", "start"],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    **_subprocess_no_window_kwargs(),
                )
                return True
            except OSError:
                pass
        return False

    return False


def _probe_docker_info(docker: str, env: dict[str, str], timeout: int = 8) -> subprocess.CompletedProcess[bytes] | None:
    """Sprawdza `docker info` z limitem czasu, aby nie zawiesić się na starcie WSL2/pipe."""
    try:
        return subprocess.run(
            [docker, "info"],
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
            **_subprocess_no_window_kwargs(),
        )
    except (subprocess.TimeoutExpired, OSError):
        return None


def start_docker_in_background() -> bool:
    """Nieblokująco uruchamia Docker Desktop, jeśli jest zainstalowany, ale jeszcze nie działa."""
    docker = find_docker()
    if docker is None:
        return False
    env = _docker_env(docker)
    probe = _probe_docker_info(docker, env, timeout=4)
    if probe is not None and probe.returncode == 0:
        return True
    return _try_start_docker_desktop(docker_path=docker, env=env)


def ensure_docker_ready(
    *,
    image: str = ZAP_IMAGE,
    wait_seconds: int = 120,
    on_status: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[str, dict[str, str]]:
    """Wykrywa Dockera, w razie potrzeby automatycznie go uruchamia i pobiera obraz ZAP."""
    if cancel_event and cancel_event.is_set():
        raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")

    docker = find_docker()
    if docker is None:
        raise ScanError("Nie znaleziono polecenia 'docker'. Zainstaluj Docker Desktop i spróbuj ponownie.")

    env = _docker_env(docker)

    check = _probe_docker_info(docker, env, timeout=8)
    if check is None or check.returncode != 0:
        if on_status:
            on_status(f"Uruchamianie Docker Desktop… proszę czekać (do {wait_seconds} s).")
        started = _try_start_docker_desktop(docker_path=docker, env=env)
        if started:
            deadline = time.monotonic() + wait_seconds
            wake_attempts = 0
            while time.monotonic() < deadline:
                if cancel_event:
                    if cancel_event.wait(2.0):
                        raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
                else:
                    time.sleep(2.0)
                check = _probe_docker_info(docker, env, timeout=8)
                if check is not None and check.returncode == 0:
                    break
                wake_attempts += 1
                # Na Windowsie po starcie GUI Docker Desktop wybudź silnik przez CLI (np. z Resource Saver)
                if sys.platform == "win32" and wake_attempts in (5, 15):
                    try:
                        subprocess.Popen(
                            [docker, "desktop", "start"],
                            env=env,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            close_fds=True,
                            **_subprocess_no_window_kwargs(),
                        )
                    except OSError:
                        pass

    if cancel_event and cancel_event.is_set():
        raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")

    if check is None or check.returncode != 0:
        detail = ""
        if check is not None:
            detail = (check.stderr or check.stdout or b"").decode("utf-8", errors="ignore").strip()
        hint = f" ({detail.splitlines()[-1]})" if detail else ""
        raise ScanError(
            "Docker jest zainstalowany, ale silnik nie odpowiada mimo próby automatycznego uruchomienia. "
            f"Otwórz Docker Desktop ręcznie i poczekaj, aż ikona przestanie migać{hint}."
        )

    # Automatyczna konfiguracja obrazu OWASP ZAP, jeśli jeszcze nie został pobrany
    inspect = subprocess.run(
        [docker, "image", "inspect", image],
        env=env,
        capture_output=True,
        check=False,
        **_subprocess_no_window_kwargs(),
    )
    if inspect.returncode != 0:
        if on_status:
            on_status("Pobieranie modułu skanowania… może to chwilę potrwać przy pierwszym uruchomieniu.")
        pull_rc = _run_cancellable_docker([docker, "pull", image], docker, env, None, cancel_event)
        if pull_rc != 0:
            raise ScanError(
                f"Nie udało się pobrać obrazu skanera {image}. Sprawdź połączenie z internetem oraz Docker Desktop."
            )

    return docker, env


class ScanError(RuntimeError):
    """Docker is missing or ZAP did not produce a report."""


class ScanCancelled(Exception):
    """Skan został przerwany przez użytkownika."""


def _yaml_quote(value: str) -> str:
    # Single-quoted YAML: backslashes stay literal, quotes are doubled.
    return "'" + value.replace("'", "''") + "'"


_REPORT_FILE = "zap-report.json"
_PLAN_FILE = "plan.yaml"
# `docker run` exits with 125 when Docker itself fails, before ZAP starts.
# The ZAP scripts use 0-3, so the codes cannot be confused.
_DOCKER_ERROR_EXIT_CODE = 125
_ZAP_SCRIPTS = {
    ScanMode.BASELINE: "zap-baseline.py",
    ScanMode.FULL: "zap-full-scan.py",
}
