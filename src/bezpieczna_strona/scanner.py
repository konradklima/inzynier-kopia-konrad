"""Runs OWASP ZAP in Docker against a live target.

Modes:
  baseline  Passive: crawls the site and only inspects the responses (headers, cookies, leaked
            information). About half a minute, safe for any site.
  focused   Sends attacks, but only the ones listed in catalog.py.
  full      Every attack rule ZAP has. Slow, and many tests will not apply to the target.

The last two send attacks. Run them only against sites you own or have written permission
to test. What exactly ZAP does in each mode: zap_plan.py.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import urlsplit

from bezpieczna_strona.docker_env import (
    INSTALL_RULES,
    ZAP_IMAGE,
    Docker,
    ScanCancelled,
    ScanError,
    ensure_docker_ready,
    scanner_image,
)
from bezpieczna_strona.http_client import LOCAL_HOSTS, fetch, from_this_computer
from bezpieczna_strona.site_guard import SiteGuard
from bezpieczna_strona.zap_plan import REPORT_FILE, ScanRequest, attack_rules, build_plan

__all__ = ["ScanCancelled", "ScanError", "ScanRun", "parse_zap_progress", "prepare_target", "run_zap_scan"]

Status = Callable[[str], None]

_CONTAINER_PREFIX = "bezpieczna-strona-zap-"
_PLAN_FILE = "plan.json"
# `docker run` exits with 125 when Docker itself fails, before ZAP starts.
_DOCKER_ERROR_EXIT_CODE = 125
_TEST_CONTAINERS = {
    3000: "bezpieczna-strona-juice-shop",
    4280: "bezpieczna-strona-dvwa",
    8080: "bezpieczna-strona-webgoat",
    8081: "bezpieczna-strona-bwapp",
}
# The attack takes most of the time, and only the log says which rule is running.
_START_ZAP = (
    "tail -n0 -F /home/zap/.ZAP/zap.log 2>/dev/null | grep --line-buffered 'start host' & "
    'exec zap.sh "$@"'
)
_JOB_STATUS = {
    "requestor": "Sprawdzanie standardowych ścieżek i plików konfiguracyjnych",
    "openapi": "Importowanie definicji API (OpenAPI)",
    "graphql": "Importowanie definicji API (GraphQL)",
    "spider": "Szukanie podstron i linków",
    "spiderAjax": "Sprawdzanie dynamicznych zakładek",
    "passiveScan-wait": "Analiza nagłówków, ciasteczek i konfiguracji",
    "activeScan": "Testowanie formularzy i podatności",
    "report": "Generowanie raportu ze skanu",
}
_RULE_START = re.compile(r"start host \S+ \| (\w+)ScanRule ")
# ZAP writes 11,383 and the separator depends on the language.
_FOUND = re.compile(r"Job (spider(?:Ajax)?) found (\d[\d,.\s]*) URLs")
_CRAWL_CUT = re.compile(r"Job spider terminated")
_ATTACKS_END = re.compile(r"Job activeScan finished, time taken: (\d+):(\d+):")
_RULE_STATUS = (
    (r"Sql|MongoDb", "Testowanie ochrony bazy danych"),
    (r"Xss|CrossSiteScripting", "Testowanie ochrony przed skryptami (XSS)"),
    (r"Path|Directory|Hidden|HtAccess|EnvFile|SourceCode|Actuator|FileInclu|Metadata", "Testowanie dostępu do plików serwera"),
    (r"Redirect|Cors|Csrf|Crlf|Parameter", "Testowanie przekierowań, formularzy i parametrów"),
    (r"Command|Code|Shell|Ssti|ServerSide|Xslt|Xxe|Xpath|Ssrf|Injection", "Testowanie, czy serwer wykona cudze polecenia"),
)
_OPENAPI_PATHS = (
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs/swagger.json",
    "/swagger/v1/swagger.json",
)


@dataclass(frozen=True, slots=True)
class ScanRun:
    """How the scan went. `outages`: how many times the site stopped answering, `refused_pct`: see SiteGuard,
    `addresses`: how many links the spider found, `crawl_cut`: the spider had no time to open them all."""

    outages: int = 0
    out_of_time: bool = False
    refused_pct: int = 0
    addresses: int = 0
    crawl_cut: bool = False


def run_zap_scan(
    request: ScanRequest,
    report_path: str | Path,
    *,
    on_status: Status | None = None,
    cancel_event: threading.Event | None = None,
    owner: str = "",
) -> ScanRun:
    """Runs ZAP, waits for it to finish and copies the JSON report to `report_path`.

    `owner` names the program that runs one scan at a time. What it left after a crash is removed.

    ZAP exits with a non-zero code when it finds warnings, so the exit code is not an error
    signal. A missing report file is.
    """
    report = on_status or (lambda _text: None)
    docker = ensure_docker_ready(on_status=on_status, cancel_event=cancel_event)
    prefix = f"{_CONTAINER_PREFIX}{owner}-" if owner else _CONTAINER_PREFIX
    if owner:
        _remove_leftover_containers(docker, prefix)
    image = scanner_image(docker, on_status=on_status, cancel_event=cancel_event)
    report("Uruchamianie środowiska skanowania…")
    if request.attacks and not request.sections:
        request = replace(request, openapi_url=_find_openapi(request.target), graphql_url=_find_graphql(request.target))

    container = f"{prefix}{uuid.uuid4().hex[:10]}"
    progress = _Progress(report, len(attack_rules(request)), request.attack_limit)
    # A temp dir gives an ASCII-only path. Docker on Windows has trouble mounting other ones.
    with tempfile.TemporaryDirectory(prefix="bezpieczna-strona-zap-") as workdir:
        os.chmod(workdir, 0o777)  # ZAP runs as a different user inside the container
        (Path(workdir) / _PLAN_FILE).write_text(build_plan(request), encoding="utf-8")
        try:
            with SiteGuard(docker, container, request.target, report) as guard:
                code = docker.run_long(
                    *build_docker_command(workdir, container, image, request.limits.inputs),
                    cancel_event=cancel_event,
                    on_line=progress.on_line,
                )
        finally:
            docker.run("rm", "-f", container)
        if guard.gave_up:
            raise ScanError(
                "Strona przestała odpowiadać w trakcie skanu i nie wróciła, więc go przerwaliśmy. "
                "Mogła się przeciążyć albo zablokować skaner. Sprawdź, czy działa, i wybierz szybki przegląd."
            )
        if code == _DOCKER_ERROR_EXIT_CODE:
            raise ScanError(
                "Docker nie mógł uruchomić kontenera skanera (zobacz błąd Dockera powyżej). "
                "Uruchom ponownie Docker Desktop i sprawdź, czy jest wolne miejsce na dysku."
            )
        produced = Path(workdir) / REPORT_FILE
        if not produced.exists():
            raise ScanError(
                f"Skaner zakończył działanie z kodem {code} i nie zapisał raportu. "
                "Sprawdź, czy kontener może połączyć się ze stroną (np. http://host.docker.internal:3000)."
            )
        Path(report_path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(produced, report_path)
    return ScanRun(guard.outages, progress.out_of_time, guard.refused_pct, progress.addresses, progress.crawl_cut)


def build_docker_command(workdir: str | Path, container: str, image: str | None, inputs: int = 0) -> list[str]:
    """`image` is the prepared one with current rules. Without it the rules are installed at start."""
    return [
        "run", "--rm", "--name", container,
        "-v", f"{workdir}:/zap/wrk/:rw",
        # ZAP keeps every request in a database on disk. In memory the same scan is many times faster.
        "--tmpfs", "/home/zap/.ZAP/session:uid=1000,gid=1000",
        image or ZAP_IMAGE,
        "bash", "-c", _START_ZAP, "zap", "-cmd",
        *(("-silent",) if image else INSTALL_RULES),
        "-config", "database.recoverylog=false",
        "-config", f"scanner.injectable={inputs}",
        "-config", "scanner.maxResultsToList=2000",
        "-autorun", f"/zap/wrk/{_PLAN_FILE}",
    ]


class _Progress:
    """Reads what ZAP prints and passes on the news.

    `rule_count` is 0 when all the rules run, because their number depends on the version of ZAP.
    """

    def __init__(self, report: Status, rule_count: int, attack_limit: int) -> None:
        self.out_of_time = False
        self.crawl_cut = False
        self._found = Counter()
        self._report = report
        self._rule_count = rule_count
        self._attack_limit = attack_limit
        self._rules_done = -1
        self._last = ""

    @property
    def addresses(self) -> int:
        """The browser finds many of the same addresses as the plain spider, so the two are not added together."""
        return max(self._found.values(), default=0)

    def on_line(self, line: str) -> None:
        if found := _FOUND.match(line):
            self._found[found[1]] += _number(found[2])
        if _CRAWL_CUT.match(line):
            self.crawl_cut = True
        if ended := _ATTACKS_END.match(line):
            # ZAP stops at the limit without a word, and the attacks it had no time for look like passed ones.
            self.out_of_time = int(ended[1]) * 60 + int(ended[2]) >= self._attack_limit
        status = parse_zap_progress(line)
        if status and _RULE_START.search(line):
            self._rules_done += 1
            if self._rule_count:
                status += f" ({min(99, 100 * self._rules_done // self._rule_count)}%)"
        if status and status != self._last:
            self._last = status
            self._report(status + "…")


def _remove_leftover_containers(docker: Docker, prefix: str) -> None:
    """After a crash or a closed terminal the previous ZAP may still be running."""
    leftovers = docker.answers("ps", "-aq", "--filter", f"name=^{prefix}")
    if leftovers:
        docker.run("rm", "-f", *leftovers.split())


def is_test_target(target: str) -> bool:
    parts = urlsplit(target)
    return (parts.hostname or "").lower() in LOCAL_HOSTS and parts.port in _TEST_CONTAINERS


def prepare_target(
    target: str, *, on_status: Status | None = None, cancel_event: threading.Event | None = None
) -> None:
    """Restarts our local test app, so that the previous scan does not affect this one.

    Does nothing for any other address.
    """
    if not is_test_target(target):
        return
    docker = ensure_docker_ready(on_status=on_status, cancel_event=cancel_event)
    container = _TEST_CONTAINERS[urlsplit(target).port]
    if docker.answers("inspect", "-f", "{{.State.Status}}", container) is None:
        return
    if on_status:
        on_status("Resetowanie środowiska testowego przed skanem…")
    docker.run("restart", "-t", "3", container, timeout=30)
    address = from_this_computer(target)
    if container != "bezpieczna-strona-bwapp":
        _wait_until_ready(address, 45, cancel_event)
        return
    # bWAPP leaves a stale apache2.pid on restart, so its Apache does not start again on its own.
    if not _wait_until_ready(address, 5, cancel_event):
        docker.run("exec", container, "bash", "-c", "rm -f /var/run/apache2/apache2.pid && supervisorctl start apache2")
    if _wait_until_ready(address, 30, cancel_event):
        fetch("http://127.0.0.1:8081/install.php?install=yes")


def _wait_until_ready(url: str, seconds: float, cancel_event: threading.Event | None) -> bool:
    cancel_event = cancel_event or threading.Event()
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        response = fetch(url, timeout=2.0)
        if response and response.status < 500:
            return True
        if cancel_event.wait(1.0):
            raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
    return False


def _find_openapi(target: str) -> str | None:
    """Address of the API description, so that ZAP can test the API and not only the pages."""
    base = target.rstrip("/")
    for path in _OPENAPI_PATHS:
        page = fetch(from_this_computer(base) + path, timeout=3.0)
        if page is None:
            return None
        start = page.body[:512].lstrip()
        is_data = any(kind in page.content_type for kind in ("json", "yaml", "yml"))
        if page.status == 200 and is_data and (
            '"openapi"' in start or '"swagger"' in start or start.startswith(("openapi:", "swagger:"))
        ):
            return base + path
    return None


def _find_graphql(target: str) -> str | None:
    base = target.rstrip("/")
    for path in ("/graphql", "/api/graphql"):
        page = fetch(
            from_this_computer(base) + path, method="POST", data=b'{"query":"{__schema{types{name}}}"}',
            headers={"Content-Type": "application/json"}, timeout=3.0,
        )
        if page and page.status == 200 and '"__schema"' in page.body:
            return base + path
    return None


def _number(text: str) -> int:
    return int(re.sub(r"\D", "", text))


def parse_zap_progress(line: str) -> str | None:
    """What ZAP is doing now, in words for the user. None when the line says nothing new."""
    if found := _FOUND.match(line):
        return f"Szukanie podstron, znalezione linki: {_number(found[2])}"
    if started := re.match(r"Job (\S+) started", line):
        return _JOB_STATUS.get(started[1])
    if rule := _RULE_START.search(line):
        return next((status for names, status in _RULE_STATUS if re.search(names, rule[1])), "Testowanie podatności")
    return None
