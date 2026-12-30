"""Finds Docker on this computer, starts it when needed and prepares the ZAP image."""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
SCANNER_IMAGE = "bezpieczna-strona-zap:latest"
# The beta add-ons bring, among others, NoSQL injection, SSRF, CORS and CSRF rules.
INSTALL_RULES = ("-addoninstall", "ascanrulesBeta", "-addoninstall", "pscanrulesBeta")
_IMAGE_VALID_DAYS = 14
_IMAGE_LABEL = "bezpieczna-strona=scanner"
# Raise it when every computer has to prepare the image again, even if the one it has is fresh.
_IMAGE_RECIPE = "2"
_RECIPE_LABEL = "bezpieczna-strona-recipe"
_SCANNER_DOCKERFILE = f"FROM {ZAP_IMAGE}\nRUN zap.sh -cmd -addonupdate {' '.join(INSTALL_RULES)}\n"


class ScanError(RuntimeError):
    """Docker is missing or ZAP did not produce a report."""


class ScanCancelled(Exception):
    """Skan został przerwany przez użytkownika."""


def hidden_window() -> dict:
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
            **hidden_window(),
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


def docker_environment(docker_path: str) -> dict[str, str]:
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
                **hidden_window(),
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


def _wake_docker_desktop(docker_path: str, env: dict[str, str] | None) -> bool:
    """`docker desktop start` (Docker Desktop 4.37+), without waiting for the result."""
    try:
        subprocess.Popen(
            [docker_path, "desktop", "start"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            **hidden_window(),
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
                _wake_docker_desktop(docker_path, env)
            return True

        for candidate in _windows_docker_desktop_candidates(docker_path):
            if os.path.exists(candidate) and _launch_windows_path(candidate):
                return True

        # Fallback dla nowszego Docker Desktop (4.37+): polecenie `docker desktop start`
        return bool(docker_path) and _wake_docker_desktop(docker_path, env)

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
            **hidden_window(),
        )
    except (subprocess.TimeoutExpired, OSError):
        return None


def start_docker_in_background() -> bool:
    """Nieblokująco uruchamia Docker Desktop, jeśli jest zainstalowany, ale jeszcze nie działa."""
    docker = find_docker()
    if docker is None:
        return False
    env = docker_environment(docker)
    probe = _probe_docker_info(docker, env, timeout=4)
    if probe is not None and probe.returncode == 0:
        return True
    return _try_start_docker_desktop(docker_path=docker, env=env)


@dataclass(frozen=True, slots=True)
class Docker:
    """A working Docker command."""

    path: str
    env: dict[str, str]

    def run(self, *args: str, timeout: float = 15) -> subprocess.CompletedProcess[str] | None:
        """Runs a short command. None when it did not finish in time."""
        try:
            return subprocess.run(
                [self.path, *args], env=self.env, capture_output=True, text=True, timeout=timeout, check=False,
                **hidden_window(),
            )
        except (subprocess.TimeoutExpired, OSError):
            return None

    def answers(self, *args: str, timeout: float = 15) -> str | None:
        """The output of a command, or None when it failed."""
        result = self.run(*args, timeout=timeout)
        return result.stdout.strip() if result and result.returncode == 0 else None

    def run_long(
        self,
        *args: str,
        cancel_event: threading.Event | None = None,
        on_line: Callable[[str], None] | None = None,
        stdin_text: str = "",
    ) -> int:
        """Runs a command that may take minutes, passing on its output. Stops when the user cancels."""
        process = subprocess.Popen(
            [self.path, *args], env=self.env, text=True, encoding="utf-8", errors="replace", bufsize=1,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **hidden_window(),
        )
        reader = threading.Thread(target=_read_lines, args=(process, on_line), daemon=True)
        reader.start()
        with contextlib.suppress(OSError):
            process.stdin.write(stdin_text)
            process.stdin.close()
        cancel_event = cancel_event or threading.Event()
        while process.poll() is None:
            if cancel_event.wait(0.25):
                process.kill()
                process.wait()
                raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
        reader.join(timeout=2)
        return process.returncode


def _read_lines(process: subprocess.Popen[str], on_line: Callable[[str], None] | None) -> None:
    with contextlib.suppress(OSError, ValueError):
        for line in process.stdout:
            print(line, end="", flush=True)
            if on_line:
                on_line(line)


def ensure_docker_ready(
    *,
    wait_seconds: int = 120,
    on_status: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> Docker:
    """Wykrywa Dockera, w razie potrzeby automatycznie go uruchamia i pobiera obraz ZAP."""
    report = on_status or (lambda _text: None)
    path = find_docker()
    if path is None:
        raise ScanError("Nie znaleziono polecenia 'docker'. Zainstaluj Docker Desktop i spróbuj ponownie.")
    docker = Docker(path, docker_environment(path))

    check = _probe_docker_info(docker.path, docker.env)
    if check is None or check.returncode != 0:
        report(f"Uruchamianie Docker Desktop… proszę czekać (do {wait_seconds} s).")
        check = _start_and_wait(docker, wait_seconds, cancel_event)
    if check is None or check.returncode != 0:
        detail = (check.stderr or check.stdout or b"").decode("utf-8", errors="ignore").strip() if check else ""
        hint = f" ({detail.splitlines()[-1]})" if detail else ""
        raise ScanError(
            "Docker jest zainstalowany, ale silnik nie odpowiada mimo próby automatycznego uruchomienia. "
            f"Otwórz Docker Desktop ręcznie i poczekaj, aż ikona przestanie migać{hint}."
        )

    if docker.answers("image", "inspect", ZAP_IMAGE) is None:
        report("Pobieranie modułu skanowania… może to chwilę potrwać przy pierwszym uruchomieniu.")
        if docker.run_long("pull", ZAP_IMAGE, cancel_event=cancel_event) != 0:
            raise ScanError(
                f"Nie udało się pobrać obrazu skanera {ZAP_IMAGE}. Sprawdź połączenie z internetem oraz Docker Desktop."
            )
    return docker


def _start_and_wait(
    docker: Docker, wait_seconds: int, cancel_event: threading.Event | None
) -> subprocess.CompletedProcess[bytes] | None:
    if not _try_start_docker_desktop(docker_path=docker.path, env=docker.env):
        return None
    cancel_event = cancel_event or threading.Event()
    check = None
    deadline = time.monotonic() + wait_seconds
    attempts = 0
    while time.monotonic() < deadline:
        if cancel_event.wait(2.0):
            raise ScanCancelled("Skanowanie zostało przerwane przez użytkownika.")
        check = _probe_docker_info(docker.path, docker.env)
        if check is not None and check.returncode == 0:
            break
        attempts += 1
        # Na Windowsie po starcie GUI Docker Desktop wybudź silnik przez CLI (np. z Resource Saver)
        if sys.platform == "win32" and attempts in (5, 15):
            _wake_docker_desktop(docker.path, docker.env)
    return check


def scanner_image(
    docker: Docker,
    *,
    on_status: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> str | None:
    """Najnowszy ZAP z wgranymi aktualnymi regułami. None, gdy nie dało się go zbudować (np. brak internetu).

    Bez niego każdy skan pobierał te same reguły od nowa, co zajmowało około 20 sekund.
    """
    built = docker.answers(
        "image", "inspect", "-f", f'{{{{.Created}}}} {{{{index .Config.Labels "{_RECIPE_LABEL}"}}}}', SCANNER_IMAGE
    )
    if built and _is_current(built):
        return SCANNER_IMAGE
    if on_status:
        on_status("Pobieranie najnowszego skanera i jego reguł (raz na dwa tygodnie)…")
    old_zap = _image_id(docker, ZAP_IMAGE)
    # Without the internet the pull fails and the ZAP that is already here stays in use.
    docker.run_long("pull", ZAP_IMAGE, cancel_event=cancel_event)
    code = docker.run_long(
        "build", "--no-cache", "--label", _IMAGE_LABEL, "--label", f"{_RECIPE_LABEL}={_IMAGE_RECIPE}",
        "-t", SCANNER_IMAGE, "-", cancel_event=cancel_event, stdin_text=_SCANNER_DOCKERFILE,
    )
    if code != 0:
        return SCANNER_IMAGE if built else None
    docker.run("image", "prune", "-f", "--filter", f"label={_IMAGE_LABEL}", timeout=60)
    if old_zap and old_zap != _image_id(docker, ZAP_IMAGE):
        docker.run("image", "rm", old_zap, timeout=60)  # over 2 GB that nothing uses any more
    return SCANNER_IMAGE


def _image_id(docker: Docker, image: str) -> str | None:
    return docker.answers("image", "inspect", "-f", "{{.Id}}", image)


def _is_current(built: str) -> bool:
    created, _, recipe = built.partition(" ")
    return recipe == _IMAGE_RECIPE and _age_in_days(created) < _IMAGE_VALID_DAYS


def _age_in_days(created: str) -> float:
    try:
        return (datetime.now(UTC) - datetime.fromisoformat(created)).total_seconds() / 86_400
    except ValueError:
        return _IMAGE_VALID_DAYS
