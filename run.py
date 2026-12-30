"""Uruchamia panel w przeglądarce: python run.py

Nie wymaga instalacji pakietu ani aktywacji środowiska wirtualnego. Brakujące biblioteki instaluje w `.venv`.
"""

import importlib
import os
import socket
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

if sys.version_info < (3, 11):  # noqa: UP036 - without it an old Python shows only a syntax error
    sys.exit("Potrzebny jest Python 3.11 lub nowszy, a to jest " + sys.version.split()[0] + ". Pobierz go z python.org.")

sys.path.insert(0, str(Path(__file__).parent / "src"))

from bezpieczna_strona.libraries import ready_python  # noqa: E402
from bezpieczna_strona.web import main  # noqa: E402

_STARTED_AGAIN = "BEZPIECZNA_STRONA_STARTED_AGAIN"


def _is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        # Po zamknięciu panelu port jeszcze chwilę "stygnie". Bez tej opcji ponowne uruchomienie trafiało
        # na inny port, a przeglądarka gubiła motyw i oznaczenia naprawionych problemów.
        if sys.platform != "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _find_free_port(start: int = 8000, limit: int = 20) -> int:
    return next((port for port in range(start, start + limit) if _is_free(port)), start)


def _start_again(python: str) -> int:
    """The same command in the Python that has the libraries."""
    command, env = [python, __file__, *sys.argv[1:]], {**os.environ, _STARTED_AGAIN: "1"}
    if sys.platform != "win32":
        os.execve(python, command, env)
    # On Windows execve leaves the console to two programs at once.
    try:
        return subprocess.call(command, env=env)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    if _STARTED_AGAIN not in os.environ:
        python = ready_python()
        if python != sys.executable:
            raise SystemExit(_start_again(python))
        importlib.invalidate_caches()
    port = _find_free_port()
    threading.Timer(1.0, webbrowser.open, args=(f"http://127.0.0.1:{port}",)).start()
    raise SystemExit(main(["--port", str(port), *sys.argv[1:]]))

