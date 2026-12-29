"""Uruchamia panel w przeglądarce: python run.py

Nie wymaga instalacji pakietu ani aktywacji środowiska wirtualnego.
"""

import socket
import sys
import threading
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from bezpieczna_strona.web import main  # noqa: E402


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


if __name__ == "__main__":
    port = _find_free_port()
    threading.Timer(1.0, webbrowser.open, args=(f"http://127.0.0.1:{port}",)).start()
    raise SystemExit(main(["--port", str(port), *sys.argv[1:]]))

