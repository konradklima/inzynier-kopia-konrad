import importlib.util
import socket
from pathlib import Path

spec = importlib.util.spec_from_file_location("run", Path(__file__).parents[1] / "run.py")
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)


def _listening_socket() -> tuple[socket.socket, int]:
    server = socket.create_server(("127.0.0.1", 0))
    return server, server.getsockname()[1]


def test_port_in_use_is_skipped():
    server, port = _listening_socket()
    with server:
        assert run._find_free_port(port) != port


def test_port_is_reused_right_after_the_panel_was_closed():
    server, port = _listening_socket()
    client = socket.create_connection(("127.0.0.1", port))
    connection, _ = server.accept()
    # Serwer zamyka połączenie pierwszy, więc po jego stronie zostaje stan TIME_WAIT.
    connection.close()
    client.close()
    server.close()
    assert run._find_free_port(port) == port
