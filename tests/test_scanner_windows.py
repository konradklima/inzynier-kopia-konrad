"""Testy logiki wykrywania i automatycznego uruchamiania Docker Desktop na Windowsie."""

from __future__ import annotations

from pathlib import PureWindowsPath
from unittest import mock

from bezpieczna_strona import docker_env as scanner


def test_windows_candidates_derive_exe_from_custom_docker_path(monkeypatch):
    monkeypatch.setattr(scanner.sys, "platform", "win32")
    monkeypatch.setattr(scanner, "_windows_registry_docker_dirs", lambda: [])
    monkeypatch.setenv("ProgramData", r"C:\ProgramData")
    monkeypatch.setenv("APPDATA", r"C:\Users\Test\AppData\Roaming")

    # Symulacja sciezki Windows na dowolnym systemie (Path na macOS traktuje '\' inaczej,
    # wiec sprawdzamy ze kandydat wyprowadzony z docker_path jest pierwszy na liscie).
    fake_docker = "/custom/Docker/Docker/resources/bin/docker.exe"
    candidates = scanner._windows_docker_desktop_candidates(fake_docker)

    assert candidates[0].replace("\\", "/").endswith("Docker/Docker/Docker Desktop.exe")
    assert any("Docker Desktop.lnk" in c for c in candidates)


def test_try_start_docker_desktop_windows_uses_startfile(monkeypatch):
    monkeypatch.setattr(scanner.sys, "platform", "win32")
    monkeypatch.setattr(scanner, "_is_windows_docker_desktop_running", lambda: False)
    target_exe = str(PureWindowsPath(r"D:\Docker\Docker\Docker Desktop.exe"))
    monkeypatch.setattr(scanner, "_windows_docker_desktop_candidates", lambda _p=None: [target_exe])
    monkeypatch.setattr(scanner.os.path, "exists", lambda p: p == target_exe)

    started = []
    monkeypatch.setattr(scanner.os, "startfile", lambda p: started.append(p), raising=False)

    assert scanner._try_start_docker_desktop(docker_path=r"D:\Docker\Docker\resources\bin\docker.exe") is True
    assert started == [target_exe]


def test_try_start_docker_desktop_windows_falls_back_to_detached_popen(monkeypatch):
    monkeypatch.setattr(scanner.sys, "platform", "win32")
    monkeypatch.setattr(scanner, "_is_windows_docker_desktop_running", lambda: False)
    target_exe = "/fake/Docker/Docker Desktop.exe"
    monkeypatch.setattr(scanner, "_windows_docker_desktop_candidates", lambda _p=None: [target_exe])
    monkeypatch.setattr(scanner.os.path, "exists", lambda p: p == target_exe)

    def _boom(_p):
        raise OSError("ShellExecute failed")

    monkeypatch.setattr(scanner.os, "startfile", _boom, raising=False)
    with mock.patch.object(scanner.subprocess, "Popen") as popen:
        assert scanner._try_start_docker_desktop() is True
        popen.assert_called_once()
        args, kwargs = popen.call_args
        assert args[0] == [target_exe]
        assert kwargs["cwd"] == "/fake/Docker"
        assert kwargs["creationflags"] != 0


def test_try_start_docker_desktop_windows_already_running_wakes_engine(monkeypatch):
    monkeypatch.setattr(scanner.sys, "platform", "win32")
    monkeypatch.setattr(scanner, "_is_windows_docker_desktop_running", lambda: True)

    with mock.patch.object(scanner.subprocess, "Popen") as popen:
        assert scanner._try_start_docker_desktop(docker_path="docker.exe") is True
        popen.assert_called_once()
        assert popen.call_args[0][0] == ["docker.exe", "desktop", "start"]


def test_try_start_docker_desktop_windows_cli_fallback(monkeypatch):
    monkeypatch.setattr(scanner.sys, "platform", "win32")
    monkeypatch.setattr(scanner, "_is_windows_docker_desktop_running", lambda: False)
    monkeypatch.setattr(scanner, "_windows_docker_desktop_candidates", lambda _p=None: [])

    with mock.patch.object(scanner.subprocess, "Popen") as popen:
        assert scanner._try_start_docker_desktop(docker_path="docker.exe") is True
        popen.assert_called_once()
        assert popen.call_args[0][0] == ["docker.exe", "desktop", "start"]


def test_start_docker_in_background_triggers_when_stopped(monkeypatch):
    monkeypatch.setattr(scanner, "find_docker", lambda: "/usr/bin/docker")
    monkeypatch.setattr(scanner, "docker_environment", lambda _p: {})
    monkeypatch.setattr(scanner, "_probe_docker_info", lambda *_a, **_kw: mock.Mock(returncode=1))

    called = []
    monkeypatch.setattr(
        scanner,
        "_try_start_docker_desktop",
        lambda docker_path=None, env=None: (called.append(docker_path) or True),
    )

    assert scanner.start_docker_in_background() is True
    assert called == ["/usr/bin/docker"]


def test_start_docker_in_background_skips_when_already_running(monkeypatch):
    monkeypatch.setattr(scanner, "find_docker", lambda: "/usr/bin/docker")
    monkeypatch.setattr(scanner, "docker_environment", lambda _p: {})
    monkeypatch.setattr(scanner, "_probe_docker_info", lambda *_a, **_kw: mock.Mock(returncode=0))

    called = []
    monkeypatch.setattr(
        scanner,
        "_try_start_docker_desktop",
        lambda docker_path=None, env=None: (called.append(docker_path) or True),
    )

    assert scanner.start_docker_in_background() is True
    assert called == []
