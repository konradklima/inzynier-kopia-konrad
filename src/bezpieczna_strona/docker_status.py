"""Answers "is the scanner ready?" for the panel without making it wait for Docker every time."""

from __future__ import annotations

import threading
import time

from bezpieczna_strona.docker_env import ZAP_IMAGE, Docker, docker_environment, find_docker

_VALID_SECONDS = 60.0
_lock = threading.Lock()
_cache: tuple[float, dict] | None = None
_refreshing = False


def docker_status(*, fresh: bool = False) -> dict:
    """An old answer is returned at once and refreshed in the background."""
    global _refreshing
    with _lock:
        cached = _cache
        expired = cached is not None and time.monotonic() - cached[0] >= _VALID_SECONDS
        refresh = expired and not fresh and not _refreshing
        if refresh:
            _refreshing = True
    if fresh or cached is None:
        return ask_docker()
    if refresh:
        threading.Thread(target=_refresh, daemon=True).start()
    return dict(cached[1])


def forget_docker_status() -> None:
    global _cache
    with _lock:
        _cache = None


def ask_docker() -> dict:
    global _cache
    path = find_docker()
    docker = Docker(path, docker_environment(path)) if path else None
    running = docker is not None and docker.answers("info", timeout=4) is not None
    status = {
        "docker_found": docker is not None,
        "docker_path": path,
        "docker_running": running,
        "zap_image_ready": running and docker.answers("image", "inspect", ZAP_IMAGE, timeout=4) is not None,
        "zap_image": ZAP_IMAGE,
    }
    with _lock:
        _cache = (time.monotonic(), status)
    return dict(status)


def _refresh() -> None:
    global _refreshing
    try:
        ask_docker()
    finally:
        with _lock:
            _refreshing = False
