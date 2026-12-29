"""Watches the scanned site and pauses the scanner when the site stops answering.

An overloaded site makes the results worthless: the scanner keeps sending tests into the void
and reports no problems. It is also harmful, because the site gets no chance to recover.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from bezpieczna_strona.docker_env import Docker
from bezpieczna_strona.http_client import fetch, from_this_computer

_CHECK_EVERY = 5.0
_GIVE_UP_AFTER = 90.0
# Sent by the server in front of the site when the site itself is down.
_GATEWAY_ERRORS = (502, 503, 504)


def site_answers(url: str) -> bool:
    response = fetch(from_this_computer(url), verify=False)
    return response is not None and response.status not in _GATEWAY_ERRORS


class SiteGuard:
    """Usage: with SiteGuard(docker, container, target, report) as guard: run the scan."""

    def __init__(self, docker: Docker, container: str, target: str, report: Callable[[str], None]) -> None:
        self.outages = 0
        self.gave_up = False
        self._docker = docker
        self._container = container
        self._target = target
        self._report = report
        self._finished = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)

    def __enter__(self) -> SiteGuard:
        self._thread.start()
        return self

    def __exit__(self, *exc_info) -> None:
        self._finished.set()

    def _watch(self) -> None:
        while not self.gave_up and not self._finished.wait(_CHECK_EVERY):
            if not site_answers(self._target) and not self._finished.is_set():
                self._pause_until_it_answers()

    def _pause_until_it_answers(self) -> None:
        self.outages += 1
        self._docker.run("pause", self._container)
        self._report("Strona przestała odpowiadać. Wstrzymaliśmy testy i czekamy, aż wróci…")
        deadline = time.monotonic() + _GIVE_UP_AFTER
        while not self._finished.wait(_CHECK_EVERY):
            if site_answers(self._target):
                self._report("Strona znów odpowiada. Wznawiamy testy…")
                self._docker.run("unpause", self._container)
                return
            if time.monotonic() > deadline:
                self.gave_up = True
                self._docker.run("kill", self._container)
                return
