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
_REFUSALS = (403, 429)


def site_status(url: str) -> int:
    """The HTTP status, or 0 when the site is down."""
    response = fetch(from_this_computer(url), verify=False)
    return 0 if response is None or response.status in _GATEWAY_ERRORS else response.status


class SiteGuard:
    """Usage: with SiteGuard(docker, container, target, report) as guard: run the scan."""

    def __init__(self, docker: Docker, container: str, target: str, report: Callable[[str], None]) -> None:
        self.outages = 0
        self.gave_up = False
        self._answers = 0
        self._refusals = 0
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

    @property
    def refused_pct(self) -> int:
        """For how much of the scan the site refused to show its own main page, like a firewall that locked us out."""
        return round(100 * self._refusals / self._answers) if self._answers else 0

    def _watch(self) -> None:
        while not self.gave_up and not self._finished.wait(_CHECK_EVERY):
            status = site_status(self._target)
            if status:
                self._answers += 1
                self._refusals += status in _REFUSALS
            elif not self._finished.is_set():
                self._pause_until_it_answers()

    def _pause_until_it_answers(self) -> None:
        self.outages += 1
        self._docker.run("pause", self._container)
        self._report("Strona przestała odpowiadać. Wstrzymaliśmy testy i czekamy, aż wróci…")
        deadline = time.monotonic() + _GIVE_UP_AFTER
        while not self._finished.wait(_CHECK_EVERY):
            if site_status(self._target):
                self._report("Strona znów odpowiada. Wznawiamy testy…")
                self._docker.run("unpause", self._container)
                return
            if time.monotonic() > deadline:
                self.gave_up = True
                self._docker.run("kill", self._container)
                return
