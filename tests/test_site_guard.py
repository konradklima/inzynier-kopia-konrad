"""The scan has to wait for a site that stopped answering."""

import pytest

from bezpieczna_strona import site_guard
from bezpieczna_strona.http_client import HttpResponse


class FakeDocker:
    def __init__(self):
        self.commands = []

    def run(self, command, container):
        self.commands.append(command)


def _watch(monkeypatch, statuses_of_site, *, give_up_after=60.0):
    """Runs the guard against a site that answers with these statuses, 0 when it is down. The last one ends the scan."""
    docker, statuses = FakeDocker(), []
    guard = site_guard.SiteGuard(docker, "scan-1", "http://example.test", statuses.append)
    left = iter(statuses_of_site)

    def next_answer(url):
        status = next(left, None)
        if status is None:
            guard.__exit__()
        return status or 0

    monkeypatch.setattr(site_guard, "_CHECK_EVERY", 0.001)
    monkeypatch.setattr(site_guard, "_GIVE_UP_AFTER", give_up_after)
    monkeypatch.setattr(site_guard, "site_status", next_answer)
    guard._watch()
    return guard, docker.commands, statuses


def test_scan_of_a_healthy_site_is_left_alone(monkeypatch):
    guard, commands, _ = _watch(monkeypatch, [200, 404, 500])
    assert (guard.outages, commands) == (0, [])


def test_scan_is_paused_until_the_site_answers_again(monkeypatch):
    guard, commands, statuses = _watch(monkeypatch, [200, 0, 0, 200, 200])
    assert (guard.outages, commands) == (1, ["pause", "unpause"])
    assert "przestała odpowiadać" in statuses[0]
    assert "Wznawiamy" in statuses[1]


def test_scan_is_stopped_when_the_site_does_not_come_back(monkeypatch):
    guard, commands, _ = _watch(monkeypatch, [0, 0, 0, 0], give_up_after=0.0)
    assert guard.gave_up
    assert commands == ["pause", "kill"]


def test_guard_knows_how_long_a_firewall_kept_the_scanner_out(monkeypatch):
    guard, commands, _ = _watch(monkeypatch, [200, 403, 403, 200])
    assert (guard.refused_pct, commands) == (50, [])


@pytest.mark.parametrize("status, seen", [(200, 200), (404, 404), (500, 500), (503, 0)])
def test_gateway_error_means_the_site_is_down(monkeypatch, status, seen):
    page = HttpResponse("u", "u", status, "text/html", "", {})
    monkeypatch.setattr(site_guard, "fetch", lambda url, **kw: page)
    assert site_guard.site_status("http://example.test") == seen
