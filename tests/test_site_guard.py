"""The scan has to wait for a site that stopped answering."""

import pytest

from bezpieczna_strona import site_guard
from bezpieczna_strona.http_client import HttpResponse


class FakeDocker:
    def __init__(self):
        self.commands = []

    def run(self, command, container):
        self.commands.append(command)


def _watch(monkeypatch, answers, *, give_up_after=60.0):
    """Runs the guard against a site that gives `answers` one by one. The last one ends the scan."""
    docker, statuses = FakeDocker(), []
    guard = site_guard.SiteGuard(docker, "scan-1", "http://example.test", statuses.append)
    left = iter(answers)

    def next_answer(url):
        answer = next(left, None)
        if answer is None:
            guard.__exit__()
        return answer is not False

    monkeypatch.setattr(site_guard, "_CHECK_EVERY", 0.001)
    monkeypatch.setattr(site_guard, "_GIVE_UP_AFTER", give_up_after)
    monkeypatch.setattr(site_guard, "site_answers", next_answer)
    guard._watch()
    return guard, docker.commands, statuses


def test_scan_of_a_healthy_site_is_left_alone(monkeypatch):
    guard, commands, _ = _watch(monkeypatch, [True, True, True])
    assert (guard.outages, commands) == (0, [])


def test_scan_is_paused_until_the_site_answers_again(monkeypatch):
    guard, commands, statuses = _watch(monkeypatch, [True, False, False, True, True])
    assert (guard.outages, commands) == (1, ["pause", "unpause"])
    assert "przestała odpowiadać" in statuses[0]
    assert "Wznawiamy" in statuses[1]


def test_scan_is_stopped_when_the_site_does_not_come_back(monkeypatch):
    guard, commands, _ = _watch(monkeypatch, [False, False, False, False], give_up_after=0.0)
    assert guard.gave_up
    assert commands == ["pause", "kill"]


@pytest.mark.parametrize("status, answers", [(200, True), (404, True), (500, True), (503, False)])
def test_gateway_error_means_the_site_is_down(monkeypatch, status, answers):
    page = HttpResponse("u", "u", status, "text/html", "", {})
    monkeypatch.setattr(site_guard, "fetch", lambda url, **kw: page)
    assert site_guard.site_answers("http://example.test") is answers
