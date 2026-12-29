"""Text of a notification comes partly from the scanned site and must stay a text."""

import pytest

from bezpieczna_strona import notifications

EVIL = "’; calc; ‘ \"; do shell script \"id\" $(id) `id`"


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_text_is_never_part_of_the_script(monkeypatch, platform):
    started = []
    monkeypatch.setattr(notifications.sys, "platform", platform)
    monkeypatch.setattr(notifications, "hidden_window", dict)
    monkeypatch.setattr(notifications.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(notifications.subprocess, "Popen", lambda command, **options: started.append((command, options)))

    assert notifications.send_notification("Skan gotowy", EVIL)
    [(command, options)] = started
    assert options["env"]["NOTIFY_TEXT"] == EVIL
    assert all(part == EVIL or "calc" not in part for part in command)


def test_empty_notification_is_not_sent():
    assert notifications.send_notification("Skan gotowy", " \n") is False
