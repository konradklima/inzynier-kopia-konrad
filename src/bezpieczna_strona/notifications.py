"""System notifications, used when the browser cannot show its own.

The text contains the address of the scanned site, so it is never pasted into a script. The scripts
get it separately, as arguments or environment variables.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

from bezpieczna_strona.docker_env import hidden_window

_WINDOWS_SCRIPT = """
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Information
$n.Visible = $true
$n.ShowBalloonTip(5000, $env:NOTIFY_TITLE, $env:NOTIFY_TEXT, 'Info')
Start-Sleep -Seconds 6
$n.Dispose()
"""
_MAC_SCRIPT = """on run argv
display notification (item 2 of argv) with title (item 1 of argv)
end run"""


def send_notification(title: str, message: str) -> bool:
    """False when there is nothing to show or the system has no notifications."""
    title = " ".join(title.split())[:80] or "Bezpieczna Strona"
    message = " ".join(message.split())[:240]
    command = _command(title, message)
    if not message or not command:
        return False
    try:
        subprocess.Popen(
            command,
            env={**os.environ, "NOTIFY_TITLE": title, "NOTIFY_TEXT": message},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **hidden_window(),
        )
    except OSError:
        return False
    return True


def _command(title: str, message: str) -> list[str] | None:
    if sys.platform == "win32":
        return ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", _WINDOWS_SCRIPT]
    if sys.platform == "darwin":
        return ["osascript", "-e", _MAC_SCRIPT, "--", title, message]
    if shutil.which("notify-send"):
        return ["notify-send", "--", title, message]
    return None
