"""Keeps the computer from falling asleep during a scan. Docker would sleep too, and the scan would fail."""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
from collections.abc import Iterator

# https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate
_CONTINUOUS, _SYSTEM_REQUIRED = 0x80000000, 0x00000001


@contextlib.contextmanager
def stay_awake() -> Iterator[None]:
    """The screen can still turn off. Closing the lid of a laptop puts it to sleep anyway."""
    if sys.platform == "win32":
        import ctypes

        set_state = ctypes.windll.kernel32.SetThreadExecutionState
        set_state(_CONTINUOUS | _SYSTEM_REQUIRED)
        try:
            yield
        finally:
            set_state(_CONTINUOUS)
        return
    helper = None
    if sys.platform == "darwin":
        with contextlib.suppress(OSError):
            # -w ends it together with the panel, also after a crash.
            helper = subprocess.Popen(["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())])
    try:
        yield
    finally:
        if helper:
            helper.terminate()
            helper.wait()
