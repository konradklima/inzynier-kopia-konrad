"""Automatic checks: repeats the quick scan of the chosen sites while the panel is running.

It tells the user only about new problems worth attention, and about changes around the domain
when the user has checked it before. A site that was due while the panel
was off is checked soon after the next start.
"""

from __future__ import annotations

import contextlib
import sqlite3
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from bezpieczna_strona import scan_view
from bezpieczna_strona.domain_check import DomainCheckFailed, check_domain, domain_news
from bezpieczna_strona.notifications import send_notification
from bezpieczna_strona.pl_texts import plural
from bezpieczna_strona.scan_job import ScanJob
from bezpieczna_strona.storage import Storage, Watch
from bezpieczna_strona.zap_plan import ScanMode, ScanRequest

EVERY_DAYS = (1, 7, 30)
_LOOK_EVERY_SECONDS = 30
_NEXT_TRY = timedelta(hours=3)


class SiteWatch:
    def __init__(
        self,
        db_path: str,
        job: ScanJob,
        notify: Callable[[str, str], object] = send_notification,
        check_domain: Callable[[str], dict] = check_domain,
    ) -> None:
        self.db_path = db_path
        self.job = job
        self._notify = notify
        self._check_domain = check_domain
        self._stop = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(_LOOK_EVERY_SECONDS):
            with contextlib.suppress(sqlite3.Error):  # a locked file, the next try is soon
                self.check_due(datetime.now(UTC))

    def check_due(self, now: datetime) -> bool:
        """Starts at most one scan, because only one can run at a time."""
        with Storage(self.db_path) as db:
            due = next((watch for watch in db.watches() if watch.next_at <= now), None)
        if due is None:
            return False
        request = ScanRequest(target=due.target, mode=ScanMode.BASELINE)
        return self.job.start(request, on_finish=lambda result: self._finished(due, result))

    def _finished(self, watch: Watch, result: dict) -> None:
        now = datetime.now(UTC)
        done = result["state"] == "done"
        # A scan stopped by the user is not a failure, so it waits for its next day.
        failed = result["state"] == "error"
        with Storage(self.db_path) as db:
            next_at = now + (_NEXT_TRY if failed else timedelta(days=watch.every_days))
            db.reschedule(watch.target, next_at, result.get("error", "") if failed else "")
            texts = []
            if done:
                texts = [news(scan_view.scan_to_json(db, result["scan_id"])), self._domain_news(db, watch.target)]
        for text in filter(None, texts):
            self._notify(urlsplit(watch.target).netloc.replace("host.docker.internal", "localhost"), text)

    def _domain_news(self, db: Storage, target: str) -> str:
        before = db.load_domain_check(target)
        if before is None:
            return ""
        try:
            after = self._check_domain(target)
        except DomainCheckFailed:  # the next try is with the next scan
            return ""
        db.save_domain_check(target, after)
        scan_view.forget_scans()
        return domain_news(before, after)


def news(scan: dict) -> str:
    """Empty when the scan brought nothing worth interrupting the user."""
    new = [finding for finding in scan["real"] if finding["is_new"] and finding["tier"] != "low"]
    if not new:
        return ""
    count = len(new)
    return f"{count} {plural(count, 'nowy ważny problem', 'nowe ważne problemy', 'nowych ważnych problemów')}: {new[0]['title']}"
