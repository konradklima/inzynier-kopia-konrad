import json

import pytest

from bezpieczna_strona.scanner import _Progress
from bezpieczna_strona.web import _MAX_ATTACK_MINUTES
from bezpieczna_strona.web_page import PAGE
from bezpieczna_strona.zap_plan import LIMITS, ScanMode, ScanRequest, build_plan


def attack_limits(request: ScanRequest) -> tuple[int, int]:
    parameters = next(job for job in json.loads(build_plan(request))["jobs"] if job["type"] == "activeScan")["parameters"]
    return parameters["maxScanDurationInMins"], parameters["maxRuleDurationInMins"]


@pytest.mark.parametrize("mode, minutes, expected", [
    (ScanMode.FOCUSED, None, (60, 5)),
    (ScanMode.FULL, None, (120, 8)),
    (ScanMode.FULL, 240, (240, 16)),
    (ScanMode.FULL, 30, (30, 2)),
    (ScanMode.FULL, 5, (5, 1)),
])
def test_longer_scan_gives_every_rule_more_time(mode, minutes, expected):
    assert attack_limits(ScanRequest("http://example.test", mode, attack_minutes=minutes)) == expected


@pytest.mark.parametrize("took, out_of_time", [("00:59:58", False), ("01:00:00", True), ("01:00:07", True)])
def test_scan_that_used_the_whole_limit_is_reported(took, out_of_time):
    progress = _Progress(lambda status: None, rule_count=0, attack_limit=60)
    progress.on_line("Job spider finished, time taken: 02:00:00")
    progress.on_line(f"Job activeScan finished, time taken: {took}")
    assert progress.out_of_time is out_of_time


def test_panel_shows_the_same_limits_as_the_scanner():
    for mode in (ScanMode.FOCUSED, ScanMode.FULL):
        assert f"limit:{LIMITS[mode].attacks}," in PAGE
    assert f"ATTACK_LIMITS=[5,15,30,60,90,120,180,{_MAX_ATTACK_MINUTES}]" in PAGE
