import pytest

from bezpieczna_strona.catalog import problem_title
from bezpieczna_strona.domain import Confidence, Finding, Location, Severity, Verdict
from bezpieczna_strona.fix_plan import CHANGES, change_key, fix_plan
from bezpieczna_strona.scan_view import scan_to_json
from bezpieczna_strona.storage import Storage


def problem(rule_id, severity=Severity.LOW, name="", evidence=""):
    return Finding(rule_id, name or rule_id, severity, Confidence.HIGH, Location("https://example.test/"), evidence=evidence)


def test_problems_with_the_same_fix_are_one_step():
    steps = fix_plan([
        problem("10038", Severity.MEDIUM), problem("10020", Severity.MEDIUM), problem("10036", evidence="Server: nginx/1.2"),
        problem("40018", Severity.HIGH), problem("10202", Severity.MEDIUM), problem("INZ-002", Severity.MEDIUM),
    ])
    assert [(step.key, len(step.findings)) for step in steps] == [("input", 1), ("server", 3), ("files", 1), ("forms", 1)]


@pytest.mark.parametrize("rule_id, key", [
    ("10021", "server"), ("10010", "server"), ("10098", "server"), ("10058", "forms"), ("40012", "input"), ("10003", "update"),
    ("INZ-027", "dns"), ("40038", "files"), ("10035", "https"), ("10027", "hide"), ("99999", "other"),
])
def test_change_that_removes_the_problem(rule_id, key):
    assert change_key(problem(rule_id)) == key
    assert key in CHANGES


def test_panel_gets_every_problem_in_exactly_one_step(tmp_path):
    rules = ["10038", "40018", "10202", "10003", "10027"]
    real = [Finding(rule, rule, Severity.LOW, Confidence.HIGH, Location("https://example.test/"), verdict=Verdict.REAL, rank=rank)
            for rank, rule in enumerate(rules, start=1)]
    with Storage(tmp_path / "test.db") as db:
        plan = scan_to_json(db, db.save_scan("https://example.test", real, "baseline"))["plan"]
    assert sorted(rank for step in plan for rank in step["ranks"]) == [1, 2, 3, 4, 5]
    assert all(step["title"] and step["who"] and step["note"] for step in plan)


def test_different_problems_of_one_category_have_different_titles():
    assert len({problem_title(problem(rule)) for rule in ("10038", "10021", "10063", "90004")}) == 4
