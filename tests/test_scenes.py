import re

import pytest

from bezpieczna_strona import catalog
from bezpieczna_strona.web_page import PAGE, STATIC

STORIES_JS = (STATIC / "js" / "attack_stories.js").read_text(encoding="utf-8")
LEARN_JS = STORIES_JS + "".join(
    (STATIC / "js" / f"{name}.js").read_text(encoding="utf-8")
    for name in ("story_cast", "story_player", "attack_catalog", "sql_lab")
)
CATEGORY_KEYS = [category.key for category in (*catalog.CATEGORIES, catalog.OTHER)]


def story(key):
    match = re.search(rf"^  {key}\(f\)\{{.*?^  \}},$", STORIES_JS, re.MULTILINE | re.DOTALL)
    assert match, f"no story for {key}"
    return match.group(0)


@pytest.mark.parametrize("key", CATEGORY_KEYS)
def test_every_category_has_a_complete_story(key):
    parts = ("title:", "lead:", "effect:", "normal:[", "attack:[", "safe:[", "end:[", "ask:[", "tech:[")
    assert [part for part in parts if part not in story(key)] == []


def test_attack_catalogue_lists_every_category():
    listed = re.search(r"const LEARN_CATS=\[([^\]]*)\]", LEARN_JS).group(1)
    assert sorted(re.findall(r'"(\w+)"', listed)) == sorted(CATEGORY_KEYS)


def test_stories_are_inserted_into_the_page():
    assert "/*CSS*/" not in PAGE and "/*JS*/" not in PAGE
    assert "function threatVisual(f)" in PAGE


def test_script_tag_in_a_story_does_not_end_the_page_script():
    assert PAGE.count("</script>") == 1


def test_stories_send_nothing_to_the_network():
    assert not re.search(r"\bfetch\(|\bapi\(|XMLHttpRequest|sendBeacon", LEARN_JS)
