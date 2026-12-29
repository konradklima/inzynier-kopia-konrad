"""The panel as one HTML document, put together from the files in static/.

One document needs no other requests, and the parts of the script share one scope. The order
matters: a part may use only the constants of the parts before it.
"""

from pathlib import Path

STATIC = Path(__file__).parent / "static"

_STYLES = ("base", "controls", "layout", "dashboard", "threats", "new_scan", "stories", "sql_lab", "detail", "settings", "sites", "plan", "domain", "dialogs")
_SCRIPTS = (
    "state", "motion", "labels",
    "story_cast", "attack_stories", "story_player", "attack_catalog", "sql_lab",
    "dialogs", "categories", "menu", "panes", "navigation", "live_scan", "shell",
    "server_config", "protection", "page_map", "sites", "site_profile", "plan", "domain", "dashboard", "threats", "new_scan", "detail",
    "history", "settings", "search",
)


def _joined(kind: str, names: tuple[str, ...]) -> str:
    return "\n".join((STATIC / kind / f"{name}.{kind}").read_text(encoding="utf-8") for name in names)


def build_page() -> str:
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    return page.replace("/*CSS*/", _joined("css", _STYLES)).replace("/*JS*/", _joined("js", _SCRIPTS))


PAGE = build_page()
