"""Builds the plan that tells ZAP what to crawl and what to test.

The plan is an Automation Framework file. It is YAML, and every JSON document is valid YAML, so
it is written as JSON: no quoting or indentation to get wrong.
https://www.zaproxy.org/docs/automate/automation-framework/
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urlsplit

from bezpieczna_strona import catalog

REPORT_FILE = "zap-report.json"
MAX_SECTIONS = 40
DEFAULT_SECTION_DEPTH = 3
_WHOLE_SITE_DEPTH = 15

# A public access log repeats every address the scanner sends. ZAP takes that for a page showing its
# input and saves the whole log hundreds of times.
_STATIC_FILES = (
    r".*\.(?:log(?:\.[\d-]+)?|png|jpe?g|gif|ico|webp|avif|svg|cur|bmp|tiff?|woff2?|ttf|eot|css|map|mp4|mp3|wav|flac|webm|ogg|pdf)(?:\?.*)?$"
)
_LIVE_CONNECTIONS = (
    r".*(?:/(?:socket\.io|sockjs-node|__webpack_hmr)(?:/|\?|$)|/(?:assets/)?i18n/[^/]+\.json(?:\?.*)?$).*"
)


class ScanMode(StrEnum):
    BASELINE = "baseline"
    FULL = "full"
    FOCUSED = "focused"


# DOM XSS opens every attack in a browser, about ten a second. "high" doubles their number and found nothing more.
_RULE_STRENGTH = {"40026": {"strength": "medium"}}
# On "low" this rule takes a refusal (403) for a backup file that exists. A firewall refuses every such name.
_RULE_THRESHOLD = {"10095": "medium"}


@dataclass(frozen=True, slots=True)
class ModeLimits:
    """Time limits in minutes. A scan ends earlier when there is nothing left to do."""

    spider: int
    ajax: int
    attacks: int = 0
    per_rule: int = 0
    strength: str = "medium"
    inputs: int = 0


# Which parts of a request ZAP attacks. The numbers come from ZAP (scanner.injectable).
_QUERY, _FORM, _COOKIE, _HEADERS, _PATH = 1, 2, 4, 8, 16

LIMITS = {
    ScanMode.BASELINE: ModeLimits(spider=2, ajax=5),
    ScanMode.FOCUSED: ModeLimits(
        spider=5, ajax=8, attacks=60, per_rule=5, strength="high", inputs=_QUERY | _FORM | _COOKIE | _PATH
    ),
    ScanMode.FULL: ModeLimits(
        spider=8, ajax=12, attacks=120, per_rule=8, strength="insane",
        inputs=_QUERY | _FORM | _COOKIE | _HEADERS | _PATH,
    ),
}


@dataclass(frozen=True, slots=True)
class ScanRequest:
    """What the user asked for, plus the pages our audit already found."""

    target: str
    mode: ScanMode = ScanMode.BASELINE
    ajax: bool = False
    spider_minutes: int | None = None
    attack_minutes: int | None = None
    sections: list[str] = field(default_factory=list)
    depth: int | None = None
    known_paths: list[str] = field(default_factory=list)
    openapi_url: str | None = None
    graphql_url: str | None = None
    # Checks only these rules, to see if a problem has been fixed.
    only_rules: list[str] = field(default_factory=list)
    crawl: bool = True

    @property
    def limits(self) -> ModeLimits:
        return LIMITS[self.mode]

    @property
    def attacks(self) -> bool:
        return self.mode is not ScanMode.BASELINE

    @property
    def attack_limit(self) -> int:
        """Minutes for all the attacks together."""
        return self.attack_minutes or self.limits.attacks

    @property
    def crawl_limit(self) -> int:
        return self.spider_minutes or self.limits.spider

    @property
    def rule_limit(self) -> int:
        """Minutes for one rule. A longer scan gives every rule more time, not only more rules a chance."""
        if self.only_rules:
            return self.attack_limit
        return max(1, self.limits.per_rule * self.attack_limit // self.limits.attacks)


def section_scope_regex(url: str) -> str:
    """Regex zakresu dla jednego działu: sam adres działu i wszystko, co leży pod nim.

    https://uczelnia.pl/rekrutacja/ -> pasuje /rekrutacja, /rekrutacja/, /rekrutacja/terminy?x=1,
    ale NIE /rekrutacja-archiwum. Strona główna (/) -> tylko sama strona główna.
    """
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path.rstrip("/")
    if not path:
        return re.escape(origin) + r"/?(?:\?.*)?$"
    return re.escape(origin + path) + r"(?:[/?].*)?$"


def build_plan(request: ScanRequest) -> str:
    base = request.target.rstrip("/")
    sections = list(dict.fromkeys(request.sections))
    context = {
        "name": "target",
        "urls": sections or [request.target],
        "includePaths": [section_scope_regex(url) for url in sections] or [re.escape(base) + ".*"],
        "excludePaths": [_STATIC_FILES, _LIVE_CONNECTIONS],
    }
    pages = sections or [base + "/", *(base + path for path in request.known_paths)]
    jobs = [
        {"type": "passiveScan-config", "parameters": {"scanOnlyInScope": True, "maxAlertsPerRule": 0}},
        *_api_jobs(request, base),
        {"type": "requestor", "parameters": {"user": ""}, "requests": [{"url": url, "method": "GET"} for url in pages]},
        *(_crawl_jobs(request, sections) if request.crawl else []),
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 10}},
        *([_attack_job(request)] if request.attacks else []),
        {
            "type": "report",
            "parameters": {"template": "traditional-json", "reportDir": "/zap/wrk", "reportFile": REPORT_FILE},
        },
    ]
    settings = {"failOnError": False, "failOnWarning": False, "progressToStdout": True}
    return json.dumps({"env": {"contexts": [context], "parameters": settings}, "jobs": jobs}, indent=2)


def _api_jobs(request: ScanRequest, base: str) -> list[dict]:
    jobs = []
    if request.openapi_url:
        parameters = {"apiUrl": request.openapi_url, "targetUrl": base, "context": "target"}
        jobs.append({"type": "openapi", "parameters": parameters})
    if request.graphql_url:
        jobs.append({"type": "graphql", "parameters": {"endpoint": request.graphql_url, "queryGenEnabled": True}})
    return jobs


def _crawl_jobs(request: ScanRequest, sections: list[str]) -> list[dict]:
    """One spider for the whole site, or one per chosen section with the time shared between them."""
    starts = [{"url": url} for url in sections] or [{}]
    depth = request.depth or DEFAULT_SECTION_DEPTH if sections else _WHOLE_SITE_DEPTH
    spider = {
        "context": "target",
        "maxDuration": max(1, request.crawl_limit // len(starts)),
        "maxDepth": depth,
        "maxChildren": 0,
        "threadCount": 4,
        "processForm": True,
        # The quick review promises to change nothing, so it must not send contact or sign-up forms.
        "postForm": request.attacks,
        "handleParameters": "use_all",
        "handleODataParametersVisited": True,
        "parseComments": True,
        "parseRobotsTxt": True,
        "parseSitemapXml": True,
        "parseGit": True,
        "parseDsStore": True,
        "parseSVNEntries": True,
    }
    jobs = [{"type": "spider", "parameters": {**spider, **start}} for start in starts]
    if request.ajax:
        browser = {
            "context": "target",
            "maxDuration": max(1, (request.spider_minutes or request.limits.ajax) // len(starts)),
            "maxCrawlDepth": depth,
            "maxCrawlStates": 0,
            "numberOfBrowsers": 4,
            "eventWait": 600,
            "reloadWait": 800,
            "clickDefaultElems": True,
            "randomInputs": True,
            "inScopeOnly": True,
            "browserId": "firefox-headless",
        }
        jobs += [{"type": "spiderAjax", "parameters": {**browser, **start}} for start in starts]
    return jobs


def attack_rules(request: ScanRequest) -> list[str]:
    """Empty when ZAP should use all the rules it has."""
    return request.only_rules or (catalog.focused_scan_rules() if request.mode is ScanMode.FOCUSED else [])


def _attack_job(request: ScanRequest) -> dict:
    rules = attack_rules(request)
    return {
        "type": "activeScan",
        "parameters": {
            "context": "target",
            "threadPerHost": 8,
            "handleAntiCSRFTokens": True,
            "maxScanDurationInMins": request.attack_limit,
            "maxRuleDurationInMins": request.rule_limit,
            "maxAlertsPerRule": 0,
        },
        "policyDefinition": {
            "defaultStrength": request.limits.strength,
            # With a list of rules everything else is off.
            "defaultThreshold": "off" if rules else "low",
            "rules": [
                {"id": int(rule), "threshold": _RULE_THRESHOLD.get(rule, "low"), **_RULE_STRENGTH.get(rule, {})}
                for rule in rules or _RULE_THRESHOLD
            ],
        },
    }
