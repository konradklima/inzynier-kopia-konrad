"""Scanner-independent data model.

A scanner adapter (currently zap_parser) turns its report into Finding objects.
The rest of the code works only with this model, never with the scanner format.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import IntEnum, StrEnum
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit


@dataclass(frozen=True, slots=True)
class Finding:
    """One issue type found on the target.

    `rule_id` is the id of the scanner rule that raised the alert.
    `instances` lists every place the scanner saw the issue (a URL and parameter, with
    the attack payload and the response evidence). `location`, `attack` and `evidence`
    repeat the first instance, for the summary views.
    `verdict` and `rank` stay None until risk_rules.assess() runs. `rank` is the place
    on the list (1 = fix first) and stays None for filtered findings.
    `check` is what the verifying agent found out, None when it had nothing to repeat.
    """

    rule_id: str
    name: str
    severity: Severity
    confidence: Confidence
    location: Location
    cwe_id: int | None = None
    wasc_id: int | None = None
    description: str = ""
    solution: str = ""
    occurrences: int = 1
    attack: str = ""
    evidence: str = ""
    instances: tuple[Instance, ...] = ()
    verdict: Verdict | None = None
    rank: int | None = None
    check: Check | None = None

    def with_assessment(self, verdict: Verdict, rank: int | None) -> Finding:
        return replace(self, verdict=verdict, rank=rank)


@dataclass(frozen=True, slots=True)
class Instance:
    """One occurrence of a finding: where it was seen and what proved it.

    This is the unit the ML classifier works on and the unit we label by hand.
    `other_info` is the scanner's note about this occurrence, e.g. which value in
    the response it took for a timestamp.
    """

    location: Location
    attack: str = ""
    evidence: str = ""
    other_info: str = ""


@dataclass(frozen=True, slots=True)
class Location:
    uri: str
    method: str = "GET"
    param: str = ""

    def short_path(self) -> str:
        """Path without scheme and host, e.g. '/api/login [email]'."""
        parts = urlsplit(self.uri)
        path = parts.path or "/"
        # Single-page apps keep their route in the fragment, e.g. /#/search
        if parts.fragment.startswith("/"):
            path = path.rstrip("/") + "/#" + parts.fragment.split("?")[0]
        return f"{path} [{self.param}]" if self.param else path


class CheckResult(StrEnum):
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, slots=True)
class CheckStep:
    """One request of the verifying agent. The texts for `kind` and `seen` are in verifying_agent.py."""

    kind: str
    sent: str
    status: int
    seen: str = ""


@dataclass(frozen=True, slots=True)
class Check:
    """The verifying agent's result, with the steps from the place that decided."""

    result: CheckResult
    reason: str
    steps: tuple[CheckStep, ...] = ()
    places: int = 1
    refuted_places: int = 0


class Severity(IntEnum):
    """How dangerous the issue is. Same scale as ZAP `riskcode`."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def pl(self) -> str:
        return {0: "informacyjne", 1: "niskie", 2: "średnie", 3: "wysokie"}[int(self)]


class Confidence(IntEnum):
    """How sure the scanner is that the issue is real. Same scale as ZAP `confidence`."""

    FALSE_POSITIVE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CONFIRMED = 4

    @property
    def label(self) -> str:
        return self.name.lower().replace("_", " ")

    @property
    def pl(self) -> str:
        return {0: "fałszywy alarm", 1: "niska", 2: "średnia", 3: "wysoka", 4: "potwierdzona"}[int(self)]


class Verdict(IntEnum):
    """Our decision about a finding, made in risk_rules (not by the scanner)."""

    REAL = 0
    NOISE = 1
    FALSE_POSITIVE = 2

    @property
    def label(self) -> str:
        return self.name.lower().replace("_", " ")

    @property
    def pl(self) -> str:
        return {0: "realne", 1: "szum", 2: "fałszywy alarm"}[int(self)]


def attacked_segment(segments: list[str], attack: str) -> int | None:
    """Which part of the path holds the attack. The attack may be a copy of another part: /security.txt/security.txt"""
    found = [index for index, segment in enumerate(segments) if segment == attack]
    if not found:
        return None
    # A file name belongs at the end, so the copy is the earlier one.
    is_file_name = "." in attack.strip(".")
    return found[0] if is_file_name else found[-1]


def path_and_query(uri: str) -> str:
    """The address without the protocol and the host. One site may be saved as http://firma.pl and https://www.firma.pl."""
    parts = urlsplit(uri)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def location_before_attack(place: Instance | Finding) -> Location:
    """ZAP reports the address it attacked, like /rest'/admin or /search?q='. This is the page it started from."""
    location, attack = place.location, place.attack
    if not attack or not location.param:
        return location
    parts = urlsplit(location.uri)
    query = parse_qsl(parts.query, keep_blank_values=True)
    if any(name == location.param and attack in value for name, value in query):
        # The first value is not known, but "1" fits both a number and a text.
        query = [(name, "1" if name == location.param and attack in value else value) for name, value in query]
        return replace(location, uri=urlunsplit(parts._replace(query=urlencode(query))))
    segments = parts.path.split("/")
    index = attacked_segment([unquote(segment) for segment in segments], attack)
    if index is not None:
        segments[index] = quote(location.param)
        return replace(location, uri=urlunsplit(parts._replace(path="/".join(segments))))
    return location
