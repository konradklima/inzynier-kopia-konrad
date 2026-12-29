"""The verifying agent: repeats the scanner's attacks and finds out which of them really work.

ZAP judges by a single answer, so a site that fails on any unknown address looks like one with SQL
injection. The agent asks a few more questions: the same attack, then an ordinary word in the same
place. What it asks next depends on the answers. It ends with a proof, a refutation or "I don't know",
and in the last case the classifier decides as before.

It is not a language model on purpose. The result can be repeated, nothing leaves this computer and
the text of the scanned page cannot give it orders. It sends only GET requests: the ones ZAP already
sent, with harmless variants of the same text.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from html import escape
from json import dumps
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urlencode, urlsplit, urlunsplit

from bezpieczna_strona.domain import (
    Check,
    CheckResult,
    CheckStep,
    Finding,
    Instance,
    Verdict,
    attacked_segment,
    location_before_attack,
)
from bezpieczna_strona.http_client import HttpResponse, from_this_computer

Fetch = Callable[..., HttpResponse | None]

_WORKERS = 6
_TIME_LIMIT = 120.0
_MAX_PLACES = 250
_MAX_DELAY = 20
# Firewalls often lock a visitor out for ten minutes.
_MAX_WAIT, _ASK_EVERY = 660.0, 15.0
# Letters that no real page contains, so an echo of them is easy to find.
_WORD, _NUMBER = "zqxkv", "7391"
_REFUSED = (401, 403)
_BLOCKED = (*_REFUSED, 429, 502, 503, 504)
_MISSING = (404, 410)

_SQL = {"40018", "40019", "40020", "40021", "40022", "40024", "40027"}
_NOSQL, _TRAVERSAL, _REDIRECT, _XSS, _BACKUP = "40033", "6", "20019", "40012", "10095"
# ZAP guesses names of files here and takes every answer other than "not found" for a file that exists.
FILE_RULES = frozenset({_BACKUP, "40028", "40029", "40032", "40034", "40035"})
# Rules where an ordinary word in place of the attack is a fair comparison. DOM and stored XSS are not
# here, because the answer to a single request does not show them.
_INJECTIONS = _SQL | {
    _NOSQL, _TRAVERSAL, _REDIRECT, _XSS, "7", "40003", "40009", "40038", "90019", "90020", "90021", "90025", "90035",
    "90036", "90037",
}
CHECKED_RULES = FILE_RULES | _INJECTIONS

# The spider asks for these in every folder, although nothing links to them.
_GUESSED_BY_SPIDER = re.compile(r"/(?:robots\.txt|sitemap\.xml|\.DS_Store|\.git/index|\.svn/(?:entries|wc\.db))$")
_STATUS_LINE = re.compile(r"HTTP/\S+ (\d{3})")
_DELAY = re.compile(r"sleep\s*\(?\s*(\d+)|DELAY\s+'0:0:(\d+)|timeout\s+/T\s+(\d+)", re.IGNORECASE)
_TRUE_CONDITION = re.compile(r"""(\d+)(=)\1(?!\d)|(['"])(\w+)\3(=)\3\4""")
_OUTSIDE_HOST = re.compile(r"\d{5,}\.owasp\.org")
_HEADER = re.compile(r"([\w-]+): (.*)")
# Values that change on every visit: times, tokens and long numbers.
_CHANGING = re.compile(r"\d{1,2}:\d{2}(?::\d{2})?|\d+(?:\.\d+)? ?ms\b|\d{8,}|[\w+/=-]{20,}|\b[0-9a-f]{8,}\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class _Request:
    text: str
    uri: str
    headers: dict[str, str] = field(default_factory=dict)


def is_guessed_by_spider(path: str) -> bool:
    return bool(_GUESSED_BY_SPIDER.search(path))


def verify(
    findings: list[Finding],
    fetch: Fetch,
    on_status: Callable[[str], None] = lambda text: None,
    stop_if_cancelled: Callable[[], None] = lambda: None,
    home: str = "",
) -> list[Finding]:
    """The same findings, with `check` filled in and without the places where the attack does nothing.

    `home` is a page that everyone could open before the scan. The agent waits until it opens again.
    """
    waiting = sorted((finding for finding in findings if _can_check(finding)), key=lambda finding: -finding.severity)
    door = _Door(home, fetch)
    deadline = time.monotonic() + _TIME_LIMIT
    checked: dict[int, Finding] = {}
    for number, finding in enumerate(waiting, start=1):
        deadline += door.wait(on_status, stop_if_cancelled)
        on_status(f"Agent sprawdza ostrzeżenia ({number} z {len(waiting)})")
        checked[id(finding)] = _check_finding(finding, fetch, deadline, stop_if_cancelled, door)
    return [checked.get(id(finding), finding) for finding in findings]


class _Door:
    """Attacks can make a firewall lock the scanner out. Then every answer is the same refusal and proves nothing."""

    def __init__(self, home: str = "", fetch: Fetch | None = None) -> None:
        self.closed = False
        self._home = home
        self._fetch = fetch
        self._patience = _MAX_WAIT

    def is_closed(self) -> bool:
        if self._home and self._fetch and not self.closed:
            page = self._fetch(from_this_computer(self._home))
            self.closed = page is None or page.status in _BLOCKED
        return self.closed

    def wait(self, on_status: Callable[[str], None], stop_if_cancelled: Callable[[], None]) -> float:
        """Waits until the site lets the scanner in, at most `_MAX_WAIT` for the whole scan. Returns the time it took."""
        started = time.monotonic()
        self.closed = False
        while self.is_closed() and (waited := time.monotonic() - started) < self._patience:
            on_status("Agent sprawdza ostrzeżenia. Strona na razie nie wpuszcza skanera, więc czeka…")
            next_try = started + waited + _ASK_EVERY
            while time.monotonic() < next_try:
                stop_if_cancelled()
                time.sleep(min(0.5, _ASK_EVERY))
            self.closed = False
        spent = time.monotonic() - started
        self._patience = max(0.0, self._patience - spent)
        return spent


def _can_check(finding: Finding) -> bool:
    return finding.rule_id in CHECKED_RULES and any(place.attack for place in finding.instances)


def _check_finding(
    finding: Finding, fetch: Fetch, deadline: float, stop_if_cancelled: Callable[[], None], door: _Door
) -> Finding:
    def check(place: Instance, door: _Door = door) -> Check | None:
        stop_if_cancelled()
        return check_place(finding.rule_id, place, fetch, door) if time.monotonic() < deadline else None

    places = finding.instances
    # The first file goes alone. The site was open a moment ago, so a refusal is an answer to this very file.
    alone = [check(places[0], door if door.closed else _Door())] if finding.rule_id in FILE_RULES else []
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        checks = [*alone, *pool.map(check, places[len(alone):_MAX_PLACES]), *[None] * len(places[_MAX_PLACES:])]
    refuted = [check for check in checks if check and check.result is CheckResult.REFUTED]
    if refuted and finding.rule_id in FILE_RULES:
        # There may be thousands of guessed names. The site has shown how it answers them, so the rest is no proof.
        places, checks = zip(*[(place, check) for place, check in zip(places, checks, strict=True) if check], strict=True)
    if len(refuted) == len(places):
        # Usually every place has the same story, so the most common one speaks for all of them.
        reasons = Counter(check.reason for check in refuted if check.reason != "locked_out")
        reason = reasons.most_common(1)[0][0] if reasons else "locked_out"
        example = next(check for check in refuted if check.reason == reason)
        return replace(finding, check=replace(example, places=len(places), refuted_places=len(places)))

    left = [(place, check) for place, check in zip(places, checks, strict=True) if check not in refuted]
    # The proven place goes first, because it is the one shown in the summaries.
    left.sort(key=lambda item: item[1] is None or item[1].result is not CheckResult.CONFIRMED)
    first, best = left[0][0], left[0][1] or next((check for _, check in left if check), None)
    if best is None and not refuted:
        return finding
    return replace(
        finding,
        location=first.location,
        attack=first.attack,
        evidence=first.evidence,
        instances=tuple(place for place, _ in left),
        occurrences=max(len(left), finding.occurrences - len(finding.instances) + len(left)),
        check=replace(best, places=len(places), refuted_places=len(refuted))
        if best else Check(CheckResult.UNCERTAIN, "unclear", (), len(places), len(refuted)),
    )


def check_place(rule_id: str, place: Instance, fetch: Fetch, door: _Door | None = None) -> Check | None:
    """None when the attack cannot be repeated with a single GET request."""
    if place.location.method != "GET" or not place.attack:
        return None
    return _Experiment(rule_id, place, fetch, door or _Door()).run()


class _Experiment:
    """Everything the agent does in one place."""

    def __init__(self, rule_id: str, place: Instance, fetch: Fetch, door: _Door) -> None:
        self.rule_id = rule_id
        self.place = place
        self.steps: list[CheckStep] = []
        self._fetch = fetch
        self._door = door
        self._error = _STATUS_LINE.match(place.evidence)

    def run(self) -> Check | None:
        if self.rule_id in FILE_RULES:
            return self._compare_files()
        if self.rule_id not in _INJECTIONS:
            return None
        if self.rule_id == _NOSQL and "[$" not in unquote(self.place.location.uri):
            # In a path ZAP changes the name of the parameter, which is not a part of the address.
            return self._end(CheckResult.REFUTED, "not_sent")
        if delay := _DELAY.search(self.place.attack):
            return self._measure_delay(int(next(filter(None, delay.groups()), 0)))
        ordinary = [_request(self.place, text) for text in _ordinary_texts(self.place.attack)]
        if None in ordinary:
            return None
        attacked = self._send("attack", _attack_request(self.place))
        if attacked is None:
            return self._end(CheckResult.UNCERTAIN, "no_answer")
        if self._has_evidence and not self._shows_evidence(attacked[1]):
            return self._end(CheckResult.UNCERTAIN, "not_repeated")
        return self._compare_with_ordinary(attacked, ordinary)

    def _compare_with_ordinary(self, attacked: _Answer, ordinary: list[_Request]) -> Check:
        for number, request in enumerate(ordinary):
            answer = self._send("ordinary", request, compared_with=attacked)
            if answer is None:
                return self._end(CheckResult.UNCERTAIN, "no_answer")
            same = self._same(attacked, answer)
            if self._has_evidence and not self._shows_evidence(answer[1]):
                return self._end(CheckResult.UNCERTAIN, "unclear") if number else self._confirm()
            if not same:
                closer = self._has_evidence or number
                return self._end(CheckResult.UNCERTAIN, "unclear") if closer else self._look_closer(attacked)
        if attacked[1].status in _BLOCKED:
            return self._end(CheckResult.UNCERTAIN, "blocked")
        return self._end(CheckResult.REFUTED, "same_error" if self._error else "same_answer")

    def _confirm(self) -> Check:
        """The evidence is there only after the attack. Is it a proof?"""
        if self._error:
            # Any special character may break a site. In a database query one quote does, but two do not.
            doubled = re.sub(r"(['\"])", r"\1\1", self.place.attack)
            request = _request(self.place, doubled) if self.rule_id in _SQL and doubled != self.place.attack else None
            answer = self._send("doubled", request) if request else None
            works = answer is not None and not self._shows_evidence(answer[1])
            return self._end(CheckResult.CONFIRMED, "quote") if works else self._end(CheckResult.UNCERTAIN, "special")
        if self.rule_id == _XSS and "html" not in self._last.content_type:
            return self._end(CheckResult.UNCERTAIN, "not_html")
        return self._end(CheckResult.CONFIRMED, "evidence")

    def _look_closer(self, attacked: _Answer) -> Check:
        """The scanner gave no evidence, but the site does react to the attack."""
        if self.rule_id == _TRAVERSAL:
            page = self._send("original", _Request("", location_before_attack(self.place).uri), compared_with=attacked)
            if page and self._same(attacked, page):
                return self._end(CheckResult.REFUTED, "public_page")
        elif self.rule_id in _SQL and (opposite := _with_false_condition(self.place.attack)):
            request = _request(self.place, opposite)
            answer = self._send("false", request, compared_with=attacked) if request else None
            if answer and not self._same(attacked, answer) and self._repeats(attacked):
                return self._end(CheckResult.CONFIRMED, "condition")
        elif self.rule_id == _NOSQL and self._repeats(attacked):
            return self._end(CheckResult.CONFIRMED, "operator")
        return self._end(CheckResult.UNCERTAIN, "unclear")

    def _repeats(self, attacked: _Answer) -> bool:
        again = self._send("again", _attack_request(self.place), compared_with=attacked)
        return again is not None and self._same(attacked, again)

    def _measure_delay(self, seconds: int) -> Check | None:
        """The attack tells the site to wait. A busy site may answer late too, so one slow answer is not enough."""
        ordinary = _request(self.place, _ordinary_texts(self.place.attack)[0])
        if not 0 < seconds <= _MAX_DELAY or ordinary is None:
            return None
        waited = [self._is_slow(kind, request, seconds) for kind, request in (
            ("attack", _attack_request(self.place)), ("ordinary", ordinary), ("again", _attack_request(self.place)),
        )]
        if None in waited:
            return self._end(CheckResult.UNCERTAIN, "no_answer")
        if waited == [True, False, True]:
            return self._end(CheckResult.CONFIRMED, "delay")
        if self._last.status in _BLOCKED:
            return self._end(CheckResult.UNCERTAIN, "blocked")
        if not waited[0] and not waited[2]:
            return self._end(CheckResult.REFUTED, "no_delay")
        return self._end(CheckResult.UNCERTAIN, "slow_site")

    def _is_slow(self, kind: str, request: _Request, seconds: int) -> bool | None:
        started = time.monotonic()
        if self._send(kind, request, timeout=seconds + 10.0) is None:
            return None
        slow = time.monotonic() - started >= 0.8 * seconds
        self.steps[-1] = replace(self.steps[-1], seen="slow" if slow else "fast")
        return slow

    def _compare_files(self) -> Check | None:
        """Many sites answer any address with the same page, so a guessed file only seems to be there."""
        parts = urlsplit(self.place.location.uri)
        folder, _, name = parts.path.rpartition("/")
        if not name:
            return None
        if self._door.closed:
            return self._end(CheckResult.REFUTED, "locked_out")
        attacked = self._send("file", _Request(name, self.place.location.uri))
        if attacked and attacked[1].status in _MISSING:
            return self._end(CheckResult.REFUTED, "missing")
        if (attacked is None or attacked[1].status in _BLOCKED) and self._door.is_closed():
            return self._end(CheckResult.REFUTED, "locked_out")
        invented = f"{_WORD}{name}"
        path = f"{folder}/{quote(invented)}"
        other = self._send("invented", _Request(invented, urlunsplit(parts._replace(path=path))), compared_with=attacked)
        if attacked is None or other is None:
            return self._end(CheckResult.UNCERTAIN, "no_answer")
        if attacked[1].status in _REFUSED:
            # Nobody can read a refused file. The same refusal for an invented name shows that it is not even there.
            return self._end(CheckResult.REFUTED, "refused_any" if other[1].status in _REFUSED else "refused")
        if attacked[1].status in _BLOCKED:
            return self._end(CheckResult.UNCERTAIN, "blocked")
        if self._same(attacked, other):
            return self._end(CheckResult.REFUTED, "any_file")
        exists = self.rule_id == _BACKUP and attacked[1].status == 200 and other[1].status == 404
        return self._end(CheckResult.CONFIRMED, "file") if exists else self._end(CheckResult.UNCERTAIN, "unclear")

    def _send(
        self, kind: str, request: _Request, compared_with: _Answer | None = None, timeout: float = 8.0
    ) -> _Answer | None:
        response = self._fetch(
            from_this_computer(request.uri), headers=request.headers, timeout=timeout, follow=False
        )
        if response is None:
            self.steps.append(CheckStep(kind, request.text, 0))
            return None
        self._last = response
        answer = (request, response)
        seen = ""
        if self._has_evidence and not self._error:
            seen = "evidence" if self._shows_evidence(response) else "no_evidence"
        elif compared_with and not self._error:
            seen = "same" if self._same(compared_with, answer) else "different"
        self.steps.append(CheckStep(kind, request.text, response.status, seen))
        return answer

    @property
    def _has_evidence(self) -> bool:
        return bool(self.place.evidence)

    def _shows_evidence(self, response: HttpResponse) -> bool:
        if self._error:
            return response.status == int(self._error[1])
        if self.rule_id == _REDIRECT:
            host = _OUTSIDE_HOST.search(self.place.attack)
            goes_to = re.match(r"(?:https?:)?[/\\]*([^/\\?#]+)", response.headers.get("location", ""), re.IGNORECASE)
            return bool(host and goes_to and goes_to[1] == host[0])
        head = "\n".join(f"{name}: {value}" for name, value in response.headers.items())
        return self.place.evidence.casefold() in f"{head}\n{response.body}".casefold()

    def _same(self, attacked: _Answer, other: _Answer) -> bool:
        """Do both answers differ only in the text that was sent?"""
        (attack, first), (request, second) = attacked, other
        if first.status != second.status:
            return False
        pages = [f"{response.headers.get('location', '')}\n{response.body}" for response in (first, second)]
        if _differs_only_in_echo(pages[0], attack.text, pages[1], request.text):
            return True
        # Some pages change on every visit. Only for them the changing values are ignored.
        again = self._fetch(from_this_computer(request.uri), headers=request.headers, follow=False)
        if again is None or again.body == second.body:
            return False
        first_page, second_page = (_CHANGING.sub("#", page) for page in pages)
        return _CHANGING.sub("#", again.body) == _CHANGING.sub("#", second.body) and _differs_only_in_echo(
            first_page, attack.text, second_page, request.text
        )

    def _end(self, result: CheckResult, reason: str) -> Check:
        return Check(result, reason, tuple(self.steps))


_Answer = tuple[_Request, HttpResponse]


def _ordinary_texts(attack: str) -> list[str]:
    """Harmless text that looks like the value ZAP started from: "12' OR 1=1" becomes "127391"."""
    start = re.match(r"/?\w*", attack, re.ASCII)[0]
    if start.isdigit():
        return [start + _NUMBER]
    # Without the start it is not known if the site expects a word or a number.
    return [start + _WORD] if start.strip("/") else [start + _WORD, start + _NUMBER]


def _attack_request(place: Instance) -> _Request:
    header = _HEADER.fullmatch(place.attack) if not place.location.param else None
    return _Request(place.attack, place.location.uri, {header[1]: header[2]} if header else {})


def _request(place: Instance, text: str) -> _Request | None:
    """The attacked address with `text` in place of the attack. None when the attack is not visible in it."""
    uri, param, attack = place.location.uri, place.location.param, place.attack
    if not param:
        header = _HEADER.fullmatch(attack)
        # The attack is "name: value", so only the value changes.
        value = _ordinary_texts(header[2])[0] if header else ""
        return _Request(value, uri, {header[1]: value}) if header else None
    parts = urlsplit(uri)
    query = parse_qsl(parts.query, keep_blank_values=True)
    if attack.startswith(f"{param}[$"):
        # MongoDB operators go into the name of the parameter: q[$ne]=1
        name = f"{param}[{_WORD}]"
        query = [(name if key.startswith(f"{param}[$") else key, value) for key, value in query]
        return _Request(name, urlunsplit(parts._replace(query=urlencode(query))))
    if any(name == param and attack in value for name, value in query):
        query = [(name, value.replace(attack, text) if name == param else value) for name, value in query]
        return _Request(text, urlunsplit(parts._replace(query=urlencode(query))))
    segments = [unquote(segment) for segment in parts.path.split("/")]
    index = attacked_segment(segments, attack)
    if index is None:
        return None
    segments[index] = text
    return _Request(text, urlunsplit(parts._replace(path="/".join(map(quote, segments)))))


def _with_false_condition(attack: str) -> str:
    """'1 AND 1=1' becomes '1 AND 1=2'. Empty when the attack has no condition."""
    def opposite(match: re.Match[str]) -> str:
        if match[1]:
            return f"{match[1]}={int(match[1]) + 1}"
        return f"{match[3]}{match[4]}{match[3]}={match[3]}{match[4]}x"

    changed = _TRUE_CONDITION.sub(opposite, attack)
    return changed if changed != attack else ""


def _differs_only_in_echo(first: str, first_text: str, second: str, second_text: str) -> bool:
    if first == second:
        return True
    pieces = re.split(_any_form(second_text), second) if second_text else [second]
    return len(pieces) > 1 and bool(re.fullmatch(_any_form(first_text).join(map(re.escape, pieces)), first))


def _any_form(text: str) -> str:
    """The text as a page may repeat it: plain, in HTML, in an address or in JSON."""
    forms = {
        text, escape(text), escape(text).replace("&#x27;", "&#39;"), escape(text).replace("&#x27;", "&#039;"),
        escape(text, quote=False), quote(text), quote(text, safe=""), quote_plus(text), dumps(text)[1:-1],
    }
    return f"(?:{'|'.join(map(re.escape, sorted(forms, key=len, reverse=True)))})"


_REASONS = {
    "evidence": "Ślad ataku pojawia się tylko po wysłaniu ataku. Po nieszkodliwym tekście go nie ma.",
    "quote": "Jeden apostrof psuje zapytanie do bazy danych, a dwa już nie. Tak działa strona, która wkleja wpisany "
    "tekst prosto do zapytania.",
    "condition": "Strona odpowiada inaczej na warunek prawdziwy i na fałszywy, więc wpisany tekst trafia do zapytania.",
    "operator": "Strona wykonuje wpisany operator bazy danych, zamiast potraktować go jak zwykły tekst.",
    "delay": "Polecenie „poczekaj” za każdym razem zatrzymało odpowiedź, a nieszkodliwy tekst nie.",
    "file": "Ten plik naprawdę istnieje. Na zmyśloną nazwę serwer odpowiada, że pliku nie ma.",
    "same_answer": "Strona odpowiada tak samo na atak i na nieszkodliwy tekst, więc atak niczego nie zmienia.",
    "same_error": "Ten sam błąd pojawia się po wpisaniu nieszkodliwego tekstu, więc nie powoduje go atak.",
    "not_sent": "Skaner zgłosił ten atak, ale w adresie, który wysłał, nie ma żadnego polecenia dla bazy danych.",
    "public_page": "Atak pokazał tę samą stronę, którą może otworzyć każdy odwiedzający.",
    "no_delay": "Polecenie „poczekaj” dwa razy nie zadziałało, więc strona go nie wykonuje.",
    "any_file": "Strona odpowiada tak samo na zmyśloną nazwę pliku, więc tego pliku tam nie ma.",
    "missing": "Strona odpowiada, że takiego pliku nie ma.",
    "refused": "Strona odmawia dostępu do tego pliku, więc nikt z zewnątrz go nie odczyta.",
    "refused_any": "Strona tak samo odmawia dostępu do tego pliku i do zmyślonej nazwy, więc nic nie wskazuje, że ten "
    "plik istnieje.",
    # The scanner takes any refusal for a file, so without a check its word is not enough.
    "locked_out": "Strona przestała wpuszczać skaner, zanim agent to sprawdził. Nie wiadomo, czy ten plik istnieje, "
    "więc nie pokazujemy go jako problemu.",
    "has_https": "Strona działa przez szyfrowane połączenie. Sprawdził to nasz audyt.",
    "firewall_cookie": "To ciasteczko zostawia zapora albo serwer pośredni, a nie strona. Nie loguje na niczyje konto.",
    "timestamp": "To zwykła data zapisana jako liczba, na przykład dzień publikacji. Nie pomaga w ataku.",
    "header_set": "Strony, które otwiera odwiedzający, mają ten nagłówek. Brakuje go tylko pod adresami, których skaner "
    "szukał na próbę.",
    "patched_library": "Twórcy Joomli sami dodali poprawki do tej wersji biblioteki i dopisali do numeru „-joomla”. "
    "Skaner patrzy tylko na numer.",
    "search_form": "To wyszukiwarka. Niczego nie zmienia na stronie, więc nie potrzebuje tej ochrony.",
    "no_answer": "Strona nie odpowiedziała na jedną z prób.",
    "blocked": "Strona blokuje kolejne próby, więc nie da się ich porównać.",
    "not_repeated": "Tym razem atak nie zostawił śladu, który widział skaner.",
    "special": "Atak powoduje błąd, ale nie wiadomo, czy to wina bazy danych, czy samych znaków specjalnych.",
    "not_html": "Kod wraca w odpowiedzi, ale przeglądarka nie potraktuje jej jak strony.",
    "slow_site": "Strona odpowiada raz szybko, raz wolno, więc czas niczego nie dowodzi.",
    "unclear": "Strona reaguje na atak, ale te próby nie wystarczą, żeby go potwierdzić.",
}
REASONS = frozenset(_REASONS)

_STEPS = {
    "attack": "Ten sam atak",
    "again": "Atak jeszcze raz",
    "ordinary": "Nieszkodliwy tekst",
    "doubled": "Podwojony apostrof",
    "false": "Warunek fałszywy",
    "original": "Strona bez ataku",
    "file": "Znaleziony plik",
    "invented": "Zmyślona nazwa",
}
STEP_KINDS = frozenset(_STEPS)
_SEEN = {
    "": "",
    "evidence": "widać ślad ataku",
    "no_evidence": "bez śladu ataku",
    "same": "bez różnicy",
    "different": "inna odpowiedź",
    "slow": "odpowiedź z opóźnieniem",
    "fast": "odpowiedź od razu",
}
SEEN = frozenset(_SEEN)


def reason_text(check: Check) -> str:
    return _REASONS[check.reason]


def step_to_json(step: CheckStep) -> dict:
    answer = ", ".join(filter(None, (_status_text(step.status), _SEEN[step.seen])))
    return {"title": _STEPS[step.kind], "sent": step.sent, "answer": answer, "failed": step.status >= 500}


def _status_text(status: int) -> str:
    if not status:
        return "Brak odpowiedzi"
    names = ((500, "Błąd serwera"), (404, "Nie ma takiej strony"), (400, "Odmowa"), (300, "Przekierowanie"))
    name = next((name for limit, name in names if status >= limit and (limit != 404 or status == 404)), "Strona działa")
    return f"{name} ({status})"


def agent_verdict(finding: Finding) -> tuple[Verdict, str] | None:
    """The agent's proof is stronger than the classifier's guess. None when the agent does not know."""
    if finding.check is None or finding.check.result is CheckResult.UNCERTAIN:
        return None
    confirmed = finding.check.result is CheckResult.CONFIRMED
    return (Verdict.REAL if confirmed else Verdict.FALSE_POSITIVE), reason_text(finding.check)
