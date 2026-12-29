"""Turns a saved scan into the JSON the panel shows, and into the downloadable reports."""

from __future__ import annotations

import re
import threading
from collections import Counter
from dataclasses import asdict
from urllib.parse import urlsplit

from bezpieczna_strona import catalog, ml_service, pl_texts, report_html, report_pdf
from bezpieczna_strona.cross_check import without_repeats
from bezpieczna_strona.dns_names import registered_domain
from bezpieczna_strona.domain import (
    Check,
    CheckResult,
    Confidence,
    Finding,
    Instance,
    Severity,
    Verdict,
    location_before_attack,
    path_and_query,
)
from bezpieczna_strona.fix_plan import fix_plan
from bezpieczna_strona.problem_map import problem_map
from bezpieczna_strona.risk_rules import Assessment, Untested, judge
from bezpieczna_strona.server_config import server_config
from bezpieczna_strona.storage import ScanSummary, Storage
from bezpieczna_strona.verifying_agent import agent_verdict, reason_text, step_to_json
from bezpieczna_strona.zap_plan import ScanMode

_TIER = {
    Severity.HIGH: ("Pilne", "high"),
    Severity.MEDIUM: ("Ważne", "medium"),
    Severity.LOW: ("Mniej ważne", "low"),
    Severity.INFO: ("Mniej ważne", "low"),
}

_CONFIDENCE_PCT = {
    Confidence.CONFIRMED: 98,
    Confidence.HIGH: 94,
    Confidence.MEDIUM: 76,
    Confidence.LOW: 52,
    Confidence.FALSE_POSITIVE: 15,
}


_VERDICT_KEY = {Verdict.REAL: "real", Verdict.NOISE: "noise", Verdict.FALSE_POSITIVE: "fp"}
_MAX_PLACES = 20
_MAX_SNIPPET = 220
_HISTORY_LENGTH = 8
_ATTACKING_MODES = (ScanMode.FOCUSED, ScanMode.FULL)


def _snippet(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= _MAX_SNIPPET else text[:_MAX_SNIPPET] + "…"


def place_to_json(instance: Instance) -> dict:
    return {
        "method": instance.location.method,
        "path": location_before_attack(instance).short_path(),
        "param": instance.location.param,
        "attack": _snippet(instance.attack),
        "evidence": _snippet(instance.evidence),
    }


def _finding_key(finding: Finding) -> tuple[str, str, str]:
    """An attack has another address in every scan, so the page before the attack is compared."""
    return finding.rule_id, path_and_query(location_before_attack(finding).uri), finding.location.param


_cache_lock = threading.Lock()
_cache: dict[tuple[str, int, str], dict] = {}


def finding_to_json(finding: Finding, *, ml_explanation: dict | None = None) -> dict:
    category = catalog.categorize(finding)
    label, tier = _TIER[finding.severity]
    # Skany zapisane przed dodaniem tabeli instances mają tylko pierwsze miejsce.
    instances = finding.instances or (Instance(finding.location, finding.attack, finding.evidence),)
    config = server_config(finding)
    data = {
        "id": f"A-{finding.rule_id}",
        "rule_id": finding.rule_id,
        "rank": finding.rank,
        "category": category.key,
        "title": catalog.problem_title(finding),
        "name": pl_texts.alert_name(finding.rule_id, finding.name),
        "owasp": pl_texts.owasp(category.owasp),
        "cwe": finding.cwe_id,
        "path": location_before_attack(finding).short_path(),
        "uri": finding.location.uri,
        "method": finding.location.method,
        "param": finding.location.param,
        "severity": finding.severity.pl,
        "tier": tier,
        "tier_label": label,
        "confidence": finding.confidence.pl,
        "confidence_pct": _CONFIDENCE_PCT.get(finding.confidence, 75),
        "occurrences": finding.occurrences,
        "attack": finding.attack,
        "evidence": finding.evidence,
        "description": pl_texts.category_texts(category.key)[0],
        "solution": pl_texts.category_texts(category.key)[1],
        # ZAP's own advice is general and in English. Our audit says exactly what to change on this site.
        "hint": finding.solution if finding.rule_id.startswith("INZ-") else "",
        "config": asdict(config) if config else None,
        "verdict": finding.verdict.pl if finding.verdict is not None else "",
        "verdict_key": _VERDICT_KEY.get(finding.verdict, ""),
        "places": [place_to_json(instance) for instance in instances[:_MAX_PLACES]],
        "places_total": max(finding.occurrences, len(instances)),
        "check": _check_to_json(finding.check) if finding.check else None,
    }
    if ml_explanation is not None:
        data["ml_explanation"] = ml_explanation
    return data


def _check_to_json(check: Check) -> dict:
    return {
        "result": check.result.value,
        "reason": reason_text(check),
        "steps": [{**step_to_json(step), "sent": _snippet(step.sent)} for step in check.steps],
        "places": check.places,
        "refuted_places": check.refuted_places,
    }


def filtered_to_json(finding: Finding, *, ml_explanation: dict | None = None) -> dict:
    """Odrzucone znalezisko z powodem, żeby było widać, dlaczego nie ma go na liście."""
    rule_verdict, reason = judge(finding)
    if rule_verdict != finding.verdict:
        if ml_explanation and ml_explanation.get("reasons_pl"):
            reason = f"Model ML ({ml_explanation.get('confidence_pct') or '?'}%): {ml_explanation['reasons_pl'][0]}"
        else:
            reason = "ocena modelu ML"
    # Werdykt inny niż reguł oznacza skan oceniony modelem ML (bezpieczna-strona --classifier ml).
    return {**finding_to_json(finding, ml_explanation=ml_explanation), "reason": reason}


def find_summary(db: Storage, scan_id: int) -> ScanSummary | None:
    return next((scan for scan in db.list_scans() if scan.id == scan_id), None)


def scan_report_html(db: Storage, scan_id: int) -> str | None:
    summary = find_summary(db, scan_id)
    if summary is None:
        return None
    findings = db.load_findings(scan_id)
    by_verdict = {verdict: [f for f in findings if f.verdict == verdict] for verdict in Verdict}
    return report_html.render_html(
        summary.target,
        Assessment(by_verdict[Verdict.REAL], by_verdict[Verdict.NOISE], by_verdict[Verdict.FALSE_POSITIVE]),
        source=f"Skan #{scan_id} (baza SQLite)",
        mode=summary.mode,
        duration_sec=summary.duration_sec,
        options=summary.options,
        untested=_untested(db, summary, db.list_scans()),
    )


def scan_report_pdf(db: Storage, scan_id: int) -> tuple[bytes, str] | None:
    """The document and its file name."""
    summary = find_summary(db, scan_id)
    if summary is None:
        return None
    content = report_pdf.render_scan_pdf(
        summary.target,
        db.load_findings(scan_id),
        mode=summary.mode,
        created_at=summary.created_at,
        scan_id=scan_id,
        duration_sec=summary.duration_sec,
        options=summary.options,
        untested=_untested(db, summary, db.list_scans()),
    )
    host = re.sub(r"^https?://", "", summary.target, flags=re.IGNORECASE).rstrip("/")
    host = re.sub(r"^host\.docker\.internal", "localhost", host, flags=re.IGNORECASE)
    safe_host = re.sub(r"[^a-zA-Z0-9._-]+", "-", host).strip("-")[:60] or "strona"
    return content, f"bezpieczna-strona-raport-{safe_host}-skan-{scan_id}.pdf"


def scan_list_to_json(db: Storage) -> list[dict]:
    scans = db.list_scans()
    return [
        {
            "id": scan.id, "target": scan.target, "created_at": scan.created_at, "real": scan.real_count,
            "tiers": scan.tiers, "total": scan.finding_count, "mode": scan.mode, "options": scan.options,
            "duration_sec": scan.duration_sec,
            "untested": _untested_to_json(_untested(db, scan, scans)),
        }
        for scan in scans
    ]


def _untested(db: Storage, scan: ScanSummary, scans: list[ScanSummary]) -> Untested | None:
    """`scans` go from the newest."""
    older = [other for other in scans[scans.index(scan) + 1:] if other.target == scan.target]
    source = next((scan for scan in older if scan.mode in _ATTACKING_MODES), None)
    if source is None or scan.mode != ScanMode.BASELINE:
        return None
    rechecks = db.load_rechecks(source.id)
    problems = [
        finding for finding in _by_rank(db.load_findings(source.id))
        if catalog.needs_attack(finding) and rechecks.get(finding.rank, {"places_left": 1})["places_left"]
    ]
    return Untested(source.id, problems) if problems else None


def _untested_to_json(untested: Untested | None) -> dict | None:
    if untested is None:
        return None
    return {
        "scan_id": untested.scan_id,
        "problems": [
            {
                "rule_id": finding.rule_id,
                "path": location_before_attack(finding).short_path(),
                "tier": _TIER[finding.severity][1],
                "category": catalog.categorize(finding).key,
            }
            for finding in untested.problems
        ],
    }


def scan_to_json(db: Storage, scan_id: int) -> dict | None:
    scans = db.list_scans()
    summary = next((scan for scan in scans if scan.id == scan_id), None)
    if summary is None:
        return None
    findings = db.load_findings(scan_id)
    real = _by_rank(findings)
    # Historia i porównanie tylko z tą samą stroną, bo liczby z różnych stron nic nie mówią.
    same_target = [scan for scan in scans if scan.target == summary.target]
    position = same_target.index(summary)
    previous = same_target[position + 1] if position + 1 < len(same_target) else None
    quick = summary.mode == ScanMode.BASELINE
    previous_real = [
        finding for finding in (_by_rank(db.load_findings(previous.id)) if previous else [])
        if not (quick and catalog.needs_attack(finding))
    ]
    # Older scans were saved with repeats. One that is gone now does not mean that something was fixed.
    previous_real = without_repeats(previous_real, lambda finding: True)
    known = {_finding_key(finding) for finding in previous_real}
    current = {_finding_key(finding) for finding in real}

    model = ml_service.get_classifier()
    explained = {id(finding): model.explain_finding(finding) if model else None for finding in findings}
    rechecks = db.load_rechecks(scan_id)
    return {
        "id": scan_id,
        "target": summary.target,
        "created_at": summary.created_at,
        "mode": summary.mode,
        "duration_sec": summary.duration_sec,
        "options": summary.options,
        "latest_id": same_target[0].id,
        "total_alerts": len(findings),
        "pages": problem_map(findings),
        "profile": db.load_profile(scan_id),
        "plan": [
            {"key": step.key, **asdict(step.change), "ranks": [finding.rank for finding in step.findings]}
            for step in fix_plan(real)
        ],
        "domain": {
            "name": registered_domain(urlsplit(summary.target).hostname or ""),
            "check": db.load_domain_check(summary.target),
        },
        "ml_summary": _model_summary(summary, findings, explained if model else None),
        "real": [
            {
                **finding_to_json(finding, ml_explanation=explained[id(finding)]),
                "is_new": _finding_key(finding) not in known if previous else None,
                "recheck": rechecks.get(finding.rank),
            }
            for finding in real
        ],
        "resolved": [finding_to_json(finding) for finding in previous_real if _finding_key(finding) not in current],
        "filtered": [
            filtered_to_json(finding, ml_explanation=explained[id(finding)])
            for finding in findings if finding.verdict != Verdict.REAL
        ],
        "noise_count": len(findings) - len(real),
        "agent": _agent_summary(findings),
        "previous": {"id": previous.id, "created_at": previous.created_at, "mode": previous.mode, "real": len(previous_real)}
        if previous else None,
        "untested": _untested_to_json(_untested(db, summary, scans)),
        "history": [
            {"id": scan.id, "target": scan.target, "created_at": scan.created_at, "real": scan.real_count,
             "tiers": scan.tiers, "mode": scan.mode}
            for scan in reversed(same_target[:_HISTORY_LENGTH])
        ],
    }


def _by_rank(findings: list[Finding]) -> list[Finding]:
    return sorted((finding for finding in findings if finding.verdict == Verdict.REAL), key=lambda f: f.rank or 0)


def _agent_summary(findings: list[Finding]) -> dict | None:
    """How many warnings the verifying agent checked. None when there was nothing to repeat."""
    results = Counter(finding.check.result.value for finding in findings if finding.check)
    return {result.value: results[result.value] for result in CheckResult} if results else None


def _model_summary(summary: ScanSummary, findings: list[Finding], explained: dict[int, dict] | None) -> dict:
    """How many problems the rules and the model would show for the same scan."""
    rules_real = sum(judge(finding)[0] == Verdict.REAL for finding in findings)
    ml_real = rules_real
    opinions = list(explained.values()) if explained is not None else []
    if explained is not None:
        proven = {id(finding): verdict[0] for finding in findings if (verdict := agent_verdict(finding))}
        ml_real = sum(
            proven[key] == Verdict.REAL if key in proven else opinion["verdict_key"] == "real"
            for key, opinion in explained.items()
        )
    used = (summary.options or {}).get("classifier")
    return {
        "classifier_used": used if used in ("ml", "rules") else "rules",
        "model_ready": explained is not None,
        "rules_real": rules_real,
        "rules_filtered": len(findings) - rules_real,
        "ml_real": ml_real,
        "ml_filtered": len(findings) - ml_real,
        "disagreed_count": sum(not opinion["agrees_with_rules"] for opinion in opinions),
        "extra_noise_filtered": rules_real - ml_real,
    }


def cached_scan_json(db_path: str, scan_id: int) -> dict | None:
    key = (db_path, scan_id, ml_service.model_version())
    with _cache_lock:
        if key in _cache:
            return _cache[key]
    with Storage(db_path) as db:
        data = scan_to_json(db, scan_id)
    if data is not None and db_path != ":memory:":
        with _cache_lock:
            if len(_cache) > 64:
                _cache.clear()
            _cache[key] = data
    return data


def forget_scans() -> None:
    with _cache_lock:
        _cache.clear()
