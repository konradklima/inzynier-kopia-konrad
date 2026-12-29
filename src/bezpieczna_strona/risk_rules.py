"""Rule-based risk assessment.

Two jobs: decide if a finding is real, noise or a false positive, and rank the real
ones. The rules only use the scanner's own severity and confidence. They are the
baseline that the planned ML classifier will be measured against.

Called after the verifying agent, whose proof is stronger than any guess made here.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Protocol

from bezpieczna_strona.domain import CheckResult, Confidence, Finding, Severity, Verdict
from bezpieczna_strona.verifying_agent import agent_verdict


class Classifier(Protocol):
    """Anything that can judge a finding: these rules or the trained model (ml.model)."""

    def classify_with_reason(self, finding: Finding) -> tuple[Verdict, str]: ...


# TODO: use the content of a finding (evidence, response code, path) in the ranking,
#       not only severity and confidence. Now an open redirect ranks above SQL injection
#       only because ZAP is more confident about it.
# TODO: merge duplicates, e.g. External Redirect and Off-site Redirect on the same URL.
# TODO: agent pipeline: pass the ranked findings to the agents that fill in the
#       animation templates (one writes the texts, the other reviews them).


def assess(findings: list[Finding], classifier: Classifier | None = None) -> Assessment:
    """Classify every finding and rank the real ones (rank 1 = most urgent).

    `classifier` defaults to these rules; pass an ml.model.MlClassifier to use the model.
    """
    by_verdict: dict[Verdict, list[Finding]] = {verdict: [] for verdict in Verdict}
    for finding in findings:
        by_verdict[judge(finding, classifier)[0]].append(finding)

    # Ties: more occurrences first, then the name so the order is stable.
    ranked = sorted(
        by_verdict[Verdict.REAL],
        key=lambda finding: (-priority_score(finding), -finding.occurrences, finding.name),
    )
    return Assessment(
        real=[
            finding.with_assessment(Verdict.REAL, rank)
            for rank, finding in enumerate(ranked, start=1)
        ],
        noise=[finding.with_assessment(Verdict.NOISE, None) for finding in by_verdict[Verdict.NOISE]],
        false_positives=[
            finding.with_assessment(Verdict.FALSE_POSITIVE, None)
            for finding in by_verdict[Verdict.FALSE_POSITIVE]
        ],
    )


def judge(finding: Finding, classifier: Classifier | None = None) -> tuple[Verdict, str]:
    """The verdict and why. What the agent has proven needs no guessing."""
    classify_finding = classifier.classify_with_reason if classifier else classify_with_reason
    return agent_verdict(finding) or classify_finding(finding)


def classify(finding: Finding) -> Verdict:
    return classify_with_reason(finding)[0]


def classify_with_reason(finding: Finding) -> tuple[Verdict, str]:
    """The first matching rule wins."""
    if finding.confidence == Confidence.FALSE_POSITIVE:
        return Verdict.FALSE_POSITIVE, "skaner oznaczył jako fałszywy alarm"
    if finding.severity == Severity.INFO:
        return Verdict.NOISE, "informacyjne, samo w sobie nie jest zagrożeniem"
    if finding.severity == Severity.LOW and finding.confidence == Confidence.LOW:
        return Verdict.NOISE, "niskie ryzyko i niska pewność skanera"
    return Verdict.REAL, f"ryzyko {finding.severity.pl}, pewność {finding.confidence.pl}"


def priority_score(finding: Finding) -> int:
    """0-39. Severity decides. Within the same severity a proven problem goes first, then confidence."""
    proven = finding.check is not None and finding.check.result is CheckResult.CONFIRMED
    return int(finding.severity) * 10 + int(finding.confidence) + 5 * proven


# The same levels as on the dashboard (protectionFor in protection.js).
_PROTECTION = {Severity.HIGH: "słaba", Severity.MEDIUM: "średnia", Severity.LOW: "dobra", Severity.INFO: "dobra"}


def protection_level(real: list[Finding]) -> str:
    """How well the site is protected. The most urgent problem decides, like the weakest link of a chain."""
    return _PROTECTION[max(finding.severity for finding in real)] if real else "bardzo dobra"


@dataclass(frozen=True, slots=True)
class Untested:
    """Problems found earlier by attacks. A quick scan sends none, so it cannot say if they are gone."""

    scan_id: int
    problems: list[Finding]

    @property
    def note(self) -> str:
        count = len(self.problems)
        return (f"Ten skan nie wysyłał ataków, więc nie sprawdził {count} {'problemu' if count == 1 else 'problemów'} "
                f"ze skanu #{self.scan_id}. Nadal mogą być na stronie i obniżają poziom ochrony.")


@dataclass(frozen=True, slots=True)
class Assessment:
    real: list[Finding] = field(default_factory=list)
    noise: list[Finding] = field(default_factory=list)
    false_positives: list[Finding] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.real) + self.filtered_out

    @property
    def filtered_out(self) -> int:
        return len(self.noise) + len(self.false_positives)

    @property
    def filtered_out_pct(self) -> float:
        return 100.0 * self.filtered_out / self.total if self.total else 0.0

    def count_by_severity(self) -> dict[Severity, int]:
        """Real findings per severity, highest first, zeros included."""
        counts = Counter(finding.severity for finding in self.real)
        return {severity: counts.get(severity, 0) for severity in sorted(Severity, reverse=True)}

    def all_findings(self) -> list[Finding]:
        return [*self.real, *self.noise, *self.false_positives]
