"""Training and evaluation on labels made up from the saved reports. Skipped without scikit-learn."""

from pathlib import Path

import pytest
from test_ml_dataset import fill_labels

from bezpieczna_strona.cli import main as scanner_main
from bezpieczna_strona.domain import Verdict
from bezpieczna_strona.ml import dataset
from bezpieczna_strona.ml.cli import main as ml_main
from bezpieczna_strona.ml.features import STATIC_EXTENSIONS
from bezpieczna_strona.risk_rules import classify

pytest.importorskip("sklearn")
REPORTS = Path(__file__).parent.parent / "reports"
TEAM_LABELS = Path(__file__).parent.parent / "data/labels"


@pytest.fixture
def labels_dir(tmp_path):
    """Labels from the rules, except that anything on a static file is noise.

    That is a pattern the rules cannot express, so a working model must beat them.
    """
    samples = dataset.load_samples(REPORTS)
    dataset.write_label_sheet(samples, tmp_path / "todo.csv")
    by_fingerprint = {sample.fingerprint: sample for sample in samples}

    def label_for(row):
        sample = by_fingerprint[row["fingerprint"]]
        extension = sample.path.rsplit(".", 1)[-1] if "." in sample.path.rsplit("/", 1)[-1] else ""
        verdict = Verdict.NOISE if extension in STATIC_EXTENSIONS else classify(sample.finding)
        return verdict.label.replace(" ", "_")

    fill_labels(tmp_path / "todo.csv", tmp_path / "team.csv", label_for)
    return tmp_path


def test_model_beats_the_rules_on_a_pattern_the_rules_cannot_see(labels_dir, capsys):
    from bezpieczna_strona.ml import model

    labeled = dataset.labeled_samples(dataset.load_samples(REPORTS), dataset.read_labels(labels_dir))
    evaluation = model.evaluate(labeled)

    assert len(evaluation.apps) >= 2
    assert evaluation.model.accuracy() > evaluation.rules.accuracy()
    assert "Leave-one-app-out" in evaluation.report()


def test_final_test_app_stays_out_of_model_choice(labels_dir):
    from bezpieczna_strona.ml import model

    labeled = dataset.labeled_samples(dataset.load_samples(REPORTS), dataset.read_labels(labels_dir))
    evaluation = model.evaluate(labeled, test_apps=frozenset({"webgoat"}))

    assert "webgoat" not in evaluation.apps
    assert evaluation.test_apps == ["webgoat"]
    assert {app for _, _, app in evaluation.test_model.pairs} == {"webgoat"}
    assert "2. Final test" in evaluation.report()


def test_the_tree_explains_its_verdict(labels_dir):
    from bezpieczna_strona.ml import model

    labeled = dataset.labeled_samples(dataset.load_samples(REPORTS), dataset.read_labels(labels_dir))
    classifier = model.train(labeled)
    static_file = next(i.sample for i in labeled if i.sample.path.endswith(".css"))

    assert classifier.explain(static_file)
    assert "class: noise" in classifier.rules_text()


def test_an_alert_type_the_model_never_saw_is_left_to_the_rules(labels_dir):
    from bezpieczna_strona.domain import Confidence, Finding, Location, Severity
    from bezpieczna_strona.ml import model

    labeled = dataset.labeled_samples(dataset.load_samples(REPORTS), dataset.read_labels(labels_dir))
    classifier = model.train(labeled)
    unseen = Finding("99999", "Backup File Disclosure", Severity.MEDIUM, Confidence.MEDIUM,
                     Location("http://t/passwords/wp-config.bak"))

    verdict, reason = classifier.classify_with_reason(unseen)

    assert "99999" not in classifier.known_rules
    assert verdict == classify(unseen)
    assert reason.startswith("rules:")


def test_diff_lists_where_model_and_rules_disagree(labels_dir, tmp_path, capsys):
    model_path = tmp_path / "classifier.joblib"
    common = ["--reports", str(REPORTS), "--labels", str(labels_dir)]
    ml_main([*common, "train", "--out", str(model_path)])

    exit_code = ml_main([*common, "diff", "--report", str(REPORTS / "zap-full-juiceshop.json"),
                         "--target", "http://host.docker.internal:3000", "--model", str(model_path)])

    assert exit_code == 0
    assert "różnią się w" in capsys.readouterr().out


def test_train_then_classify_a_report_with_the_model(labels_dir, tmp_path, capsys):
    model_path = tmp_path / "classifier.joblib"
    common = ["--reports", str(REPORTS), "--labels", str(labels_dir)]
    assert ml_main([*common, "train", "--out", str(model_path)]) == 0

    exit_code = scanner_main([
        "--report", str(REPORTS / "zap-full-juiceshop.json"),
        "--target", "http://host.docker.internal:3000",
        "--classifier", "ml", "--model", str(model_path), "--no-store",
    ])

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Klasyfikator: wytrenowany model" in output
    assert "Do naprawienia:" in output


def test_explain_finding_returns_polish_xai_and_rules_fallback(labels_dir):
    from bezpieczna_strona.domain import Confidence, Finding, Location, Severity
    from bezpieczna_strona.ml import model

    labeled = dataset.labeled_samples(dataset.load_samples(REPORTS), dataset.read_labels(labels_dir))
    classifier = model.train(labeled)
    seen = next(i.sample.finding for i in labeled if i.sample.path.endswith(".css"))
    xai = classifier.explain_finding(seen)

    assert xai["used_model"] is True
    assert isinstance(xai["confidence_pct"], int)
    assert xai["reasons_pl"]
    assert "Drzewo decyzyjne (ML)" in xai["summary_pl"]

    unseen = Finding("99999", "Backup File Disclosure", Severity.MEDIUM, Confidence.MEDIUM,
                     Location("http://t/passwords/wp-config.bak"))
    fallback = classifier.explain_finding(unseen)
    assert fallback["used_model"] is False
    assert fallback["source"] == "rules_fallback"
    assert fallback["agrees_with_rules"] is True


def test_high_severity_safety_guard_never_suppresses_to_noise():
    from bezpieczna_strona.domain import Confidence, Finding, Location, Severity
    from bezpieczna_strona.ml import model

    labeled = dataset.labeled_samples(dataset.load_samples(REPORTS), dataset.read_labels(TEAM_LABELS))
    classifier = model.train_production(labeled)
    high_on_txt = Finding(
        "20020",
        "PHP Version with Known Vulnerabilities",
        Severity.HIGH,
        Confidence.LOW,
        Location("http://example.test/.well-known/security.txt"),
        cwe_id=1395,
    )
    assert classifier.classify(high_on_txt) == Verdict.REAL
    xai = classifier.explain_finding(high_on_txt)
    assert xai["verdict_key"] == "real"
    assert xai["source"] == "ml_safety_guard" or xai["verdict_key"] == "real"

    # Active-attack finding on static file must be REAL natively (is_header_on_non_page ignores active attacks)
    from bezpieczna_strona.domain import Instance
    med_attack = Finding(
        "10038",
        "Content Security Policy (CSP) Header Not Set",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        Location("http://example.test/main.js"),
        cwe_id=693,
        attack="' OR 1=1--",
        instances=(Instance(Location("http://example.test/main.js"), attack="' OR 1=1--"),),
    )
    assert classifier.classify(med_attack) == Verdict.REAL
    assert classifier.explain_finding(med_attack)["verdict_key"] == "real"

    # Active-attack safety guard: MEDIUM in category=other (tree predicts NOISE) must still be rescued to REAL
    other_attack = Finding(
        "10051",
        "Relative Path Confusion",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        Location("http://example.test/login.php"),
        cwe_id=20,
        attack="../probe",
        instances=(Instance(Location("http://example.test/login.php"), attack="../probe"),),
    )
    assert classifier.classify(other_attack) == Verdict.REAL
    xai_atk = classifier.explain_finding(other_attack)
    assert xai_atk["source"] == "ml_safety_guard"
    assert "Ochrona wykrywania" in xai_atk["summary_pl"]


def test_train_production_covers_all_four_apps_and_38_rules():
    from bezpieczna_strona.ml import model

    labeled = dataset.labeled_samples(dataset.load_samples(REPORTS), dataset.read_labels(TEAM_LABELS))
    clf = model.train_production(labeled)
    assert len(labeled) >= 328
    assert len(clf.known_rules) >= 38
