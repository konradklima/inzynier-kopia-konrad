"""The trained model as the panel sees it. How well it works: bezpieczna-strona-ml evaluate."""

from __future__ import annotations

import threading
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_lock = threading.Lock()
_classifier_cache: tuple[str, float, object] | None = None


def _project_path(name: str) -> Path:
    """The panel may be started from another folder than the project."""
    local = Path(name)
    in_repo = _REPO_ROOT / name
    return in_repo if not local.exists() and in_repo.exists() else local


def model_file(path: str | Path | None = None) -> Path:
    return Path(path) if path is not None else _project_path("models/classifier.joblib")


def model_version() -> str:
    """Changes when the model is trained again."""
    try:
        return str(model_file().stat().st_mtime)
    except OSError:
        return "none"


def forget_model() -> None:
    global _classifier_cache
    with _lock:
        _classifier_cache = None


def get_classifier(model_path: str | Path | None = None):
    global _classifier_cache
    resolved = model_file(model_path)
    if not resolved.is_file():
        return None
    try:
        mtime = resolved.stat().st_mtime
    except OSError:
        return None
    key = str(resolved.resolve())
    with _lock:
        if _classifier_cache and _classifier_cache[0] == key and _classifier_cache[1] == mtime:
            return _classifier_cache[2]
    try:
        from bezpieczna_strona.ml.model import MlClassifier

        clf = MlClassifier.load(resolved)
    except Exception:
        return None
    with _lock:
        _classifier_cache = (key, mtime, clf)
    return clf


def train_if_missing(reports_dir: str | Path) -> None:
    """The model file is not in the repository, so the first start makes it from the labeled reports."""
    labels_dir = _project_path("data/labels")
    if model_file().is_file() or not labels_dir.is_dir():
        return
    try:
        from bezpieczna_strona.ml import dataset, model
    except ImportError:  # scikit-learn is optional, without it the rules decide alone
        return
    labeled = dataset.labeled_samples(dataset.load_samples(Path(reports_dir)), dataset.read_labels(labels_dir))
    if labeled:
        model.train_production(labeled).save(model_file())
        forget_model()
