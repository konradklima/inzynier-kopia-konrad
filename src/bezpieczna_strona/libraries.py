"""Installs the libraries from pyproject.toml, so that `python run.py` is enough on a new computer.

They go to `.venv` in the project folder. Python installed in the system stays as it was.
This module may use only the standard library.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import tomllib
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_VENV = ROOT / ".venv"
_MODULES = {"dnspython": "dns", "scikit-learn": "sklearn"}
_WHAT_FOR = {"dnspython": "sprawdzanie domeny i poczty", "scikit-learn": "model ML"}


def requirements() -> dict[str, str]:
    """Name of every library and how pyproject.toml writes it, for example dnspython>=2.9.2."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    wanted = [*project["dependencies"], *project["optional-dependencies"]["ml"]]
    return {re.split(r"[<>=!~\[; ]", line, maxsplit=1)[0]: line for line in wanted}


def ready_python() -> str:
    """Python that has the libraries, after installing what is missing. Without the internet: the current one."""
    if not _missing(sys.executable):
        return sys.executable
    python = sys.executable if sys.prefix != sys.base_prefix else _project_python()
    if python is None:
        return sys.executable
    missing = _missing(python)
    if missing:
        print("Instaluję brakujące biblioteki. Za pierwszym razem trwa to chwilę.", flush=True)
    for name in missing:
        if not _install(python, requirements()[name]):
            print(f"[OSTRZEŻENIE] Nie udało się zainstalować {name}. Nie zadziała: {_WHAT_FOR.get(name, 'model ML')}.")
    return python


def _missing(python: str) -> list[str]:
    modules = {name: _MODULES.get(name, name) for name in requirements()}
    if python == sys.executable:
        return [name for name, module in modules.items() if importlib.util.find_spec(module) is None]
    code = "import importlib.util, sys; print(*(m for m in sys.argv[1:] if not importlib.util.find_spec(m)))"
    try:
        absent = subprocess.run([python, "-c", code, *modules.values()], capture_output=True, text=True, check=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        return list(modules)
    return [name for name, module in modules.items() if module in absent]


def _project_python() -> str | None:
    python = _VENV / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    if not _works(python):
        try:
            # `clear` also repairs an environment copied from another computer.
            venv.create(_VENV, clear=True, with_pip=True)
        except (OSError, subprocess.CalledProcessError) as error:
            print(f"[OSTRZEŻENIE] Nie udało się przygotować środowiska dla bibliotek: {error}")
            return None
    return str(python)


def _works(python: Path) -> bool:
    try:
        return subprocess.run([str(python), "-c", ""], capture_output=True, check=False).returncode == 0
    except OSError:
        return False


def _install(python: str, requirement: str) -> bool:
    if uv := shutil.which("uv"):
        command = [uv, "pip", "install", "--quiet", "--python", python]
    else:
        if not _has_pip(python):
            subprocess.run([python, "-m", "ensurepip"], capture_output=True, check=False)
        command = [python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
    # Building scikit-learn from source needs a compiler and takes long, so only ready packages count.
    return subprocess.run([*command, "--only-binary", ":all:", requirement], check=False).returncode == 0


def _has_pip(python: str) -> bool:
    return subprocess.run([python, "-m", "pip", "--version"], capture_output=True, check=False).returncode == 0
