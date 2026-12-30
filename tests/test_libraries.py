import sys

import pytest

from bezpieczna_strona import libraries


@pytest.fixture
def installed(monkeypatch):
    names = []
    monkeypatch.setattr(libraries, "_install", lambda python, requirement: not names.append((python, requirement)))
    return names


def test_libraries_come_from_the_project_file():
    wanted = libraries.requirements()
    assert {"dnspython", "scikit-learn"} <= set(wanted)
    assert wanted["dnspython"].startswith("dnspython>=")


def test_nothing_happens_when_everything_is_installed(monkeypatch, installed):
    monkeypatch.setattr(libraries, "_missing", lambda python: [])
    assert libraries.ready_python() == sys.executable
    assert installed == []


def test_missing_library_goes_to_the_environment_and_never_to_the_system_python(monkeypatch, installed):
    monkeypatch.setattr(sys, "prefix", sys.base_prefix)
    monkeypatch.setattr(libraries, "_missing", lambda python: ["dnspython"])
    monkeypatch.setattr(libraries, "_project_python", lambda: "/project/.venv/bin/python")
    assert libraries.ready_python() == "/project/.venv/bin/python"
    assert installed == [("/project/.venv/bin/python", libraries.requirements()["dnspython"])]


def test_panel_starts_also_when_the_installation_fails(monkeypatch, capsys):
    monkeypatch.setattr(libraries, "_missing", lambda python: ["dnspython", "scikit-learn"])
    monkeypatch.setattr(libraries, "_project_python", lambda: "/project/.venv/bin/python")
    monkeypatch.setattr(libraries, "_install", lambda python, requirement: False)
    libraries.ready_python()
    assert "sprawdzanie domeny" in capsys.readouterr().out


def test_missing_modules_are_found_in_this_and_another_python():
    assert "dnspython" not in libraries._missing(sys.executable)
    assert libraries._missing("/no/such/python") == list(libraries.requirements())
