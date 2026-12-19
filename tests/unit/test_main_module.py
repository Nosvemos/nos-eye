"""`python -m nos_eye` runs the same command line as the `nos-eye` script."""

from __future__ import annotations

import runpy

import pytest

from nos_eye import __version__


def test_module_can_be_run_with_dash_m(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["nos-eye", "--version"])
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("nos_eye", run_name="__main__")
    assert stopped.value.code == 0
    assert __version__ in capsys.readouterr().out
