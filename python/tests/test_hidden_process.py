#!/usr/bin/env python3
"""Hidden child-process tests: no PowerShell/console window popups."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import hidden_process as hp


def test_powershell_normalized_hidden():
    cmd = hp.normalize_command(["powershell", "-Command", "Get-Date"])
    assert cmd[0].lower().endswith("powershell.exe"), cmd
    assert cmd[1:5] == ["-WindowStyle", "Hidden", "-NoProfile",
                        "-NonInteractive"], cmd
    # already-hidden command is not duplicated
    cmd2 = hp.normalize_command(
        ["powershell.exe", "-WindowStyle", "Hidden", "-NoProfile",
         "-NonInteractive", "-Command", "x"])
    assert cmd2.count("-WindowStyle") == 1, cmd2
    assert cmd2.count("-NoProfile") == 1, cmd2
    # non-PowerShell untouched
    assert hp.normalize_command(["diskpart.exe"]) == ["diskpart.exe"]


def test_hidden_kwargs_windows_only():
    kw = hp.hidden_kwargs()
    if os.name == "nt":
        assert kw["creationflags"] == hp.CREATE_NO_WINDOW
        assert kw["startupinfo"].wShowWindow == hp.SW_HIDE
    else:
        assert kw == {}


def test_run_hidden_executes_and_null_stdin():
    r = hp.run_hidden(
        [sys.executable, "-c",
         "import sys; print(repr(sys.stdin.read()))"],
        capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "''", r.stdout


def test_no_raw_subprocess_run_outside_helper():
    """Regression guard: every child process goes through run_hidden."""
    root = Path(__file__).resolve().parent.parent
    offenders = []
    for f in root.glob("*.py"):
        if f.name == "hidden_process.py":
            continue
        if "subprocess.run(" in f.read_text(encoding="utf-8"):
            offenders.append(f.name)
    assert not offenders, f"raw subprocess.run (popup risk) in {offenders}"


if __name__ == "__main__":
    test_powershell_normalized_hidden()
    test_hidden_kwargs_windows_only()
    test_run_hidden_executes_and_null_stdin()
    test_no_raw_subprocess_run_outside_helper()
    print("hidden_process tests passed")
