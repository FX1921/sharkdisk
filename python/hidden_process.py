#!/usr/bin/env python3
"""Silent child-process launching for SharkDisk.

The native GUI has no console. On Windows, launching PowerShell/cmd/
taskkill/diskpart etc. without CREATE_NO_WINDOW flashes a blank console
window (user-reported), and inheriting the GUI's invalid stdin can fail
CreateProcess with os error 50. Every child process in SharkDisk must go
through run_hidden() so it is always:

  - stdin = DEVNULL unless the caller explicitly passes input=...
  - CREATE_NO_WINDOW + STARTUPINFO SW_HIDE on Windows (no popup, ever)
  - PowerShell invoked by absolute System32 path with
    -WindowStyle Hidden -NoProfile -NonInteractive added if missing

On non-Windows it is a plain subprocess.run with DEVNULL stdin default.
"""
import os
import subprocess

CREATE_NO_WINDOW = 0x08000000
STARTF_USESHOWWINDOW = 0x00000001
SW_HIDE = 0


def powershell_exe():
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        r"System32\WindowsPowerShell\v1.0\powershell.exe")


def _is_powershell(program):
    base = os.path.basename(str(program)).lower()
    return base in ("powershell", "powershell.exe", "pwsh", "pwsh.exe")


def normalize_command(cmd):
    """Return a copy of cmd with PowerShell made absolute + hidden."""
    cmd = list(cmd)
    if not cmd:
        return cmd
    if _is_powershell(cmd[0]):
        # Only rewrite the in-box Windows PowerShell; keep pwsh as given
        # (still add hidden flags below).
        if os.path.basename(str(cmd[0])).lower().startswith("powershell"):
            cmd[0] = powershell_exe()
        args = cmd[1:]
        lowered = [str(a).lower() for a in args]
        prefix = []
        if "-windowstyle" not in lowered:
            prefix += ["-WindowStyle", "Hidden"]
        if "-noprofile" not in lowered:
            prefix.append("-NoProfile")
        if "-noninteractive" not in lowered:
            prefix.append("-NonInteractive")
        cmd = [cmd[0]] + prefix + args
    return cmd


def hidden_kwargs():
    """subprocess kwargs that suppress any console window on Windows."""
    if os.name != "nt":
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = SW_HIDE
    return {"creationflags": CREATE_NO_WINDOW, "startupinfo": startupinfo}


def run_hidden(cmd, **kwargs):
    """subprocess.run that never pops a console/PowerShell window."""
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    if "input" in kwargs and kwargs["input"] is not None:
        # subprocess.run forbids stdin+input together.
        kwargs.pop("stdin", None)
    for key, value in hidden_kwargs().items():
        kwargs.setdefault(key, value)
    return subprocess.run(normalize_command(cmd), **kwargs)
