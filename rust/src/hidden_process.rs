//! Silent child-process launching for SharkDisk.
//!
//! The native GUI has no console. On Windows, launching PowerShell/cmd/
//! taskkill/diskpart etc. without CREATE_NO_WINDOW flashes a blank
//! console window (user-reported), and inheriting the GUI's invalid
//! stdin can fail CreateProcess with os error 50. Every child process
//! must be built through [`command`] / [`powershell`] so it always gets
//! CREATE_NO_WINDOW and a null stdin (callers may override stdin after).

use std::ffi::OsStr;
use std::process::{Command, Stdio};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// A Command that never pops a console window on Windows.
pub fn command<S: AsRef<OsStr>>(program: S) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Absolute path to in-box Windows PowerShell.
pub fn powershell_exe() -> String {
    std::env::var("SystemRoot")
        .map(|r| format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", r))
        .unwrap_or_else(|_| "powershell.exe".to_string())
}

/// PowerShell command pre-loaded with hidden/non-interactive flags.
/// Caller appends `-Command <script>` or `-File <script>`.
pub fn powershell() -> Command {
    let mut cmd = command(powershell_exe());
    cmd.args(["-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive"]);
    cmd
}

/// True if a program name refers to PowerShell (for argv-style commands
/// built elsewhere, e.g. cleanup option command tables).
pub fn is_powershell(program: &str) -> bool {
    let base = program
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    matches!(base.as_str(), "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe")
}

/// Build a hidden command from an argv slice. If argv[0] is PowerShell,
/// it is rewritten to the absolute System32 path and given
/// -WindowStyle Hidden/-NoProfile/-NonInteractive when missing.
pub fn command_argv(argv: &[String]) -> Command {
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    command_argv_str(&refs)
}

pub fn command_argv_str(argv: &[&str]) -> Command {
    assert!(!argv.is_empty(), "command_argv: empty argv");
    if is_powershell(argv[0]) {
        let mut cmd = powershell();
        let mut i = 1;
        while i < argv.len() {
            let lower = argv[i].to_ascii_lowercase();
            if lower == "-windowstyle" {
                i += 2; // skip flag + value; powershell() already set Hidden
                continue;
            }
            if lower == "-noprofile" || lower == "-noninteractive" {
                i += 1;
                continue;
            }
            cmd.arg(argv[i]);
            i += 1;
        }
        cmd
    } else {
        let mut cmd = command(argv[0]);
        cmd.args(&argv[1..]);
        cmd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_detection() {
        assert!(is_powershell("powershell"));
        assert!(is_powershell("powershell.exe"));
        assert!(is_powershell(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
        assert!(is_powershell("pwsh.exe"));
        assert!(!is_powershell("cmd.exe"));
        assert!(!is_powershell("diskpart.exe"));
    }
}
