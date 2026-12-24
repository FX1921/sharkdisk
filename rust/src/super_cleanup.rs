//! Super cleanup + rogue-software deep cleanup — Rust port of
//! python/super_cleanup.py (user 2026-12-16).
//!
//! Super cleanup: even system/important files can be deleted when the
//! user ticks them AND grants highest permission AND second-confirms
//! AND types 超级清理. Occupied files are force-deleted on the spot:
//! locking processes are identified (Windows: PowerShell process-module
//! sweep; Unix: lsof/fuser), force-closed/killed, TrustedInstaller-
//! owned files taken over (takeown/icacls), then deleted immediately —
//! never scheduled for reboot deletion. Critical OS processes
//! (smss/csrss/wininit/lsass/...) are refused and reported; everything
//! is logged.
//!
//! Rogue-software deep cleanup (e.g. 360 with self-protection): scan
//! the whole disk + registry + services + drivers + scheduled tasks +
//! startup items for keyword matches (360/Qihoo/... by default, hidden
//! and system-level files included), list everything, and
//! force-uninstall the ticked items. Kernel self-protection that still
//! blocks is reported honestly — never claimed deleted when it is not.
//!
//! Executors accept an injected command runner so tests run in a
//! virtual environment and never touch a real machine.

use crate::audit;
use crate::core;
use crate::json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SUPER_PHRASE: &str = "超级清理";
const MAX_PATHS: usize = 10000;
const CRITICAL_PROCESSES: &[&str] = &[
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
    "fontdrvhost.exe", "dwm.exe", "memory compression",
    "secure system", "idle",
];
pub const DEFAULT_ROGUE_KEYWORDS: &[&str] = &[
    "360", "qihoo", "qihu", "360safe", "360sd", "360se", "360chrome",
    "360doctor", "360huabao", "zhudongfangyu", "safemon", "360tray",
    "360rp", "qhsafe", "qhactive",
];

pub type Runner<'a> = &'a dyn Fn(&[String]) -> i32;

fn err(msg: impl Into<String>) -> Value {
    Value::obj(vec![("error", Value::Str(msg.into()))])
}
fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        crate::hidden_process::powershell()
            .args([
                "-Command",
                "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "True")
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        std::env::var("USER").map(|u| u == "root").unwrap_or(false)
            || crate::hidden_process::command("id")
                .arg("-u")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
                .unwrap_or(false)
    }
}

fn str_list(value: Option<&Value>, field: &str, max: usize) -> Result<Vec<String>, String> {
    let arr = match value {
        Some(Value::Arr(a)) => a,
        _ => return Err(format!("{} must be a list of strings", field)),
    };
    if arr.len() > max {
        return Err(format!("{} has too many items (max {})", field, max));
    }
    let mut out = Vec::new();
    for v in arr {
        match v.as_str() {
            Some(x) if !x.is_empty() => out.push(x.to_string()),
            _ => return Err(format!("{} must contain non-empty strings", field)),
        }
    }
    Ok(out)
}

/// Triple gate + typed phrase. Returns error string or None.
pub fn check_super_gates(body: &Value) -> Option<String> {
    if !matches!(body, Value::Obj(_)) {
        return Some("请求格式不对".into());
    }
    if !body.get("confirm").map(|v| v.is_true()).unwrap_or(false) {
        return Some("未确认（confirm 必须为 true），未删除任何文件".into());
    }
    if !body.get("super_grant").map(|v| v.is_true()).unwrap_or(false) {
        return Some("未授予最高权限（super_grant 必须为 true），未删除任何文件".into());
    }
    if !body.get("second_confirm").map(|v| v.is_true()).unwrap_or(false) {
        return Some("未二次确认（second_confirm 必须为 true），未删除任何文件".into());
    }
    if body.get("confirm_phrase").and_then(|v| v.as_str()) != Some(SUPER_PHRASE) {
        return Some(format!(
            "确认短语不对（必须输入「{}」），未删除任何文件",
            SUPER_PHRASE
        ));
    }
    None
}

pub fn trustedinstaller_commands(path: &str) -> Vec<Vec<String>> {
    vec![
        vec!["attrib".into(), "-R".into(), "-S".into(), "-H".into(), path.into()],
        vec!["takeown".into(), "/f".into(), path.into(), "/a".into()],
        vec!["icacls".into(), path.into(), "/grant".into(), "Administrators:F".into()],
        vec![
            "icacls".into(),
            path.into(),
            "/grant".into(),
            r"NT AUTHORITY\SYSTEM:F".into(),
        ],
    ]
}

pub fn elevation_command() -> Vec<String> {
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().replace('\'', "''"))
        .unwrap_or_else(|_| "sharkdisk".into());
    vec![
        "powershell".into(),
        "-WindowStyle".into(),
        "Hidden".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
        format!("Start-Process -Verb RunAs -FilePath '{}'", exe),
    ]
}

fn warning_level(verdict: &str) -> &'static str {
    if verdict == "KEEP_NEVER_TOUCH"
        || verdict == "SYSTEM_RESERVED"
        || verdict.starts_with("KEEP_SYSTEM")
    {
        "critical"
    } else if verdict.starts_with("KEEP")
        || verdict.starts_with("REVIEW")
        || verdict.starts_with("SYSTEM_JUNK")
    {
        "high"
    } else {
        "normal"
    }
}

pub struct SuperInfo {
    pub path: String,
    pub ok: bool,
    pub verdict: String,
    pub reason: String,
    pub size: u64,
    pub warning: &'static str,
}

impl SuperInfo {
    fn to_json(&self) -> Value {
        Value::obj(vec![
            ("path", s(&self.path)),
            ("ok", Value::Bool(self.ok)),
            ("verdict", s(&self.verdict)),
            ("reason", s(&self.reason)),
            ("size", Value::Int(self.size as i64)),
            ("warning", s(self.warning)),
        ])
    }
}

/// May this ticked path be super-deleted? Any classification is allowed
/// (that is the point); structural refusals remain.
pub fn evaluate_super_path(raw: &str, data_dir: Option<&Path>) -> SuperInfo {
    let mut out = SuperInfo {
        path: raw.to_string(),
        ok: false,
        verdict: String::new(),
        reason: String::new(),
        size: 0,
        warning: "high",
    };
    if raw.is_empty() {
        out.reason = "路径格式不对".into();
        return out;
    }
    if raw.starts_with("\\\\") {
        out.reason = "设备/UNC 路径，不删".into();
        return out;
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        out.reason = "只接受绝对路径".into();
        return out;
    }
    if p.parent().is_none() || p.parent() == Some(p) {
        out.reason = "盘根目录，不删".into();
        return out;
    }
    if let Some(data) = data_dir {
        if let (Ok(rp), Ok(rd)) = (fs::canonicalize(p), fs::canonicalize(data)) {
            if rp.starts_with(&rd) {
                out.reason = "本工具自己的日志目录，不删".into();
                return out;
            }
        }
    }
    let md = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) => {
            out.reason = format!("读不到文件: {}", e);
            return out;
        }
    };
    let is_link = md.file_type().is_symlink() || audit::is_reparse(p);
    if md.is_dir() && !is_link {
        out.reason = "是目录（超级清理只删勾选的文件），不删".into();
        return out;
    }
    if !md.is_file() && !is_link {
        out.reason = "不是普通文件（设备/管道），不删".into();
        return out;
    }
    // Ancestor must not be a junction escape.
    if let Some(parent) = p.parent() {
        match fs::canonicalize(parent) {
            Ok(real) => {
                let real_s = real.to_string_lossy().replace("\\\\?\\", "");
                let given = parent.to_string_lossy().replace("\\\\?\\", "");
                let norm = |x: &str| {
                    #[cfg(windows)]
                    {
                        x.trim_end_matches('\\').to_lowercase()
                    }
                    #[cfg(not(windows))]
                    {
                        x.trim_end_matches('/').to_string()
                    }
                };
                if norm(&real_s) != norm(&given) {
                    out.reason = "路径经过链接/junction 跳转，不删（勾真实路径）".into();
                    return out;
                }
            }
            Err(e) => {
                out.reason = format!("路径解析失败: {}", e);
                return out;
            }
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(now);
    let age = (now - mtime) / 86400.0;
    let classify_path: PathBuf = if is_link {
        p.to_path_buf()
    } else {
        fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
    };
    let (verdict, reason) = audit::classify(&classify_path, md.len(), age);
    out.ok = true;
    out.warning = warning_level(&verdict);
    out.verdict = verdict;
    out.reason = reason;
    out.size = md.len();
    out
}

pub fn super_cleanup_plan(paths: Option<&Value>, data_dir: Option<&Path>) -> Value {
    let paths = match str_list(paths, "paths", MAX_PATHS) {
        Ok(p) => p,
        Err(e) => return err(e),
    };
    let items: Vec<SuperInfo> = paths
        .iter()
        .map(|p| evaluate_super_path(p, data_dir))
        .collect();
    let would: Vec<Value> = items.iter().filter(|i| i.ok).map(|i| i.to_json()).collect();
    let refused: Vec<Value> = items.iter().filter(|i| !i.ok).map(|i| i.to_json()).collect();
    let freed: u64 = items.iter().filter(|i| i.ok).map(|i| i.size).sum();
    Value::obj(vec![
        ("would_delete", Value::Arr(would)),
        ("refused", Value::Arr(refused)),
        ("would_free_bytes", Value::Int(freed as i64)),
        ("admin", Value::Bool(is_admin())),
        ("dry_run", Value::Bool(true)),
        (
            "warning",
            s("🚨 超级清理：勾选的任何文件（含系统重要文件）都会被强删，占用进程会被强制关闭，不可恢复"),
        ),
    ])
}

// --- locking processes & force kill ------------------------------------

pub fn find_lockers(path: &str) -> Vec<(u32, String)> {
    #[cfg(windows)]
    {
        // PowerShell sweep: processes whose loaded modules / main module
        // path equals the file (Restart Manager has no std binding).
        let esc = path.replace('\'', "''");
        let ps = format!(
            "Get-Process | Where-Object {{ $_.Path -eq '{}' -or \
             ($_.Modules | Where-Object {{ $_.FileName -eq '{}' }}) }} | \
             ForEach-Object {{ \"$($_.Id)`t$($_.ProcessName)\" }}",
            esc, esc
        );
        if let Ok(out) = crate::hidden_process::powershell()
            .args(["-Command", &ps])
            .output()
        {
            let mut v = Vec::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let mut it = line.splitn(2, '\t');
                if let (Some(pid), Some(name)) = (it.next(), it.next()) {
                    if let Ok(pid) = pid.trim().parse::<u32>() {
                        v.push((pid, format!("{}.exe", name.trim())));
                    }
                }
            }
            return v;
        }
        Vec::new()
    }
    #[cfg(not(windows))]
    {
        for cmd in [vec!["lsof", "-t", "--", path], vec!["fuser", path]] {
            if let Ok(out) = crate::hidden_process::command(cmd[0]).args(&cmd[1..]).output() {
                let mut pids: Vec<u32> = String::from_utf8_lossy(&out.stdout)
                    .replace(':', " ")
                    .split_whitespace()
                    .filter_map(|x| x.parse().ok())
                    .collect();
                pids.sort_unstable();
                pids.dedup();
                if !pids.is_empty() {
                    return pids
                        .into_iter()
                        .map(|pid| {
                            let name = fs::read_to_string(format!("/proc/{}/comm", pid))
                                .map(|x| x.trim().to_string())
                                .unwrap_or_default();
                            (pid, name)
                        })
                        .collect();
                }
            }
        }
        Vec::new()
    }
}

/// Force-kill one process. Critical OS processes and our own process
/// are refused, never killed. Returns (ok, why).
pub fn kill_process(pid: u32, name: &str, runner: Option<Runner>) -> (bool, String) {
    if pid == std::process::id() {
        return (false, "是本工具自己的进程，不杀".into());
    }
    let lname = name.trim().to_lowercase();
    if CRITICAL_PROCESSES.contains(&lname.as_str()) || pid == 0 || pid == 4 {
        return (
            false,
            format!("关键系统进程 {}，拒绝杀（杀了系统立刻崩）", if name.is_empty() { pid.to_string() } else { name.to_string() }),
        );
    }
    #[cfg(windows)]
    {
        let cmd = vec![
            "taskkill".to_string(),
            "/PID".into(),
            pid.to_string(),
            "/F".into(),
            "/T".into(),
        ];
        let rc = match runner {
            Some(r) => r(&cmd),
            None => crate::hidden_process::command_argv(&cmd)
                .output()
                .map(|o| o.status.code().unwrap_or(-1))
                .unwrap_or(-1),
        };
        if rc == 0 {
            return (true, "taskkill /F /T".into());
        }
        return (false, "杀进程失败（自保护/权限不足，需管理员提权后重试）".into());
    }
    #[cfg(not(windows))]
    {
        let _ = runner;
        let kill = |sig: &str| {
            crate::hidden_process::command("kill")
                .args([sig, &pid.to_string()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if !Path::new(&format!("/proc/{}", pid)).exists() {
            return (true, "进程已退出".into());
        }
        kill("-TERM");
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if !Path::new(&format!("/proc/{}", pid)).exists() {
                return (true, "SIGTERM".into());
            }
        }
        if kill("-KILL") {
            return (true, "SIGKILL".into());
        }
        (false, "杀进程失败（权限不足，需提权）".into())
    }
}

fn rotate_log(log: &Path) {
    if let Ok(md) = fs::metadata(log) {
        if md.len() > core::LOG_MAX_BYTES {
            let _ = fs::rename(log, log.with_extension("log.1"));
        }
    }
}

fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let (h, mi, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, h, mi, sec)
}

struct Logger {
    file: fs::File,
}
impl Logger {
    fn note(&mut self, kind: &str, detail: &str, raw: &str) {
        let _ = writeln!(
            self.file,
            "{} {} {} {}",
            timestamp(),
            kind,
            detail,
            Value::Str(raw.to_string()).to_string_compact()
        );
        let _ = self.file.flush();
    }
}

/// Delete now, forcing through locks/self-protection. No reboot
/// scheduling: success, or an honest failure with blockers named.
fn force_delete_one(
    raw: &str,
    force_kill: bool,
    runner: Option<Runner>,
    #[allow(unused_variables)] admin: bool,
    log: &mut Logger,
) -> (String, String, Vec<Value>) {
    let mut killed: Vec<Value> = Vec::new();
    let attempt = |raw: &str| -> Result<(), std::io::Error> {
        #[cfg(windows)]
        {
            if let Ok(md) = fs::metadata(raw) {
                let mut perms = md.permissions();
                perms.set_readonly(false);
                let _ = fs::set_permissions(raw, perms);
            }
        }
        fs::remove_file(raw)
    };
    match attempt(raw) {
        Ok(()) => return ("deleted".into(), String::new(), killed),
        Err(e) => {
            #[allow(unused_assignments)]
            let mut last = e.to_string();
            if force_kill {
                let lockers = find_lockers(raw);
                for (pid, name) in &lockers {
                    let (ok, why) = kill_process(*pid, name, runner);
                    log.note(
                        if ok { "KILL" } else { "KILL_FAIL" },
                        &format!("pid={} name={} {}", pid, name, why),
                        raw,
                    );
                    killed.push(Value::obj(vec![
                        ("pid", Value::Int(*pid as i64)),
                        ("name", s(name)),
                        ("killed", Value::Bool(ok)),
                        ("why", s(&why)),
                    ]));
                }
                if !lockers.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    match attempt(raw) {
                        Ok(()) => return ("deleted".into(), "强关占用进程后删除".into(), killed),
                        Err(e2) => {
                            #[allow(unused_assignments)]
                            { last = e2.to_string(); }
                        }
                    }
                }
            }
            #[cfg(windows)]
            {
                if !admin {
                    return (
                        "needs_elevation".into(),
                        "权限不足/自保护：需管理员提权（UAC）后重试".into(),
                        killed,
                    );
                }
                for cmd in trustedinstaller_commands(raw) {
                    let rc = match runner {
                        Some(r) => r(&cmd),
                        None => crate::hidden_process::command_argv(&cmd)
                            .output()
                            .map(|o| o.status.code().unwrap_or(-1))
                            .unwrap_or(-1),
                    };
                    log.note("TAKEOVER", &format!("{} rc={}", cmd[0], rc), raw);
                }
                if force_kill {
                    for (pid, name) in find_lockers(raw) {
                        let (ok, why) = kill_process(pid, &name, runner);
                        log.note(
                            if ok { "KILL" } else { "KILL_FAIL" },
                            &format!("pid={} {}", pid, why),
                            raw,
                        );
                        killed.push(Value::obj(vec![
                            ("pid", Value::Int(pid as i64)),
                            ("name", s(&name)),
                            ("killed", Value::Bool(ok)),
                            ("why", s(&why)),
                        ]));
                    }
                }
                match attempt(raw) {
                    Ok(()) => return ("deleted".into(), "接管权限后删除".into(), killed),
                    Err(e2) => last = e2.to_string(),
                }
            }
            ("failed".into(), format!("强删失败: {}", last), killed)
        }
    }
}

pub fn do_super_cleanup(body: &Value) -> Value {
    do_super_cleanup_in(body, &core::data_dir(), None)
}

pub fn do_super_cleanup_in(body: &Value, data: &Path, runner: Option<Runner>) -> Value {
    if let Some(gate) = check_super_gates(body) {
        return err(gate);
    }
    let paths = match str_list(body.get("paths"), "paths", MAX_PATHS) {
        Ok(p) => p,
        Err(e) => return err(e),
    };
    if paths.is_empty() {
        return err("没勾选任何文件，未删除");
    }
    let mut seen = HashSet::new();
    if paths.iter().any(|p| !seen.insert(p.clone())) {
        return err("路径重复，未删除");
    }
    let force_kill = body
        .get("force_kill_processes")
        .map(|v| v.is_true())
        .unwrap_or(false);
    let admin = is_admin();
    if body.get("dry_run").map(|v| v.is_true()).unwrap_or(false) {
        let mut plan = super_cleanup_plan(body.get("paths"), Some(data));
        if let Value::Obj(pairs) = &mut plan {
            pairs.push(("force_kill_processes".into(), Value::Bool(force_kill)));
            pairs.push((
                "elevation_needed".into(),
                Value::Bool(cfg!(windows) && !admin),
            ));
            pairs.push((
                "elevation_command".into(),
                if cfg!(windows) {
                    Value::Arr(elevation_command().into_iter().map(Value::Str).collect())
                } else {
                    Value::Null
                },
            ));
        }
        return plan;
    }
    let _guard = match core::OP_LOCK.try_lock() {
        Ok(g) => g,
        Err(_) => return err("已有扫描/清理在进行，等它完成再试"),
    };
    if let Err(e) = fs::create_dir_all(data) {
        return err(format!("日志目录建不了: {}", e));
    }
    let log_path = data.join("super-cleanup.log");
    rotate_log(&log_path);
    let file = match fs::OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(f) => f,
        Err(e) => return err(format!("日志打不开: {}", e)),
    };
    let mut log = Logger { file };
    let (mut deleted, mut freed) = (0i64, 0i64);
    let (mut skipped, mut killed_all) = (Vec::new(), Vec::new());
    let mut needs_elevation = false;
    log.note(
        "SUPER_BEGIN",
        &format!("paths={} force_kill={} admin={}", paths.len(), force_kill, admin),
        "",
    );
    for raw in &paths {
        let info = evaluate_super_path(raw, Some(data));
        if !info.ok {
            skipped.push(Value::obj(vec![
                ("path", s(raw)),
                ("why", s(&info.reason)),
                ("verdict", s(&info.verdict)),
            ]));
            log.note("SKIP", &info.reason, raw);
            continue;
        }
        // TOCTOU re-stat right before force delete.
        match fs::symlink_metadata(raw) {
            Ok(md) if md.len() != info.size => {
                skipped.push(Value::obj(vec![
                    ("path", s(raw)),
                    ("why", s("文件刚被改动/替换，跳过")),
                ]));
                log.note("SKIP", "changed-before-delete", raw);
                continue;
            }
            Err(e) => {
                skipped.push(Value::obj(vec![
                    ("path", s(raw)),
                    ("why", s(&e.to_string())),
                ]));
                continue;
            }
            _ => {}
        }
        log.note(
            "SUPER_DEL_TRY",
            &format!("verdict={} warning={} size={}", info.verdict, info.warning, info.size),
            raw,
        );
        let (status, why, killed) = force_delete_one(raw, force_kill, runner, admin, &mut log);
        killed_all.extend(killed.clone());
        if status == "deleted" {
            deleted += 1;
            freed += info.size as i64;
            log.note("SUPER_DEL", &format!("{} {}", info.size, why), raw);
        } else {
            if status == "needs_elevation" {
                needs_elevation = true;
            }
            skipped.push(Value::obj(vec![
                ("path", s(raw)),
                ("why", s(&why)),
                ("verdict", s(&info.verdict)),
                ("lockers", Value::Arr(killed)),
            ]));
            log.note("SUPER_FAIL", &why, raw);
        }
    }
    log.note("SUPER_END", &format!("deleted={} freed={}", deleted, freed), "");
    let _ = log.file.sync_all();
    Value::obj(vec![
        ("deleted", Value::Int(deleted)),
        ("freed_bytes", Value::Int(freed)),
        ("skipped", Value::Arr(skipped)),
        ("killed_processes", Value::Arr(killed_all)),
        ("needs_elevation", Value::Bool(needs_elevation)),
        (
            "elevation_command",
            if needs_elevation {
                Value::Arr(elevation_command().into_iter().map(Value::Str).collect())
            } else {
                Value::Null
            },
        ),
        ("log", s(&log_path.to_string_lossy())),
    ])
}

pub fn do_elevate(body: &Value, runner: Option<Runner>) -> Value {
    let granted = matches!(body, Value::Obj(_))
        && body.get("confirm").map(|v| v.is_true()).unwrap_or(false)
        && body.get("super_grant").map(|v| v.is_true()).unwrap_or(false);
    if !granted {
        return err("未确认授予最高权限，未提权");
    }
    if !cfg!(windows) {
        return err("提权只支持 Windows（UAC）");
    }
    if is_admin() {
        return Value::obj(vec![("ok", Value::Bool(true)), ("already_admin", Value::Bool(true))]);
    }
    let cmd = elevation_command();
    let cmd_json = Value::Arr(cmd.iter().cloned().map(Value::Str).collect());
    if body.get("dry_run").map(|v| v.is_true()).unwrap_or(false) {
        return Value::obj(vec![
            ("ok", Value::Bool(true)),
            ("dry_run", Value::Bool(true)),
            ("command", cmd_json),
        ]);
    }
    let rc = match runner {
        Some(r) => r(&cmd),
        None => crate::hidden_process::command_argv(&cmd)
            .output()
            .map(|o| o.status.code().unwrap_or(-1))
            .unwrap_or(-1),
    };
    Value::obj(vec![
        ("ok", Value::Bool(rc == 0)),
        ("returncode", Value::Int(rc as i64)),
        ("command", cmd_json),
        ("note", s("已弹出 UAC 提权窗口，确认后新窗口即管理员版")),
    ])
}

// --- Rogue-software deep scan / force uninstall ------------------------

fn match_keywords(text: &str, keywords: &[String]) -> Vec<String> {
    let low = text.to_lowercase();
    keywords
        .iter()
        .filter(|k| !k.is_empty() && low.contains(&k.to_lowercase()))
        .cloned()
        .collect()
}

fn scan_rogue_files(
    roots: &[String],
    keywords: &[String],
    row_limit: usize,
) -> (Vec<Value>, i64, i64) {
    let mut items = Vec::new();
    let (mut scanned, mut errors) = (0i64, 0i64);
    let mut stack: Vec<PathBuf> = roots.iter().map(PathBuf::from).collect();
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        for entry in entries.flatten() {
            let full = entry.path();
            let full_s = full.to_string_lossy().into_owned();
            let md = match fs::symlink_metadata(&full) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.is_dir() && !audit::is_reparse(&full) {
                stack.push(full);
                continue;
            }
            if md.is_dir() {
                // junction dir: record if matched, never follow
                let hits = match_keywords(&full_s, keywords);
                if !hits.is_empty() {
                    items.push(Value::obj(vec![
                        ("kind", s("file")),
                        ("path", s(&full_s)),
                        ("size", Value::Int(0)),
                        ("verdict", s("REVIEW")),
                        ("reason", s("链接/junction 目录（只列不跟随）")),
                        (
                            "matched",
                            Value::Arr(hits.into_iter().map(Value::Str).collect()),
                        ),
                    ]));
                }
                continue;
            }
            scanned += 1;
            let hits = match_keywords(&full_s, keywords);
            if hits.is_empty() {
                continue;
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs_f64())
                .unwrap_or(now);
            let (verdict, reason) = audit::classify(&full, md.len(), (now - mtime) / 86400.0);
            let hidden = full
                .file_name()
                .map(|n| n.to_string_lossy().starts_with('.'))
                .unwrap_or(false)
                || verdict.starts_with("KEEP_SYSTEM")
                || verdict == "SYSTEM_RESERVED";
            items.push(Value::obj(vec![
                ("kind", s("file")),
                ("path", s(&full_s)),
                ("size", Value::Int(md.len() as i64)),
                ("verdict", s(&verdict)),
                ("reason", s(&reason)),
                ("matched", Value::Arr(hits.into_iter().map(Value::Str).collect())),
                ("hidden_or_system", Value::Bool(hidden)),
            ]));
            if items.len() >= row_limit {
                return (items, scanned, errors);
            }
        }
    }
    (items, scanned, errors)
}

const ROGUE_PS: &str = r#"
$kw='__KW__'; $out=@()
$roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
foreach($r in $roots){Get-ItemProperty $r -ErrorAction SilentlyContinue|
 Where-Object{"$($_.DisplayName) $($_.Publisher) $($_.InstallLocation) $($_.PSChildName)" -match $kw}|
 ForEach-Object{$out+=@{kind='registry';key=$_.PSPath -replace '^Microsoft.PowerShell.Core\\Registry::','';
  name=$_.DisplayName;detail="$($_.Publisher) $($_.InstallLocation) $($_.UninstallString)"}}}
foreach($r in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')){
 $p=Get-ItemProperty $r -ErrorAction SilentlyContinue
 if($p){$p.PSObject.Properties|Where-Object{$_.Name -notmatch '^PS' -and
  "$($_.Name) $($_.Value)" -match $kw}|ForEach-Object{
  $out+=@{kind='startup';key=$r -replace '^Microsoft.PowerShell.Core\\Registry::','';
   name=$_.Name;detail=[string]$_.Value}}}}
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue|
 Where-Object{"$($_.Name) $($_.DisplayName) $($_.PathName)" -match $kw}|
 ForEach-Object{$out+=@{kind='service';name=$_.Name;detail="$($_.DisplayName) $($_.PathName) state=$($_.State)"}}
Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue|
 Where-Object{"$($_.Name) $($_.DisplayName) $($_.PathName)" -match $kw}|
 ForEach-Object{$out+=@{kind='driver';name=$_.Name;detail="$($_.DisplayName) $($_.PathName) state=$($_.State)"}}
Get-ScheduledTask -ErrorAction SilentlyContinue|
 Where-Object{"$($_.TaskName) $($_.TaskPath) $($_.Actions.Execute) $($_.Actions.Arguments)" -match $kw}|
 ForEach-Object{$out+=@{kind='task';name=$_.TaskPath+$_.TaskName;
  detail="$($_.Actions.Execute) $($_.Actions.Arguments)"}}
$out|ConvertTo-Json -Depth 4
"#;

fn scan_rogue_windows(keywords: &[String]) -> Vec<Value> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let ps = ROGUE_PS.replace("__KW__", &keywords.join("|").replace('\'', "''"));
    let mut items = Vec::new();
    if let Ok(out) = crate::hidden_process::powershell()
        .args(["-Command", &ps])
        .output()
    {
        if let Ok(data) = crate::json::parse(&String::from_utf8_lossy(&out.stdout)) {
            let arr = match data {
                Value::Arr(a) => a,
                Value::Obj(_) => vec![data],
                _ => Vec::new(),
            };
            for d in arr {
                if d.get("kind").and_then(|v| v.as_str()).is_some() {
                    items.push(d);
                }
            }
        }
    }
    for var in ["APPDATA", "ProgramData"] {
        if let Ok(base) = std::env::var(var) {
            let folder = Path::new(&base)
                .join("Microsoft/Windows/Start Menu/Programs/Startup");
            if let Ok(entries) = fs::read_dir(&folder) {
                for e in entries.flatten() {
                    let full_s = e.path().to_string_lossy().into_owned();
                    let hits = match_keywords(&full_s, keywords);
                    if !hits.is_empty() {
                        items.push(Value::obj(vec![
                            ("kind", s("file")),
                            ("path", s(&full_s)),
                            (
                                "size",
                                Value::Int(
                                    fs::symlink_metadata(e.path())
                                        .map(|m| m.len() as i64)
                                        .unwrap_or(0),
                                ),
                            ),
                            ("verdict", s("REVIEW")),
                            ("reason", s("启动文件夹残留")),
                            (
                                "matched",
                                Value::Arr(hits.into_iter().map(Value::Str).collect()),
                            ),
                        ]));
                    }
                }
            }
        }
    }
    items
}

pub fn do_rogue_scan(body: &Value) -> Value {
    if !matches!(body, Value::Obj(_)) {
        return err("请求格式不对");
    }
    let keywords = match body.get("keywords") {
        None => DEFAULT_ROGUE_KEYWORDS.iter().map(|x| x.to_string()).collect(),
        Some(v) => match str_list(Some(v), "keywords", 64) {
            Ok(k) if !k.is_empty() => k,
            Ok(_) => DEFAULT_ROGUE_KEYWORDS.iter().map(|x| x.to_string()).collect(),
            Err(e) => return err(e),
        },
    };
    let mut roots = match body.get("roots") {
        None => Vec::new(),
        Some(v) => match str_list(Some(v), "roots", 64) {
            Ok(r) => r,
            Err(e) => return err(e),
        },
    };
    if roots.is_empty() {
        #[cfg(windows)]
        {
            for c in 'A'..='Z' {
                let r = format!("{}:\\", c);
                if Path::new(&r).exists() {
                    roots.push(r);
                }
            }
        }
        #[cfg(not(windows))]
        roots.push("/".to_string());
    }
    let (files, scanned, errors) = scan_rogue_files(&roots, &keywords, 5000);
    // A supplied virtual snapshot is the complete external-system fixture;
    // do not mix it with live registry/service/task enumeration.
    let others = if let Some(Value::Arr(snap)) = body.get("virtual_snapshot") {
        snap.iter()
            .filter(|i| i.get("kind").and_then(|v| v.as_str()).is_some())
            .cloned()
            .collect()
    } else {
        scan_rogue_windows(&keywords)
    };
    let mut by_kind: Vec<(String, Value)> = Vec::new();
    for item in files.iter().chain(others.iter()) {
        let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        if let Some((_, Value::Int(n))) = by_kind.iter_mut().find(|(k, _)| k == kind) {
            *n += 1;
        } else {
            by_kind.push((kind.to_string(), Value::Int(1)));
        }
    }
    let total_bytes: i64 = files
        .iter()
        .map(|i| i.get("size").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64)
        .sum();
    let file_count = files.len() as i64;
    let mut items = files;
    items.extend(others);
    Value::obj(vec![
        (
            "keywords",
            Value::Arr(keywords.into_iter().map(Value::Str).collect()),
        ),
        ("roots", Value::Arr(roots.into_iter().map(Value::Str).collect())),
        ("items", Value::Arr(items)),
        ("by_kind", Value::Obj(by_kind)),
        ("file_count", Value::Int(file_count)),
        ("total_bytes", Value::Int(total_bytes)),
        ("scanned_files", Value::Int(scanned)),
        ("error_count", Value::Int(errors)),
        (
            "warning",
            s("🚨 流氓软件深度清理：勾选授权后将杀进程、关服务/驱动、删计划任务/启动项/注册表残留并强删文件，不可恢复"),
        ),
    ])
}

pub fn rogue_cleanup_commands(item: &Value) -> Vec<Vec<String>> {
    let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let key = item.get("key").and_then(|v| v.as_str()).unwrap_or("");
    match kind {
        "service" | "driver" => vec![
            vec!["sc".into(), "stop".into(), name.into()],
            vec![
                "sc".into(),
                "config".into(),
                name.into(),
                "start=".into(),
                "disabled".into(),
            ],
            vec!["sc".into(), "delete".into(), name.into()],
        ],
        "task" => vec![
            vec!["schtasks".into(), "/End".into(), "/TN".into(), name.into()],
            vec![
                "schtasks".into(),
                "/Delete".into(),
                "/TN".into(),
                name.into(),
                "/F".into(),
            ],
        ],
        "registry" if !key.is_empty() => {
            vec![vec!["reg".into(), "delete".into(), key.into(), "/f".into()]]
        }
        "startup" if !key.is_empty() && !name.is_empty() => vec![vec![
            "reg".into(),
            "delete".into(),
            key.into(),
            "/v".into(),
            name.into(),
            "/f".into(),
        ]],
        _ => Vec::new(),
    }
}

pub fn do_rogue_cleanup(body: &Value) -> Value {
    do_rogue_cleanup_in(body, &core::data_dir(), None)
}

pub fn do_rogue_cleanup_in(body: &Value, data: &Path, runner: Option<Runner>) -> Value {
    if let Some(gate) = check_super_gates(body) {
        return err(gate);
    }
    let items = match body.get("items") {
        Some(Value::Arr(a)) if !a.is_empty() => a.clone(),
        _ => return err("没勾选任何流氓软件项，未执行"),
    };
    if items.len() > MAX_PATHS {
        return err("勾选项太多");
    }
    for i in &items {
        match i.get("kind").and_then(|v| v.as_str()) {
            Some("file" | "registry" | "service" | "driver" | "task" | "startup" | "process") => {}
            _ => return err(format!("未知勾选项 {:?}，未执行", i)),
        }
    }
    let force_kill = body
        .get("force_kill_processes")
        .map(|v| v.is_true())
        .unwrap_or(false);
    let admin = is_admin();
    let order = |k: &str| match k {
        "service" | "driver" => 0,
        "process" => 1,
        "task" => 2,
        "startup" => 3,
        "registry" => 4,
        _ => 5,
    };
    let mut items = items;
    items.sort_by_key(|i| order(i.get("kind").and_then(|v| v.as_str()).unwrap_or("")));
    if body.get("dry_run").map(|v| v.is_true()).unwrap_or(false) {
        let plan: Vec<Value> = items
            .iter()
            .map(|i| {
                let cmds = if i.get("kind").and_then(|v| v.as_str()) == Some("file") {
                    if cfg!(windows) {
                        trustedinstaller_commands(
                            i.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                        )
                    } else {
                        Vec::new()
                    }
                } else {
                    rogue_cleanup_commands(i)
                };
                Value::obj(vec![
                    ("item", i.clone()),
                    (
                        "commands",
                        Value::Arr(
                            cmds.into_iter()
                                .map(|c| Value::Arr(c.into_iter().map(Value::Str).collect()))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        return Value::obj(vec![
            ("plan", Value::Arr(plan)),
            ("dry_run", Value::Bool(true)),
            ("admin", Value::Bool(admin)),
            ("force_kill_processes", Value::Bool(force_kill)),
            (
                "warning",
                s("🚨 强卸流氓软件：杀进程/关服务驱动/删注册表残留/强删文件，不可恢复"),
            ),
        ]);
    }
    let _guard = match core::OP_LOCK.try_lock() {
        Ok(g) => g,
        Err(_) => return err("已有扫描/清理在进行，等它完成再试"),
    };
    if let Err(e) = fs::create_dir_all(data) {
        return err(format!("日志目录建不了: {}", e));
    }
    let log_path = data.join("rogue-cleanup.log");
    rotate_log(&log_path);
    let file = match fs::OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(f) => f,
        Err(e) => return err(format!("日志打不开: {}", e)),
    };
    let mut log = Logger { file };
    let (mut done, mut failed, mut killed_all) = (Vec::new(), Vec::new(), Vec::new());
    log.note(
        "ROGUE_BEGIN",
        &format!("items={} force_kill={} admin={}", items.len(), force_kill, admin),
        "",
    );
    for item in &items {
        let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let label = item
            .get("path")
            .or_else(|| item.get("name"))
            .or_else(|| item.get("key"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        match kind {
            "process" => {
                if !force_kill {
                    failed.push(Value::obj(vec![
                        ("item", item.clone()),
                        ("why", s("未勾选强制关闭占用进程")),
                    ]));
                    log.note("SKIP", "force_kill not granted", &label);
                    continue;
                }
                let pid = item.get("pid").and_then(|v| v.as_f64()).unwrap_or(0.0) as u32;
                let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let (ok, why) = kill_process(pid, name, runner);
                killed_all.push(Value::obj(vec![
                    ("pid", Value::Int(pid as i64)),
                    ("name", s(name)),
                    ("killed", Value::Bool(ok)),
                    ("why", s(&why)),
                ]));
                log.note(if ok { "KILL" } else { "KILL_FAIL" }, &why, &label);
                let entry = Value::obj(vec![("item", item.clone()), ("why", s(&why))]);
                if ok {
                    done.push(entry);
                } else {
                    failed.push(entry);
                }
            }
            "file" => {
                // Reuse super cleanup per file (same gates already passed).
                let sub_body = Value::obj(vec![
                    ("confirm", Value::Bool(true)),
                    ("super_grant", Value::Bool(true)),
                    ("second_confirm", Value::Bool(true)),
                    ("confirm_phrase", s(SUPER_PHRASE)),
                    ("force_kill_processes", Value::Bool(force_kill)),
                    (
                        "paths",
                        Value::Arr(vec![s(item
                            .get("path")
                            .and_then(|v| v.as_str())
                            .unwrap_or(""))]),
                    ),
                ]);
                // OP_LOCK already held here; call inner without re-locking
                // by dropping to direct force delete.
                let path = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let info = evaluate_super_path(path, Some(data));
                if !info.ok {
                    failed.push(Value::obj(vec![
                        ("item", item.clone()),
                        ("why", s(&info.reason)),
                    ]));
                    log.note("ROGUE_FILE_FAIL", &info.reason, &label);
                    continue;
                }
                let _ = sub_body;
                let (status, why, killed) =
                    force_delete_one(path, force_kill, runner, admin, &mut log);
                killed_all.extend(killed);
                if status == "deleted" {
                    done.push(Value::obj(vec![
                        ("item", item.clone()),
                        ("why", s("文件已强删")),
                    ]));
                    log.note("ROGUE_FILE_DEL", "", &label);
                } else {
                    failed.push(Value::obj(vec![
                        ("item", item.clone()),
                        ("why", s(&why)),
                    ]));
                    log.note("ROGUE_FILE_FAIL", &why, &label);
                }
            }
            _ => {
                if !cfg!(windows) && runner.is_none() {
                    failed.push(Value::obj(vec![
                        ("item", item.clone()),
                        ("why", s("非 Windows 环境未执行")),
                    ]));
                    log.note("SKIP", "non-windows", &label);
                    continue;
                }
                let mut item_ok = true;
                let mut whys = Vec::new();
                for cmd in rogue_cleanup_commands(item) {
                    let rc = match runner {
                        Some(r) => r(&cmd),
                        None => crate::hidden_process::command_argv(&cmd)
                            .output()
                            .map(|o| o.status.code().unwrap_or(-1))
                            .unwrap_or(-1),
                    };
                    log.note("CMD", &format!("{} rc={}", cmd.join(" "), rc), &label);
                    if rc != 0 && cmd.get(1).map(|x| x.as_str()) != Some("stop")
                        && cmd.get(1).map(|x| x.as_str()) != Some("/End")
                    {
                        item_ok = false;
                        whys.push(format!("{} rc={}", cmd.join(" "), rc));
                    }
                }
                let why_text = if whys.is_empty() {
                    "已清理".to_string()
                } else {
                    whys.join("; ")
                };
                let entry = Value::obj(vec![
                    ("item", item.clone()),
                    ("why", s(&why_text)),
                ]);
                if item_ok {
                    done.push(entry);
                } else {
                    failed.push(entry);
                }
            }
        }
    }
    log.note(
        "ROGUE_END",
        &format!("done={} failed={}", done.len(), failed.len()),
        "",
    );
    let _ = log.file.sync_all();
    let mut pairs = vec![
        ("done", Value::Arr(done)),
        ("failed", Value::Arr(failed.clone())),
        ("killed_processes", Value::Arr(killed_all)),
        ("log", s(&log_path.to_string_lossy())),
        ("admin", Value::Bool(admin)),
    ];
    if !failed.is_empty() {
        pairs.push((
            "hint",
            s("有项被自保护挡住（如 360 内核驱动）：先管理员提权重试；仍不行用安全模式/PE 清理脚本（生成后重启进安全模式执行），本工具不会假报已删"),
        ));
    }
    Value::obj(pairs)
}

// ---- Installed-software list + tick-to-deep-clean (user 2026-12-17) ----
pub fn safe_install_dir(p: &str) -> String {
    let raw = p.trim().trim_matches('"').trim_end_matches(['\\', '/']);
    let b = raw.as_bytes();
    if raw.len() < 4 || b.get(1) != Some(&b':')
        || !matches!(b.get(2), Some(b'\\') | Some(b'/')) {
        return String::new();
    }
    let norm = raw.to_lowercase();
    const SHARED: &[&str] = &["c:\\", "c:\\windows", "c:\\windows\\system32",
        "c:\\program files", "c:\\program files (x86)", "c:\\programdata",
        "c:\\users", "c:\\users\\public"];
    if SHARED.contains(&norm.as_str()) {
        return String::new();
    }
    if raw.replace('/', "\\").split('\\').filter(|x| !x.is_empty()).count() < 3 {
        return String::new();
    }
    raw.to_string()
}

pub fn software_keywords(sw: &Value) -> Vec<String> {
    let mut kws: Vec<String> = Vec::new();
    let loc = safe_install_dir(
        sw.get("install_location").and_then(|v| v.as_str()).unwrap_or(""));
    if let Some(base) = loc.replace('/', "\\").trim_end_matches('\\')
        .rsplit('\\').next() {
        if base.chars().count() >= 3 {
            kws.push(base.to_string());
        }
    }
    for field in ["name", "publisher"] {
        let text = sw.get(field).and_then(|v| v.as_str()).unwrap_or("");
        for tok in text.split(|c: char| !(c.is_alphanumeric())) {
            if tok.chars().count() >= 3 && !matches!(
                tok.to_lowercase().as_str(),
                "the" | "for" | "and" | "inc" | "ltd" | "llc" | "corp"
                | "version" | "microsoft" | "windows") {
                kws.push(tok.to_string());
            }
        }
    }
    let mut seen = HashSet::new();
    kws.retain(|k| seen.insert(k.to_lowercase()));
    kws.truncate(8);
    kws
}

pub fn do_installed_software(body: &Value) -> Value {
    if let Some(Value::Arr(snap)) = body.get("virtual_snapshot") {
        let items: Vec<Value> = snap.iter()
            .filter(|i| i.get("name").and_then(|v| v.as_str())
                .map(|n| !n.is_empty()).unwrap_or(false))
            .cloned().collect();
        let n = items.len() as i64;
        return Value::obj(vec![("software", Value::Arr(items)),
            ("count", Value::Int(n)), ("supported", Value::Bool(true))]);
    }
    #[cfg(not(windows))]
    {
        return Value::obj(vec![("software", Value::Arr(vec![])),
            ("count", Value::Int(0)), ("supported", Value::Bool(false)),
            ("reason", s("已装软件清单目前只支持 Windows 注册表"))]);
    }
    #[cfg(windows)]
    {
        use std::process::Stdio;
        let ps = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;$OutputEncoding=[System.Text.Encoding]::UTF8
$out=@()
$roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
foreach($r in $roots){Get-ItemProperty $r -ErrorAction SilentlyContinue|
 Where-Object{$_.DisplayName}|
 ForEach-Object{$out+=@{name=[string]$_.DisplayName;
  publisher=[string]$_.Publisher;version=[string]$_.DisplayVersion;
  size_kb=[int64]($_.EstimatedSize);install_date=[string]$_.InstallDate;
  install_location=[string]$_.InstallLocation;
  uninstall_string=[string]$_.UninstallString;
  display_icon=[string]$_.DisplayIcon;
  registry_key=($_.PSPath -replace '^Microsoft.PowerShell.Core\\Registry::','');
  system_component=[bool]($_.SystemComponent -eq 1)}}}
$out|Sort-Object name|ConvertTo-Json -Depth 3
"#;
        let out = crate::hidden_process::powershell()
            .args(["-Command", ps])
            .output();
        let text = match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            Err(e) => return Value::obj(vec![
                ("software", Value::Arr(vec![])), ("count", Value::Int(0)),
                ("supported", Value::Bool(true)),
                ("error", s(&format!("读取已装软件失败：{}", e)))]),
        };
        let parsed = crate::json::parse(text.trim().trim_start_matches('\u{feff}'))
            .unwrap_or(Value::Arr(vec![]));
        let raw = match parsed {
            Value::Arr(a) => a,
            v @ Value::Obj(_) => vec![v],
            _ => vec![],
        };
        let mut seen = HashSet::new();
        let mut items = Vec::new();
        for d in raw {
            let name = d.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.is_empty() { continue; }
            let key = format!("{}|{}|{}", name.to_lowercase(),
                d.get("version").and_then(|v| v.as_str()).unwrap_or(""),
                d.get("install_location").and_then(|v| v.as_str())
                    .unwrap_or("").to_lowercase());
            if seen.insert(key) {
                let mut d = d;
                let (icon_path, icon_index) = crate::software_icon::parse_icon_ref(
                    d.get("display_icon").and_then(|v| v.as_str()).unwrap_or(""),
                    d.get("install_location").and_then(|v| v.as_str()).unwrap_or(""),
                    d.get("uninstall_string").and_then(|v| v.as_str()).unwrap_or(""));
                if let Value::Obj(ref mut pairs) = d {
                    pairs.push(("icon_path".into(), Value::Str(icon_path)));
                    pairs.push(("icon_index".into(), Value::Int(icon_index as i64)));
                }
                items.push(d);
            }
        }
        let n = items.len() as i64;
        Value::obj(vec![("software", Value::Arr(items)),
            ("count", Value::Int(n)), ("supported", Value::Bool(true))])
    }
}

fn software_cleanup_items(sw_list: &[Value], body: &Value) -> Vec<Value> {
    let mut items: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |item: Value, items: &mut Vec<Value>| {
        let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let id = item.get("path").and_then(|v| v.as_str())
            .or_else(|| item.get("key").and_then(|v| v.as_str()))
            .or_else(|| item.get("name").and_then(|v| v.as_str()))
            .unwrap_or("");
        if seen.insert(format!("{}|{}", kind, id)) {
            items.push(item);
        }
    };
    for sw in sw_list {
        let name = sw.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(key) = sw.get("registry_key").and_then(|v| v.as_str()) {
            if !key.is_empty() {
                add(Value::obj(vec![("kind", s("registry")),
                    ("key", s(key)), ("name", s(name)),
                    ("detail", s("卸载注册表项"))]), &mut items);
            }
        }
        let loc = safe_install_dir(sw.get("install_location")
            .and_then(|v| v.as_str()).unwrap_or(""));
        if !loc.is_empty() && Path::new(&loc).is_dir() {
            let mut stack = vec![PathBuf::from(&loc)];
            while let Some(dir) = stack.pop() {
                if let Ok(rd) = fs::read_dir(&dir) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if audit::is_reparse(&p) { continue; }
                        if p.is_dir() { stack.push(p); continue; }
                        let size = e.metadata().map(|m| m.len() as i64)
                            .unwrap_or(0);
                        add(Value::obj(vec![("kind", s("file")),
                            ("path", s(&p.to_string_lossy())),
                            ("size", Value::Int(size)),
                            ("verdict", s("REVIEW")),
                            ("reason", s(&format!(
                                "安装目录文件（{}）", name)))]), &mut items);
                        if items.len() >= MAX_PATHS { return items; }
                    }
                }
            }
        }
        let kws = software_keywords(sw);
        if !kws.is_empty() {
            let others: Vec<Value> =
                if let Some(Value::Arr(snap)) = body.get("virtual_snapshot") {
                    snap.iter().filter(|i| {
                        i.get("kind").and_then(|v| v.as_str()).is_some()
                        && !match_keywords(&format!("{} {} {}",
                            i.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                            i.get("detail").and_then(|v| v.as_str()).unwrap_or(""),
                            i.get("key").and_then(|v| v.as_str()).unwrap_or("")),
                            &kws).is_empty()
                    }).cloned().collect()
                } else {
                    scan_rogue_windows(&kws)
                };
            for o in others {
                if o.get("kind").and_then(|v| v.as_str()) == Some("registry")
                    && o.get("key").and_then(|v| v.as_str())
                        != sw.get("registry_key").and_then(|v| v.as_str()) {
                    continue;
                }
                add(o, &mut items);
            }
        }
    }
    items
}

pub fn do_software_cleanup(body: &Value) -> Value {
    do_software_cleanup_in(body, &core::data_dir(), None)
}

pub fn do_software_cleanup_in(body: &Value, data: &Path,
                              runner: Option<Runner>) -> Value {
    if let Some(gate) = check_super_gates(body) {
        return err(gate);
    }
    let sw_list = match body.get("software") {
        Some(Value::Arr(a)) if !a.is_empty() && a.len() <= 200
            && a.iter().all(|x| x.get("name")
                .and_then(|v| v.as_str())
                .map(|n| !n.is_empty()).unwrap_or(false)) => a.clone(),
        _ => return err("没勾选任何软件，未执行"),
    };
    let items = software_cleanup_items(&sw_list, body);
    if items.is_empty() {
        return err("没找到可清理项（无注册表项/安装目录/残留），未执行");
    }
    let item_count = items.len() as i64;
    // Rebuild body with items for the rogue-cleanup executor.
    let mut pairs: Vec<(String, Value)> = match body {
        Value::Obj(p) => p.iter()
            .filter(|(k, _)| k != "items" && k != "software")
            .cloned().collect(),
        _ => vec![],
    };
    pairs.push(("items".to_string(), Value::Arr(items)));
    let mut result = do_rogue_cleanup_in(&Value::Obj(pairs), data, runner);
    if let Value::Obj(ref mut p) = result {
        p.push(("software".to_string(), Value::Arr(sw_list.iter()
            .map(|x| s(x.get("name").and_then(|v| v.as_str())
                .unwrap_or(""))).collect())));
        p.push(("item_count".to_string(), Value::Int(item_count)));
    }
    result
}
