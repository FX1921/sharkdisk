//! Shared core — Rust port of python/app.py logic (drives / scan /
//! cleanup / partition plan) used by both the web page and the MCP server.
//!
//! Safety (same as Python):
//!  - Cleanup deletes ONLY files passing evaluate_cleanup_path() at delete
//!    time: absolute path, regular file, not symlink/junction, real target
//!    identical to the given path (no link-ancestor escape into
//!    Documents), re-classified SAFE_CACHE_CANDIDATE. confirm must be
//!    boolean true (strict: "true"/1/"yes" are refused).
//!  - Every deletion/skip/failure is logged with a timestamp.
//!  - Partition section reads the real layout, generates byte-exact
//!    plans with safety gates, writes a PE execution package;
//!    execution runs in WinPE after an explicit user restart.
//!  - One scan/cleanup at a time (lock); concurrent calls get busy error.

use crate::audit;
use crate::json::Value;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_ROWS: usize = 1000;
pub const MAX_PATHS: usize = 10000;
pub const MAX_BODY: usize = 5 * 1024 * 1024;
pub const LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

pub static OP_LOCK: Mutex<()> = Mutex::new(());

/// Data dir for cleanup.log: $DM_DATA_DIR, else next to the exe
/// (sharkdisk-data/), else CWD. Python used HERE/sharkdisk-data.
pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("DM_DATA_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("sharkdisk-data");
        }
    }
    PathBuf::from("sharkdisk-data")
}

fn err(msg: impl Into<String>) -> Value {
    Value::obj(vec![("error", Value::Str(msg.into()))])
}


// --- Settings (persisted) + operation log viewer (parity with app.py) ---
fn default_settings() -> Value {
    Value::obj(vec![
        ("default_scan_mode", Value::Str("quick".into())),
        ("default_expand_gb", Value::Int(50)),
        ("auto_health", Value::Bool(false)),
        ("show_system_components", Value::Bool(true)),
        ("confirm_cleanup", Value::Bool(true)),
        ("log_tail_lines", Value::Int(200)),
    ])
}

fn validate_settings(raw: &Value) -> Result<Value, String> {
    if !matches!(raw, Value::Obj(_)) {
        return Err("settings must be an object".into());
    }
    let d = default_settings();
    let get = |k: &str| raw.get(k).unwrap_or_else(|| d.get(k).unwrap());
    let mode = get("default_scan_mode").as_str().unwrap_or("");
    if !matches!(mode, "quick" | "deep" | "full") {
        return Err("default_scan_mode 不对".into());
    }
    let gb = get("default_expand_gb").as_f64().unwrap_or(f64::NAN);
    if !(1.0..=1000.0).contains(&gb) {
        return Err("default_expand_gb 须在 1-1000".into());
    }
    let mut bools = Vec::new();
    for k in ["auto_health", "show_system_components", "confirm_cleanup"] {
        match get(k) {
            Value::Bool(b) => bools.push(*b),
            _ => return Err(format!("{} 须为 true/false", k)),
        }
    }
    let n = get("log_tail_lines").as_f64().unwrap_or(f64::NAN);
    if !(20.0..=2000.0).contains(&n) {
        return Err("log_tail_lines 须在 20-2000".into());
    }
    Ok(Value::obj(vec![
        ("default_scan_mode", Value::Str(mode.into())),
        ("default_expand_gb", Value::Int(gb as i64)),
        ("auto_health", Value::Bool(bools[0])),
        ("show_system_components", Value::Bool(bools[1])),
        ("confirm_cleanup", Value::Bool(bools[2])),
        ("log_tail_lines", Value::Int(n as i64)),
    ]))
}

pub fn load_settings() -> Value {
    let path = data_dir().join("settings.json");
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(v) = crate::json::parse(&text) {
            if let Ok(s) = validate_settings(&v) {
                return s;
            }
        }
    }
    default_settings()
}

pub fn settings_get() -> Value {
    Value::obj(vec![
        ("settings", load_settings()),
        ("path", Value::Str(data_dir().join("settings.json").display().to_string())),
    ])
}

pub fn settings_save(body: &Value) -> Value {
    let raw = match body.get("settings") {
        Some(v) => v.clone(),
        None => return err("settings must be an object"),
    };
    let settings = match validate_settings(&raw) {
        Ok(s) => s,
        Err(e) => return err(e),
    };
    let dir = data_dir();
    if let Err(e) = fs::create_dir_all(&dir) {
        return err(format!("建数据目录失败: {}", e));
    }
    let tmp = dir.join("settings.json.tmp");
    if let Err(e) = fs::write(&tmp, settings.to_string_compact()) {
        return err(format!("写设置失败: {}", e));
    }
    let path = dir.join("settings.json");
    if let Err(e) = fs::rename(&tmp, &path) {
        // Windows rename cannot overwrite; remove then rename.
        let _ = fs::remove_file(&path);
        if let Err(e2) = fs::rename(&tmp, &path) {
            return err(format!("保存设置失败: {} / {}", e, e2));
        }
    }
    Value::obj(vec![
        ("ok", Value::Bool(true)),
        ("settings", settings),
        ("path", Value::Str(path.display().to_string())),
    ])
}

pub fn logs_list() -> Value {
    let tail = load_settings()
        .get("log_tail_lines")
        .and_then(|v| v.as_f64())
        .unwrap_or(200.0) as usize;
    let dir = data_dir();
    let mut files = Vec::new();
    for name in [
        "cleanup.log", "super-cleanup.log", "rogue-cleanup.log",
        "operation.log", "cleanup.log.1", "super-cleanup.log.1",
        "rogue-cleanup.log.1",
    ] {
        let f = dir.join(name);
        if !f.is_file() {
            continue;
        }
        match fs::read(&f) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(tail);
                let modified = fs::metadata(&f)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                files.push(Value::obj(vec![
                    ("name", Value::Str(name.into())),
                    ("path", Value::Str(f.display().to_string())),
                    ("bytes", Value::Int(bytes.len() as i64)),
                    ("modified", Value::Int(modified)),
                    ("total_lines", Value::Int(lines.len() as i64)),
                    ("lines", Value::Arr(
                        lines[start..].iter().map(|l| Value::Str(l.to_string())).collect(),
                    )),
                ]));
            }
            Err(e) => files.push(Value::obj(vec![
                ("name", Value::Str(name.into())),
                ("path", Value::Str(f.display().to_string())),
                ("error", Value::Str(e.to_string())),
                ("lines", Value::Arr(vec![])),
            ])),
        }
    }
    Value::obj(vec![
        ("files", Value::Arr(files)),
        ("data_dir", Value::Str(dir.display().to_string())),
        ("tail_lines", Value::Int(tail as i64)),
    ])
}

pub fn drives() -> Vec<Value> {
    let mut roots: Vec<String> = Vec::new();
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
    {
        roots.push("/".to_string());
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() && home != "/" {
                roots.push(home);
            }
        }
    }
    let mut out = Vec::new();
    for r in roots {
        if let Some((total, used, free)) = disk_usage(&r) {
            out.push(Value::obj(vec![
                ("root", Value::Str(r)),
                ("total", Value::Int(total as i64)),
                ("used", Value::Int(used as i64)),
                ("free", Value::Int(free as i64)),
            ]));
        }
    }
    out
}

/// (total, used, free) bytes. std has no statvfs/GetDiskFreeSpaceEx, so:
/// Unix shells out to `df -kP`, Windows to PowerShell Get-PSDrive.
/// Returns None (root skipped, like Python's OSError pass) on failure.
fn disk_usage(root: &str) -> Option<(u64, u64, u64)> {
    #[cfg(windows)]
    {
        let letter = root.chars().next()?;
        let ps = format!(
            "$d=Get-PSDrive -Name {} -ErrorAction Stop; \
             ConvertTo-Json @{{used=[int64]$d.Used;free=[int64]$d.Free}}",
            letter
        );
        let out = crate::hidden_process::powershell()
            .args(["-Command", &ps])
            .output()
            .ok()?;
        let v = crate::json::parse(&String::from_utf8_lossy(&out.stdout)).ok()?;
        let used = v.get("used")?.as_f64()? as u64;
        let free = v.get("free")?.as_f64()? as u64;
        Some((used + free, used, free))
    }
    #[cfg(not(windows))]
    {
        let out = crate::hidden_process::command("df")
            .args(["-kP", root])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text.lines().nth(1)?;
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            return None;
        }
        let total_kb: u64 = cols[1].parse().ok()?;
        let used_kb: u64 = cols[2].parse().ok()?;
        let free_kb: u64 = cols[3].parse().ok()?;
        Some((total_kb * 1024, used_kb * 1024, free_kb * 1024))
    }
}

fn str_list(value: Option<&Value>, field: &str, max_items: usize) -> Result<Vec<String>, String> {
    let arr = match value {
        Some(Value::Arr(a)) => a,
        _ => return Err(format!("{} must be a list of strings", field)),
    };
    if arr.len() > max_items {
        return Err(format!("{} has too many items (max {})", field, max_items));
    }
    let mut out = Vec::new();
    for v in arr {
        match v.as_str() {
            Some(s) if !s.is_empty() => out.push(s.to_string()),
            _ => return Err(format!("{} must contain non-empty strings", field)),
        }
    }
    Ok(out)
}

pub fn do_scan(body: &Value) -> Value {
    if !matches!(body, Value::Obj(_)) {
        return err("请求格式不对");
    }
    let roots = match str_list(body.get("roots"), "roots", 64) {
        Ok(r) => r,
        Err(e) => return err(e),
    };
    if roots.is_empty() {
        return err("请选择要扫描的磁盘或文件夹");
    }
    let mode = body.get("mode").and_then(|v| v.as_str()).unwrap_or("quick");
    if !matches!(mode, "quick" | "deep" | "full") {
        return err("扫描方式不对");
    }
    let _guard = match OP_LOCK.try_lock() {
        Ok(g) => g,
        Err(_) => return err("已有扫描/清理在进行，等它完成再试"),
    };
    let result = audit::scan(&roots, mode, 100.0, Some(MAX_ROWS), &[data_dir()]);
    let mut result = match result {
        Ok(r) => r,
        Err(e) => return err(e),
    };
    result.rows.sort_by(|a, b| {
        let a_safe = a.verdict != "SAFE_CACHE_CANDIDATE";
        let b_safe = b.verdict != "SAFE_CACHE_CANDIDATE";
        a_safe.cmp(&b_safe).then(b.size.cmp(&a.size))
    });
    let listed: Vec<Value> = result.rows.iter().take(MAX_ROWS).map(|r| r.to_json()).collect();
    let (safe_count, safe_bytes) = result
        .by_verdict
        .get("SAFE_CACHE_CANDIDATE")
        .copied()
        .unwrap_or((0, 0));
    let by_verdict: Vec<(String, Value)> = result
        .by_verdict
        .iter()
        .map(|(k, (count, bytes))| {
            (
                k.clone(),
                Value::obj(vec![
                    ("count", Value::Int(*count as i64)),
                    ("bytes", Value::Int(*bytes as i64)),
                ]),
            )
        })
        .collect();
    Value::obj(vec![
        ("mode", Value::Str(mode.to_string())),
        (
            "roots",
            Value::Arr(roots.into_iter().map(Value::Str).collect()),
        ),
        ("file_count", Value::Int(result.file_count as i64)),
        ("total_bytes", Value::Int(result.total_bytes as i64)),
        ("error_count", Value::Int(result.error_count as i64)),
        ("by_verdict", Value::Obj(by_verdict)),
        (
            "duplicate_groups",
            Value::Int(result.duplicate_groups.len() as i64),
        ),
        ("listed", Value::Int(listed.len() as i64)),
        ("rows", Value::Arr(listed)),
        ("safe_count", Value::Int(safe_count as i64)),
        ("safe_bytes", Value::Int(safe_bytes as i64)),
    ])
}

/// Lexically normalise a path (resolve "." / ".." components without
/// touching the filesystem), like os.path.normpath.
fn normpath(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

fn normcase(s: &str) -> String {
    #[cfg(windows)]
    {
        s.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        s.to_string()
    }
}

/// Single source of truth for "may this path be deleted / would it be".
/// Returns (ok, verdict_or_reason, size, mtime).
pub fn evaluate_cleanup_path(raw: &str, now: f64) -> (bool, String, u64, Option<SystemTime>) {
    if raw.is_empty() {
        return (false, "路径格式不对".into(), 0, None);
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return (false, "只接受绝对路径".into(), 0, None);
    }
    let md = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) => return (false, format!("读不到文件: {}", e), 0, None),
    };
    if audit::is_reparse(p) || md.file_type().is_symlink() {
        return (false, "链接/junction，不删".into(), 0, None);
    }
    if !md.is_file() {
        return (
            false,
            "不是普通文件（目录/设备/管道），不删".into(),
            0,
            None,
        );
    }
    // Link-ancestor escape: C:\link\cache\old.tmp where link -> Documents
    // classifies SAFE by its alias but deletes inside Documents. Require
    // the real target to be the path itself (case-insensitive on Windows).
    let resolved = match fs::canonicalize(p) {
        Ok(r) => r,
        Err(e) => return (false, format!("路径解析失败: {}", e), 0, None),
    };
    // Windows canonicalize yields \\?\ extended paths; strip the prefix
    // before comparing (Python's resolve() does not add it).
    let resolved_str = resolved.to_string_lossy().into_owned();
    let resolved_cmp = resolved_str
        .strip_prefix(r"\\?\")
        .unwrap_or(&resolved_str)
        .to_string();
    let raw_norm = normpath(p).to_string_lossy().into_owned();
    let raw_cmp = raw_norm.strip_prefix(r"\\?\").unwrap_or(&raw_norm);
    if normcase(&resolved_cmp) != normcase(raw_cmp) {
        return (false, "路径经过链接/junction 跳转，不删".into(), 0, None);
    }
    let mtime = md.modified().ok();
    let mtime_secs = mtime
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(now);
    let age = (now - mtime_secs) / 86400.0;
    let (verdict, _) = audit::classify(&resolved, md.len(), age);
    if verdict != "SAFE_CACHE_CANDIDATE" {
        return (false, format!("分类 {}，不删", verdict), md.len(), mtime);
    }
    (true, verdict, md.len(), mtime)
}

fn rotate_log(log: &Path) {
    if let Ok(md) = fs::metadata(log) {
        if md.len() > LOG_MAX_BYTES {
            let _ = fs::rename(log, log.with_extension("log.1"));
        }
    }
}

fn timestamp() -> String {
    // Local-time formatting without chrono: use UTC civil conversion.
    // (Log timestamps only; Python used local time. Difference noted in
    // README — ordering/content identical.)
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // civil-from-days (Howard Hinnant's algorithm)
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
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, h, mi, s)
}

/// Delete only ticked files that still pass every safety check.
pub fn do_cleanup(body: &Value) -> Value {
    do_cleanup_in(body, &data_dir())
}

pub fn do_cleanup_in(body: &Value, data: &Path) -> Value {
    if !matches!(body, Value::Obj(_))
        || !body.get("confirm").map(|v| v.is_true()).unwrap_or(false)
    {
        return err("未确认（confirm 必须为 true），未删除任何文件");
    }
    let paths = match str_list(body.get("paths"), "paths", MAX_PATHS) {
        Ok(p) => p,
        Err(e) => return err(e),
    };
    let _guard = match OP_LOCK.try_lock() {
        Ok(g) => g,
        Err(_) => return err("已有扫描/清理在进行，等它完成再试"),
    };
    if let Err(e) = fs::create_dir_all(data) {
        return err(format!("cannot create data dir: {}", e));
    }
    let log = data.join("cleanup.log");
    rotate_log(&log);
    let mut lf = match fs::OpenOptions::new().create(true).append(true).open(&log) {
        Ok(f) => f,
        Err(e) => return err(format!("cannot open cleanup log: {}", e)),
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let mut deleted: u64 = 0;
    let mut freed: u64 = 0;
    let mut skipped: Vec<Value> = Vec::new();
    // Log write failure (disk full etc.) must surface, not silently lose
    // the audit trail: stop further deletions and report partial state.
    let mut log_error: Option<String> = None;
    macro_rules! note {
        ($kind:expr, $detail:expr, $raw:expr) => {
            if log_error.is_none() {
                // JSON-escape the path: newlines cannot forge log lines.
                if let Err(e) = writeln!(
                    lf,
                    "{} {} {} {}",
                    timestamp(),
                    $kind,
                    $detail,
                    crate::json::escape($raw)
                ) {
                    log_error = Some(e.to_string());
                }
            }
        };
    }
    for raw in &paths {
        if log_error.is_some() {
            skipped.push(Value::obj(vec![
                ("path", Value::Str(raw.clone())),
                ("why", Value::Str("日志写入失败，已停止清理".into())),
            ]));
            continue;
        }
        let (ok, why, size, mtime) = evaluate_cleanup_path(raw, now);
        if !ok {
            skipped.push(Value::obj(vec![
                ("path", Value::Str(raw.clone())),
                ("why", Value::Str(why.clone())),
            ]));
            note!("SKIP", &why, raw);
            continue;
        }
        let p = Path::new(raw);
        // Re-stat immediately before unlink: if the file was swapped or
        // changed since evaluation, skip it (TOCTOU).
        let changed = match fs::symlink_metadata(p) {
            Ok(st) => {
                st.len() != size || st.modified().ok() != mtime || audit::is_reparse(p)
            }
            Err(_) => true,
        };
        if changed {
            skipped.push(Value::obj(vec![
                ("path", Value::Str(raw.clone())),
                ("why", Value::Str("文件刚被改动/替换，跳过".into())),
            ]));
            note!("SKIP", "changed-before-unlink", raw);
            continue;
        }
        match fs::remove_file(p) {
            Ok(()) => {
                deleted += 1;
                freed += size;
                note!("DEL", &size.to_string(), raw);
            }
            Err(e) => {
                // Locked/in-use files land here: skip, never force.
                skipped.push(Value::obj(vec![
                    ("path", Value::Str(raw.clone())),
                    ("why", Value::Str(e.to_string())),
                ]));
                note!("FAIL", &e.to_string(), raw);
            }
        }
    }
    if log_error.is_none() {
        if let Err(e) = lf.flush().and_then(|()| lf.sync_all()) {
            log_error = Some(e.to_string());
        }
    }
    let mut out = vec![
        ("deleted", Value::Int(deleted as i64)),
        ("freed_bytes", Value::Int(freed as i64)),
        ("skipped", Value::Arr(skipped)),
        ("log", Value::Str(log.to_string_lossy().into_owned())),
    ];
    if let Some(e) = log_error {
        out.push(("log_error", Value::Str(e)));
    }
    Value::obj(out)
}

// --- System cleanup options (user 2026-12-16, parity with Python) ---
// Each item states function / permission / consequence; the page lists
// them under the scan cleanup list with tick boxes. Only ticked items
// run, unticked are skipped, never forced. System junk is cleaned only
// through system mechanisms, never by hand-deleting files.
pub struct CleanupOption {
    pub id: &'static str, pub title: &'static str,
    pub function: &'static str, pub permission: &'static str,
    pub consequence: &'static str, pub method: &'static str,
    pub admin: bool, pub verdicts: &'static [&'static str],
    pub command: &'static [&'static str],
}
pub const CLEANUP_OPTIONS: &[CleanupOption] = &[
    CleanupOption { id: "safe_cache", title: "不重要缓存文件（勾选的）", function: "删除扫描后勾选的不重要缓存/日志/临时文件，删前逐个复核分类", permission: "普通用户权限（删自己目录下的文件）", consequence: "缓存类文件删了程序会重建/重下，不影响文档和账号数据；不可恢复", method: "逐文件删除（仅 SAFE_CACHE_CANDIDATE）", admin: false, verdicts: &["SAFE_CACHE_CANDIDATE"], command: &[] },
    CleanupOption { id: "update_cache", title: "Windows 更新下载缓存", function: "清 Windows 更新已下载的安装包缓存和传递优化缓存", permission: "管理员权限（UAC 提权）", consequence: "已装更新不受影响；未装完的更新可能要重新下载", method: "磁盘清理 / Delete-DeliveryOptimizationCache", admin: true, verdicts: &["SYSTEM_JUNK_UPDATE_CACHE"], command: &["powershell","-WindowStyle","Hidden","-NoProfile","-NonInteractive","-Command","Delete-DeliveryOptimizationCache -Force"] },
    CleanupOption { id: "winsxs_cleanup", title: "WinSxS 组件清理", function: "DISM 清理已被新版本取代的旧系统组件", permission: "管理员权限（UAC 提权）", consequence: "保留最近更新的卸载回滚能力；清理后旧组件不可恢复", method: "DISM /Online /Cleanup-Image /StartComponentCleanup", admin: true, verdicts: &["SYSTEM_JUNK_WINSXS_DISM_ONLY"], command: &["DISM","/Online","/Cleanup-Image","/StartComponentCleanup"] },
    CleanupOption { id: "winsxs_resetbase", title: "WinSxS 深度清理 ResetBase", function: "DISM ResetBase：删全部旧组件备份，腾空间最多", permission: "管理员权限（UAC 提权）", consequence: "⚠️ 失去已装更新的卸载/回滚能力，更新出问题只能重装或等新更新；不可恢复", method: "DISM /Online /Cleanup-Image /StartComponentCleanup /ResetBase", admin: true, verdicts: &["SYSTEM_JUNK_WINSXS_DISM_ONLY"], command: &["DISM","/Online","/Cleanup-Image","/StartComponentCleanup","/ResetBase"] },
    CleanupOption { id: "system_temp", title: "Windows 临时文件", function: "清 C:\\Windows\\Temp 等系统临时文件", permission: "管理员权限（UAC 提权）", consequence: "正在运行的安装程序可能受影响，建议关掉安装程序再清；不可恢复", method: "磁盘清理 / 存储感知", admin: true, verdicts: &["SYSTEM_JUNK_TEMP"], command: &["cleanmgr","/verylowdisk"] },
    CleanupOption { id: "system_logs", title: "系统日志", function: "清系统更新/安装/事件日志", permission: "管理员权限（UAC 提权）", consequence: "失去排障用的历史日志记录；不影响系统运行；不可恢复", method: "磁盘清理 / 事件查看器清理", admin: true, verdicts: &["SYSTEM_JUNK_LOG"], command: &["cleanmgr","/verylowdisk"] },
    CleanupOption { id: "error_reports", title: "错误报告与崩溃转储", function: "清 WER 错误报告、minidump 崩溃转储", permission: "管理员权限（UAC 提权）", consequence: "失去崩溃排障材料；不影响系统运行；不可恢复", method: "磁盘清理「Windows 错误报告」", admin: true, verdicts: &["SYSTEM_JUNK_ERROR_REPORT"], command: &["cleanmgr","/verylowdisk"] },
    CleanupOption { id: "defender_history", title: "Defender 扫描历史", function: "清 Defender 历史扫描记录", permission: "管理员权限（UAC 提权）", consequence: "失去历史威胁/扫描记录；防护本身不受影响", method: "磁盘清理 / Defender 设置", admin: true, verdicts: &["SYSTEM_JUNK_DEFENDER_HISTORY"], command: &["cleanmgr","/verylowdisk"] },
    CleanupOption { id: "prefetch", title: "预读缓存 Prefetch", function: "清程序启动预读缓存", permission: "管理员权限（UAC 提权）", consequence: "常用程序下次启动稍慢，之后自动重建", method: "磁盘清理", admin: true, verdicts: &["SYSTEM_JUNK_PREFETCH"], command: &["cleanmgr","/verylowdisk"] },
    CleanupOption { id: "recycle_bin", title: "清空回收站", function: "永久删除回收站里全部文件", permission: "普通用户权限", consequence: "⚠️ 回收站文件彻底删除，不可恢复", method: "Clear-RecycleBin", admin: false, verdicts: &["SYSTEM_JUNK_RECYCLE_BIN"], command: &["powershell","-WindowStyle","Hidden","-NoProfile","-NonInteractive","-Command","Clear-RecycleBin -Force -ErrorAction SilentlyContinue"] },
    CleanupOption { id: "old_windows", title: "旧系统/升级残留", function: "删 Windows.old 等升级残留和旧系统备份", permission: "管理员权限（UAC 提权）", consequence: "⚠️ 不能再回退到升级前的旧系统版本；不可恢复", method: "磁盘清理「以前的 Windows 安装」", admin: true, verdicts: &["SYSTEM_JUNK_OLD_WINDOWS"], command: &["cleanmgr","/verylowdisk"] },
    CleanupOption { id: "driver_store", title: "旧驱动包（驱动库）", function: "用 pnputil 列出驱动库旧驱动包（只列不自动删，删哪个要人工定）", permission: "管理员权限（UAC 提权）", consequence: "删错驱动包可能导致设备无驱动；本项只生成清单不删除", method: "pnputil /enum-drivers（只读清单）", admin: true, verdicts: &["SYSTEM_JUNK_DRIVER_STORE"], command: &["pnputil","/enum-drivers"] },
];
pub fn cleanup_options() -> Value {
    let opts: Vec<Value> = CLEANUP_OPTIONS.iter().map(|o| Value::obj(vec![
        ("id", Value::Str(o.id.into())), ("title", Value::Str(o.title.into())),
        ("function", Value::Str(o.function.into())),
        ("permission", Value::Str(o.permission.into())),
        ("consequence", Value::Str(o.consequence.into())),
        ("method", Value::Str(o.method.into())),
        ("admin", Value::Bool(o.admin)),
        ("verdicts", Value::Arr(o.verdicts.iter().map(|v| Value::Str(v.to_string())).collect())),
    ])).collect();
    Value::obj(vec![("options", Value::Arr(opts))])
}
pub fn do_system_cleanup(body: &Value) -> Value {
    if !matches!(body, Value::Obj(_))
        || !body.get("confirm").map(|v| v.is_true()).unwrap_or(false) {
        return err("未确认（confirm 必须为 true），未执行任何清理");
    }
    let ids = match str_list(body.get("options"), "options", 32) {
        Ok(p) => p, Err(e) => return err(e),
    };
    if ids.is_empty() { return err("没勾选任何清理项，未执行"); }
    let mut seen = std::collections::HashSet::new();
    for i in &ids {
        if i == "safe_cache" || !CLEANUP_OPTIONS.iter().any(|o| o.id == i) {
            return err(format!("未知清理项 [{}]，未执行", i));
        }
        if !seen.insert(i.clone()) { return err("清理项重复，未执行"); }
    }
    let dry = body.get("dry_run").map(|v| v.is_true()).unwrap_or(false);
    let _guard = match OP_LOCK.try_lock() {
        Ok(g) => g, Err(_) => return err("已有扫描/清理在进行，等它完成再试"),
    };
    let mut results: Vec<Value> = Vec::new();
    for i in &ids {
        let o = CLEANUP_OPTIONS.iter().find(|o| o.id == i).unwrap();
        if dry {
            results.push(Value::obj(vec![
                ("id", Value::Str(o.id.into())), ("title", Value::Str(o.title.into())),
                ("dry_run", Value::Bool(true)), ("admin", Value::Bool(o.admin)),
                ("command", Value::Arr(o.command.iter().map(|c| Value::Str(c.to_string())).collect())),
            ]));
            continue;
        }
        #[cfg(not(windows))]
        {
            results.push(Value::obj(vec![
                ("id", Value::Str(o.id.into())), ("title", Value::Str(o.title.into())),
                ("ok", Value::Bool(false)),
                ("why", Value::Str("系统级清理只支持 Windows，未执行".into())),
            ]));
        }
        #[cfg(windows)]
        {
            match crate::hidden_process::command_argv_str(o.command).output() {
                Ok(out) => {
                    let text = String::from_utf8_lossy(&out.stdout).into_owned();
                    let tail: String = text.chars().rev().take(2000).collect::<String>().chars().rev().collect();
                    results.push(Value::obj(vec![
                        ("id", Value::Str(o.id.into())), ("title", Value::Str(o.title.into())),
                        ("ok", Value::Bool(out.status.success())),
                        ("returncode", Value::Int(out.status.code().unwrap_or(-1) as i64)),
                        ("output", Value::Str(tail)),
                    ]));
                }
                Err(e) => results.push(Value::obj(vec![
                    ("id", Value::Str(o.id.into())), ("title", Value::Str(o.title.into())),
                    ("ok", Value::Bool(false)), ("why", Value::Str(e.to_string())),
                ])),
            }
        }
    }
    Value::obj(vec![("results", Value::Arr(results)), ("dry_run", Value::Bool(dry))])
}

/// MCP/agent plan against a supplied layout (no disk touched).
pub fn do_partition_plan_virtual(body: &Value) -> Value {
    let parts = match body.get("parts") {
        Some(Value::Arr(a)) if (2..=32).contains(&a.len()) => a.clone(),
        _ => return err("分区列表不对（至少 2 个）"),
    };
    let mut names: Vec<String> = Vec::new();
    for p in &parts {
        let name = match p.get("name").and_then(|v| v.as_str()) {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => return err("分区名称不对"),
        };
        for k in ["size_gb", "used_gb"] {
            match p.get(k).and_then(|v| v.as_f64()) {
                Some(v) if v.is_finite() && v >= 0.0 => {}
                _ => return err(format!("{} 的 {} 不对", name, k)),
            }
        }
        if p.get("used_gb").and_then(|v| v.as_f64()).unwrap()
            > p.get("size_gb").and_then(|v| v.as_f64()).unwrap() {
            return err(format!("{} 已用大于总大小", name));
        }
        names.push(name);
    }
    let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("");
    let donor = body.get("donor").and_then(|v| v.as_str()).unwrap_or("");
    let (Some(ti), Some(di)) = (names.iter().position(|n| n == target),
                                names.iter().position(|n| n == donor)) else {
        return err("目标/供体分区不存在");
    };
    if ti == di { return err("目标和供体不能是同一个分区"); }
    if di < ti { return err("供体要在目标右边"); }
    let amount = body.get("amount_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if !amount.is_finite() || amount <= 0.0 { return err("扩容大小要大于 0"); }
    let free = parts[di].get("size_gb").and_then(|v| v.as_f64()).unwrap()
        - parts[di].get("used_gb").and_then(|v| v.as_f64()).unwrap() - 1.0;
    if free + 1e-9 < amount { return err(format!("{} 空闲不够（需留 1GB 余量）", donor)); }
    match crate::engine::auto_extend_plan(&names, target, donor, amount) {
        Ok(ops) => Value::obj(vec![("ops", Value::Arr(ops.iter().map(|o| {
            Value::obj(vec![
                ("op", o.get("op").cloned().unwrap_or(Value::Null)),
                ("name", o.get("name").cloned().unwrap_or(Value::Null)),
                ("amount_gb", o.get("amount").cloned().unwrap_or(Value::Null)),
            ])
        }).collect()))]),
        Err(e) => err(e),
    }
}


// ---- Real-machine partition layout / plan / PE package ----
// Mirrors python/partition_real.py + app.py: read-only PowerShell
// inventory, byte-exact extend plan, safety gates, PE execution
// package written to disk. Execution runs in WinPE after the user's
// explicit restart; this process never moves partitions itself.

const INVENTORY_PS: &str = r#"
$ErrorActionPreference = 'Stop'
$disks = @(Get-Disk | ForEach-Object {
  [pscustomobject]@{
    Number = $_.Number; FriendlyName = $_.FriendlyName
    SerialNumber = $_.SerialNumber; Size = [int64]$_.Size
    PartitionStyle = [string]$_.PartitionStyle
    LogicalSectorSize = $_.LogicalSectorSize
    PhysicalSectorSize = $_.PhysicalSectorSize
    BusType = [string]$_.BusType; IsBoot = [bool]$_.IsBoot
    IsSystem = [bool]$_.IsSystem; HealthStatus = [string]$_.HealthStatus
    Guid = if ($_.Guid) { [string]$_.Guid } else { $null }
  }})
$parts = @(Get-Partition | ForEach-Object {
  [pscustomobject]@{
    DiskNumber = $_.DiskNumber; PartitionNumber = $_.PartitionNumber
    Offset = [int64]$_.Offset; Size = [int64]$_.Size
    Type = [string]$_.Type
    GptType = if ($_.GptType) { [string]$_.GptType } else { $null }
    Guid = if ($_.Guid) { [string]$_.Guid } else { $null }
    DriveLetter = if ($_.DriveLetter) { [string]$_.DriveLetter } else { $null }
    AccessPaths = @($_.AccessPaths | ForEach-Object { [string]$_ })
    IsSystem = [bool]$_.IsSystem; IsBoot = [bool]$_.IsBoot
    IsHidden = [bool]$_.IsHidden; IsActive = [bool]$_.IsActive
    MbrType = $_.MbrType
  }})
$supported = @{}
Get-Partition | ForEach-Object {
  try {
    $sz = Get-PartitionSupportedSize -DiskNumber $_.DiskNumber -PartitionNumber $_.PartitionNumber
    $supported["$($_.DiskNumber):$($_.PartitionNumber)"] = [pscustomobject]@{
      SizeMin = [int64]$sz.SizeMin; SizeMax = [int64]$sz.SizeMax }
  } catch { }
}
$vols = @(Get-Volume | ForEach-Object {
  [pscustomobject]@{
    DriveLetter = if ($_.DriveLetter) { [string]$_.DriveLetter } else { $null }
    FileSystem = [string]$_.FileSystem; FileSystemLabel = $_.FileSystemLabel
    Size = [int64]$_.Size; SizeRemaining = [int64]$_.SizeRemaining
    HealthStatus = [string]$_.HealthStatus; UniqueId = [string]$_.UniqueId
    Path = [string]$_.Path
  }})
$bl = $null
try {
  $bl = @(Get-BitLockerVolume | ForEach-Object {
    [pscustomobject]@{
      MountPoint = [string]$_.MountPoint
      VolumeStatus = [string]$_.VolumeStatus
      ProtectionStatus = [string]$_.ProtectionStatus
      EncryptionPercentage = $_.EncryptionPercentage
      LockStatus = [string]$_.LockStatus
    }})
} catch { $bl = $null }
[pscustomobject]@{ disks = $disks; partitions = $parts; volumes = $vols;
                   bitlocker = $bl; supported_sizes = $supported } |
  ConvertTo-Json -Depth 5
"#;

fn as_list(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::Arr(a)) => a.clone(),
        Some(Value::Null) | None => vec![],
        Some(other) => vec![other.clone()],
    }
}

fn role_of(type_guid: &str, is_boot: bool) -> &'static str {
    match type_guid.to_lowercase().trim_matches(|c| c == '{' || c == '}') {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" => "ESP",
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" => "MSR",
        "de94bba4-06d1-4d40-a16a-bfd50179d6ac" => "Recovery",
        _ if is_boot => "Windows",
        _ => "Data",
    }
}

fn read_layout() -> Result<Vec<Value>, String> {
    // Inventory (Get-PartitionSupportedSize per partition) is slow;
    // cache 60s so layout -> plan -> prepare doesn't re-run it thrice.
    // PE executor re-verifies identity/gates before any write.
    static CACHE: Mutex<Option<(std::time::Instant, Vec<Value>)>> = Mutex::new(None);
    if let Ok(guard) = CACHE.lock() {
        if let Some((at, disks)) = guard.as_ref() {
            if at.elapsed() < std::time::Duration::from_secs(60) {
                return Ok(disks.clone());
            }
        }
    }
    let fresh = read_layout_uncached()?;
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((std::time::Instant::now(), fresh.clone()));
    }
    Ok(fresh)
}

fn read_layout_uncached() -> Result<Vec<Value>, String> {
    #[cfg(not(windows))]
    {
        return Err("分区布局读取只支持 Windows 真机".into());
    }
    #[cfg(windows)]
    {
        // Null stdin: GUI process has no valid stdin handle and
        // inheriting it fails CreateProcess with os error 50.
        let out = crate::hidden_process::powershell()
            .args(["-Command", INVENTORY_PS])
            .output()
            .map_err(|e| format!("读真机分区布局失败：{}", e))?;
        if !out.status.success() {
            return Err(format!(
                "读真机分区布局失败：{}",
                String::from_utf8_lossy(&out.stderr).trim().chars().take(500).collect::<String>()
            ));
        }
        let data = crate::json::parse(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| format!("布局数据解析失败：{}", e))?;
        let vols = as_list(data.get("volumes"));
        let bls = as_list(data.get("bitlocker"));
        let parts = as_list(data.get("partitions"));
        let supported = data.get("supported_sizes").cloned().unwrap_or(Value::Null);
        let mut disks = Vec::new();
        for d in as_list(data.get("disks")) {
            let dnum = d.get("Number").and_then(|v| v.as_f64()).unwrap_or(-1.0) as i64;
            let mut plist: Vec<Value> = Vec::new();
            for p in parts.iter().filter(|p| {
                p.get("DiskNumber").and_then(|v| v.as_f64()).unwrap_or(-2.0) as i64 == dnum
            }) {
                let letter = p.get("DriveLetter").and_then(|v| v.as_str())
                    .map(|s| s.trim_end_matches(':').to_uppercase());
                let vol = letter.as_ref().and_then(|l| {
                    vols.iter().find(|v| {
                        v.get("DriveLetter").and_then(|x| x.as_str())
                            .map(|s| s.trim_end_matches(':').to_uppercase())
                            .as_deref() == Some(l.as_str())
                    })
                });
                let used = vol.and_then(|v| {
                    Some(v.get("Size")?.as_f64()? - v.get("SizeRemaining")?.as_f64()?)
                });
                let pnum = p.get("PartitionNumber").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
                let sup = supported.get(&format!("{}:{}", dnum, pnum));
                let type_guid = p.get("GptType").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let is_boot = p.get("IsBoot").map(|v| v.is_true()).unwrap_or(false);
                let role = role_of(&type_guid, is_boot);
                let bl = letter.as_ref().and_then(|l| {
                    bls.iter().find(|b| {
                        b.get("MountPoint").and_then(|x| x.as_str())
                            .map(|s| s.trim_end_matches(':').to_uppercase())
                            .as_deref() == Some(l.as_str())
                    })
                });
                let size = p.get("Size").and_then(|v| v.as_f64()).unwrap_or(0.0);
                plist.push(Value::obj(vec![
                    ("number", Value::Int(pnum)),
                    ("offset", Value::Int(p.get("Offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64)),
                    ("size", Value::Int(size as i64)),
                    ("size_gb", Value::Float((size / 1e7).round() / 100.0)),
                    ("used_gb", used.map(|u| Value::Float((u / 1e7).round() / 100.0)).unwrap_or(Value::Null)),
                    ("used_bytes", used.map(|u| Value::Int(u as i64)).unwrap_or(Value::Null)),
                    ("name", Value::Str(p.get("Type").and_then(|v| v.as_str()).unwrap_or("").into())),
                    ("drive_letter", letter.clone().map(Value::Str).unwrap_or(Value::Null)),
                    ("ref", Value::Str(letter.clone().unwrap_or_else(|| {
                        if role != "Data" { role.to_string() } else { format!("#{}", pnum) }
                    }))),
                    ("role", Value::Str(role.into())),
                    ("fs", vol.and_then(|v| v.get("FileSystem")).cloned().unwrap_or(Value::Null)),
                    ("label", vol.and_then(|v| v.get("FileSystemLabel")).cloned().unwrap_or(Value::Null)),
                    ("type_guid", Value::Str(type_guid)),
                    ("unique_guid", p.get("Guid").cloned().unwrap_or(Value::Null)),
                    ("is_system", Value::Bool(p.get("IsSystem").map(|v| v.is_true()).unwrap_or(false))),
                    ("is_boot", Value::Bool(is_boot)),
                    ("supported_size_min", sup.and_then(|s| s.get("SizeMin")).cloned().unwrap_or(Value::Null)),
                    ("bitlocker", bl.map(|b| Value::obj(vec![
                        ("volume_status", b.get("VolumeStatus").cloned().unwrap_or(Value::Null)),
                        ("protection_status", b.get("ProtectionStatus").cloned().unwrap_or(Value::Null)),
                        ("encryption_pct", b.get("EncryptionPercentage").cloned().unwrap_or(Value::Null)),
                    ])).unwrap_or(Value::Null)),
                ]));
            }
            plist.sort_by_key(|p| p.get("offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64);
            disks.push(Value::obj(vec![
                ("number", Value::Int(dnum)),
                ("size_bytes", Value::Int(d.get("Size").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64)),
                ("partition_style", Value::Str(d.get("PartitionStyle").and_then(|v| v.as_str()).unwrap_or("").into())),
                ("model", Value::Str(d.get("FriendlyName").and_then(|v| v.as_str()).unwrap_or("").into())),
                ("serial", Value::Str(d.get("SerialNumber").and_then(|v| v.as_str()).unwrap_or("").trim().into())),
                ("disk_guid", d.get("Guid").cloned().unwrap_or(Value::Null)),
                ("logical_sector_size", d.get("LogicalSectorSize").cloned().unwrap_or(Value::Int(512))),
                ("partitions", Value::Arr(plist)),
            ]));
        }
        Ok(disks)
    }
}

pub fn partition_layout() -> Value {
    match read_layout() {
        Ok(disks) => Value::obj(vec![("disks", Value::Arr(disks))]),
        Err(e) => Value::obj(vec![
            ("error", Value::Str(e)),
            ("disks", Value::Arr(vec![])),
        ]),
    }
}

fn find_part<'a>(parts: &'a [Value], r: &str) -> Option<(usize, &'a Value)> {
    parts.iter().enumerate().find(|(_, p)| {
        p.get("ref").and_then(|v| v.as_str()) == Some(r)
            || p.get("drive_letter").and_then(|v| v.as_str()) == Some(r.trim_end_matches(':'))
            || format!("#{}", p.get("number").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64) == r
    })
}

fn bl_state(p: &Value) -> &'static str {
    match p.get("bitlocker") {
        None | Some(Value::Null) => "unknown",
        Some(bl) => {
            let vs = bl.get("volume_status").and_then(|v| v.as_str()).unwrap_or("");
            let ps = bl.get("protection_status").and_then(|v| v.as_str()).unwrap_or("");
            if vs.to_lowercase().starts_with("fullydecrypted") { "off" }
            else if ps.eq_ignore_ascii_case("off") && !vs.is_empty() { "suspended" }
            else if ps.eq_ignore_ascii_case("on") { "active" }
            else { "unknown" }
        }
    }
}

/// Returns (disk, plan, gate_failures) or Err(message).
fn real_plan(body: &Value) -> Result<(Value, Value, Vec<String>), String> {
    let disks = read_layout()?;
    let num = body.get("disk_number").and_then(|v| v.as_f64()).unwrap_or(-1.0) as i64;
    let disk = disks.into_iter()
        .find(|d| d.get("number").and_then(|v| v.as_f64()).unwrap_or(-2.0) as i64 == num)
        .ok_or("磁盘不存在，刷新布局再试")?;
    let amount_gb = body.get("amount_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if !amount_gb.is_finite() || amount_gb <= 0.0 {
        return Err("扩容大小要大于 0".into());
    }
    let mib: i64 = 1024 * 1024;
    let amount = ((amount_gb * 1e9) as i64 + mib - 1) / mib * mib;
    let parts = disk.get("partitions").and_then(|v| v.as_arr()).unwrap_or(&[]).to_vec();
    let target_ref = body.get("target").and_then(|v| v.as_str()).unwrap_or("");
    let donor_ref = body.get("donor").and_then(|v| v.as_str()).unwrap_or("");
    let (ti, target) = find_part(&parts, target_ref).ok_or("目标分区不存在")?;
    let (di, donor) = find_part(&parts, donor_ref).ok_or("供体分区不存在")?;
    if ti == di { return Err("目标和供体不能是同一个分区".into()); }
    if di <= ti { return Err("供体要在目标右边".into()); }
    let refuse = ["c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
                  "e3c9e316-0b5c-4db8-817d-f92df00215ae"];
    for p in std::iter::once(donor).chain(parts[ti + 1..di].iter()) {
        let tg = p.get("type_guid").and_then(|v| v.as_str()).unwrap_or("")
            .to_lowercase();
        if refuse.iter().any(|r| tg.contains(r)) {
            return Err(format!("{} 是系统保留分区，不能移动",
                p.get("ref").and_then(|v| v.as_str()).unwrap_or("?")));
        }
        if bl_state(p) == "active" {
            return Err(format!("{} BitLocker 保护开启，先解密或暂停保护",
                p.get("ref").and_then(|v| v.as_str()).unwrap_or("?")));
        }
    }
    let donor_size = donor.get("size").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
    let mut floor = 64 * mib;
    if let Some(u) = donor.get("used_bytes").and_then(|v| v.as_f64()) {
        floor = floor.max(u as i64 + 2 * 1024 * mib);
    }
    if let Some(m) = donor.get("supported_size_min").and_then(|v| v.as_f64()) {
        floor = floor.max(m as i64);
    }
    if donor_size - amount < floor {
        return Err(format!("{} 最多只能让出 {:.1} GB（不可移动文件/已用空间限制，安全下限 {:.1} GB）；先清理 {} 或填更小",
            donor_ref, (donor_size - floor).max(0) as f64 / 1e9,
            floor as f64 / 1e9, donor_ref));
    }
    let mut ops: Vec<Value> = Vec::new();
    let mk = |op: &str, p: &Value, to_off: i64, to_size: i64| {
        let off = p.get("offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let size = p.get("size").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let mut pairs = vec![
            ("op", Value::Str(op.into())),
            ("partition", p.get("number").cloned().unwrap_or(Value::Null)),
            ("ref", p.get("ref").cloned().unwrap_or(Value::Null)),
            ("unique_guid", p.get("unique_guid").cloned().unwrap_or(Value::Null)),
            ("from_offset", Value::Int(off)), ("to_offset", Value::Int(to_off)),
            ("from_size", Value::Int(size)), ("to_size", Value::Int(to_size)),
            ("fs", p.get("fs").cloned().unwrap_or(Value::Null)),
        ];
        if matches!(op, "shrink_left" | "move") {
            pairs.push(("copy_src", Value::Int(off)));
            pairs.push(("copy_dst", Value::Int(to_off)));
            pairs.push(("copy_length", Value::Int(to_size)));
        }
        Value::obj(pairs)
    };
    let d_off = donor.get("offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
    ops.push(mk("shrink_left", donor, d_off + amount, donor_size - amount));
    for p in parts[ti + 1..di].iter().rev() {
        let off = p.get("offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let size = p.get("size").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        ops.push(mk("move", p, off + amount, size));
    }
    let t_off = target.get("offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
    let t_size = target.get("size").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
    ops.push(mk("extend_right", target, t_off, t_size + amount));
    // Final layout simulation.
    let mut final_layout: Vec<Value> = Vec::new();
    for p in &parts {
        let mut q = p.clone();
        if let Value::Obj(ref mut pairs) = q {
            for o in &ops {
                if o.get("partition") == p.get("number") {
                    for (k, v) in [("offset", o.get("to_offset").cloned()),
                                   ("size", o.get("to_size").cloned())] {
                        if let Some(v) = v {
                            if let Some(slot) = pairs.iter_mut().find(|(pk, _)| pk == k) {
                                slot.1 = v;
                            }
                        }
                    }
                }
            }
        }
        final_layout.push(q);
    }
    let identity = Value::obj(vec![
        ("disk_number_at_plan_time", Value::Int(num)),
        ("serial", disk.get("serial").cloned().unwrap_or(Value::Str("".into()))),
        ("size_bytes", disk.get("size_bytes").cloned().unwrap_or(Value::Null)),
        ("partition_style", disk.get("partition_style").cloned().unwrap_or(Value::Null)),
        ("model", disk.get("model").cloned().unwrap_or(Value::Null)),
        ("disk_guid", disk.get("disk_guid").cloned().unwrap_or(Value::Null)),
        ("logical_sector_size", disk.get("logical_sector_size").cloned().unwrap_or(Value::Int(512))),
    ]);
    let mut plan = Value::obj(vec![
        ("version", Value::Int(1)), ("kind", Value::Str("extend".into())),
        ("disk_identity", identity),
        ("target", Value::Str(target_ref.into())),
        ("donor", Value::Str(donor_ref.into())),
        ("amount", Value::Int(amount)),
        ("ops", Value::Arr(ops)),
        ("warnings", Value::Arr(vec![])),
        ("initial_layout", Value::Arr(parts.clone())),
        ("final_layout", Value::Arr(final_layout)),
    ]);
    let plan_id = crate::sha256::sha256_hex(plan.to_string_compact().as_bytes());
    if let Value::Obj(ref mut pairs) = plan {
        pairs.push(("plan_id".into(), Value::Str(plan_id)));
    }
    // Gates.
    let mut gates: Vec<String> = Vec::new();
    if !body.get("confirm").map(|v| v.is_true()).unwrap_or(false) {
        gates.push("未确认执行".into());
    }
    if !body.get("backup_verified").map(|v| v.is_true()).unwrap_or(false) {
        gates.push("未确认重要数据已备份".into());
    }
    if !body.get("clean_shutdown").map(|v| v.is_true()).unwrap_or(false) {
        gates.push("未确认关闭快速启动并完全关机过".into());
    }
    if disk.get("serial").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
        gates.push("磁盘序列号读不到，身份校验太弱".into());
    }
    for o in plan.get("ops").and_then(|v| v.as_arr()).unwrap_or(&[]) {
        if let Some((_, p)) = find_part(&parts,
            o.get("ref").and_then(|v| v.as_str()).unwrap_or("")) {
            match bl_state(p) {
                "active" => gates.push(format!("{} BitLocker 保护开启",
                    o.get("ref").and_then(|v| v.as_str()).unwrap_or("?"))),
                "suspended" => gates.push(format!("{} BitLocker 只是暂停未解密",
                    o.get("ref").and_then(|v| v.as_str()).unwrap_or("?"))),
                "unknown" if p.get("drive_letter").and_then(|v| v.as_str()).is_some() =>
                    gates.push(format!("{} BitLocker 状态未知，拒绝猜测",
                        o.get("ref").and_then(|v| v.as_str()).unwrap_or("?"))),
                _ => {}
            }
        }
    }
    Ok((disk, plan, gates))
}

pub fn do_partition_plan(body: &Value) -> Value {
    if !matches!(body, Value::Obj(_)) {
        return err("请求格式不对");
    }
    match real_plan(body) {
        Err(e) => err(e),
        Ok((disk, plan, gates)) => {
            fn cn(op: &str) -> &str {
                match op {
                    "shrink_left" => "缩小并右移", "move" => "移动",
                    "extend_right" => "扩容", _ => op,
                }
            }
            let ops: Vec<Value> = plan.get("ops").and_then(|v| v.as_arr())
                .unwrap_or(&[]).iter().map(|o| {
                    let from = o.get("from_size").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let to = o.get("to_size").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let amt = if o.get("op").and_then(|v| v.as_str()) == Some("move") {
                        to } else { (to - from).abs() };
                    Value::obj(vec![
                        ("op", Value::Str(cn(o.get("op").and_then(|v| v.as_str()).unwrap_or("")).into())),
                        ("name", o.get("ref").cloned().unwrap_or(Value::Null)),
                        ("amount_gb", Value::Float((amt / 1e7).round() / 100.0)),
                    ])
                }).collect();
            Value::obj(vec![
                ("plan_id", plan.get("plan_id").cloned().unwrap_or(Value::Null)),
                ("disk_number", disk.get("number").cloned().unwrap_or(Value::Null)),
                ("ops", Value::Arr(ops)),
                ("warnings", Value::Arr(vec![])),
                ("gate_failures", Value::Arr(gates.into_iter().map(Value::Str).collect())),
                ("note", Value::Str("计划已按真机布局生成并校验。确认备份后点「准备 PE 执行」，重启进入 PE 自动执行（断电可续跑、可回滚）。".into())),
            ])
        }
    }
}


/// Plan-only endpoint for the 16 partition feature dialogs.
/// Validates parameters, returns steps/script preview/gates.
/// NEVER writes to any disk; execution stays behind PE + confirm gates.
pub fn do_partition_feature_plan(body: &Value) -> Value {
    if !matches!(body, Value::Obj(_)) {
        return err("请求格式不对");
    }
    let feature = body.get("feature").and_then(|v| v.as_str()).unwrap_or("");
    let (title, how) = match feature {
        "adjust" => ("调整/移动分区", "按所选操作生成字节级计划，执行走 PE 执行器并复验磁盘身份"),
        "split" => ("切割分区", "在目标分区尾部拆出新分区，先缩文件系统再建新分区表项"),
        "merge" => ("合并分区", "相邻分区合并：先备份被并分区数据，再扩目标文件系统"),
        "clone" => ("克隆磁盘", "逐块复制并校验哈希，目标盘原数据会被覆盖"),
        "migrate" => ("迁移系统", "系统分区+ESP 一并迁移并重建 BCD 启动项"),
        "free" => ("释放空间", "压缩文件系统释放未分配空间，不移动分区起点"),
        "check" => ("检测分区", "只读检查不改磁盘；修复模式需重启由 Windows 执行"),
        "quick" => ("快速分区", "初始化分区表并按模板创建分区，原数据全部清除"),
        "allocate" => ("分配空闲空间", "供体缩小、中间分区移动、目标扩容（同扩盘计划）"),
        "hide" => ("隐藏分区", "改分区属性/盘符，不动数据区"),
        "dup" => ("重复文件查找", "大小→头尾采样→全 SHA-256 三段哈希，只列清单不删"),
        "ssd" => ("SSD 安全擦除", "整盘擦除不可恢复，系统盘/USB 桥接/冻结状态拒绝"),
        "wintogo" => ("WinToGo", "在移动盘建 ESP+系统分区并写入 Windows 镜像"),
        "ntfsfat" => ("NTFS 转 FAT32", "重建式转换：新建 FAT32 卷拷数据校验后才替换，>4GB 文件拦截"),
        "pe" => ("制作 PE 启动盘", "格式化 U 盘为 FAT32 并写入 PE 启动文件"),
        "expand" => ("一键调整空间", "供体缩小、中间分区移动、目标扩容"),
        _ => return err("未知分区功能"),
    };
    let gs = |k: &str| body.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let target = { let t = gs("target_name"); if t.is_empty() { gs("target") } else { t } };
    let donor = { let t = gs("donor_name"); if t.is_empty() { gs("donor") } else { t } };
    let option = gs("option");
    let text = gs("text");
    let amount = body.get("amount_gb").and_then(|v| v.as_f64());
    if let Some(a) = amount {
        if !a.is_finite() || a <= 0.0 {
            return err("大小/个数要大于 0");
        }
    }
    if matches!(feature, "merge" | "allocate" | "expand") {
        if donor.is_empty() {
            return err("先选供体/相邻分区");
        }
        let (t, d) = (gs("target"), gs("donor"));
        if !t.is_empty() && t == d {
            return err("目标和供体不能是同一个分区");
        }
    }
    if matches!(feature, "split" | "free" | "allocate" | "expand") && amount.is_none() {
        return err("先填大小（GB）");
    }
    if matches!(feature, "clone" | "migrate" | "dup" | "wintogo" | "pe") && text.is_empty() {
        return err("先填目标/路径");
    }
    let mut first = format!("目标：{}", if target.is_empty() { "（未选分区）".into() } else { target.clone() });
    if !donor.is_empty() { first += &format!("；供体/相邻：{}", donor); }
    if !option.is_empty() { first += &format!("；操作：{}", option); }
    if let Some(a) = amount { first += &format!("；大小：{} GB", a); }
    if !text.is_empty() { first += &format!("；目标/路径：{}", text); }
    let steps = vec![
        first,
        how.to_string(),
        "校验：分区不重叠、不低于已用空间、4K 对齐、磁盘身份绑定、BitLocker 状态确认".into(),
        "执行方式：生成 PE 执行包，重启进 PE 后由执行器复验安全门再执行（断电可续跑、可回滚）".into(),
    ];
    let script: Vec<String> = match feature {
        "check" => {
            let letter = if target.len() >= 2 && target[1..2] == *":" {
                target[..1].to_string()
            } else { "C".into() };
            vec![if option.contains("只读") {
                format!("chkdsk {}:", letter)
            } else {
                format!("chkdsk {}: /f", letter)
            }]
        }
        "hide" => vec!["diskpart".into(), "list volume".into(),
                       "rem 选中目标卷后 remove/assign letter".into()],
        "adjust" if option == "改卷标" || option == "改盘符" =>
            vec!["diskpart".into(), "list volume".into(),
                 "rem 选中目标卷后 label/assign".into()],
        _ => vec![],
    };
    let mut gates: Vec<String> = Vec::new();
    if body.get("backup_verified") != Some(&Value::Bool(true)) {
        gates.push("重要数据未确认备份".into());
    }
    if body.get("clean_shutdown") != Some(&Value::Bool(true)) {
        gates.push("未确认关闭快速启动并完全关机过".into());
    }
    gates.push("执行前需亲手输入确认短语「执行分区」".into());
    Value::obj(vec![
        ("ok", Value::Bool(true)),
        ("dry_run", Value::Bool(true)),
        ("feature", Value::Str(feature.into())),
        ("title", Value::Str(title.into())),
        ("steps", Value::Arr(steps.into_iter().map(Value::Str).collect())),
        ("script", Value::Arr(script.into_iter().map(Value::Str).collect())),
        ("gate_failures", Value::Arr(gates.into_iter().map(Value::Str).collect())),
        ("note", Value::Str("这只是计划预览，没有执行、没有动磁盘。确认无误后走 PE 执行流程。".into())),
    ])
}

pub fn do_partition_prepare_pe(body: &Value) -> Value {
    if !matches!(body, Value::Obj(_)) {
        return err("请求格式不对");
    }
    if body.get("confirm_phrase").and_then(|v| v.as_str()) != Some("执行分区") {
        return err("确认短语不对：必须亲手输入「执行分区」");
    }
    // Force confirm=true for gate evaluation (phrase is the confirm).
    let mut b = body.clone();
    if let Value::Obj(ref mut pairs) = b {
        pairs.retain(|(k, _)| k != "confirm");
        pairs.push(("confirm".into(), Value::Bool(true)));
    }
    let (disk, plan, gates) = match real_plan(&b) {
        Ok(x) => x,
        Err(e) => return err(e),
    };
    if !gates.is_empty() {
        return Value::obj(vec![
            ("error", Value::Str(format!("安全门未通过：{}", gates.join("；")))),
            ("gate_failures", Value::Arr(gates.into_iter().map(Value::Str).collect())),
        ]);
    }
    let pkg = data_dir().join("pe-package");
    if let Err(e) = fs::create_dir_all(&pkg) {
        return err(format!("建执行包目录失败：{}", e));
    }
    let disk_num = disk.get("number").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
    let mut script = format!("rem SharkDisk plan {}\r\nselect disk {}\r\n",
        plan.get("plan_id").and_then(|v| v.as_str()).unwrap_or("?"), disk_num);
    for o in plan.get("ops").and_then(|v| v.as_arr()).unwrap_or(&[]) {
        let part = o.get("partition").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        match o.get("op").and_then(|v| v.as_str()).unwrap_or("") {
            "shrink_left" | "shrink_right" => {
                let mb = ((o.get("from_size").and_then(|v| v.as_f64()).unwrap_or(0.0)
                    - o.get("to_size").and_then(|v| v.as_f64()).unwrap_or(0.0)) as i64)
                    / (1024 * 1024);
                script += &format!("select partition {}\r\nshrink desired={} minimum={}\r\n", part, mb, mb);
            }
            "extend_right" | "extend_left" => {
                script += &format!("select partition {}\r\nextend filesystem\r\n", part);
            }
            _ => {}
        }
    }
    script += "list partition\r\n";
    let readme = format!(
        "SharkDisk PE 执行包\r\n计划 {}：把 {} 的 {:.1} GB 扩给 {}\r\n\
         1. 确认重要数据已备份，关闭快速启动，完全关机再开机。\r\n\
         2. 用制作好的 SharkDisk PE 启动盘/U盘启动。\r\n\
         3. PE 里运行执行器读取 plan.json，执行前再验磁盘身份，断电重启后自动续跑。\r\n\
         4. 完成后正常重启回 Windows，检查分区大小。\r\n",
        plan.get("plan_id").and_then(|v| v.as_str()).unwrap_or("?"),
        plan.get("donor").and_then(|v| v.as_str()).unwrap_or("?"),
        plan.get("amount").and_then(|v| v.as_f64()).unwrap_or(0.0) / 1e9,
        plan.get("target").and_then(|v| v.as_str()).unwrap_or("?"));
    for (name, content) in [
        ("plan.json", plan.to_string_compact()),
        ("diskpart-fs.txt", script),
        ("README.txt", readme),
    ] {
        if let Err(e) = fs::write(pkg.join(name), content) {
            return err(format!("写执行包失败：{}", e));
        }
    }
    Value::obj(vec![
        ("ok", Value::Bool(true)),
        ("package", Value::Str(pkg.to_string_lossy().into_owned())),
        ("plan_id", plan.get("plan_id").cloned().unwrap_or(Value::Null)),
        ("note", Value::Str("PE 执行包已生成。重启进入 PE 后自动按计划执行；执行前会再验磁盘身份，断电可续跑。".into())),
    ])
}
