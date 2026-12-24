//! Read-only disk audit — Rust port of python/disk_audit.py.
//! NEVER deletes, moves, or modifies scanned files.
//!
//! Safety invariants (same as Python):
//!  - Sensitive paths (keys, credentials, Documents, .ssh, wallets) are
//!    KEEP_NEVER_TOUCH and their contents are never read, even in full mode.
//!  - Symlinks / Windows junctions (reparse points) are recorded, not
//!    followed, so junctioned-to-D folders are not double-counted on C.
//!  - Output is a report only. Deletion is a separate, confirmed step.

use crate::health_pro;
use crate::json::Value;
use crate::sha256::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SENSITIVE_HINTS: &[&str] = &[
    "credential",
    "private-key",
    "private_key",
    ".ssh",
    "wallet",
    "keystore",
    ".pem",
    ".key",
    "id_rsa",
    "id_ed25519",
    "password",
    "private-credentials",
    ".gnupg",
    ".aws",
];
// Cache matching is whole path components, never substrings
// ("catalog"/"dialog"/"login" must not hit "log"). "tmp"/"temp"
// deliberately excluded: a user folder named tmp often holds staging
// files that matter.
pub const CACHE_COMPONENTS: &[&str] = &[
    "cache",
    "caches",
    "crashdumps",
    "shadercache",
    "gpucache",
    "code cache",
    "npm-cache",
    "__pycache__",
    "cache_data",
    "codecache",
];
pub const SYSTEM_FILES: &[&str] = &["pagefile.sys", "hiberfil.sys", "swapfile.sys", "memory.dmp"];
pub const CREATIVE_APP_COMPONENTS: &[&str] = &["douyinar"]; // 像塑
// .log/.dmp/.etl are NOT disposable by themselves: only safe inside a
// whitelisted cache component.
pub const CACHE_EXTS: &[&str] = &[".tmp", ".cache"];
pub const LOG_EXTS: &[&str] = &[".log", ".dmp", ".etl"];
pub const MODEL_EXTS: &[&str] = &[".gguf", ".safetensors", ".bin", ".pt", ".pth", ".onnx"];
pub const CODE_EXTS: &[&str] = &[
    ".py", ".js", ".ts", ".rs", ".go", ".md", ".json", ".toml", ".yaml", ".yml",
];
pub const MEDIA_EXTS: &[&str] = &[".jpg", ".jpeg", ".png", ".mp4", ".mov", ".mp3", ".wav", ".webp"];
pub const ARCHIVE_EXTS: &[&str] = &[".zip", ".7z", ".rar", ".tar", ".gz", ".iso", ".img"];

const MB: u64 = 1024 * 1024;

/// True for symlinks and (on Windows) any reparse point (junction etc.).
pub fn is_reparse(p: &Path) -> bool {
    match fs::symlink_metadata(p) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return true;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if md.file_attributes() & 0x400 != 0 {
                    // FILE_ATTRIBUTE_REPARSE_POINT
                    return true;
                }
            }
            false
        }
        Err(_) => false,
    }
}

/// Windows system-junk recognition (mirror of Python
/// classify_system_junk). Anchored at the drive root only. Every
/// verdict is deliberately NOT SAFE_CACHE_CANDIDATE: system junk is
/// cleaned only through system mechanisms (Disk Cleanup / Storage
/// Sense / DISM / Delete-DeliveryOptimizationCache / pnputil), never
/// by hand-deleting files, so the cleanup executor refuses them.
fn classify_system_junk(parts: &[&str], name: &str, ext: &str) -> Option<(String, String)> {
    let mut rel: &[&str] = parts;
    if !rel.is_empty()
        && (rel[0].is_empty() || (rel[0].len() == 2 && rel[0].ends_with(':')))
    {
        rel = &rel[1..];
    }
    if rel.is_empty() {
        return None;
    }
    let seq = |xs: &[&str]| rel.len() >= xs.len() && &rel[..xs.len()] == xs;
    let hit = |v: &str, r: &str| Some((v.to_string(), r.to_string()));
    if ["windows.old", "$windows.~bt", "$windows.~ws", "$winreagent"].contains(&rel[0]) {
        return hit(
            "SYSTEM_JUNK_OLD_WINDOWS",
            "旧系统/升级残留，走磁盘清理「以前的 Windows 安装」，不手删",
        );
    }
    if rel[0] == "$recycle.bin" {
        return hit("SYSTEM_JUNK_RECYCLE_BIN", "回收站，走清空回收站，不手删");
    }
    if seq(&["deliveryoptimization", "cache"]) {
        return hit(
            "SYSTEM_JUNK_UPDATE_CACHE",
            "传递优化缓存，走 Delete-DeliveryOptimizationCache/磁盘清理，不手删",
        );
    }
    if rel[0] == "programdata" {
        if seq(&["programdata", "microsoft", "windows", "wer"])
            || seq(&[
                "programdata",
                "microsoft",
                "windows",
                "windows error reporting",
            ])
        {
            return hit(
                "SYSTEM_JUNK_ERROR_REPORT",
                "错误报告(WER)，走磁盘清理「Windows 错误报告」，不手删",
            );
        }
        if seq(&[
            "programdata",
            "microsoft",
            "windows",
            "deliveryoptimization",
        ]) {
            return hit(
                "SYSTEM_JUNK_UPDATE_CACHE",
                "传递优化缓存，走 Delete-DeliveryOptimizationCache/磁盘清理，不手删",
            );
        }
        if seq(&[
            "programdata",
            "microsoft",
            "windows defender",
            "scans",
            "history",
        ]) {
            return hit(
                "SYSTEM_JUNK_DEFENDER_HISTORY",
                "Defender 扫描历史，走磁盘清理/Defender 设置，不手删",
            );
        }
        if seq(&["programdata", "usoshared", "logs"])
            || seq(&["programdata", "microsoft", "windows", "setup"])
        {
            return hit("SYSTEM_JUNK_LOG", "系统更新/安装日志，走磁盘清理，不手删");
        }
        if seq(&["programdata", "package cache"]) {
            return hit(
                "REVIEW_SYSTEM_PACKAGE_CACHE",
                "安装包缓存，修复/卸载可能要用，人工判，不手删",
            );
        }
        if seq(&["programdata", "microsoft", "search"]) {
            return hit(
                "REVIEW_SYSTEM_SEARCH_INDEX",
                "搜索索引，删了要重建索引，人工判，不手删",
            );
        }
        if seq(&["programdata", "microsoft", "windows"]) {
            return hit(
                "REVIEW_SYSTEM_APP_DATA",
                "ProgramData 系统应用数据，未命中垃圾规则，人工判",
            );
        }
        return None;
    }
    if rel[0] != "windows" {
        return None;
    }
    let sub = if rel.len() > 1 { rel[1] } else { "" };
    if sub == "winsxs" || seq(&["windows", "servicing", "lcu"]) {
        return hit(
            "SYSTEM_JUNK_WINSXS_DISM_ONLY",
            "WinSxS 组件存储，只许 DISM 组件清理(AnalyzeComponentStore/StartComponentCleanup)，绝不手删",
        );
    }
    if seq(&["windows", "softwaredistribution", "download"])
        || seq(&["windows", "softwaredistribution", "deliveryoptimization"])
        || sub == "deliveryoptimization"
    {
        return hit(
            "SYSTEM_JUNK_UPDATE_CACHE",
            "Windows 更新下载缓存，走磁盘清理「Windows 更新清理」，不手删",
        );
    }
    if sub == "softwaredistribution" {
        return hit(
            "REVIEW_SYSTEM_UPDATE_STORE",
            "更新数据库/状态，停服务后由系统清理，人工判，不手删",
        );
    }
    if sub == "temp" {
        return hit(
            "SYSTEM_JUNK_TEMP",
            "Windows 临时文件，走磁盘清理/存储感知，不手删",
        );
    }
    if ["minidump", "livekernelreports"].contains(&sub)
        || seq(&["windows", "system32", "wer"])
    {
        return hit(
            "SYSTEM_JUNK_ERROR_REPORT",
            "崩溃转储/错误报告，走磁盘清理，不手删",
        );
    }
    if ["logs", "panther", "debug", "tracing"].contains(&sub)
        || seq(&["windows", "system32", "winevt", "logs"])
        || (sub == "inf" && name.starts_with("setupapi") && ext == ".log")
    {
        return hit(
            "SYSTEM_JUNK_LOG",
            "系统日志，走磁盘清理/事件查看器清理，不手删",
        );
    }
    if seq(&["windows", "system32", "driverstore"]) {
        return hit(
            "SYSTEM_JUNK_DRIVER_STORE",
            "驱动库，旧驱动只许 pnputil/DISM 删驱动包，绝不手删文件",
        );
    }
    if sub == "prefetch" {
        return hit("SYSTEM_JUNK_PREFETCH", "预读缓存，走磁盘清理，不手删");
    }
    if sub == "installer" {
        return hit(
            "KEEP_SYSTEM_INSTALLER",
            "Windows Installer 缓存，卸载/修复要用，永不手删",
        );
    }
    if sub == "downloaded program files" {
        return hit(
            "REVIEW_SYSTEM_DOWNLOADED_PROGRAMS",
            "已下载的程序控件缓存，人工判，不手删",
        );
    }
    hit(
        "KEEP_SYSTEM_FILE",
        "Windows 系统文件，未命中系统垃圾规则，永不手删",
    )
}

/// Importance classification. Priority: sensitive > system > protected
/// trees (.codex/.git/browser profile/creative apps) > models >
/// code/session > archive/media > whitelisted cache > big > review.
/// Returns (verdict, reason) with verdict names identical to Python.
pub fn classify(path: &Path, size: u64, age_days: f64) -> (String, String) {
    let low = path.to_string_lossy().to_lowercase().replace('\\', "/");
    // Python: parts of the lowercased path. Split on '/' (drive "c:" and
    // root "" become components too, harmless for set membership tests).
    let parts: Vec<&str> = low.split('/').collect();
    let partset: HashSet<&str> = parts.iter().copied().collect();
    // Derive name from the normalised path so Windows paths classify
    // identically when scanned/tested on non-Windows hosts.
    let name = low
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    // Python Path.suffix: last dot of the final component, but a leading
    // dot alone (".gitignore") is not a suffix.
    let ext: String = match name.rfind('.') {
        Some(i) if i > 0 => name[i..].to_string(),
        _ => String::new(),
    };
    let has = |set: &[&str]| set.iter().any(|c| partset.contains(c));

    if SENSITIVE_HINTS.iter().any(|h| low.contains(h)) || partset.contains("documents") {
        return (
            "KEEP_NEVER_TOUCH".into(),
            "密钥/凭据/文档路径，内容不读、永不自动清".into(),
        );
    }
    if SYSTEM_FILES.contains(&name.as_str()) {
        return (
            "SYSTEM_RESERVED".into(),
            "系统保留文件，只统计大小，不读内容".into(),
        );
    }
    if let Some(system) = classify_system_junk(&parts, &name, &ext) {
        return system;
    }
    if partset.contains(".codex") {
        let sub = [
            "sessions",
            "archived_sessions",
            "history",
            "log",
            "logs",
            "cache",
            "skills",
            "prompts",
        ]
        .iter()
        .find(|x| partset.contains(**x))
        .copied()
        .unwrap_or("other");
        return (
            format!("REVIEW_CODEX_{}", sub.to_uppercase()),
            ".codex 整树保护，逐项标注，不默认删".into(),
        );
    }
    if partset.contains(".git") {
        return ("KEEP".into(), "代码仓库内部文件".into());
    }
    if has(CREATIVE_APP_COMPONENTS) {
        return (
            "REVIEW_CREATIVE_APP".into(),
            "创作应用数据（像塑），草稿素材可能在缓存目录，整树人工判".into(),
        );
    }
    if (partset.contains("user data") || partset.contains("profiles"))
        && has(&["chrome", "edge", "firefox", "brave", "chromium"])
    {
        return (
            "REVIEW_BROWSER_PROFILE".into(),
            "浏览器 profile，登录态/扩展/离线数据，不默认清".into(),
        );
    }
    let model_ctx = has(&[
        "models",
        "model",
        ".ollama",
        "ollama",
        "huggingface",
        "hub",
        "blobs",
        "gguf",
    ]);
    if (MODEL_EXTS.contains(&ext.as_str()) && size > 100 * MB)
        || (model_ctx && size > 100 * MB && (MODEL_EXTS.contains(&ext.as_str()) || ext.is_empty()))
    {
        return (
            "REVIEW_BIG_MODEL".into(),
            "大模型文件/分片，是否保留由用户拍板".into(),
        );
    }
    if CODE_EXTS.contains(&ext.as_str()) {
        return (
            "REVIEW_CODE_OR_SESSION".into(),
            "代码/会话记录，逐个标清再判，不默认删".into(),
        );
    }
    if ARCHIVE_EXTS.contains(&ext.as_str()) && size > 200 * MB {
        return (
            "REVIEW_BIG_ARCHIVE".into(),
            "大压缩包/镜像，可能可删或移D盘".into(),
        );
    }
    if MEDIA_EXTS.contains(&ext.as_str()) && size > 100 * MB {
        return ("REVIEW_BIG_MEDIA".into(), "大媒体文件，深扫看内容再判".into());
    }
    if has(CACHE_COMPONENTS) || CACHE_EXTS.contains(&ext.as_str()) {
        if age_days.is_finite() && age_days > 7.0 {
            return (
                "SAFE_CACHE_CANDIDATE".into(),
                "白名单缓存目录/临时文件且超过7天未动".into(),
            );
        }
        return ("REVIEW_CACHE_RECENT".into(), "缓存/临时/日志但最近在用".into());
    }
    if LOG_EXTS.contains(&ext.as_str()) {
        return (
            "REVIEW".into(),
            "日志/转储文件不在缓存目录，可能是审计记录，人工判".into(),
        );
    }
    if size > 1024 * MB {
        return ("REVIEW_OVER_1GB".into(), "单文件超过1GB，必须人工看".into());
    }
    if partset.contains("appdata") {
        return ("REVIEW_APP_DATA".into(), "AppData 应用数据，人工判".into());
    }
    ("REVIEW".into(), "未分类，汇总后人工判".into())
}

/// Hash a regular file. Returns "" on any read failure (caller counts it
/// as a scan error). Never opens non-regular files (FIFO/device/socket
/// would block forever). `full=false` = head+tail 1MiB sample (deep mode).
pub fn sha256_head(p: &Path, full: bool) -> String {
    let md = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    if !md.is_file() {
        return String::new();
    }
    let mut f = match fs::File::open(p) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; MB as usize];
    if full {
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => h.update(&buf[..n]),
                Err(_) => return String::new(),
            }
        }
    } else {
        match read_up_to(&mut f, &mut buf) {
            Some(n) => h.update(&buf[..n]),
            None => return String::new(),
        }
        let len = match f.seek(SeekFrom::End(0)) {
            Ok(l) => l,
            Err(_) => return String::new(),
        };
        if len > MB {
            if f.seek(SeekFrom::End(-(MB as i64))).is_err() {
                return String::new();
            }
            match read_up_to(&mut f, &mut buf) {
                Some(n) => h.update(&buf[..n]),
                None => return String::new(),
            }
        }
    }
    h.finalize_hex()
}

fn read_up_to(f: &mut fs::File, buf: &mut [u8]) -> Option<usize> {
    let mut total = 0;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return None,
        }
    }
    Some(total)
}

pub const MAX_STORED_ERRORS: usize = 1000;
pub const MAX_DUP_PATHS: usize = 10;

#[derive(Clone, Debug)]
pub struct Row {
    pub path: String,
    pub size: u64,
    pub age_days: f64,
    pub verdict: String,
    pub reason: String,
    pub hash: String,
}

impl Row {
    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("path", Value::Str(self.path.clone())),
            ("size", Value::Int(self.size as i64)),
            ("age_days", Value::Float((self.age_days * 10.0).round() / 10.0)),
            ("verdict", Value::Str(self.verdict.clone())),
            ("reason", Value::Str(self.reason.clone())),
            ("hash", Value::Str(self.hash.clone())),
        ])
    }
}

pub struct ScanResult {
    pub rows: Vec<Row>,
    pub duplicate_groups: BTreeMap<String, Vec<String>>,
    pub errors: Vec<Value>,
    pub error_count: u64,
    pub file_count: u64,
    pub total_bytes: u64,
    /// verdict -> (count, bytes), covers every scanned file
    pub by_verdict: BTreeMap<String, (u64, u64)>,
}

/// Resolve roots, require existing directories, drop duplicates and roots
/// contained in another root (no double counting).
pub fn normalise_roots(roots: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut resolved: Vec<PathBuf> = Vec::new();
    for r in roots {
        if r.is_empty() {
            return Err(format!("invalid scan root: {:?}", r));
        }
        let rp = fs::canonicalize(r)
            .map_err(|_| format!("scan root is not an existing directory: {}", r))?;
        if !rp.is_dir() {
            return Err(format!("scan root is not an existing directory: {}", r));
        }
        resolved.push(rp);
    }
    resolved.sort_by_key(|p| p.components().count());
    resolved.dedup();
    let mut kept: Vec<PathBuf> = Vec::new();
    for rp in resolved {
        if kept.iter().any(|k| rp == *k || rp.starts_with(k)) {
            continue;
        }
        kept.push(rp);
    }
    if kept.is_empty() {
        return Err("no scan roots given".into());
    }
    Ok(kept)
}

/// Scan roots. `row_limit` bounds memory for the web page: only the
/// largest `row_limit` SAFE rows and largest `row_limit` other rows are
/// kept; stats always cover every scanned file. Errors capped, count exact.
pub fn scan(
    roots: &[String],
    mode: &str,
    deep_min_mb: f64,
    row_limit: Option<usize>,
    exclude_dirs: &[PathBuf],
) -> Result<ScanResult, String> {
    if !matches!(mode, "quick" | "deep" | "full") {
        return Err(format!("unknown scan mode: {:?}", mode));
    }
    if !deep_min_mb.is_finite() || deep_min_mb < 0.0 {
        return Err("deep_min_mb must be finite and >= 0".into());
    }
    let roots = normalise_roots(roots)?;
    let excluded: HashSet<PathBuf> = exclude_dirs
        .iter()
        .filter_map(|e| fs::canonicalize(e).ok())
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);

    let mut rows: Vec<Row> = Vec::new();
    let mut safe_rows: Vec<Row> = Vec::new();
    let mut other_rows: Vec<Row> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    let mut error_count: u64 = 0;
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut by_verdict: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut hash_index: HashMap<(u64, String), Vec<String>> = HashMap::new();
    let mut hash_counts: HashMap<(u64, String), u64> = HashMap::new();

    let note_error = |errors: &mut Vec<Value>, error_count: &mut u64, path: &str, msg: &str| {
        *error_count += 1;
        if errors.len() < MAX_STORED_ERRORS {
            errors.push(Value::obj(vec![
                ("path", Value::Str(path.to_string())),
                ("error", Value::Str(msg.to_string())),
            ]));
        }
    };

    for root in &roots {
        // Iterative walk, followlinks=False: symlink/junction dirs are
        // neither descended into nor counted.
        let mut stack: Vec<PathBuf> = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) => {
                    note_error(
                        &mut errors,
                        &mut error_count,
                        &dir.to_string_lossy(),
                        &format!("walk: {}", e),
                    );
                    continue;
                }
            };
            for entry in entries {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        note_error(
                            &mut errors,
                            &mut error_count,
                            &dir.to_string_lossy(),
                            &format!("walk: {}", e),
                        );
                        continue;
                    }
                };
                let p = entry.path();
                let md = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(e) => {
                        note_error(&mut errors, &mut error_count, &p.to_string_lossy(), &e.to_string());
                        continue;
                    }
                };
                if md.is_dir() {
                    if is_reparse(&p) {
                        continue;
                    }
                    if let Ok(canon) = fs::canonicalize(&p) {
                        if excluded.contains(&canon) {
                            continue;
                        }
                    }
                    stack.push(p);
                    continue;
                }
                if is_reparse(&p) || !md.is_file() {
                    continue; // symlink/junction/FIFO/device/socket: never open
                }
                let size = md.len();
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(now);
                let age = (now - mtime) / 86400.0;
                let (verdict, reason) = classify(&p, size, age);
                let mut digest = String::new();
                if !matches!(verdict.as_str(), "KEEP_NEVER_TOUCH" | "SYSTEM_RESERVED" | "KEEP")
                    && !verdict.starts_with("REVIEW_CODEX")
                {
                    let want = mode == "full"
                        || (mode == "deep" && (size as f64) >= deep_min_mb * MB as f64);
                    if want {
                        digest = sha256_head(&p, mode == "full");
                        if digest.is_empty() {
                            note_error(
                                &mut errors,
                                &mut error_count,
                                &p.to_string_lossy(),
                                "hash read failed (locked/changed?)",
                            );
                        }
                    }
                }
                let row = Row {
                    path: p.to_string_lossy().into_owned(),
                    size,
                    age_days: age,
                    verdict,
                    reason,
                    hash: digest.clone(),
                };
                file_count += 1;
                total_bytes += size;
                let v = by_verdict.entry(row.verdict.clone()).or_insert((0, 0));
                v.0 += 1;
                v.1 += size;
                if !digest.is_empty() {
                    let key = (size, digest);
                    *hash_counts.entry(key.clone()).or_insert(0) += 1;
                    let paths = hash_index.entry(key).or_default();
                    if paths.len() < MAX_DUP_PATHS {
                        paths.push(row.path.clone());
                    }
                }
                match row_limit {
                    None => rows.push(row),
                    Some(limit) => {
                        if limit == 0 {
                            continue;
                        }
                        let bucket = if row.verdict == "SAFE_CACHE_CANDIDATE" {
                            &mut safe_rows
                        } else {
                            &mut other_rows
                        };
                        bucket.push(row);
                        // Periodic trim keeps memory bounded near 2*limit.
                        if bucket.len() > limit.saturating_mul(2).max(1) && limit > 0 {
                            bucket.sort_by(|a, b| b.size.cmp(&a.size));
                            bucket.truncate(limit);
                        }
                    }
                }
            }
        }
    }

    // Duplicate groups. Deep-mode head+tail samples only nominate
    // candidates; confirm with a full hash so same-head/tail files with
    // different middles are not reported as duplicates.
    let mut dups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for ((size, digest), paths) in &hash_index {
        if hash_counts.get(&(*size, digest.clone())).copied().unwrap_or(0) < 2 {
            continue;
        }
        if mode == "deep" {
            let mut confirmed: HashMap<String, Vec<String>> = HashMap::new();
            for path in paths {
                let full = sha256_head(Path::new(path), true);
                if !full.is_empty() {
                    confirmed.entry(full).or_default().push(path.clone());
                } else {
                    note_error(
                        &mut errors,
                        &mut error_count,
                        path,
                        "duplicate-confirm hash failed",
                    );
                }
            }
            for (full, ps) in confirmed {
                if ps.len() > 1 {
                    dups.insert(format!("{}:{}", size, &full[..12]), ps);
                }
            }
        } else {
            dups.insert(format!("{}:{}", size, &digest[..12]), paths.clone());
        }
    }

    if let Some(limit) = row_limit {
        for bucket in [&mut safe_rows, &mut other_rows] {
            bucket.sort_by(|a, b| b.size.cmp(&a.size));
            bucket.truncate(limit);
        }
        rows = safe_rows;
        rows.extend(other_rows);
    }

    Ok(ScanResult {
        rows,
        duplicate_groups: dups,
        errors,
        error_count,
        file_count,
        total_bytes,
        by_verdict,
    })
}

// ---------------------------------------------------------------- health

/// PowerShell health probe (mirror of HEALTH_PS in
/// python/disk_audit.py). Returns a wrapper object
/// {disks, events, event_error, smart_error}: each disk carries
/// Get-PhysicalDisk + Get-Disk identity fields (disk_number,
/// partition_style, is_boot/is_system, sector sizes) + reliability
/// counters + private _smart_* transport fields (base64 WMI
/// MSStorageDriver_FailurePredict* VendorSpecific blobs and
/// PredictFailure, matched by InstanceName / friendly-name tokens,
/// never guessed on a tie). events = last 30 days of System log
/// disk/storahci/stornvme/ntfs/storport errors, capped at 200.
/// Serial numbers are deliberately not collected.
pub const HEALTH_PS: &str = r###"
$smartError = $null
function Get-WmiSmart($class) {
  try {
    return @(Get-CimInstance -Namespace root\wmi -ClassName $class `
      -ErrorAction Stop)
  } catch {
    if (-not $script:smartError) {
      $script:smartError = [string]$_.Exception.Message
    }
    return @()
  }
}
$gdDisks = @(try { Get-Disk -ErrorAction Stop } catch { @() })
$smartData = Get-WmiSmart 'MSStorageDriver_FailurePredictData'
$smartThr = Get-WmiSmart 'MSStorageDriver_FailurePredictThresholds'
$smartStatus = Get-WmiSmart 'MSStorageDriver_FailurePredictStatus'
$eventError = $null
$events = @(try {
  Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = @(1, 2, 3);
    StartTime = (Get-Date).AddDays(-30) } -MaxEvents 2000 `
    -ErrorAction Stop |
  Where-Object { $_.ProviderName -match 'disk|storahci|stornvme|ntfs|storport' } |
  Select-Object -First 200 | ForEach-Object {
    $msg = [string]$_.Message
    if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) }
    [ordered]@{
      time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
      provider = [string]$_.ProviderName
      id = [int]$_.Id
      message = $msg
    }
  }
} catch { $eventError = [string]$_.Exception.Message; @() })
$pds = @(Get-PhysicalDisk)
function Match-Disk($pd) {
  foreach ($g in $gdDisks) {
    if ($pd.UniqueId -and $g.UniqueId -and
        [string]$pd.UniqueId -eq [string]$g.UniqueId) { return $g }
  }
  foreach ($g in $gdDisks) {
    if ([string]$g.Number -eq [string]$pd.DeviceId) { return $g }
  }
  return $null
}
function Match-Smart($pd, $list) {
  if (-not $list -or $list.Count -eq 0) { return $null }
  if ($list.Count -eq 1 -and $pds.Count -eq 1) { return $list[0] }
  $tokens = @([string]$pd.FriendlyName -split '[^A-Za-z0-9]+' |
    Where-Object { $_.Length -ge 3 })
  $best = $null; $bestScore = 0; $tie = $false
  foreach ($item in $list) {
    $score = 0
    foreach ($t in $tokens) {
      if ([string]$item.InstanceName -like "*$t*") { $score++ }
    }
    if ($score -gt $bestScore) {
      $best = $item; $bestScore = $score; $tie = $false
    } elseif ($score -eq $bestScore -and $score -gt 0) { $tie = $true }
  }
  if ($bestScore -gt 0 -and -not $tie) { return $best }
  return $null
}
function Smart-ByInstance($list, $instance) {
  if ($instance) {
    foreach ($item in $list) {
      if ([string]$item.InstanceName -eq [string]$instance) { return $item }
    }
  }
  return $null
}
function To-B64($bytes) {
  if ($null -eq $bytes) { return $null }
  try { return [Convert]::ToBase64String([byte[]]$bytes) } catch { return $null }
}
$disks = @($pds | ForEach-Object {
  $pd = $_
  $rc = $null
  try { $rc = $pd | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
  $g = Match-Disk $pd
  $sd = Match-Smart $pd $smartData
  $inst = if ($sd) { [string]$sd.InstanceName } else { $null }
  $ss = Smart-ByInstance $smartStatus $inst
  if (-not $ss) { $ss = Match-Smart $pd $smartStatus }
  $st = Smart-ByInstance $smartThr $inst
  if (-not $st) { $st = Match-Smart $pd $smartThr }
  [ordered]@{
    friendly_name = $pd.FriendlyName
    media_type = [string]$pd.MediaType
    bus_type = [string]$pd.BusType
    health_status = [string]$pd.HealthStatus
    operational_status = [string]$pd.OperationalStatus
    size_bytes = [int64]$pd.Size
    firmware_version = $pd.FirmwareVersion
    disk_number = if ($g) { [int]$g.Number } else { $null }
    partition_style = if ($g) { [string]$g.PartitionStyle } else { $null }
    is_boot = if ($g) { [bool]$g.IsBoot } else { $null }
    is_system = if ($g) { [bool]$g.IsSystem } else { $null }
    logical_sector_bytes = if ($g) { [int]$g.LogicalSectorSize } else { $null }
    physical_sector_bytes = if ($g) { [int]$g.PhysicalSectorSize } else { $null }
    temperature_c = if ($rc) { $rc.Temperature } else { $null }
    temperature_max_c = if ($rc) { $rc.TemperatureMax } else { $null }
    wear_percent = if ($rc) { $rc.Wear } else { $null }
    power_on_hours = if ($rc) { $rc.PowerOnHours } else { $null }
    start_stop_cycles = if ($rc) { $rc.StartStopCycleCount } else { $null }
    load_unload_cycles = if ($rc) { $rc.LoadUnloadCycleCount } else { $null }
    read_errors_total = if ($rc) { $rc.ReadErrorsTotal } else { $null }
    read_errors_uncorrected = if ($rc) { $rc.ReadErrorsUncorrected } else { $null }
    write_errors_total = if ($rc) { $rc.WriteErrorsTotal } else { $null }
    write_errors_uncorrected = if ($rc) { $rc.WriteErrorsUncorrected } else { $null }
    read_latency_max_ms = if ($rc) { $rc.ReadLatencyMax } else { $null }
    write_latency_max_ms = if ($rc) { $rc.WriteLatencyMax } else { $null }
    flush_latency_max_ms = if ($rc) { $rc.FlushLatencyMax } else { $null }
    manufacture_date = if ($rc) { [string]$rc.ManufactureDate } else { $null }
    _smart_data_b64 = if ($sd) { To-B64 $sd.VendorSpecific } else { $null }
    _smart_thresholds_b64 = if ($st) { To-B64 $st.VendorSpecific } else { $null }
    _smart_predict_failure = if ($ss) { [bool]$ss.PredictFailure } else { $null }
  }
})
[ordered]@{
  disks = $disks
  events = $events
  event_error = $eventError
  smart_error = $smartError
} | ConvertTo-Json -Depth 6
"###;

fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(i)) => Some(*i as f64),
        Some(Value::Float(f)) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn fmt_num(f: f64) -> String {
    if f == f.trunc() && f.abs() < 1e15 {
        format!("{}", f as i64)
    } else {
        format!("{}", f)
    }
}

/// Plain-language verdict. Missing counters are "not exposed", never 0.
pub fn assess_health(d: &Value) -> (String, Vec<String>) {
    let mut notes: Vec<String> = Vec::new();
    let mut level = 0usize; // 0 OK, 1 WARNING, 2 CRITICAL
    let hs = d
        .get("health_status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    if !hs.is_empty() && hs != "healthy" {
        level = if hs == "warning" { 1 } else { 2 };
        notes.push(format!(
            "Windows HealthStatus = {}",
            d.get("health_status").and_then(|v| v.as_str()).unwrap_or("")
        ));
    }
    let temp = num(d.get("temperature_c"));
    let tmax = num(d.get("temperature_max_c"));
    if let Some(temp) = temp {
        if let Some(tmax) = tmax.filter(|t| *t != 0.0) {
            if temp >= tmax - 5.0 {
                level = 2;
                notes.push(format!(
                    "温度 {}°C 接近上限 {}°C",
                    fmt_num(temp),
                    fmt_num(tmax)
                ));
            } else if temp >= 70.0 {
                level = level.max(1);
                notes.push(format!("温度偏高 {}°C", fmt_num(temp)));
            } else {
                notes.push(format!("温度 {}°C 正常", fmt_num(temp)));
            }
        } else if temp >= 70.0 {
            level = level.max(1);
            notes.push(format!("温度偏高 {}°C", fmt_num(temp)));
        } else {
            notes.push(format!("温度 {}°C 正常", fmt_num(temp)));
        }
    }
    if let Some(wear) = num(d.get("wear_percent")) {
        if wear >= 90.0 {
            level = 2;
            notes.push(format!("磨损 {}%，寿命将尽，尽快备份换盘", fmt_num(wear)));
        } else if wear >= 70.0 {
            level = level.max(1);
            notes.push(format!("磨损 {}%，注意备份", fmt_num(wear)));
        } else {
            notes.push(format!("磨损 {}%，寿命充足", fmt_num(wear)));
        }
    }
    for (k, label) in [
        ("read_errors_uncorrected", "读不可纠正错误"),
        ("write_errors_uncorrected", "写不可纠正错误"),
    ] {
        if let Some(n) = num(d.get(k)) {
            if n != 0.0 {
                level = 2;
                notes.push(format!("{} {} 次", label, fmt_num(n)));
            }
        }
    }
    let smart = d.get("smart");
    if smart
        .and_then(|s| s.get("predict_failure"))
        .map(|v| v.is_true())
        .unwrap_or(false)
    {
        level = 2;
        notes.push("SMART 预测此盘即将故障（PredictFailure），立即备份换盘".into());
    }
    if let Some(attrs) = smart
        .and_then(|s| s.get("attributes"))
        .and_then(|a| a.as_arr())
    {
        for a in attrs {
            let id = num(a.get("id")).map(fmt_num).unwrap_or_default();
            let name_zh = a.get("name_zh").and_then(|v| v.as_str()).unwrap_or("");
            match a.get("status").and_then(|v| v.as_str()) {
                Some("failed") => {
                    level = 2;
                    notes.push(format!(
                        "SMART {} {} 已跌破阈值（值 {} ≤ 阈值 {}）",
                        id,
                        name_zh,
                        num(a.get("value")).map(fmt_num).unwrap_or_default(),
                        num(a.get("threshold")).map(fmt_num).unwrap_or_default()
                    ));
                }
                Some("warning")
                    if a.get("critical").map(|v| v.is_true()).unwrap_or(false) =>
                {
                    level = level.max(1);
                    notes.push(format!(
                        "SMART {} {} 原始值 {}（非零，需留意）",
                        id,
                        name_zh,
                        num(a.get("raw")).map(fmt_num).unwrap_or_default()
                    ));
                }
                _ => {}
            }
        }
    }
    if let Some(ev_count) = num(d.get("event_errors").and_then(|e| e.get("count"))) {
        if ev_count != 0.0 {
            notes.push(format!(
                "近 30 天系统日志磁盘相关错误 {} 条",
                fmt_num(ev_count)
            ));
        }
    }
    let missing: Vec<&str> = [
        "power_on_hours",
        "start_stop_cycles",
        "read_errors_total",
        "write_errors_total",
    ]
    .iter()
    .copied()
    .filter(|k| matches!(d.get(k), None | Some(Value::Null)))
    .collect();
    if !missing.is_empty() {
        notes.push(format!(
            "Windows 接口未暴露: {}（NVMe 常见，需厂商工具/smartctl 读 SMART 日志）",
            missing.join(", ")
        ));
    }
    (["OK", "WARNING", "CRITICAL"][level].to_string(), notes)
}

/// Read-only professional drive health. Windows: Get-PhysicalDisk +
/// Get-Disk (disk number, partition style, boot/system, sector sizes)
/// + Get-StorageReliabilityCounter (temperature, wear, power-on
/// hours, cycles, error counters, max latencies) + WMI root\wmi
/// MSStorageDriver_FailurePredict* raw SMART attributes (ATA/SATA;
/// NVMe honestly reports unsupported) + 30 days of System event-log
/// disk errors. Each disk gets a transparent 0-100 score with listed
/// deductions and recommendations (see health_pro). Serial numbers
/// are deliberately not collected. Other OSes: structured
/// unsupported. Never panics: timeout / missing PowerShell / bad
/// JSON all return a structured error.
pub fn health_check() -> Value {
    #[cfg(not(windows))]
    {
        return Value::obj(vec![
            ("supported", Value::Bool(false)),
            (
                "reason",
                Value::Str(
                    "health check currently Windows-only (Get-PhysicalDisk); \
                     use smartctl on Linux/macOS"
                        .into(),
                ),
            ),
            ("disks", Value::Arr(vec![])),
        ]);
    }
    #[cfg(windows)]
    {
        health_check_windows()
    }
}


/// Turn parsed HEALTH_PS output into the public health contract.
/// Accepts the current wrapper {disks, events, event_error,
/// smart_error}, a bare disk object, or the legacy bare disk array.
/// Per disk: existing fields preserved, private _smart_* transport
/// fields consumed and removed, smart/event_errors/score/grade/
/// score_deductions/recommendations/verdict/notes filled in, missing
/// counters left null (never faked as 0). Top level: supported /
/// source / disks plus event_errors (all events), event_error,
/// smart_error, and event_errors_unassigned when some events could
/// not be attributed to a disk.
#[cfg_attr(not(windows), allow(dead_code))] // used by health_check_windows + tests
pub(crate) fn build_health_result(parsed: Value) -> Result<Value, String> {
    let (disks_val, events_val, event_error, smart_error) = match parsed {
        Value::Obj(_) if parsed.get("disks").is_some() => (
            parsed.get("disks").cloned().unwrap_or(Value::Null),
            parsed.get("events").cloned().unwrap_or(Value::Null),
            parsed.get("event_error").cloned().unwrap_or(Value::Null),
            parsed.get("smart_error").cloned().unwrap_or(Value::Null),
        ),
        Value::Obj(_) => (Value::Arr(vec![parsed]), Value::Null, Value::Null, Value::Null),
        Value::Arr(_) => (parsed, Value::Null, Value::Null, Value::Null),
        _ => return Err("unexpected health output".into()),
    };
    let as_obj_list = |v: Value| -> Vec<Value> {
        match v {
            Value::Obj(_) => vec![v],
            Value::Arr(a) => a
                .into_iter()
                .filter(|d| matches!(d, Value::Obj(_)))
                .collect(),
            _ => Vec::new(),
        }
    };
    let disks_raw = as_obj_list(disks_val);
    let events = as_obj_list(events_val);
    // Distribute event-log errors: explicit disk reference wins; with
    // a single disk every disk error belongs to it; otherwise
    // unassigned events are reported at top level, never guessed.
    let disk_numbers: Vec<Option<i64>> =
        disks_raw.iter().map(health_pro::disk_number_of).collect();
    let (per_disk, unassigned) = health_pro::assign_events(&disk_numbers, &events);
    let smart_error_str = smart_error.as_str().unwrap_or("");
    let mut disks: Vec<Value> = Vec::new();
    for (i, d) in disks_raw.into_iter().enumerate() {
        let mut pairs = match d {
            Value::Obj(p) => p,
            _ => continue,
        };
        let take = |pairs: &mut Vec<(String, Value)>, key: &str| -> Option<Value> {
            let mut found = None;
            pairs.retain(|(k, v)| {
                if k == key {
                    found = Some(v.clone());
                    false
                } else {
                    true
                }
            });
            found
        };
        let data_b64 = take(&mut pairs, "_smart_data_b64");
        let thr_b64 = take(&mut pairs, "_smart_thresholds_b64");
        let predict = take(&mut pairs, "_smart_predict_failure");
        let data_b64_str = data_b64.as_ref().and_then(|v| v.as_str());
        let mut note: Option<String> = None;
        if data_b64_str.map(|s| s.is_empty()).unwrap_or(true) {
            let bus = pairs
                .iter()
                .rev()
                .find(|(k, _)| k == "bus_type")
                .and_then(|(_, v)| v.as_str())
                .unwrap_or("");
            if bus.to_uppercase() == "NVME" {
                note = Some(health_pro::NVME_NOTE.to_string());
            } else if !smart_error_str.is_empty() {
                note = Some(format!(
                    "WMI SMART 读取失败：{}（可能需要管理员权限）；未伪造任何属性。",
                    smart_error_str
                ));
            }
        }
        let predict_bool = match predict {
            Some(Value::Bool(b)) => Some(b),
            _ => None,
        };
        health_pro::set_field(
            &mut pairs,
            "smart",
            health_pro::smart_section(
                data_b64_str,
                thr_b64.as_ref().and_then(|v| v.as_str()),
                predict_bool,
                note,
            ),
        );
        health_pro::set_field(
            &mut pairs,
            "event_errors",
            health_pro::summarise_events(&per_disk[i], 30, 20),
        );
        health_pro::merge_nvme(&mut pairs);
        health_pro::enrich_disk(&mut pairs);
        let snapshot = Value::Obj(pairs.clone());
        let (mut verdict, notes) = assess_health(&snapshot);
        let score = match snapshot.get("score") {
            Some(Value::Int(s)) => *s,
            _ => 100,
        };
        if score < 50 {
            verdict = "CRITICAL".into();
        } else if score < 80 && verdict == "OK" {
            verdict = "WARNING".into();
        }
        health_pro::set_field(&mut pairs, "verdict", Value::Str(verdict));
        health_pro::set_field(
            &mut pairs,
            "notes",
            Value::Arr(notes.into_iter().map(Value::Str).collect()),
        );
        disks.push(Value::Obj(pairs));
    }
    let mut result: Vec<(String, Value)> = vec![
        ("supported".into(), Value::Bool(true)),
        (
            "source".into(),
            Value::Str(
                "Get-PhysicalDisk + Get-Disk + Get-StorageReliabilityCounter + \
                 WMI SMART (MSStorageDriver_FailurePredict*) + System event log (30d)"
                    .into(),
            ),
        ),
        ("disks".into(), Value::Arr(disks)),
        (
            "event_errors".into(),
            health_pro::summarise_events(&events, 30, 20),
        ),
        ("event_error".into(), event_error.clone()),
        ("smart_error".into(), smart_error),
    ];
    if !unassigned.is_empty() {
        result.push((
            "event_errors_unassigned".into(),
            health_pro::summarise_events(&unassigned, 30, 20),
        ));
    }
    if events.is_empty() {
        if let Some(e) = event_error.as_str().filter(|s| !s.is_empty()) {
            result.push((
                "event_log_note".into(),
                Value::Str(format!(
                    "系统事件日志读取失败（已降级，不影响其它指标）：{}",
                    e
                )),
            ));
        }
    }
    Ok(Value::Obj(result))
}

/// Reliability counters (temperature/wear) need admin; the GUI runs
/// unelevated and gets nulls. Retry once via a UAC-elevated PowerShell
/// that writes the same JSON to a temp file. Declined UAC -> None and
/// the caller keeps the honest unelevated result.
#[cfg(windows)]
fn elevated_health_stdout() -> Option<String> {
    use std::process::Stdio;
    let dir = std::env::temp_dir();
    let stamp = format!("sharkdisk-health-{}", std::process::id());
    let script = dir.join(format!("{}.ps1", stamp));
    let out_file = dir.join(format!("{}.json", stamp));
    let body = format!("{} | Out-File -Encoding utf8 '{}'\n",
        HEALTH_PS.trim_end(), out_file.to_string_lossy().replace('\'', "''"));
    std::fs::write(&script, body).ok()?;
    let ps = crate::hidden_process::powershell_exe();
    // -WindowStyle Hidden on BOTH the outer Start-Process and the
    // elevated child's ArgumentList, so neither flashes a console.
    let launch = format!(
        "Start-Process -FilePath '{}' -Verb RunAs -Wait -WindowStyle Hidden \
         -ArgumentList '-WindowStyle','Hidden','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','{}'",
        ps.replace('\'', "''"), script.to_string_lossy().replace('\'', "''"));
    // Bounded wait: an ignored UAC prompt must not hang health forever.
    let mut child = crate::hidden_process::powershell()
        .args(["-Command", &launch])
        .stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if std::time::Instant::now() > deadline => {
                let _ = child.kill(); let _ = child.wait();
                let _ = std::fs::remove_file(&script);
                let _ = std::fs::remove_file(&out_file);
                return None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(200)),
            Err(_) => return None,
        }
    };
    let text = std::fs::read_to_string(&out_file).ok();
    let _ = std::fs::remove_file(&script);
    let _ = std::fs::remove_file(&out_file);
    if status.success() { text } else { None }
}

#[cfg(windows)]
fn health_check_windows() -> Value {
    use std::process::Stdio;
    let err = |msg: String| {
        Value::obj(vec![
            ("supported", Value::Bool(true)),
            ("error", Value::Str(msg)),
            ("disks", Value::Arr(vec![])),
        ])
    };
    // hidden_process::powershell() adds -WindowStyle Hidden
    // -NoProfile -NonInteractive, CREATE_NO_WINDOW and a null stdin
    // (GUI processes have no valid stdin handle; inheriting it makes
    // CreateProcess fail with os error 50).
    let mut child = match crate::hidden_process::powershell()
        .args(["-Command", HEALTH_PS])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return err(format!("cannot run PowerShell: {}", e)),
    };
    // Drain both pipes concurrently: reading only after exit deadlocks
    // when PowerShell output exceeds the pipe capacity.
    let out_thread = child.stdout.take().map(|mut so| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = so.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });
    let err_thread = child.stderr.take().map(|mut se| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = se.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });
    // std has no wait-with-timeout; poll and kill after 120s like Python.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return err("health query timed out after 120s".into());
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => return err(format!("cannot run PowerShell: {}", e)),
        }
    };
    let stdout = out_thread.map(|t| t.join().unwrap_or_default()).unwrap_or_default();
    let stderr = err_thread.map(|t| t.join().unwrap_or_default()).unwrap_or_default();
    if !status.success() {
        let tail: String = stderr.trim().chars().rev().take(500).collect::<String>()
            .chars().rev().collect();
        return err(tail);
    }
    // Temperature null = unelevated reliability counter; retry
    // elevated (UAC) once, keep original if declined. (Other nulls —
    // SMART blobs, unexposed counters — must not trigger UAC.)
    let temp_null = |s: &str| {
        s.contains("\"temperature_c\": null") || s.contains("\"temperature_c\":null")
    };
    // NVMe disks get temperature/wear/power from the NVMe health log
    // (merge_nvme) without elevation, so no UAC retry for them.
    let stdout = if temp_null(&stdout) && !stdout.contains("\"NVMe\"") {
        match elevated_health_stdout() {
            Some(t) if t.contains("temperature_c") && !temp_null(&t) => t,
            _ => stdout,
        }
    } else { stdout };
    let parsed = match crate::json::parse(stdout.trim().trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(e) => return err(format!("unparsable health output: {}", e)),
    };
    match build_health_result(parsed) {
        Ok(v) => v,
        Err(e) => err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(path: &str, size: u64, age: f64) -> String {
        classify(Path::new(path), size, age).0
    }
    #[test]
    fn classify_parity() {
        assert_eq!(v("/home/u/Documents/secret.txt", 10, 100.0), "KEEP_NEVER_TOUCH");
        assert_eq!(v("/home/u/.ssh/id_rsa", 10, 100.0), "KEEP_NEVER_TOUCH");
        assert_eq!(v("C:/pagefile.sys", 10, 100.0), "SYSTEM_RESERVED");
        assert_eq!(v("/home/u/cache/old.tmp", 10, 30.0), "SAFE_CACHE_CANDIDATE");
        assert_eq!(v("/home/u/cache/new.tmp", 10, 1.0), "REVIEW_CACHE_RECENT");
        // substring traps: catalog/dialog/login must not hit cache/log rules
        assert_eq!(v("/home/u/catalog/data.bin", 10, 30.0), "REVIEW");
        assert_eq!(v("/home/u/project/audit.log", 10, 30.0), "REVIEW");
        assert_eq!(v("/home/u/cache/audit.log", 10, 30.0), "SAFE_CACHE_CANDIDATE");
        // tmp folder name alone is NOT whitelisted
        assert_eq!(v("/home/u/tmp/keep.dat", 10, 30.0), "REVIEW");
        assert_eq!(v("/home/u/repo/.git/config", 10, 30.0), "KEEP");
        assert_eq!(v("/home/u/.codex/sessions/x.jsonl", 10, 30.0), "REVIEW_CODEX_SESSIONS");
        assert_eq!(v("/home/u/.codex/cache/x.tmp", 10, 30.0), "REVIEW_CODEX_CACHE");
        assert_eq!(v("/home/u/models/big.gguf", 200 * MB, 30.0), "REVIEW_BIG_MODEL");
        assert_eq!(v("/home/u/code/main.rs", 10, 30.0), "REVIEW_CODE_OR_SESSION");
        assert_eq!(v("/home/u/AppData/Local/app/data.dat", 10, 30.0), "REVIEW_APP_DATA");
        assert_eq!(v("/home/u/big.dat", 2 * 1024 * MB, 30.0), "REVIEW_OVER_1GB");
        // sensitive beats cache
        assert_eq!(v("/home/u/cache/wallet.dat", 10, 30.0), "KEEP_NEVER_TOUCH");
    }
    #[test]
    fn classify_system_junk() {
        // Mirror of python/tests/test_system_junk.py. Core invariant:
        // system junk is recognised but never SAFE_CACHE_CANDIDATE
        // (cleaned only via Disk Cleanup / DISM / pnputil, not by hand).
        let cases: &[(&str, &str)] = &[
            (
                r"C:\Windows\SoftwareDistribution\Download\abc\update.cab",
                "SYSTEM_JUNK_UPDATE_CACHE",
            ),
            (
                r"C:\ProgramData\Microsoft\Windows\DeliveryOptimization\Cache\f.bin",
                "SYSTEM_JUNK_UPDATE_CACHE",
            ),
            (
                r"D:\DeliveryOptimization\Cache\f.bin",
                "SYSTEM_JUNK_UPDATE_CACHE",
            ),
            (
                r"C:\Windows\SoftwareDistribution\DataStore\DataStore.edb",
                "REVIEW_SYSTEM_UPDATE_STORE",
            ),
            (
                r"C:\Windows\WinSxS\amd64_component\file.dll",
                "SYSTEM_JUNK_WINSXS_DISM_ONLY",
            ),
            (
                r"C:\Windows\servicing\LCU\package.mum",
                "SYSTEM_JUNK_WINSXS_DISM_ONLY",
            ),
            (r"C:\Windows\Temp\old.tmp", "SYSTEM_JUNK_TEMP"),
            (r"C:\Windows\Logs\CBS\CBS.log", "SYSTEM_JUNK_LOG"),
            (r"C:\Windows\Panther\setupact.log", "SYSTEM_JUNK_LOG"),
            (
                r"C:\Windows\System32\winevt\Logs\System.evtx",
                "SYSTEM_JUNK_LOG",
            ),
            (r"C:\Windows\INF\setupapi.dev.log", "SYSTEM_JUNK_LOG"),
            (r"C:\ProgramData\USOShared\Logs\uso.log", "SYSTEM_JUNK_LOG"),
            (
                r"C:\Windows\Prefetch\APP.EXE-1234.pf",
                "SYSTEM_JUNK_PREFETCH",
            ),
            (
                r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\r\Report.wer",
                "SYSTEM_JUNK_ERROR_REPORT",
            ),
            (
                r"C:\Windows\Minidump\121626-1.dmp",
                "SYSTEM_JUNK_ERROR_REPORT",
            ),
            (
                r"C:\Windows\LiveKernelReports\watchdog.dmp",
                "SYSTEM_JUNK_ERROR_REPORT",
            ),
            (
                r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Results\x",
                "SYSTEM_JUNK_DEFENDER_HISTORY",
            ),
            (
                r"C:\Windows\System32\DriverStore\FileRepository\nv_disp.inf_amd64\a.sys",
                "SYSTEM_JUNK_DRIVER_STORE",
            ),
            (
                r"C:\Windows.old\Windows\System32\old.dll",
                "SYSTEM_JUNK_OLD_WINDOWS",
            ),
            (
                r"C:\$Recycle.Bin\S-1-5-21\$RABC123.tmp",
                "SYSTEM_JUNK_RECYCLE_BIN",
            ),
            (r"C:\Windows\Installer\abc.msi", "KEEP_SYSTEM_INSTALLER"),
            (r"C:\Windows\System32\kernel32.dll", "KEEP_SYSTEM_FILE"),
            (r"C:\Windows\Fonts\msyh.ttc", "KEEP_SYSTEM_FILE"),
            (r"C:\Windows\INF\oem1.inf", "KEEP_SYSTEM_FILE"),
            (
                r"C:\ProgramData\Package Cache\{guid}\setup.msi",
                "REVIEW_SYSTEM_PACKAGE_CACHE",
            ),
            (
                r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
                "REVIEW_SYSTEM_SEARCH_INDEX",
            ),
            // traps: not anchored at drive root -> generic rules
            (r"D:\backup\Windows\Temp\keep.tmp", "SAFE_CACHE_CANDIDATE"),
            (
                r"D:\backup\Windows\System32\notes.md",
                "REVIEW_CODE_OR_SESSION",
            ),
            (r"C:\Users\u\Downloads\windows-update.log", "REVIEW"),
            (r"C:\Users\u\cache\old.tmp", "SAFE_CACHE_CANDIDATE"),
            (r"C:\pagefile.sys", "SYSTEM_RESERVED"),
        ];
        for (path, want) in cases {
            let (got, reason) = classify(Path::new(path), 10, 30.0);
            assert_eq!(&got, want, "{path}");
            if want.starts_with("SYSTEM_JUNK")
                || want.starts_with("KEEP_SYSTEM")
                || want.starts_with("REVIEW_SYSTEM")
            {
                assert_ne!(got, "SAFE_CACHE_CANDIDATE", "{path}");
                assert!(
                    reason.contains("不手删")
                        || reason.contains("永不手删")
                        || reason.contains("绝不手删"),
                    "{path}: {reason}"
                );
            }
        }
    }
    #[test]
    fn assess_parity() {
        let d = crate::json::parse(
            r#"{"health_status":"Healthy","temperature_c":40,"temperature_max_c":80,
                "wear_percent":10,"power_on_hours":100,"start_stop_cycles":5,
                "read_errors_total":0,"write_errors_total":0}"#,
        )
        .unwrap();
        assert_eq!(assess_health(&d).0, "OK");
        let d = crate::json::parse(r#"{"health_status":"Warning","wear_percent":95}"#).unwrap();
        assert_eq!(assess_health(&d).0, "CRITICAL");
        let d = crate::json::parse(r#"{"health_status":"Healthy"}"#).unwrap();
        let (lvl, notes) = assess_health(&d);
        assert_eq!(lvl, "OK");
        assert!(notes.iter().any(|n| n.contains("未暴露")));
        // SMART predict-failure / failed attr / event count notes.
        let d = crate::json::parse(
            r#"{"health_status":"Healthy","power_on_hours":1,
                "start_stop_cycles":1,"read_errors_total":0,
                "write_errors_total":0,
                "smart":{"predict_failure":true,"attributes":[
                  {"id":5,"name_zh":"重映射扇区数","value":10,"threshold":10,
                   "raw":3,"critical":true,"status":"failed"}]},
                "event_errors":{"count":4}}"#,
        )
        .unwrap();
        let (lvl, notes) = assess_health(&d);
        assert_eq!(lvl, "CRITICAL");
        assert!(notes.iter().any(|n| n.contains("PredictFailure")));
        assert!(notes.iter().any(|n| n.contains("已跌破阈值")));
        assert!(notes.iter().any(|n| n.contains("错误 4 条")));
    }

    fn b64(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = ((chunk[0] as u32) << 16)
                | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                | (*chunk.get(2).unwrap_or(&0) as u32);
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
            out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
        }
        out
    }

    #[test]
    fn health_ps_contract() {
        // Script must stay valid-shaped: wrapper fields, WMI SMART
        // classes, 30d event cap, and never a serial number.
        for needle in [
            "Get-PhysicalDisk",
            "Get-Disk",
            "Get-StorageReliabilityCounter",
            "MSStorageDriver_FailurePredictData",
            "MSStorageDriver_FailurePredictThresholds",
            "MSStorageDriver_FailurePredictStatus",
            "Get-WinEvent",
            "storahci|stornvme|ntfs|storport",
            "Select-Object -First 200",
            "AddDays(-30)",
            "_smart_data_b64",
            "_smart_thresholds_b64",
            "_smart_predict_failure",
            "disk_number",
            "partition_style",
            "logical_sector_bytes",
            "event_error",
            "smart_error",
        ] {
            assert!(HEALTH_PS.contains(needle), "HEALTH_PS missing {}", needle);
        }
        assert!(!HEALTH_PS.to_lowercase().contains("serial"));
    }

    #[test]
    fn build_health_result_wrapper() {
        // ATA disk 0 with SMART blob (id5 raw=3 warning) + NVMe disk 1
        // without blob; events: one named disk0, one unnamed.
        let mut data = vec![0u8; 512];
        let mut thr = vec![0u8; 512];
        data[2] = 5;
        data[5] = 100;
        data[6] = 100;
        data[7] = 3; // raw LE first byte
        thr[2] = 5;
        thr[3] = 10;
        let payload = crate::json::parse(&format!(
            r#"{{"disks":[
              {{"friendly_name":"ATA SSD","media_type":"SSD","bus_type":"SATA",
                "health_status":"Healthy","operational_status":"Online",
                "size_bytes":1000,"firmware_version":"1.0","disk_number":0,
                "partition_style":"GPT","is_boot":true,"is_system":true,
                "logical_sector_bytes":512,"physical_sector_bytes":4096,
                "temperature_c":40,"temperature_max_c":80,"wear_percent":10,
                "power_on_hours":100,"start_stop_cycles":5,
                "read_errors_total":0,"write_errors_total":0,
                "_smart_data_b64":"{}","_smart_thresholds_b64":"{}",
                "_smart_predict_failure":false}},
              {{"friendly_name":"NVMe SSD","bus_type":"NVMe",
                "health_status":"Healthy","operational_status":"Online",
                "disk_number":1,"partition_style":"GPT","is_boot":false,
                "is_system":false,"logical_sector_bytes":512,
                "physical_sector_bytes":512,"temperature_c":45,
                "_smart_data_b64":null,"_smart_thresholds_b64":null,
                "_smart_predict_failure":null}}],
             "events":[
              {{"time":"2026-12-01 00:00:00","provider":"disk","id":7,
                "message":"Harddisk0 has a bad block"}},
              {{"time":"2026-12-02 00:00:00","provider":"ntfs","id":55,
                "message":"volume dirty"}}],
             "event_error":null,"smart_error":null}}"#,
            b64(&data),
            b64(&thr)
        ))
        .unwrap();
        let r = build_health_result(payload).unwrap();
        assert_eq!(r.get("supported"), Some(&Value::Bool(true)));
        assert!(r.get("source").unwrap().as_str().unwrap().contains("WMI SMART"));
        assert_eq!(r.get("event_error"), Some(&Value::Null));
        assert_eq!(r.get("smart_error"), Some(&Value::Null));
        assert_eq!(
            r.get("event_errors").unwrap().get("count"),
            Some(&Value::Int(2))
        );
        assert_eq!(
            r.get("event_errors_unassigned").unwrap().get("count"),
            Some(&Value::Int(1))
        );
        let disks = r.get("disks").unwrap().as_arr().unwrap();
        assert_eq!(disks.len(), 2);
        let d0 = &disks[0];
        // Private transport fields never leak into the output.
        let text = r.to_string_compact();
        assert!(!text.contains("_smart_"), "private field leaked");
        assert_eq!(d0.get("disk_number"), Some(&Value::Int(0)));
        assert_eq!(d0.get("partition_style").unwrap().as_str(), Some("GPT"));
        assert_eq!(d0.get("is_boot"), Some(&Value::Bool(true)));
        assert_eq!(d0.get("physical_sector_bytes"), Some(&Value::Int(4096)));
        let smart = d0.get("smart").unwrap();
        assert_eq!(smart.get("supported"), Some(&Value::Bool(true)));
        assert_eq!(smart.get("predict_failure"), Some(&Value::Bool(false)));
        let attrs = smart.get("attributes").unwrap().as_arr().unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].get("id"), Some(&Value::Int(5)));
        assert_eq!(attrs[0].get("raw"), Some(&Value::Int(3)));
        assert_eq!(attrs[0].get("threshold"), Some(&Value::Int(10)));
        assert_eq!(attrs[0].get("status").unwrap().as_str(), Some("warning"));
        assert_eq!(
            d0.get("event_errors").unwrap().get("count"),
            Some(&Value::Int(1))
        );
        // Score: 8 (warn-crit) + 3 (1 event) = 89 -> B, verdict WARNING.
        assert_eq!(d0.get("score"), Some(&Value::Int(89)));
        assert_eq!(d0.get("grade").unwrap().as_str(), Some("B"));
        assert_eq!(d0.get("verdict").unwrap().as_str(), Some("WARNING"));
        assert!(!d0.get("score_deductions").unwrap().as_arr().unwrap().is_empty());
        assert!(!d0.get("recommendations").unwrap().as_arr().unwrap().is_empty());
        assert!(d0
            .get("notes")
            .unwrap()
            .as_arr()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("SMART 5")));
        // NVMe: honest unsupported SMART, missing counters null not 0.
        let d1 = &disks[1];
        let smart1 = d1.get("smart").unwrap();
        assert_eq!(smart1.get("supported"), Some(&Value::Bool(false)));
        assert!(smart1.get("note").unwrap().as_str().unwrap().contains("NVMe"));
        assert_eq!(d1.get("wear_percent"), Some(&Value::Null));
        assert_eq!(d1.get("power_on_hours"), Some(&Value::Null));
        assert_eq!(
            d1.get("event_errors").unwrap().get("count"),
            Some(&Value::Int(0))
        );
        assert_eq!(d1.get("score"), Some(&Value::Int(100)));
        assert_eq!(d1.get("verdict").unwrap().as_str(), Some("OK"));
    }

    #[test]
    fn build_health_result_legacy_and_errors() {
        // Legacy bare array (old HEALTH_PS) still parses + enriches.
        let payload = crate::json::parse(
            r#"[{"friendly_name":"Old","health_status":"Healthy",
                 "temperature_c":null}]"#,
        )
        .unwrap();
        let r = build_health_result(payload).unwrap();
        let disks = r.get("disks").unwrap().as_arr().unwrap();
        assert_eq!(disks.len(), 1);
        let d = &disks[0];
        assert_eq!(d.get("disk_number"), Some(&Value::Null));
        assert_eq!(d.get("temperature_c"), Some(&Value::Null));
        assert_eq!(
            d.get("smart").unwrap().get("supported"),
            Some(&Value::Bool(false))
        );
        assert_eq!(d.get("score"), Some(&Value::Int(100)));
        assert_eq!(r.get("event_error"), Some(&Value::Null));
        assert!(r.get("event_errors_unassigned").is_none());
        // Bare single disk object.
        let r = build_health_result(
            crate::json::parse(r#"{"friendly_name":"One","health_status":"Healthy"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(r.get("disks").unwrap().as_arr().unwrap().len(), 1);
        // Wrapper with event/smart errors and no events: notes surface,
        // SATA disk without blob explains the WMI failure honestly.
        let payload = crate::json::parse(
            r#"{"disks":[{"friendly_name":"SATA","bus_type":"SATA",
                          "health_status":"Healthy","disk_number":0}],
                "events":[],"event_error":"access denied",
                "smart_error":"wmi denied"}"#,
        )
        .unwrap();
        let r = build_health_result(payload).unwrap();
        assert_eq!(r.get("event_error").unwrap().as_str(), Some("access denied"));
        assert_eq!(r.get("smart_error").unwrap().as_str(), Some("wmi denied"));
        assert!(r
            .get("event_log_note")
            .unwrap()
            .as_str()
            .unwrap()
            .contains("access denied"));
        let note = r.get("disks").unwrap().as_arr().unwrap()[0]
            .get("smart")
            .unwrap()
            .get("note")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        assert!(note.contains("wmi denied"), "{}", note);
        // Garbage top-level is an error, not a panic.
        assert!(build_health_result(Value::Int(3)).is_err());
        assert!(build_health_result(Value::Null).is_err());
    }
}
