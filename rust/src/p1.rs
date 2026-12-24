//! P1 features (Rust parity with python/aomei_features.py P1 section):
//! duplicate file finder, SSD secure erase (gated plan + virtual),
//! WinToGo plan, NTFS->FAT32 rebuild plan + virtual conversion.
//! Std only. Real-disk destructive steps are plans + generated
//! commands behind explicit gates; virtual executes run on image
//! files / VirtualDisk only and verify by re-reading.

use crate::engine::VirtualDisk;
use crate::json::Value;
use crate::sha256::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MIB: u64 = 1024 * 1024;
const DUP_SAMPLE: u64 = 64 * 1024;
pub const SECURE_ERASE_PHRASE: &str = "SECURE ERASE";
const FAT32_MAX_FILE: u64 = 4 * 1024 * 1024 * 1024 - 1;

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}
fn i(v: u64) -> Value {
    Value::Int(v as i64)
}
fn arr_str(items: &[&str]) -> Value {
    Value::Arr(items.iter().map(|x| s(x)).collect())
}
fn plan_id(core: &Value) -> String {
    crate::sha256::sha256_hex(core.to_string_compact().as_bytes())
}
fn check_confirm(confirm: bool, dry_run: bool, what: &str) -> Result<(), String> {
    if !dry_run && !confirm {
        return Err(format!(
            "{}: refusing to write without confirm=true (dry_run is the default preview)",
            what
        ));
    }
    Ok(())
}
fn refuse_device(path: &str) -> Result<(), String> {
    let low = path.replace('\\', "/").to_lowercase();
    if low.starts_with("/dev/") || low.starts_with("//./") {
        return Err(format!("refusing device path {} (image files only)", path));
    }
    Ok(())
}

// --- Duplicate file finder -------------------------------------------------

fn hash_file(path: &Path, sample_only: bool) -> Result<String, String> {
    let size = fs::metadata(path).map_err(|e| e.to_string())?.len();
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    if sample_only && size > 2 * DUP_SAMPLE {
        let mut buf = vec![0u8; DUP_SAMPLE as usize];
        f.read_exact(&mut buf).map_err(|e| e.to_string())?;
        h.update(&buf);
        f.seek(SeekFrom::Start(size - DUP_SAMPLE))
            .map_err(|e| e.to_string())?;
        f.read_exact(&mut buf).map_err(|e| e.to_string())?;
        h.update(&buf);
        h.update(size.to_string().as_bytes());
    } else {
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
    }
    Ok(h.finalize_hex())
}

fn walk(root: &Path, out: &mut Vec<PathBuf>, skipped_links: &mut u64) {
    let entries = match fs::read_dir(root) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if ft.is_symlink() {
            *skipped_links += 1;
        } else if ft.is_dir() {
            walk(&path, out, skipped_links);
        } else if ft.is_file() {
            out.push(path);
        }
    }
}

/// Size -> sample hash -> full SHA-256 confirm. Symlinks never
/// followed/reported. Read-only.
pub fn find_duplicates(
    roots: &[String],
    min_size_bytes: u64,
    max_files: u64,
) -> Result<Value, String> {
    if roots.is_empty() {
        return Err("find_duplicates needs at least one root".into());
    }
    let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    let mut errors: Vec<Value> = Vec::new();
    let (mut scanned, mut skipped_links) = (0u64, 0u64);
    for root in roots {
        let root_path = Path::new(root);
        if !root_path.is_dir() {
            return Err(format!("root is not a directory: {}", root));
        }
        let mut files = Vec::new();
        walk(root_path, &mut files, &mut skipped_links);
        for path in files {
            scanned += 1;
            if scanned > max_files {
                return Err(format!(
                    "scan exceeded max_files={}; narrow the roots or raise the cap explicitly",
                    max_files
                ));
            }
            match fs::metadata(&path) {
                Ok(m) => {
                    let size = m.len();
                    if size >= min_size_bytes && size > 0 {
                        by_size.entry(size).or_default().push(path);
                    }
                }
                Err(e) => errors.push(Value::obj(vec![
                    ("path", s(&path.to_string_lossy())),
                    ("error", s(&e.to_string())),
                ])),
            }
        }
    }
    let mut groups: Vec<Value> = Vec::new();
    for (size, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        let mut by_sample: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for path in &paths {
            match hash_file(path, true) {
                Ok(d) => by_sample.entry(d).or_default().push(path.clone()),
                Err(e) => errors.push(Value::obj(vec![
                    ("path", s(&path.to_string_lossy())),
                    ("error", s(&e)),
                ])),
            }
        }
        for sample_paths in by_sample.values() {
            if sample_paths.len() < 2 {
                continue;
            }
            let mut by_full: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
            for path in sample_paths {
                match hash_file(path, false) {
                    Ok(d) => by_full.entry(d).or_default().push(path.clone()),
                    Err(e) => errors.push(Value::obj(vec![
                        ("path", s(&path.to_string_lossy())),
                        ("error", s(&e)),
                    ])),
                }
            }
            for (digest, mut dup_paths) in by_full {
                if dup_paths.len() < 2 {
                    continue;
                }
                dup_paths.sort();
                let files: Vec<Value> = dup_paths
                    .iter()
                    .map(|p| {
                        let mtime = fs::metadata(p)
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        Value::obj(vec![
                            ("path", s(&p.to_string_lossy())),
                            ("size_bytes", i(size)),
                            ("mtime_unix", i(mtime)),
                        ])
                    })
                    .collect();
                let keeper = dup_paths
                    .iter()
                    .min_by_key(|p| (p.to_string_lossy().len(), p.to_string_lossy().to_string()))
                    .unwrap()
                    .to_string_lossy()
                    .to_string();
                groups.push(Value::obj(vec![
                    ("sha256", s(&digest)),
                    ("size_bytes", i(size)),
                    ("count", i(dup_paths.len() as u64)),
                    ("files", Value::Arr(files)),
                    ("keeper_suggestion", s(&keeper)),
                    ("reclaimable_bytes", i(size * (dup_paths.len() as u64 - 1))),
                ]));
            }
        }
    }
    groups.sort_by_key(|g| {
        std::cmp::Reverse(g.get("reclaimable_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64)
    });
    let reclaimable: u64 = groups
        .iter()
        .map(|g| g.get("reclaimable_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64)
        .sum();
    let duplicate_files: u64 = groups
        .iter()
        .map(|g| (g.get("count").and_then(|v| v.as_f64()).unwrap_or(1.0) as u64).saturating_sub(1))
        .sum();
    Ok(Value::obj(vec![
        ("kind", s("duplicate_scan")),
        ("roots", Value::Arr(roots.iter().map(|r| s(r)).collect())),
        ("min_size_bytes", i(min_size_bytes)),
        ("files_scanned", i(scanned)),
        ("skipped_symlinks", i(skipped_links)),
        ("errors", Value::Arr(errors)),
        ("group_count", i(groups.len() as u64)),
        ("duplicate_files", i(duplicate_files)),
        ("reclaimable_bytes", i(reclaimable)),
        ("groups", Value::Arr(groups)),
    ]))
}

pub fn plan_duplicate_cleanup(
    scan: &Value,
    delete_paths: Option<&[String]>,
) -> Result<Value, String> {
    if scan.get("kind").and_then(|v| v.as_str()) != Some("duplicate_scan") {
        return Err("not a duplicate_scan result".into());
    }
    let groups = scan.get("groups").and_then(|v| v.as_arr()).unwrap_or(&[]);
    let mut known: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for g in groups {
        let size = g.get("size_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        let digest = g.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string();
        for f in g.get("files").and_then(|v| v.as_arr()).unwrap_or(&[]) {
            if let Some(p) = f.get("path").and_then(|v| v.as_str()) {
                known.insert(p.to_string(), (size, digest.clone()));
            }
        }
    }
    let delete: Vec<String> = match delete_paths {
        None => {
            let mut d = Vec::new();
            for g in groups {
                let keeper = g.get("keeper_suggestion").and_then(|v| v.as_str()).unwrap_or("");
                for f in g.get("files").and_then(|v| v.as_arr()).unwrap_or(&[]) {
                    if let Some(p) = f.get("path").and_then(|v| v.as_str()) {
                        if p != keeper {
                            d.push(p.to_string());
                        }
                    }
                }
            }
            d
        }
        Some(list) => {
            for p in list {
                if !known.contains_key(p) {
                    return Err(format!("delete_paths not in scan results: {}", p));
                }
            }
            let mut sorted = list.to_vec();
            sorted.sort();
            sorted.dedup();
            if sorted.len() != list.len() {
                return Err("duplicate entries in delete_paths".into());
            }
            list.to_vec()
        }
    };
    for g in groups {
        let files = g.get("files").and_then(|v| v.as_arr()).unwrap_or(&[]);
        let remaining = files
            .iter()
            .filter(|f| {
                f.get("path")
                    .and_then(|v| v.as_str())
                    .map(|p| !delete.iter().any(|d| d == p))
                    .unwrap_or(false)
            })
            .count();
        if remaining == 0 {
            return Err(
                "refusing to delete every copy of a duplicate group; one copy must survive"
                    .into(),
            );
        }
    }
    let mut entries: Vec<Value> = delete
        .iter()
        .map(|p| {
            let (size, digest) = known.get(p).cloned().unwrap_or((0, String::new()));
            Value::obj(vec![
                ("path", s(p)),
                ("size_bytes", i(size)),
                ("sha256", s(&digest)),
            ])
        })
        .collect();
    entries.sort_by_key(|e| e.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string());
    let reclaimable: u64 = entries
        .iter()
        .map(|e| e.get("size_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64)
        .sum();
    let core = Value::obj(vec![
        ("kind", s("duplicate_cleanup")),
        ("delete", Value::Arr(entries.clone())),
    ]);
    Ok(Value::obj(vec![
        ("kind", s("duplicate_cleanup")),
        ("dry_run", Value::Bool(true)),
        ("confirm_required", Value::Bool(true)),
        ("delete_count", i(entries.len() as u64)),
        ("reclaimable_bytes", i(reclaimable)),
        ("plan_id", s(&plan_id(&core))),
        ("delete", Value::Arr(entries)),
    ]))
}

/// Re-verify size+full hash immediately before unlinking.
pub fn execute_duplicate_cleanup(
    plan: &Value,
    confirm: bool,
    dry_run: bool,
) -> Result<Value, String> {
    if plan.get("kind").and_then(|v| v.as_str()) != Some("duplicate_cleanup") {
        return Err("not a duplicate_cleanup plan".into());
    }
    let entries = plan.get("delete").and_then(|v| v.as_arr()).unwrap_or(&[]);
    if dry_run {
        return Ok(Value::obj(vec![
            ("dry_run", Value::Bool(true)),
            ("executed", Value::Bool(false)),
            (
                "would_delete",
                Value::Arr(
                    entries
                        .iter()
                        .filter_map(|e| e.get("path").and_then(|v| v.as_str()).map(s))
                        .collect(),
                ),
            ),
        ]));
    }
    check_confirm(confirm, dry_run, "duplicate cleanup")?;
    let (mut deleted, mut skipped, mut reclaimed) = (Vec::new(), Vec::new(), 0u64);
    for entry in entries {
        let path_str = entry.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let path = Path::new(path_str);
        let size = entry.get("size_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        let digest = entry.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
        let result = (|| -> Result<(), String> {
            if path.is_symlink() || !path.is_file() {
                return Err("missing or symlink at execute time".into());
            }
            if fs::metadata(path).map_err(|e| e.to_string())?.len() != size
                || hash_file(path, false)? != digest
            {
                return Err("content changed since scan".into());
            }
            fs::remove_file(path).map_err(|e| e.to_string())
        })();
        match result {
            Ok(()) => {
                deleted.push(s(path_str));
                reclaimed += size;
            }
            Err(e) => skipped.push(Value::obj(vec![("path", s(path_str)), ("error", s(&e))])),
        }
    }
    Ok(Value::obj(vec![
        ("dry_run", Value::Bool(false)),
        ("executed", Value::Bool(true)),
        ("deleted", Value::Arr(deleted)),
        ("skipped", Value::Arr(skipped)),
        ("reclaimed_bytes", i(reclaimed)),
    ]))
}

// --- SSD secure erase --------------------------------------------------------

pub fn plan_secure_erase(disk: &Value) -> Result<Value, String> {
    let get_str = |k: &str| disk.get(k).and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
    let media = get_str("media_type");
    let bus = get_str("bus");
    let flag = |k: &str| disk.get(k).map(|v| v.is_true()).unwrap_or(false);
    let mut blocked: Vec<Value> = Vec::new();
    let mut warnings: Vec<Value> = Vec::new();
    if flag("is_system") || flag("is_boot") {
        blocked.push(s("system/boot disk: secure erase would destroy the running OS; boot from other media first"));
    }
    if bus == "USB" {
        blocked.push(s("USB bridge: ATA/NVMe erase commands usually do not pass through; connect directly or accept overwrite-only"));
    }
    if flag("frozen") {
        blocked.push(s("drive is frozen (BIOS security freeze): power-cycle/sleep-resume cycle required before ATA Secure Erase"));
    }
    let (method, commands): (&str, Vec<&str>) = if media == "SSD" && bus == "NVME" {
        (
            if flag("sanitize_supported") { "nvme_sanitize" } else { "nvme_format_crypto_erase" },
            vec![
                "rem Identify first, twice: nvme list / Get-Disk, match model+serial+size to this plan",
                "nvme sanitize /dev/nvmeXn1 --sanact=2 (block erase; --sanact=4 crypto erase if supported)",
                "nvme sanitize-log /dev/nvmeXn1 (poll until complete)",
                "rem fallback: nvme format /dev/nvmeXn1 --ses=1 or --ses=2",
            ],
        )
    } else if media == "SSD" && (bus == "SATA" || bus == "ATA") {
        (
            if flag("secure_erase_supported") { "ata_secure_erase_enhanced" } else { "ata_secure_erase" },
            vec![
                "rem Identify first, twice: hdparm -I /dev/sdX, match model+serial+size; check frozen state",
                "hdparm --user-master u --security-set-pass SharkDisk /dev/sdX",
                "hdparm --user-master u --security-erase-enhanced SharkDisk /dev/sdX (or --security-erase)",
                "rem Do NOT interrupt power during erase",
            ],
        )
    } else {
        warnings.push(s("no hardware erase path in inventory: full overwrite is weaker on SSDs (wear-leveling/over-provisioning can retain old blocks); prefer hardware sanitize"));
        (
            "overwrite_fallback",
            vec!["rem Overwrite fallback (weakest): one full zero pass + read-back verification"],
        )
    };
    if media != "SSD" {
        warnings.push(s("media_type is not SSD: hardware secure erase semantics differ; overwrite is normally sufficient for HDDs"));
    }
    let disk_summary = Value::obj(vec![
        ("model", disk.get("model").cloned().unwrap_or(Value::Null)),
        ("serial", disk.get("serial").cloned().unwrap_or(Value::Null)),
        ("media_type", disk.get("media_type").cloned().unwrap_or(Value::Null)),
        ("bus", disk.get("bus").cloned().unwrap_or(Value::Null)),
        ("size_bytes", disk.get("size_bytes").cloned().unwrap_or(Value::Null)),
        ("is_system", Value::Bool(flag("is_system"))),
        ("is_boot", Value::Bool(flag("is_boot"))),
    ]);
    let core = Value::obj(vec![
        ("kind", s("secure_erase")),
        ("method", s(method)),
        ("disk", disk_summary.clone()),
    ]);
    Ok(Value::obj(vec![
        ("kind", s("secure_erase")),
        ("dry_run", Value::Bool(true)),
        ("confirm_required", Value::Bool(true)),
        ("destructive", Value::Bool(true)),
        ("irreversible", Value::Bool(true)),
        ("method", s(method)),
        ("disk", disk_summary),
        ("blocked", Value::Arr(blocked)),
        ("warnings", Value::Arr(warnings)),
        ("commands", arr_str(&commands)),
        (
            "gates",
            arr_str(&[
                "type the phrase SECURE ERASE",
                "acknowledge backup (data is unrecoverable)",
                "acknowledge stable power for the whole erase",
                "verify model+serial+size against the physical disk immediately before running",
            ]),
        ),
        ("boundary", s("plan + generated commands only for real hardware; execution is a reviewed manual/WinPE step, never automatic from SharkDisk")),
        ("plan_id", s(&plan_id(&core))),
    ]))
}

pub fn execute_secure_erase_virtual(
    path: &str,
    confirm: bool,
    dry_run: bool,
    confirm_phrase: Option<&str>,
    backup_ack: bool,
    power_ack: bool,
) -> Result<Value, String> {
    refuse_device(path)?;
    let size = fs::metadata(path).map_err(|e| e.to_string())?.len();
    if dry_run {
        return Ok(Value::obj(vec![
            ("dry_run", Value::Bool(true)),
            ("executed", Value::Bool(false)),
            ("path", s(path)),
            ("size_bytes", i(size)),
            ("would_zero_bytes", i(size)),
        ]));
    }
    check_confirm(confirm, dry_run, "secure erase (virtual)")?;
    if confirm_phrase != Some(SECURE_ERASE_PHRASE) {
        return Err(format!("secure erase: type {:?} to proceed", SECURE_ERASE_PHRASE));
    }
    if !backup_ack || !power_ack {
        return Err("secure erase: backup_ack and power_ack must both be true".into());
    }
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    let zero = vec![0u8; 1024 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let n = remaining.min(zero.len() as u64) as usize;
        f.write_all(&zero[..n]).map_err(|_| "secure erase: short write".to_string())?;
        remaining -= n as u64;
    }
    f.sync_all().map_err(|e| e.to_string())?;
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 1024 * 1024];
    remaining = size;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = f.read(&mut buf[..want]).map_err(|e| e.to_string())?;
        if n == 0 || buf[..n].iter().any(|b| *b != 0) {
            return Err("secure erase verification failed: non-zero data remains".into());
        }
        remaining -= n as u64;
    }
    Ok(Value::obj(vec![
        ("dry_run", Value::Bool(false)),
        ("executed", Value::Bool(true)),
        ("path", s(path)),
        ("size_bytes", i(size)),
        ("verified_all_zero", Value::Bool(true)),
    ]))
}

// --- WinToGo plan --------------------------------------------------------------

fn align_down(n: u64, a: u64) -> u64 {
    n / a * a
}

pub fn plan_wintogo(
    target_size_bytes: u64,
    firmware: &str,
    windows_image_bytes: Option<u64>,
    mode: &str,
    label: &str,
) -> Result<Value, String> {
    let firmware = firmware.to_lowercase();
    if firmware != "uefi" && firmware != "bios" {
        return Err("firmware must be uefi or bios".into());
    }
    if mode != "fixed" && mode != "vhd" {
        return Err("mode must be fixed or vhd".into());
    }
    if target_size_bytes < 16 * 1024 * 1024 * 1024 {
        return Err("WinToGo target must be at least 16GiB (32GiB+ strongly recommended)".into());
    }
    let mut warnings: Vec<Value> = Vec::new();
    if target_size_bytes < 32 * 1024 * 1024 * 1024 {
        warnings.push(s("target under 32GiB: Windows To Go will be cramped and feature updates may fail"));
    }
    if let Some(img) = windows_image_bytes {
        if img > target_size_bytes.saturating_sub(1024 * 1024 * 1024) {
            return Err("Windows image does not fit the target".into());
        }
    }
    let style = if firmware == "uefi" { "GPT" } else { "MBR" };
    let mut layout: Vec<Value> = Vec::new();
    let mut offset = MIB;
    if style == "GPT" {
        layout.push(Value::obj(vec![
            ("label", s("ESP")), ("offset", i(offset)), ("size", i(260 * MIB)),
            ("fs", s("FAT32")), ("role", s("ESP")),
            ("type_guid", s("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")),
            ("active", Value::Bool(false)),
        ]));
        offset += 260 * MIB;
        layout.push(Value::obj(vec![
            ("label", s("MSR")), ("offset", i(offset)), ("size", i(16 * MIB)),
            ("fs", s("RAW")), ("role", s("MSR")),
            ("type_guid", s("e3c9e316-0b5c-4db8-817d-f92df00215ae")),
            ("active", Value::Bool(false)),
        ]));
        offset += 16 * MIB;
    }
    let win_size = if style == "GPT" {
        align_down(target_size_bytes - offset - MIB, MIB)
    } else {
        align_down(target_size_bytes - offset, MIB)
    };
    layout.push(Value::obj(vec![
        ("label", s(&label.chars().take(32).collect::<String>())),
        ("offset", i(offset)), ("size", i(win_size)),
        ("fs", s("NTFS")), ("role", s("WINDOWS")),
        ("type_guid", if style == "GPT" { s("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7") } else { Value::Null }),
        ("mbr_type", if style == "MBR" { i(0x07) } else { Value::Null }),
        ("active", Value::Bool(style == "MBR")),
    ]));
    let diskpart = if style == "GPT" {
        format!("select disk <DISK_NUMBER>\r\nclean\r\nconvert gpt\r\ncreate partition efi size=260\r\nformat quick fs=fat32 label=\"ESP\"\r\nassign letter=S\r\ncreate partition msr size=16\r\ncreate partition primary\r\nformat quick fs=ntfs label=\"{}\"\r\nassign letter=W\r\nlist partition\r\n", label)
    } else {
        format!("select disk <DISK_NUMBER>\r\nclean\r\nconvert mbr\r\ncreate partition primary\r\nformat quick fs=ntfs label=\"{}\"\r\nassign letter=W\r\nactive\r\nlist partition\r\n", label)
    };
    let mut apply = String::from(
        "rem Review diskpart output; confirm W: is the USB target.\r\ndism /Get-WimInfo /WimFile:<INSTALL_WIM_OR_ESD>\r\ndism /Apply-Image /ImageFile:<INSTALL_WIM_OR_ESD> /Index:<INDEX> /ApplyDir:W:\\\r\n",
    );
    apply.push_str(if style == "GPT" {
        "bcdboot W:\\Windows /s S: /f UEFI\r\n"
    } else {
        "bcdboot W:\\Windows /s W: /f BIOS\r\n"
    });
    if mode == "vhd" {
        warnings.push(s("VHD mode: boot support depends on firmware/edition; fixed mode is the safer default"));
    }
    let core = Value::obj(vec![
        ("kind", s("wintogo")), ("firmware", s(&firmware)),
        ("mode", s(mode)), ("style", s(style)),
        ("target_size_bytes", i(target_size_bytes)),
        ("layout", Value::Arr(layout.clone())),
    ]);
    Ok(Value::obj(vec![
        ("kind", s("wintogo")),
        ("dry_run", Value::Bool(true)),
        ("confirm_required", Value::Bool(true)),
        ("destructive", Value::Bool(true)),
        ("firmware", s(&firmware)),
        ("mode", s(mode)),
        ("style", s(style)),
        ("target_size_bytes", i(target_size_bytes)),
        ("layout", Value::Arr(layout)),
        ("warnings", Value::Arr(warnings)),
        ("diskpart_script", s(&diskpart)),
        ("apply_script", s(&apply)),
        ("boundary", s("plan + script + virtual table verification only; no Windows image shipped (licensing/media are the user's), not boot-tested")),
        ("plan_id", s(&plan_id(&core))),
    ]))
}

// --- NTFS -> FAT32 rebuild ------------------------------------------------------

pub fn plan_convert_ntfs_to_fat32(source: &Value, files: &[Value]) -> Result<Value, String> {
    if source.get("fs").and_then(|v| v.as_str()).unwrap_or("").to_uppercase() != "NTFS" {
        return Err("source fs must be NTFS for this conversion".into());
    }
    let size = source.get("size_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
    if size == 0 {
        return Err("source size_bytes must be a positive int".into());
    }
    let used = source.get("used_bytes").and_then(|v| v.as_f64()).map(|v| v as u64);
    let flag = |k: &str| source.get(k).map(|v| v.is_true()).unwrap_or(false);
    let mut blocked: Vec<Value> = Vec::new();
    let mut file_problems: Vec<Value> = Vec::new();
    if flag("is_system") || flag("is_boot") {
        blocked.push(s("system/boot volume: Windows cannot run from FAT32; conversion refused"));
    }
    if let Some(u) = used {
        if u > size {
            blocked.push(s("used_bytes exceeds size_bytes (bad inventory)"));
        }
    }
    let mut total: u64 = 0;
    for entry in files {
        let path = entry.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let fsize = entry.get("size_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        total += fsize;
        if fsize > FAT32_MAX_FILE {
            file_problems.push(Value::obj(vec![
                ("path", s(path)),
                ("problem", s(&format!("file is {} bytes > FAT32 max {} (4GiB-1); split or exclude it", fsize, FAT32_MAX_FILE))),
            ]));
        }
        let name = path.replace('\\', "/");
        let name = name.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let bad: Vec<char> = name.chars().filter(|c| "<>:\"/\\|?*".contains(*c)).collect();
        if !bad.is_empty() {
            file_problems.push(Value::obj(vec![
                ("path", s(path)),
                ("problem", s(&format!("name contains FAT-illegal characters {:?}", bad))),
            ]));
        }
        let stem = name.split('.').next().unwrap_or("").to_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.chars().nth(3).map(|c| c.is_ascii_digit()).unwrap_or(false));
        if reserved {
            file_problems.push(Value::obj(vec![
                ("path", s(path)),
                ("problem", s("reserved DOS device name")),
            ]));
        }
    }
    if !file_problems.is_empty() {
        blocked.push(s(&format!("{} file(s) cannot exist on FAT32 (see file_problems)", file_problems.len())));
    }
    let core = Value::obj(vec![
        ("kind", s("convert_ntfs_to_fat32")),
        ("size_bytes", i(size)),
        ("files_checked", i(files.len() as u64)),
    ]);
    Ok(Value::obj(vec![
        ("kind", s("convert_ntfs_to_fat32")),
        ("dry_run", Value::Bool(true)),
        ("confirm_required", Value::Bool(true)),
        ("destructive", Value::Bool(false)),
        ("style", s("rebuild")),
        ("source", source.clone()),
        ("target_fs", s("FAT32")),
        ("target_size_bytes", i(size)),
        ("files_checked", i(files.len() as u64)),
        ("files_total_bytes", i(total)),
        ("file_problems", Value::Arr(file_problems)),
        ("blocked", Value::Arr(blocked)),
        (
            "warnings",
            arr_str(&[
                "rebuild-style: data is copied to a NEW FAT32 volume and hash-verified; the NTFS volume is kept until verification passes",
                "lost in conversion: NTFS ACLs, alternate data streams, EFS encryption, compression, hard links, sparse files, reparse points, >4GiB files, volume shadow copies",
                "FAT32 volume limit: Windows format UI caps at 32GiB (filesystem itself supports up to 2TiB with 512B sectors)",
            ]),
        ),
        (
            "steps",
            arr_str(&[
                "1. inventory + manifest check (this plan)",
                "2. create new FAT32 volume with a temporary letter",
                "3. copy preserving timestamps; verify per-file SHA-256 manifest match",
                "4. swap drive letters",
                "5. soak period: keep NTFS volume untouched until user confirms",
            ]),
        ),
        ("boundary", s("plan + virtual conversion only; real copy runs on Windows with manifest/hash verification, old volume retained")),
        ("plan_id", s(&plan_id(&core))),
    ]))
}

pub fn execute_convert_virtual(
    vd: &mut VirtualDisk,
    name: &str,
    confirm: bool,
    dry_run: bool,
) -> Result<Value, String> {
    let part = vd.get(name)?.clone();
    if part.fs.to_uppercase() != "NTFS" {
        return Err(format!("partition {} fs is {}, not NTFS", name, part.fs));
    }
    let before = vd.payload_hash(&part)?;
    if dry_run {
        return Ok(Value::obj(vec![
            ("dry_run", Value::Bool(true)),
            ("executed", Value::Bool(false)),
            ("partition", s(name)),
            ("from_fs", s("NTFS")),
            ("to_fs", s("FAT32")),
            ("payload_sha256_before", s(&before)),
        ]));
    }
    check_confirm(confirm, dry_run, "NTFS->FAT32 rebuild (virtual)")?;
    if !vd.incomplete_transactions().is_empty() {
        return Err(
            "unresolved virtual-disk transaction; recovery is required before mutation".into(),
        );
    }
    let old_fs = part.fs.clone();
    if let Some(p) = vd.parts.iter_mut().find(|p| p.name == name) {
        p.fs = "FAT32".to_string();
    }
    if let Err(e) = vd.save_meta() {
        if let Some(p) = vd.parts.iter_mut().find(|p| p.name == name) {
            p.fs = old_fs;
        }
        return Err(e);
    }
    // Journal the completed metadata transition as a matched
    // begin/commit pair (engine recovery marker protocol).
    let entry = |phase: &str| {
        Value::obj(vec![
            ("op", s("convert_ntfs_to_fat32")),
            ("partition", s(name)),
            ("style", s("rebuild")),
            ("payload_sha256", s(&before)),
            ("phase", s(phase)),
        ])
    };
    vd.journal(&entry("begin"))?;
    vd.journal(&entry("commit"))?;
    let after_part = vd.get(name)?.clone();
    let after = vd.payload_hash(&after_part)?;
    if after != before {
        return Err("conversion payload hash changed; investigate before trusting this disk".into());
    }
    Ok(Value::obj(vec![
        ("dry_run", Value::Bool(false)),
        ("executed", Value::Bool(true)),
        ("partition", s(name)),
        ("from_fs", s("NTFS")),
        ("to_fs", s("FAT32")),
        ("payload_sha256_before", s(&before)),
        ("payload_sha256_after", s(&after)),
        ("payload_preserved", Value::Bool(true)),
    ]))
}

fn pseudo_guid(seed: &str) -> String {
    let h = crate::sha256::sha256_hex(
        format!(
            "{}-{}-{:?}",
            seed,
            std::process::id(),
            std::time::SystemTime::now()
        )
        .as_bytes(),
    );
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

/// Apply a WinToGo plan's table to an image file and verify by
/// re-parsing (Rust parity with execute_wintogo_virtual in Python).
/// Table + boot-sector signature stubs only; DISM apply is the
/// generated script step on Windows.
pub fn execute_wintogo_virtual(
    path: &str,
    plan: &Value,
    confirm: bool,
    dry_run: bool,
    overwrite_existing: bool,
) -> Result<Value, String> {
    if plan.get("kind").and_then(|v| v.as_str()) != Some("wintogo") {
        return Err("not a wintogo plan".into());
    }
    refuse_device(path)?;
    let style = plan.get("style").and_then(|v| v.as_str()).unwrap_or("");
    let target = plan
        .get("target_size_bytes")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as u64;
    let layout = plan.get("layout").and_then(|v| v.as_arr()).unwrap_or(&[]);
    let exists = Path::new(path).exists();
    let mut existing = 0u64;
    if exists {
        if let Ok(props) = crate::aomei::image_properties(path, 512) {
            existing = props
                .get("partitions")
                .and_then(|v| v.as_arr())
                .map(|a| a.len() as u64)
                .unwrap_or(0);
        }
    }
    let mut blocked: Vec<Value> = Vec::new();
    if existing > 0 && !overwrite_existing {
        blocked.push(s(&format!(
            "image already has {} partition(s); pass overwrite_existing=true (with confirm=true)",
            existing
        )));
    }
    if exists && fs::metadata(path).map(|m| m.len()).unwrap_or(0) != target {
        blocked.push(s("image size != planned target size (wrong image?)"));
    }
    if dry_run {
        return Ok(Value::obj(vec![
            ("dry_run", Value::Bool(true)),
            ("executed", Value::Bool(false)),
            ("style", s(style)),
            ("layout", Value::Arr(layout.to_vec())),
            ("existing_partitions", i(existing)),
            ("blocked", Value::Arr(blocked)),
            ("would_create", Value::Bool(!exists)),
        ]));
    }
    check_confirm(confirm, dry_run, "WinToGo (virtual)")?;
    if !blocked.is_empty() {
        return Err(format!(
            "WinToGo (virtual): {}",
            blocked
                .iter()
                .filter_map(|b| b.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if !exists {
        let f = fs::File::create(path).map_err(|e| e.to_string())?;
        f.set_len(target).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    let sector = 512u64;
    if style == "GPT" {
        let entries: Vec<crate::aomei::GptEntry> = layout
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let offset = p.get("offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
                let size = p.get("size").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
                crate::aomei::GptEntry {
                    index: idx,
                    type_guid: p
                        .get("type_guid")
                        .and_then(|v| v.as_str())
                        .unwrap_or(crate::aomei::GPT_BASIC)
                        .to_string(),
                    unique_guid: pseudo_guid(&format!("{}-{}", path, idx)),
                    first_lba: offset / sector,
                    last_lba: (offset + size) / sector - 1,
                    attributes: 0,
                    name: p
                        .get("label")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                }
            })
            .collect();
        let total_lbas = target / sector;
        let table = crate::aomei::GptTable {
            disk_guid: pseudo_guid(path),
            entries,
            sector_size: sector,
            entry_count: 128,
            entry_size: 128,
            first_usable_lba: 34,
            last_usable_lba: total_lbas - 34,
            disk_size_bytes: target,
            disk_signature: 0,
            protective_mbr_bytes: None,
        };
        crate::aomei::write_gpt(&mut f, &table)?;
        let health = crate::aomei::check_gpt(&mut f, target, sector);
        if health.get("ok") != Some(&Value::Bool(true)) {
            return Err(format!("GPT verification failed: {}", health.to_string_compact()));
        }
    } else {
        let parts: Vec<(u64, u64, u8, bool)> = layout
            .iter()
            .map(|p| {
                (
                    p.get("offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64,
                    p.get("size").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64,
                    p.get("mbr_type").and_then(|v| v.as_f64()).unwrap_or(7.0) as u8,
                    p.get("active").map(|v| v.is_true()).unwrap_or(false),
                )
            })
            .collect();
        let mbr = crate::aomei::build_mbr(&parts, sector, 0x53444b31)?;
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        f.write_all(&mbr).map_err(|e| e.to_string())?;
        // Zero stale GPT headers.
        let total_lbas = target / sector;
        for lba in [1u64, total_lbas - 1] {
            f.seek(SeekFrom::Start(lba * sector)).map_err(|e| e.to_string())?;
            f.write_all(&[0u8; 512]).map_err(|e| e.to_string())?;
        }
    }
    // Boot-sector signature stubs for FAT32/NTFS partitions.
    for p in layout {
        let fs_name = p.get("fs").and_then(|v| v.as_str()).unwrap_or("");
        if fs_name == "FAT32" || fs_name == "NTFS" {
            let offset = p.get("offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
            let mut stub = [0u8; 512];
            stub[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
            if fs_name == "NTFS" {
                stub[3..11].copy_from_slice(b"NTFS    ");
            } else {
                stub[82..90].copy_from_slice(b"FAT32   ");
            }
            stub[510] = 0x55;
            stub[511] = 0xAA;
            f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
            f.write_all(&stub).map_err(|e| e.to_string())?;
        }
    }
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    let props = crate::aomei::image_properties(path, sector)?;
    Ok(Value::obj(vec![
        ("dry_run", Value::Bool(false)),
        ("executed", Value::Bool(true)),
        ("style", s(style)),
        ("layout", Value::Arr(layout.to_vec())),
        ("properties", props),
    ]))
}
