//! P0 AOMEI-gap features (Rust parity with python/aomei_features.py
//! lines ~946-2672): allocate free space, hide partition, set active,
//! change type ID, partition/disk/image properties, quick partition,
//! initialise disk, make PE boot disk (plan + virtual), operation log.
//!
//! Same contract as the Python edition: plans are pure, virtual
//! execution touches regular image files only (device paths refused),
//! every destructive virtual execute defaults to dry_run=true and
//! requires confirm=true to write, and real-disk steps are generated
//! script text (diskpart / robocopy / bcdedit) for a gated executor /
//! human review — never executed here.
//!
//! Honest boundaries vs Python:
//!  - Python plans hide/active/type-id/allocate/properties against a
//!    `partition_real.RealDisk` (Windows layout model). Rust has no
//!    RealDisk yet, so allocate/properties plan against
//!    `engine::VirtualDisk` (no type-GUID / BitLocker / drive-letter
//!    fields, hence no ESP-blocker or BitLocker gates there), and
//!    hide/active/type-id plans are read from the image file itself
//!    (partition number in scripts is entry_index+1, which may differ
//!    from the Windows partition number on a real disk).
//!  - PE boot disk: no Microsoft PE binaries shipped, no FAT32 file
//!    placement implemented, not boot-tested on hardware. Virtual
//!    execution writes + re-verifies the partition table and a FAT32
//!    boot-sector stub only.
//!  - Quick partition / init virtual execution writes the partition
//!    table plus boot-sector signature stubs; real formatting is the
//!    generated diskpart step.
//!  - u64 values that do not fit i64 (e.g. GPT attribute
//!    0x8000000000000000) are emitted as decimal strings in JSON;
//!    the accompanying *_hex field is authoritative.
//!  - Operation-log journal timestamps are formatted in UTC (std has
//!    no local-timezone conversion; Python used local time), and the
//!    plain-log parser also accepts the trailing 'Z' the Rust
//!    edition's own logger writes.
//!
//! Std only, zero crates. Return types mirror Python dicts as
//! `crate::json::Value`; errors are `Result<_, String>`.

use crate::engine::{validate_layout, Partition, VirtualDisk};
use crate::json::Value;
use crate::sha256::sha256_hex;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MIB: u64 = 1024 * 1024;
pub const PLAN_VERSION: i64 = 1;
pub const DEFAULT_ALLOCATE_HEADROOM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_MIN_PARTITION_BYTES: u64 = 64 * MIB;
pub const FAT32_MAX_FILE: u64 = 4 * 1024 * 1024 * 1024 - 1;

pub const GPT_ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
pub const GPT_MSR: &str = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
pub const GPT_BASIC: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";
pub const GPT_RECOVERY: &str = "de94bba4-06d1-4d40-a16a-bfd50179d6ac";
pub const GPT_LDM_METADATA: &str = "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3";
pub const GPT_LDM_DATA: &str = "af9b60a0-1431-4f62-bc68-3311714a69ad";
pub const GPT_STORAGE_SPACES: &str = "e75caf8f-f680-4cee-afa3-b001e56efc2d";
pub const GPT_LINUX_FS: &str = "0fc63daf-8483-4772-8e79-3d69d8477de4";
pub const GPT_LINUX_SWAP: &str = "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f";
pub const GPT_BIOS_BOOT: &str = "21686148-6449-6e6f-744e-656564454649";
pub const GPT_LINUX_HOME: &str = "933ac7e1-2eb4-4f13-b844-0e14e2aef915";
pub const ZERO_GUID: &str = "00000000-0000-0000-0000-000000000000";

pub const GPT_ATTR_PLATFORM_REQUIRED: u64 = 0x0000_0000_0000_0001;
pub const GPT_ATTR_LEGACY_BIOS_BOOTABLE: u64 = 0x0000_0000_0000_0004;
pub const GPT_ATTR_READ_ONLY: u64 = 0x1000_0000_0000_0000;
pub const GPT_ATTR_HIDDEN: u64 = 0x4000_0000_0000_0000;
pub const GPT_ATTR_NO_DRIVE_LETTER: u64 = 0x8000_0000_0000_0000;

/// MBR base types whose +0x10 variant is the conventional "hidden" type.
const MBR_HIDEABLE: [u8; 7] = [0x01, 0x04, 0x06, 0x07, 0x0B, 0x0C, 0x0E];

pub fn gpt_type_name(guid: &str) -> &'static str {
    match guid {
        GPT_BASIC => "Microsoft basic data",
        GPT_ESP => "EFI System Partition",
        GPT_MSR => "Microsoft Reserved (MSR)",
        GPT_RECOVERY => "Windows Recovery Environment",
        GPT_LDM_METADATA => "LDM metadata (dynamic disk)",
        GPT_LDM_DATA => "LDM data (dynamic disk)",
        GPT_STORAGE_SPACES => "Microsoft Storage Spaces",
        GPT_LINUX_FS => "Linux filesystem",
        GPT_LINUX_SWAP => "Linux swap",
        GPT_BIOS_BOOT => "BIOS boot",
        GPT_LINUX_HOME => "Linux /home",
        _ => "unknown",
    }
}

pub fn mbr_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "FAT12",
        0x04 => "FAT16 (<32MiB)",
        0x05 => "Extended (CHS)",
        0x06 => "FAT16",
        0x07 => "NTFS/exFAT",
        0x0B => "FAT32 (CHS)",
        0x0C => "FAT32 (LBA)",
        0x0E => "FAT16 (LBA)",
        0x0F => "Extended (LBA)",
        0x11 => "Hidden FAT12",
        0x14 | 0x16 => "Hidden FAT16",
        0x17 => "Hidden NTFS/exFAT",
        0x1B => "Hidden FAT32 (CHS)",
        0x1C => "Hidden FAT32 (LBA)",
        0x1E => "Hidden FAT16 (LBA)",
        0x27 => "Windows Recovery (hidden NTFS)",
        0x82 => "Linux swap",
        0x83 => "Linux filesystem",
        0x8E => "Linux LVM",
        0xA5 => "FreeBSD",
        0xEE => "GPT protective",
        0xEF => "EFI System",
        _ => "unknown",
    }
}

fn is_mbr_hidden_variant(t: u8) -> bool {
    MBR_HIDEABLE.iter().any(|b| b | 0x10 == t)
}

/// P0 feature ids/status, mirroring the Python feature matrix entries.
pub fn p0_feature_matrix() -> Value {
    let rows = [
        ("allocate", "分配空闲空间 Allocate free space", "implemented_virtual"),
        ("hide_partition", "隐藏分区 Hide partition", "implemented_virtual"),
        ("active_partition", "设活动分区 Set active partition", "implemented_virtual"),
        ("type_id", "改分区类型 ID Change partition type ID", "implemented_virtual"),
        ("properties", "分区属性 Partition/disk properties", "implemented"),
        ("quick_partition", "快速分区 Quick partition", "implemented_virtual"),
        ("init_disk", "初始化磁盘 Initialize disk", "implemented_virtual"),
        ("pe_boot_disk", "制作启动 PE 盘 Create bootable PE disk", "implemented_plan"),
        ("operation_log", "操作日志 Operation log", "implemented"),
    ];
    Value::Arr(
        rows.iter()
            .map(|(id, name, status)| {
                Value::obj(vec![
                    ("id", sv(id)),
                    ("name", sv(name)),
                    ("status", sv(status)),
                    ("where", sv("rust/src/aomei.rs")),
                    ("test", sv("rust/tests/p0_parity.rs")),
                ])
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// Small Value helpers
// ---------------------------------------------------------------------------

fn sv(s: &str) -> Value {
    Value::Str(s.to_string())
}
fn iv(i: i64) -> Value {
    Value::Int(i)
}
/// u64 as JSON int when it fits i64, else exact decimal string.
fn uv(u: u64) -> Value {
    if u <= i64::MAX as u64 {
        Value::Int(u as i64)
    } else {
        Value::Str(u.to_string())
    }
}
fn bv(b: bool) -> Value {
    Value::Bool(b)
}
fn kv(k: &str, v: Value) -> (String, Value) {
    (k.to_string(), v)
}
fn str_arr(items: &[String]) -> Value {
    Value::Arr(items.iter().map(|s| sv(s)).collect())
}
fn vstr<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(|x| x.as_str())
}
fn vu64(v: &Value, k: &str) -> Option<u64> {
    match v.get(k) {
        Some(Value::Int(i)) if *i >= 0 => Some(*i as u64),
        Some(Value::Float(f)) if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 => {
            Some(*f as u64)
        }
        _ => None,
    }
}
/// Python truthiness for spec dicts (0 / 0.0 / "" / false / null / [] / {}
/// are falsy).
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Int(i)) => *i != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::Arr(a)) => !a.is_empty(),
        Some(Value::Obj(o)) => !o.is_empty(),
        Some(Value::Bool(true)) => true,
    }
}

fn align_down(n: u64, a: u64) -> u64 {
    n / a * a
}
fn align_up_checked(n: u64, a: u64) -> Result<u64, String> {
    n.checked_add(a - 1)
        .map(|x| x / a * a)
        .ok_or_else(|| "size overflow on alignment".to_string())
}

/// Canonical JSON (object keys sorted recursively) for plan ids,
/// mirroring Python json.dumps(sort_keys=True, separators=(",",":")).
fn canonical(v: &Value) -> String {
    match v {
        Value::Obj(pairs) => {
            let mut sorted: Vec<&(String, Value)> = pairs.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let inner: Vec<String> = sorted
                .iter()
                .map(|(k, val)| {
                    format!("{}:{}", crate::json::escape(k), canonical(val))
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Arr(a) => {
            let inner: Vec<String> = a.iter().map(canonical).collect();
            format!("[{}]", inner.join(","))
        }
        other => other.to_string_compact(),
    }
}

fn plan_id(core: &Value) -> String {
    sha256_hex(canonical(core).as_bytes())
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Dangerous-op gate: dry-run previews always pass; writing needs an
/// explicit confirm=true.
fn check_confirm(confirm: bool, dry_run: bool, what: &str) -> Result<(), String> {
    if !dry_run && !confirm {
        return Err(format!(
            "{}: refusing to write without confirm=true (dry_run=true is the default preview)",
            what
        ));
    }
    Ok(())
}

fn check_sector(sector: u64) -> Result<(), String> {
    if matches!(sector, 512 | 1024 | 2048 | 4096) {
        Ok(())
    } else {
        Err(format!("implausible sector size {}", sector))
    }
}

// ---------------------------------------------------------------------------
// CRC32 (IEEE, as binascii.crc32) + GUID helpers
// ---------------------------------------------------------------------------

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB88320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC32_TABLE: [u32; 256] = crc32_table();

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for b in data {
        c = CRC32_TABLE[((c ^ *b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// Parse "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (braces optional) into
/// logical (display-order) bytes; returns normalised lowercase string.
pub fn normalize_guid(s: &str) -> Result<String, String> {
    let t = s.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = t.split('-').collect();
    let lens = [8usize, 4, 4, 4, 12];
    if parts.len() != 5
        || parts
            .iter()
            .zip(lens.iter())
            .any(|(p, l)| p.len() != *l || !p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(format!("not a valid GUID: {:?}", s));
    }
    Ok(t.to_lowercase())
}

fn guid_logical_bytes(guid: &str) -> Result<[u8; 16], String> {
    let g = normalize_guid(guid)?;
    let hex: String = g.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("not a valid GUID: {:?}", guid))?;
    }
    Ok(out)
}

/// GPT stores GUIDs little-endian in the first three fields
/// (uuid.UUID.bytes_le in Python).
fn guid_to_bytes_le(guid: &str) -> Result<[u8; 16], String> {
    let b = guid_logical_bytes(guid)?;
    Ok([
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12],
        b[13], b[14], b[15],
    ])
}

pub(crate) fn guid_from_bytes_le(b: &[u8]) -> String {
    let l = [
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12],
        b[13], b[14], b[15],
    ];
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        l[0], l[1], l[2], l[3], l[4], l[5], l[6], l[7], l[8], l[9], l[10], l[11], l[12],
        l[13], l[14], l[15]
    )
}

static UUID_COUNTER: AtomicU64 = AtomicU64::new(0);

fn new_uuid() -> String {
    let mut b = [0u8; 16];
    let filled = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok();
    if !filled {
        // Fallback: hash time+pid+counter (uniqueness, not secrecy).
        let n = UUID_COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let digest = sha256_hex(
            format!("{}-{}-{}", std::process::id(), nanos, n).as_bytes(),
        );
        for i in 0..16 {
            b[i] = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
    }
    b[6] = (b[6] & 0x0F) | 0x40; // version 4
    b[8] = (b[8] & 0x3F) | 0x80; // variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
        b[13], b[14], b[15]
    )
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    if fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
    {
        u32::from_le_bytes(b)
    } else {
        let n = UUID_COUNTER.fetch_add(1, Ordering::SeqCst);
        ((now_unix() as u64) ^ (std::process::id() as u64) << 16 ^ n.wrapping_mul(0x9E3779B9))
            as u32
    }
}

// ---------------------------------------------------------------------------
// Image-file access: regular files only, device paths refused
// ---------------------------------------------------------------------------

pub fn check_device_path(path: &str) -> Result<(), String> {
    let low = path.replace('\\', "/").to_lowercase();
    if low.starts_with("/dev/")
        || low.starts_with("//./")
        || low.starts_with("/proc/")
        || low == "/dev/null"
    {
        return Err(format!(
            "refusing device path {} (image files only)",
            path
        ));
    }
    // Symlink into /dev (or /proc) is still a device.
    if let Ok(canon) = fs::canonicalize(path) {
        let c = canon.to_string_lossy().replace('\\', "/").to_lowercase();
        if c.starts_with("/dev/") || c.starts_with("/proc/") {
            return Err(format!(
                "refusing device path {} (image files only)",
                path
            ));
        }
    }
    Ok(())
}

fn open_image_ro(path: &str) -> Result<(fs::File, u64), String> {
    check_device_path(path)?;
    let meta = fs::metadata(path)
        .map_err(|_| format!("target image file not found: {}", path))?;
    if !meta.is_file() {
        return Err(format!("target is not a regular image file: {}", path));
    }
    let f = fs::File::open(path).map_err(|e| e.to_string())?;
    Ok((f, meta.len()))
}

fn open_image_rw(path: &str) -> Result<(fs::File, u64), String> {
    check_device_path(path)?;
    let meta = fs::metadata(path)
        .map_err(|_| format!("target image file not found: {}", path))?;
    if !meta.is_file() {
        return Err(format!("target is not a regular image file: {}", path));
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    Ok((f, meta.len()))
}

fn read_exact_at(f: &mut fs::File, offset: u64, len: usize, what: &str) -> Result<Vec<u8>, String> {
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)
        .map_err(|_| format!("short read for {}: need {} bytes at {}", what, len, offset))?;
    Ok(buf)
}

fn write_at(f: &mut fs::File, offset: u64, data: &[u8]) -> Result<(), String> {
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    f.write_all(data).map_err(|e| e.to_string())
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn le_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

// ---------------------------------------------------------------------------
// GPT / MBR table parsing and writing (port of python/gpt_table.py,
// trimmed to what P0 needs; same on-disk rules and CRC checks)
// ---------------------------------------------------------------------------

const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const GPT_HEADER_SIZE: usize = 92;
const GPT_ENTRY_SIZE: usize = 128;
const GPT_ENTRY_COUNT: usize = 128;
const MAX_ENTRY_COUNT: usize = 8192;
const MAX_ENTRY_SIZE: usize = 4096;
const MAX_ENTRY_ARRAY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct GptEntry {
    pub index: usize,
    pub type_guid: String,
    pub unique_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
}

impl GptEntry {
    pub fn offset(&self, sector: u64) -> u64 {
        self.first_lba.saturating_mul(sector)
    }
    pub fn size(&self, sector: u64) -> u64 {
        (self.last_lba + 1 - self.first_lba).saturating_mul(sector)
    }
    fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&guid_to_bytes_le(&self.type_guid)?);
        out.extend_from_slice(&guid_to_bytes_le(&self.unique_guid)?);
        out.extend_from_slice(&self.first_lba.to_le_bytes());
        out.extend_from_slice(&self.last_lba.to_le_bytes());
        out.extend_from_slice(&self.attributes.to_le_bytes());
        let mut name_b = Vec::new();
        for u in self.name.encode_utf16() {
            name_b.extend_from_slice(&u.to_le_bytes());
        }
        name_b.truncate(72);
        name_b.resize(72, 0);
        out.extend_from_slice(&name_b);
        Ok(out)
    }
    pub(crate) fn from_bytes(index: usize, raw: &[u8]) -> Result<Option<GptEntry>, String> {
        if raw.len() < 128 {
            return Err(format!("entry {}: {} bytes, need at least 128", index, raw.len()));
        }
        if raw[..16].iter().all(|b| *b == 0) {
            return Ok(None);
        }
        let name_units: Vec<u16> = raw[56..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let name = String::from_utf16_lossy(&name_units)
            .trim_end_matches('\0')
            .to_string();
        Ok(Some(GptEntry {
            index,
            type_guid: guid_from_bytes_le(&raw[0..16]),
            unique_guid: guid_from_bytes_le(&raw[16..32]),
            first_lba: le_u64(raw, 32),
            last_lba: le_u64(raw, 40),
            attributes: le_u64(raw, 48),
            name,
        }))
    }
}

#[derive(Clone, Debug)]
pub struct GptTable {
    pub disk_guid: String,
    pub entries: Vec<GptEntry>,
    pub sector_size: u64,
    pub entry_count: usize,
    pub entry_size: usize,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_size_bytes: u64,
    pub disk_signature: u32,
    /// Original LBA0 preserved byte-for-byte across rewrites when known.
    pub protective_mbr_bytes: Option<Vec<u8>>,
}

pub(crate) fn validate_entry_geometry(
    entry_count: usize,
    entry_size: usize,
    disk_size_bytes: Option<u64>,
) -> Result<usize, String> {
    if entry_count == 0 || entry_count > MAX_ENTRY_COUNT {
        return Err(format!(
            "implausible GPT entry_count {} (allowed 1..{})",
            entry_count, MAX_ENTRY_COUNT
        ));
    }
    if entry_size < GPT_ENTRY_SIZE || entry_size > MAX_ENTRY_SIZE || entry_size % 8 != 0 {
        return Err(format!(
            "implausible GPT entry_size {} (UEFI: multiple of 8, {}..{})",
            entry_size, GPT_ENTRY_SIZE, MAX_ENTRY_SIZE
        ));
    }
    let array_len = entry_count * entry_size;
    if array_len > MAX_ENTRY_ARRAY_BYTES {
        return Err(format!(
            "GPT entry array {} bytes exceeds cap {}",
            array_len, MAX_ENTRY_ARRAY_BYTES
        ));
    }
    if let Some(size) = disk_size_bytes {
        if array_len as u64 > size {
            return Err(format!(
                "GPT entry array {} bytes larger than disk {}",
                array_len, size
            ));
        }
    }
    Ok(array_len)
}

pub(crate) fn validate_gpt_entries(
    entries: &[GptEntry],
    entry_count: Option<usize>,
    first_usable: Option<u64>,
    last_usable: Option<u64>,
    what: &str,
) -> Result<(), String> {
    let mut seen_guid: Vec<&str> = Vec::new();
    let mut seen_index: Vec<usize> = Vec::new();
    for e in entries {
        if let Some(count) = entry_count {
            if e.index >= count {
                return Err(format!(
                    "{}: entry index {} outside 0..{}",
                    what,
                    e.index,
                    count.saturating_sub(1)
                ));
            }
        }
        if seen_index.contains(&e.index) {
            return Err(format!("{}: duplicate entry index {}", what, e.index));
        }
        seen_index.push(e.index);
        if e.unique_guid == ZERO_GUID {
            return Err(format!(
                "{}: entry {} has zero unique GUID (identity would be ambiguous)",
                what, e.index
            ));
        }
        if seen_guid.contains(&e.unique_guid.as_str()) {
            return Err(format!(
                "{}: duplicate unique GUID {}",
                what, e.unique_guid
            ));
        }
        seen_guid.push(&e.unique_guid);
        if e.first_lba > e.last_lba {
            return Err(format!(
                "{}: entry {} first_lba {} > last_lba {}",
                what, e.index, e.first_lba, e.last_lba
            ));
        }
        if let Some(first) = first_usable {
            if e.first_lba < first {
                return Err(format!(
                    "{}: entry {} starts at LBA {} before first usable {} (GPT reserved area)",
                    what, e.index, e.first_lba, first
                ));
            }
        }
        if let Some(last) = last_usable {
            if e.last_lba > last {
                return Err(format!(
                    "{}: entry {} ends at LBA {} after last usable {} (GPT reserved area)",
                    what, e.index, e.last_lba, last
                ));
            }
        }
    }
    let mut sorted: Vec<&GptEntry> = entries.iter().collect();
    sorted.sort_by_key(|e| e.first_lba);
    for w in sorted.windows(2) {
        if w[1].first_lba <= w[0].last_lba {
            return Err(format!(
                "{}: entries {} [{},{}] and {} [{},{}] overlap",
                what, w[0].index, w[0].first_lba, w[0].last_lba, w[1].index,
                w[1].first_lba, w[1].last_lba
            ));
        }
    }
    Ok(())
}

impl GptTable {
    fn entries_sectors(&self) -> u64 {
        ((self.entry_count * self.entry_size) as u64 + self.sector_size - 1)
            / self.sector_size
    }
    fn entry_array_bytes(&self) -> Result<Vec<u8>, String> {
        let mut slots = vec![vec![0u8; self.entry_size]; self.entry_count];
        for e in &self.entries {
            let mut raw = e.to_bytes()?;
            raw.resize(self.entry_size, 0);
            slots[e.index] = raw;
        }
        Ok(slots.concat())
    }
    fn header_bytes(
        &self,
        my_lba: u64,
        alt_lba: u64,
        entries_lba: u64,
        entries_crc: u32,
    ) -> Result<Vec<u8>, String> {
        let mut hdr = vec![0u8; GPT_HEADER_SIZE];
        hdr[0..8].copy_from_slice(GPT_SIGNATURE);
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&(GPT_HEADER_SIZE as u32).to_le_bytes());
        // 16..20 CRC filled below; 20..24 reserved
        hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
        hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        hdr[40..48].copy_from_slice(&self.first_usable_lba.to_le_bytes());
        hdr[48..56].copy_from_slice(&self.last_usable_lba.to_le_bytes());
        hdr[56..72].copy_from_slice(&guid_to_bytes_le(&self.disk_guid)?);
        hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        hdr[80..84].copy_from_slice(&(self.entry_count as u32).to_le_bytes());
        hdr[84..88].copy_from_slice(&(self.entry_size as u32).to_le_bytes());
        hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crc32(&hdr);
        hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        hdr.resize(self.sector_size as usize, 0);
        Ok(hdr)
    }
    /// Hash of the logical table (identity + entries).
    pub fn fingerprint(&self) -> String {
        let mut parts = vec![self.disk_guid.clone()];
        let mut entries: Vec<&GptEntry> = self.entries.iter().collect();
        entries.sort_by_key(|e| e.index);
        for e in entries {
            parts.push(format!(
                "{}:{}:{}:{}:{}:{}:{}",
                e.index, e.type_guid, e.unique_guid, e.first_lba, e.last_lba,
                e.attributes, e.name
            ));
        }
        sha256_hex(parts.join("|").as_bytes())
    }
}

fn protective_mbr(disk_size_bytes: u64, sector: u64, disk_signature: u32) -> Vec<u8> {
    let mut mbr = vec![0u8; 512];
    let total_lbas = disk_size_bytes / sector;
    let size_lba = (total_lbas.saturating_sub(1)).min(0xFFFF_FFFF) as u32;
    let mut entry = [0u8; 16];
    entry[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
    entry[4] = 0xEE;
    entry[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    entry[8..12].copy_from_slice(&1u32.to_le_bytes());
    entry[12..16].copy_from_slice(&size_lba.to_le_bytes());
    mbr[446..462].copy_from_slice(&entry);
    mbr[440..444].copy_from_slice(&disk_signature.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

struct GptHeader {
    my_lba: u64,
    alt_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: String,
    entries_lba: u64,
    entry_count: usize,
    entry_size: usize,
    entries_crc: u32,
}

fn parse_gpt_header(
    raw: &[u8],
    sector: u64,
    what: &str,
    disk_size_bytes: u64,
) -> Result<GptHeader, String> {
    if raw.len() < GPT_HEADER_SIZE {
        return Err(format!("{}: header {} bytes, need {}", what, raw.len(), GPT_HEADER_SIZE));
    }
    if &raw[..8] != GPT_SIGNATURE {
        return Err(format!("{}: bad GPT signature {:?}", what, &raw[..8]));
    }
    let hsize = le_u32(raw, 12) as usize;
    let hcrc = le_u32(raw, 16);
    let hdr = GptHeader {
        my_lba: le_u64(raw, 24),
        alt_lba: le_u64(raw, 32),
        first_usable: le_u64(raw, 40),
        last_usable: le_u64(raw, 48),
        disk_guid: guid_from_bytes_le(&raw[56..72]),
        entries_lba: le_u64(raw, 72),
        entry_count: le_u32(raw, 80) as usize,
        entry_size: le_u32(raw, 84) as usize,
        entries_crc: le_u32(raw, 88),
    };
    if hsize < GPT_HEADER_SIZE || hsize as u64 > sector {
        return Err(format!("{}: implausible header size {}", what, hsize));
    }
    validate_entry_geometry(hdr.entry_count, hdr.entry_size, Some(disk_size_bytes))?;
    let total_lbas = disk_size_bytes / sector;
    if !(0 < hdr.first_usable && hdr.first_usable <= hdr.last_usable && hdr.last_usable < total_lbas) {
        return Err(format!(
            "{}: usable LBA range [{},{}] outside disk ({} LBAs)",
            what, hdr.first_usable, hdr.last_usable, total_lbas
        ));
    }
    if hdr.alt_lba >= total_lbas {
        return Err(format!("{}: alternate LBA {} outside disk ({} LBAs)", what, hdr.alt_lba, total_lbas));
    }
    let array_sectors =
        ((hdr.entry_count * hdr.entry_size) as u64 + sector - 1) / sector;
    if hdr.entries_lba < 1 || hdr.entries_lba + array_sectors > total_lbas {
        return Err(format!(
            "{}: entry array at LBA {} ({} sectors) outside disk ({} LBAs)",
            what, hdr.entries_lba, array_sectors, total_lbas
        ));
    }
    if hdr.entries_lba < hdr.first_usable
        && hdr.entries_lba + array_sectors > hdr.first_usable
    {
        return Err(format!(
            "{}: primary entry array [{},{}) overlaps usable area from LBA {}",
            what,
            hdr.entries_lba,
            hdr.entries_lba + array_sectors,
            hdr.first_usable
        ));
    }
    if hdr.first_usable <= hdr.entries_lba && hdr.entries_lba <= hdr.last_usable {
        return Err(format!(
            "{}: entry array starts inside usable area (LBA {})",
            what, hdr.entries_lba
        ));
    }
    let mut zeroed = raw[..hsize].to_vec();
    zeroed[16..20].copy_from_slice(&[0, 0, 0, 0]);
    if crc32(&zeroed) != hcrc {
        return Err(format!("{}: header CRC mismatch", what));
    }
    Ok(hdr)
}

/// Parse and CRC-verify one GPT copy. Any inconsistency is a refusal,
/// not a guess (damaged table = repair, not blank disk).
pub fn parse_gpt(
    f: &mut fs::File,
    disk_size_bytes: u64,
    sector: u64,
    which: &str,
) -> Result<GptTable, String> {
    check_sector(sector)?;
    if disk_size_bytes < 4 * sector {
        return Err(format!(
            "implausible disk geometry: size={} sector={}",
            disk_size_bytes, sector
        ));
    }
    let total_lbas = disk_size_bytes / sector;
    let header_lba = if which == "primary" { 1 } else { total_lbas - 1 };
    let raw = read_exact_at(f, header_lba * sector, sector as usize, &format!("{} header", which))?;
    let hdr = parse_gpt_header(&raw, sector, which, disk_size_bytes)?;
    if hdr.my_lba != header_lba {
        return Err(format!("{}: header MyLBA {} != {}", which, hdr.my_lba, header_lba));
    }
    let expected_alt = if which == "primary" { total_lbas - 1 } else { 1 };
    if hdr.alt_lba != expected_alt {
        return Err(format!(
            "{}: alternate LBA {} != {}",
            which, hdr.alt_lba, expected_alt
        ));
    }
    let array_len = hdr.entry_count * hdr.entry_size;
    let array = read_exact_at(f, hdr.entries_lba * sector, array_len, &format!("{} entries", which))?;
    if crc32(&array) != hdr.entries_crc {
        return Err(format!("{}: entry array CRC mismatch", which));
    }
    let mut entries = Vec::new();
    for i in 0..hdr.entry_count {
        let raw_e = &array[i * hdr.entry_size..(i + 1) * hdr.entry_size];
        if let Some(e) = GptEntry::from_bytes(i, raw_e)? {
            entries.push(e);
        }
    }
    validate_gpt_entries(
        &entries,
        Some(hdr.entry_count),
        Some(hdr.first_usable),
        Some(hdr.last_usable),
        which,
    )?;
    let mbr_bytes = read_exact_at(f, 0, 512, "protective MBR").ok();
    let signature = mbr_bytes
        .as_ref()
        .map(|b| le_u32(b, 440))
        .unwrap_or(0);
    Ok(GptTable {
        disk_guid: hdr.disk_guid,
        entries,
        sector_size: sector,
        entry_count: hdr.entry_count,
        entry_size: hdr.entry_size,
        first_usable_lba: hdr.first_usable,
        last_usable_lba: hdr.last_usable,
        disk_size_bytes,
        disk_signature: signature,
        protective_mbr_bytes: mbr_bytes,
    })
}

/// Non-raising GPT health report: both copies, CRCs, agreement,
/// protective MBR.
pub fn check_gpt(f: &mut fs::File, disk_size_bytes: u64, sector: u64) -> Value {
    let mut tables: Vec<Option<GptTable>> = Vec::new();
    let mut reports: Vec<Value> = Vec::new();
    for which in ["primary", "backup"] {
        match parse_gpt(f, disk_size_bytes, sector, which) {
            Ok(t) => {
                reports.push(Value::obj(vec![
                    ("ok", bv(true)),
                    ("entries", iv(t.entries.len() as i64)),
                    ("fingerprint", sv(&t.fingerprint())),
                ]));
                tables.push(Some(t));
            }
            Err(e) => {
                reports.push(Value::obj(vec![("ok", bv(false)), ("error", sv(&e))]));
                tables.push(None);
            }
        }
    }
    let agree = match (&tables[0], &tables[1]) {
        (Some(a), Some(b)) => a.fingerprint() == b.fingerprint(),
        _ => false,
    };
    let protective = read_exact_at(f, 0, 512, "protective MBR")
        .map(|m| m[510] == 0x55 && m[511] == 0xAA && m[450] == 0xEE)
        .unwrap_or(false);
    let ok = agree
        && protective
        && reports.iter().all(|r| r.get("ok").map(|v| v.is_true()).unwrap_or(false));
    Value::obj(vec![
        ("primary", reports[0].clone()),
        ("backup", reports[1].clone()),
        ("agree", bv(agree)),
        ("protective_mbr", bv(protective)),
        ("ok", bv(ok)),
    ])
}

impl GptTable {
    /// All table regions as (name, offset, bytes) in crash-safer order:
    /// backup entries, backup header, primary entries, primary header,
    /// protective MBR. Port of python gpt_table.GptTable.regions();
    /// pe_executor snapshots / writes exactly these regions.
    pub fn regions(&self) -> Result<Vec<(&'static str, u64, Vec<u8>)>, String> {
        validate_gpt_entries(
            &self.entries,
            Some(self.entry_count),
            Some(self.first_usable_lba),
            Some(self.last_usable_lba),
            "GPT",
        )?;
        let sector = self.sector_size;
        let total_lbas = self.disk_size_bytes / sector;
        let entries = self.entry_array_bytes()?;
        let entries_crc = crc32(&entries);
        let entries_sectors = self.entries_sectors();
        if total_lbas < 2 + 2 * entries_sectors + 1 {
            return Err(format!(
                "image too small for GPT: {} LBAs, need at least {}",
                total_lbas,
                2 + 2 * entries_sectors + 1
            ));
        }
        let backup_entries_lba = total_lbas - 1 - entries_sectors;
        Ok(vec![
            ("backup_entries", backup_entries_lba * sector, entries.clone()),
            (
                "backup_header",
                (total_lbas - 1) * sector,
                self.header_bytes(total_lbas - 1, 1, backup_entries_lba, entries_crc)?,
            ),
            ("primary_entries", 2 * sector, entries),
            (
                "primary_header",
                sector,
                self.header_bytes(1, total_lbas - 1, 2, entries_crc)?,
            ),
            (
                "protective_mbr",
                0,
                self.protective_mbr_bytes.clone().unwrap_or_else(|| {
                    protective_mbr(self.disk_size_bytes, sector, self.disk_signature)
                }),
            ),
        ])
    }
}

/// Write all GPT regions in crash-safer order (backup entries, backup
/// header, primary entries, primary header, protective MBR), fsync
/// after each. Not atomic: journal fingerprints decide recovery.
pub fn write_gpt(f: &mut fs::File, table: &GptTable) -> Result<(), String> {
    let regions: Vec<(u64, Vec<u8>)> = table
        .regions()?
        .into_iter()
        .map(|(_, offset, data)| (offset, data))
        .collect();
    for (offset, data) in regions {
        write_at(f, offset, &data)?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct MbrPart {
    pub index: usize,
    pub status: u8,
    pub ptype: u8,
    pub first_lba: u64,
    pub sectors: u64,
    pub offset: u64,
    pub size: u64,
    pub bootable: bool,
}

#[derive(Clone, Debug)]
pub struct Mbr {
    pub disk_signature: u32,
    pub partitions: Vec<MbrPart>,
    pub protective: bool,
}

pub fn parse_mbr(f: &mut fs::File, sector: u64) -> Result<Mbr, String> {
    let raw = read_exact_at(f, 0, 512, "MBR")?;
    if raw[510] != 0x55 || raw[511] != 0xAA {
        return Err("MBR: missing 0x55AA signature".into());
    }
    let mut parts = Vec::new();
    for i in 0..4 {
        let e = &raw[446 + i * 16..446 + (i + 1) * 16];
        let status = e[0];
        let ptype = e[4];
        let first_lba = le_u32(e, 8) as u64;
        let sectors = le_u32(e, 12) as u64;
        if ptype == 0 || sectors == 0 {
            continue;
        }
        parts.push(MbrPart {
            index: i,
            status,
            ptype,
            first_lba,
            sectors,
            offset: first_lba * sector,
            size: sectors * sector,
            bootable: status == 0x80,
        });
    }
    let protective = parts.iter().any(|p| p.ptype == 0xEE);
    Ok(Mbr {
        disk_signature: le_u32(&raw, 440),
        partitions: parts,
        protective,
    })
}

/// parts: (offset, size, type, bootable), <= 4, sector-aligned, < 2TiB.
pub fn build_mbr(
    parts: &[(u64, u64, u8, bool)],
    sector: u64,
    disk_signature: u32,
) -> Result<Vec<u8>, String> {
    if parts.len() > 4 {
        return Err("MBR supports at most 4 primary partitions".into());
    }
    let mut mbr = vec![0u8; 512];
    mbr[440..444].copy_from_slice(&disk_signature.to_le_bytes());
    for (i, (offset, size, ptype, bootable)) in parts.iter().enumerate() {
        if offset % sector != 0 || size % sector != 0 {
            return Err("MBR partition not sector-aligned".into());
        }
        let first = offset / sector;
        let sectors = size / sector;
        if first > 0xFFFF_FFFF || sectors > 0xFFFF_FFFF {
            return Err("partition beyond MBR 2TiB limit".into());
        }
        let off = 446 + i * 16;
        mbr[off] = if *bootable { 0x80 } else { 0x00 };
        mbr[off + 1..off + 4].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
        mbr[off + 4] = *ptype;
        mbr[off + 5..off + 8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
        mbr[off + 8..off + 12].copy_from_slice(&(first as u32).to_le_bytes());
        mbr[off + 12..off + 16].copy_from_slice(&(sectors as u32).to_le_bytes());
    }
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    Ok(mbr)
}

#[allow(dead_code)] // Raw carries the parsed MBR like Python _image_table
enum ImageTable {
    Gpt(Box<GptTable>),
    Mbr(Mbr),
    Raw(Option<Mbr>),
}

impl ImageTable {
    fn style(&self) -> &'static str {
        match self {
            ImageTable::Gpt(_) => "GPT",
            ImageTable::Mbr(_) => "MBR",
            ImageTable::Raw(_) => "RAW",
        }
    }
}

/// Classify an image: GPT | MBR | RAW. A protective MBR with a damaged
/// GPT raises — that is damage to repair, not a blank disk.
fn image_table(f: &mut fs::File, size: u64, sector: u64) -> Result<ImageTable, String> {
    check_sector(sector)?;
    let mbr = match parse_mbr(f, sector) {
        Ok(m) => m,
        Err(_) => return Ok(ImageTable::Raw(None)),
    };
    if mbr.protective {
        return Ok(ImageTable::Gpt(Box::new(parse_gpt(f, size, sector, "primary")?)));
    }
    if !mbr.partitions.is_empty() {
        return Ok(ImageTable::Mbr(mbr));
    }
    Ok(ImageTable::Raw(Some(mbr)))
}

/// Minimal boot-sector signature stub for virtual format. NOT a real
/// filesystem: real formatting is a Windows/diskpart step.
fn boot_sector(fs_name: &str, size_bytes: u64, sector: u64) -> Result<Vec<u8>, String> {
    let mut bs = vec![0u8; 512];
    bs[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    let total_sectors = size_bytes / sector;
    match fs_name.to_uppercase().as_str() {
        "NTFS" => {
            bs[3..11].copy_from_slice(b"NTFS    ");
            bs[0x0B..0x0D].copy_from_slice(&(sector as u16).to_le_bytes());
            bs[0x28..0x30].copy_from_slice(&total_sectors.saturating_sub(1).to_le_bytes());
        }
        "FAT32" => {
            bs[3..11].copy_from_slice(b"MSWIN4.1");
            bs[0x0B..0x0D].copy_from_slice(&(sector as u16).to_le_bytes());
            bs[0x20..0x24].copy_from_slice(&(total_sectors as u32).to_le_bytes());
            bs[82..90].copy_from_slice(b"FAT32   ");
        }
        "EXFAT" => {
            bs[3..11].copy_from_slice(b"EXFAT   ");
            bs[0x48..0x50].copy_from_slice(&total_sectors.to_le_bytes());
        }
        other => {
            return Err(format!("unsupported fs for virtual format: {}", other));
        }
    }
    bs[510] = 0x55;
    bs[511] = 0xAA;
    Ok(bs)
}

// ---------------------------------------------------------------------------
// Allocate free space: donor partition -> target partition (wizard).
// Python plans against RealDisk (ESP/MSR/LDM + BitLocker gates) and
// reuses partition_real.plan_extend for donor-right. The Rust virtual
// model has no type GUIDs / BitLocker state, so the only capacity
// floor here is used + headroom (and the minimum partition size);
// ops/final-layout semantics mirror Python for both directions.
// Donor-right ops are pe_executor-compatible in Python terms;
// donor-left real execution remains plan-only there too.
// ---------------------------------------------------------------------------

fn sorted_parts(vd: &VirtualDisk) -> Vec<Partition> {
    let mut parts = vd.parts.clone();
    parts.sort_by_key(|p| p.start);
    parts
}

fn layout_value(parts: &[Partition]) -> Value {
    Value::Arr(
        parts
            .iter()
            .enumerate()
            .map(|(i, p)| {
                Value::obj(vec![
                    ("ref", sv(&p.name)),
                    ("name", sv(&p.name)),
                    ("number", iv(i as i64 + 1)),
                    ("offset", uv(p.start)),
                    ("size", uv(p.size)),
                    ("fs", sv(&p.fs)),
                    ("used_bytes", uv(p.used)),
                    ("drive_letter", Value::Null),
                    ("type_guid", Value::Null),
                    ("unique_guid", Value::Null),
                ])
            })
            .collect(),
    )
}

/// Wizard step 1: how much can donor give target, and what blocks it.
/// Read-only; the UI slider max is max_amount_bytes.
pub fn allocate_capacity(
    vd: &VirtualDisk,
    donor_name: &str,
    target_name: &str,
    headroom_bytes: u64,
    min_partition_bytes: u64,
) -> Result<Value, String> {
    let donor = vd.get(donor_name)?.clone();
    let target = vd.get(target_name)?.clone();
    if donor_name == target_name {
        return Err("donor and target are the same partition".into());
    }
    let parts = sorted_parts(vd);
    let di = parts.iter().position(|p| p.name == donor_name).unwrap();
    let ti = parts.iter().position(|p| p.name == target_name).unwrap();
    let (lo, hi) = if di < ti { (di, ti) } else { (ti, di) };
    let blockers: Vec<String> = parts[lo + 1..hi].iter().map(|p| p.name.clone()).collect();
    let floor = min_partition_bytes.max(donor.used.saturating_add(headroom_bytes));
    let max_amount = align_down(donor.size.saturating_sub(floor), MIB);
    let mut blocked: Vec<String> = Vec::new();
    if max_amount == 0 {
        blocked.push(format!(
            "donor {} has nothing to give: size {} <= floor {} (used={}, headroom={})",
            donor_name, donor.size, floor, donor.used, headroom_bytes
        ));
    }
    Ok(Value::obj(vec![
        ("donor", sv(donor_name)),
        ("target", sv(target_name)),
        (
            "direction",
            sv(if di > ti {
                "donor_right_of_target"
            } else {
                "donor_left_of_target"
            }),
        ),
        ("blockers", str_arr(&blockers)),
        ("donor_size", uv(donor.size)),
        ("donor_used_bytes", uv(donor.used)),
        ("donor_floor_bytes", uv(floor)),
        ("max_amount_bytes", uv(max_amount)),
        ("target_size", uv(target.size)),
        ("can_allocate", bv(blocked.is_empty())),
        ("blocked", str_arr(&blocked)),
    ]))
}

fn allocate_op(
    op: &str,
    number: usize,
    p: &Partition,
    to_offset: u64,
    to_size: u64,
    copy: bool,
) -> Value {
    let mut pairs = vec![
        kv("op", sv(op)),
        kv("partition", iv(number as i64)),
        kv("ref", sv(&p.name)),
        kv("unique_guid", Value::Null),
        kv("from_offset", uv(p.start)),
        kv("to_offset", uv(to_offset)),
        kv("from_size", uv(p.size)),
        kv("to_size", uv(to_size)),
        kv("fs", sv(&p.fs)),
    ];
    if copy {
        pairs.push(kv("copy_src", uv(p.start)));
        pairs.push(kv("copy_dst", uv(to_offset)));
        pairs.push(kv("copy_length", uv(p.size)));
    }
    Value::Obj(pairs)
}

/// Allocate `amount_bytes` (aligned up to 1MiB) from donor directly to
/// target. Donor right: shrink donor from left, move blockers
/// right-to-left, extend target. Donor left: shrink donor from right,
/// move blockers left-to-right, move+extend target leftwards.
/// Every intermediate layout is simulation-validated either way.
pub fn plan_allocate(
    vd: &VirtualDisk,
    donor_name: &str,
    target_name: &str,
    amount_bytes: u64,
    headroom_bytes: u64,
    min_partition_bytes: u64,
) -> Result<Value, String> {
    let cap = allocate_capacity(vd, donor_name, target_name, headroom_bytes, min_partition_bytes)?;
    let blocked: Vec<String> = cap
        .get("blocked")
        .and_then(|b| b.as_arr())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if !blocked.is_empty() {
        return Err(format!("allocate refused: {}", blocked.join("; ")));
    }
    if amount_bytes == 0 {
        return Err("amount_bytes must be a positive int".into());
    }
    let amount = align_up_checked(amount_bytes, MIB)?;
    let max_amount = vu64(&cap, "max_amount_bytes").unwrap_or(0);
    if amount > max_amount {
        return Err(format!(
            "amount {} exceeds donor capacity {} (donor floor {}); pick a smaller amount",
            amount,
            max_amount,
            vu64(&cap, "donor_floor_bytes").unwrap_or(0)
        ));
    }
    let parts = sorted_parts(vd);
    let di = parts.iter().position(|p| p.name == donor_name).unwrap();
    let ti = parts.iter().position(|p| p.name == target_name).unwrap();
    let donor = &parts[di];
    let target = &parts[ti];
    let direction = if di > ti {
        "donor_right_of_target"
    } else {
        "donor_left_of_target"
    };
    let wizard = Value::Arr(vec![
        Value::obj(vec![
            ("step", iv(1)),
            ("title", sv("选择捐赠分区")),
            (
                "detail",
                sv(&format!(
                    "{} 当前 {} 字节，最多可分出 {} 字节",
                    donor_name, donor.size, max_amount
                )),
            ),
        ]),
        Value::obj(vec![
            ("step", iv(2)),
            ("title", sv("选择接收分区")),
            ("detail", sv(&format!("{} 当前 {} 字节", target_name, target.size))),
        ]),
        Value::obj(vec![
            ("step", iv(3)),
            ("title", sv("确认分配量")),
            (
                "detail",
                sv(&format!(
                    "分配 {} 字节：{} -> {}，{} -> {}",
                    amount,
                    donor_name,
                    donor.size - amount,
                    target_name,
                    target.size + amount
                )),
            ),
        ]),
        Value::obj(vec![
            ("step", iv(4)),
            ("title", sv("模拟校验与确认")),
            (
                "detail",
                sv("每一步中间布局已模拟校验；真盘执行前仍需备份确认与磁盘身份复核（check_gates）"),
            ),
        ]),
    ]);
    let mut ops: Vec<Value> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let executor_compatible = di > ti;
    if di > ti {
        ops.push(allocate_op(
            "shrink_left",
            di + 1,
            donor,
            donor.start + amount,
            donor.size - amount,
            false,
        ));
        for (idx, p) in parts[ti + 1..di].iter().enumerate().rev() {
            ops.push(allocate_op(
                "move",
                ti + 2 + idx,
                p,
                p.start + amount,
                p.size,
                true,
            ));
        }
        ops.push(allocate_op(
            "extend_right",
            ti + 1,
            target,
            target.start,
            target.size + amount,
            false,
        ));
    } else {
        ops.push(allocate_op(
            "shrink_right",
            di + 1,
            donor,
            donor.start,
            donor.size - amount,
            false,
        ));
        for (idx, p) in parts[di + 1..ti].iter().enumerate() {
            ops.push(allocate_op(
                "move",
                di + 2 + idx,
                p,
                p.start - amount,
                p.size,
                true,
            ));
        }
        ops.push(allocate_op(
            "extend_left",
            ti + 1,
            target,
            target.start - amount,
            target.size + amount,
            true,
        ));
        warnings.push(
            "left-donor allocate: real-disk execution is plan-only in this version \
             (pe_executor does not yet compile shrink_right/extend_left); plan + \
             simulation + virtual execution are verified"
                .to_string(),
        );
    }
    // Simulate every intermediate layout before returning the plan.
    let mut candidate = parts.clone();
    for op in &ops {
        let name = vstr(op, "ref").unwrap_or("").to_string();
        let cp = candidate
            .iter_mut()
            .find(|x| x.name == name)
            .ok_or_else(|| format!("simulate: no such partition {}", name))?;
        cp.start = vu64(op, "to_offset").ok_or("simulate: bad to_offset")?;
        cp.size = vu64(op, "to_size").ok_or("simulate: bad to_size")?;
        validate_layout(&candidate, vd.size)
            .map_err(|e| format!("allocate simulation failed: {}", e))?;
    }
    let before_after = Value::Obj(vec![
        (
            donor_name.to_string(),
            Value::obj(vec![
                ("from_size", uv(donor.size)),
                ("to_size", uv(donor.size - amount)),
            ]),
        ),
        (
            target_name.to_string(),
            Value::obj(vec![
                ("from_size", uv(target.size)),
                ("to_size", uv(target.size + amount)),
            ]),
        ),
    ]);
    let mut plan = vec![
        kv("version", iv(PLAN_VERSION)),
        kv("kind", sv("allocate")),
        kv("created_unix", iv(now_unix())),
        (
            "disk_identity".to_string(),
            Value::obj(vec![
                ("path", sv(&vd.path)),
                ("size_bytes", uv(vd.size)),
                ("partition_style", sv("VIRTUAL")),
            ]),
        ),
        kv("target", sv(target_name)),
        kv("donor", sv(donor_name)),
        kv("amount", uv(amount)),
        kv("ops", Value::Arr(ops)),
        kv("warnings", str_arr(&warnings)),
        kv("initial_layout", layout_value(&parts)),
        kv("final_layout", layout_value(&candidate)),
        kv("executor_compatible", bv(executor_compatible)),
        kv("direction", sv(direction)),
        kv("capacity", cap),
        kv("wizard_steps", wizard),
        kv("before_after", before_after),
        kv("dry_run", bv(true)),
        kv("confirm_required", bv(true)),
    ];
    let id = plan_id(&Value::Obj(plan.clone()));
    plan.push(kv("plan_id", sv(&id)));
    Ok(Value::Obj(plan))
}

/// Allocate on an engine::VirtualDisk image: shrink donor, shift
/// blockers, grow target, verifying every payload hash survives.
/// The whole sequence is pre-validated on a layout copy before any
/// byte moves; dry-run (default) only reports before/after.
pub fn execute_allocate_virtual(
    vd: &mut VirtualDisk,
    donor_name: &str,
    target_name: &str,
    amount_bytes: u64,
    confirm: bool,
    dry_run: bool,
) -> Result<Value, String> {
    let donor = vd.get(donor_name)?.clone();
    let target = vd.get(target_name)?.clone();
    if donor_name == target_name {
        return Err("donor and target are the same partition".into());
    }
    if amount_bytes == 0 {
        return Err("amount_bytes must be a positive int".into());
    }
    let amount = align_up_checked(amount_bytes, MIB)?;
    if donor.size < amount || donor.size - amount < donor.used {
        return Err(format!(
            "donor {}: shrinking by {} leaves {} < used {}",
            donor_name,
            amount,
            donor.size.saturating_sub(amount),
            donor.used
        ));
    }
    let parts = sorted_parts(vd);
    let di = parts.iter().position(|p| p.name == donor_name).unwrap();
    let ti = parts.iter().position(|p| p.name == target_name).unwrap();
    let (lo, hi) = if di < ti { (di, ti) } else { (ti, di) };
    let blockers = &parts[lo + 1..hi];
    // (name, new_start, new_size) in data-safe order.
    let mut seq: Vec<(String, u64, u64)> = Vec::new();
    if di > ti {
        // donor right: shrink+shift right, blockers R->L, grow target
        seq.push((donor.name.clone(), donor.start + amount, donor.size - amount));
        for p in blockers.iter().rev() {
            seq.push((p.name.clone(), p.start + amount, p.size));
        }
        seq.push((target.name.clone(), target.start, target.size + amount));
    } else {
        // donor left: shrink, blockers L->R, shift+grow target
        seq.push((donor.name.clone(), donor.start, donor.size - amount));
        for p in blockers {
            seq.push((p.name.clone(), p.start - amount, p.size));
        }
        seq.push((
            target.name.clone(),
            target.start - amount,
            target.size + amount,
        ));
    }
    // Pre-validate every intermediate layout before writing anything.
    let mut candidate = vd.parts.clone();
    for (name, new_start, new_size) in &seq {
        let cp = candidate
            .iter_mut()
            .find(|x| &x.name == name)
            .ok_or_else(|| format!("no such partition: {}", name))?;
        cp.start = *new_start;
        cp.size = *new_size;
        validate_layout(&candidate, vd.size)?;
    }
    let before = Value::Obj(
        vd.parts
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    Value::obj(vec![("start", uv(p.start)), ("size", uv(p.size))]),
                )
            })
            .collect(),
    );
    let after = Value::Obj(
        candidate
            .iter()
            .map(|p| {
                (
                    p.name.clone(),
                    Value::obj(vec![("start", uv(p.start)), ("size", uv(p.size))]),
                )
            })
            .collect(),
    );
    let mut result = vec![
        kv("dry_run", bv(dry_run)),
        kv("executed", bv(false)),
        kv("amount", uv(amount)),
        kv("donor", sv(donor_name)),
        kv("target", sv(target_name)),
        (
            "sequence".to_string(),
            Value::Arr(
                seq.iter()
                    .map(|(n, s, z)| {
                        Value::obj(vec![
                            ("name", sv(n)),
                            ("to_start", uv(*s)),
                            ("to_size", uv(*z)),
                        ])
                    })
                    .collect(),
            ),
        ),
        kv("before", before),
        kv("after", after),
    ];
    if dry_run {
        return Ok(Value::Obj(result));
    }
    check_confirm(confirm, dry_run, "allocate (virtual)")?;
    let mut hashes: Vec<(String, String)> = Vec::new();
    for p in &vd.parts {
        if p.used > 0 {
            hashes.push((p.name.clone(), vd.payload_hash(p)?));
        }
    }
    for (name, new_start, new_size) in &seq {
        let cur = vd.get(name)?.clone();
        if *new_size < cur.size {
            vd.resize(name, *new_size)?;
        }
        let cur = vd.get(name)?.clone();
        if *new_start != cur.start {
            vd.move_part(name, *new_start)?;
        }
        let cur = vd.get(name)?.clone();
        if *new_size > cur.size {
            vd.resize(name, *new_size)?;
        }
    }
    vd.validate()?;
    for (name, digest) in &hashes {
        let p = vd.get(name)?.clone();
        if vd.payload_hash(&p)? != *digest {
            return Err(format!("allocate: payload hash changed for {}", name));
        }
    }
    let mut preserved: Vec<String> = hashes.iter().map(|(n, _)| n.clone()).collect();
    preserved.sort();
    for pair in result.iter_mut() {
        if pair.0 == "executed" {
            pair.1 = bv(true);
        }
    }
    result.push(kv("payload_hashes_preserved", str_arr(&preserved)));
    Ok(Value::Obj(result))
}

// ---------------------------------------------------------------------------
// Properties (read-only)
// ---------------------------------------------------------------------------

/// Full property sheet for one partition of a VirtualDisk. Fields that
/// only exist on a real Windows layout (drive letter, type GUID,
/// BitLocker, supported-size) are null/"unknown" here.
pub fn partition_properties(vd: &VirtualDisk, name: &str) -> Result<Value, String> {
    let parts = sorted_parts(vd);
    let idx = parts
        .iter()
        .position(|p| p.name == name)
        .ok_or_else(|| format!("no such partition: {}", name))?;
    let p = &parts[idx];
    let prev_end = if idx == 0 {
        0
    } else {
        parts[idx - 1].start + parts[idx - 1].size
    };
    let next_start = if idx + 1 < parts.len() {
        parts[idx + 1].start
    } else {
        vd.size
    };
    let end = p.start + p.size;
    let mut warnings: Vec<String> = Vec::new();
    if p.start % MIB != 0 {
        warnings.push("offset is not 1MiB-aligned".to_string());
    }
    let used_pct = if p.size > 0 {
        let v = (100.0 * p.used as f64 / p.size as f64 * 100.0).round() / 100.0;
        Value::Float(v)
    } else {
        Value::Null
    };
    Ok(Value::obj(vec![
        ("ref", sv(&p.name)),
        ("number", iv(idx as i64 + 1)),
        ("name", sv(&p.name)),
        ("label", Value::Null),
        ("drive_letter", Value::Null),
        ("role", sv("Data")),
        ("fs", sv(&p.fs)),
        ("offset", uv(p.start)),
        ("size", uv(p.size)),
        ("end", uv(end)),
        ("used_bytes", uv(p.used)),
        ("free_bytes", uv(p.size - p.used)),
        ("used_pct", used_pct),
        ("offset_aligned_1mib", bv(p.start % MIB == 0)),
        ("size_aligned_1mib", bv(p.size % MIB == 0)),
        ("free_before_bytes", uv(p.start - prev_end)),
        ("free_after_bytes", uv(next_start - end)),
        (
            "type",
            Value::obj(vec![
                ("kind", sv("virtual")),
                ("type_name", sv(&p.fs)),
            ]),
        ),
        ("unique_guid", Value::Null),
        (
            "flags",
            Value::obj(vec![
                ("is_system", bv(false)),
                ("is_boot", bv(false)),
                ("is_hidden", bv(false)),
                ("is_active", bv(false)),
            ]),
        ),
        ("bitlocker_state", sv("unknown")),
        ("supported_size_min", Value::Null),
        ("supported_size_max", Value::Null),
        ("movable", bv(true)),
        ("disk_number", Value::Null),
        ("partition_style", sv("VIRTUAL")),
        ("warnings", str_arr(&warnings)),
    ]))
}

/// Property sheet for a whole VirtualDisk, incl. free gaps.
pub fn disk_properties(vd: &VirtualDisk) -> Result<Value, String> {
    let parts = sorted_parts(vd);
    let mut gaps: Vec<(u64, u64)> = Vec::new();
    let mut prev = 0u64;
    for p in &parts {
        if p.start > prev {
            gaps.push((prev, p.start - prev));
        }
        prev = prev.max(p.start + p.size);
    }
    if vd.size > prev {
        gaps.push((prev, vd.size - prev));
    }
    let mut part_props: Vec<Value> = Vec::new();
    for p in &parts {
        part_props.push(partition_properties(vd, &p.name)?);
    }
    Ok(Value::obj(vec![
        (
            "identity",
            Value::obj(vec![
                ("path", sv(&vd.path)),
                ("size_bytes", uv(vd.size)),
                ("partition_style", sv("VIRTUAL")),
            ]),
        ),
        ("model", sv("")),
        ("bus_type", sv("")),
        ("health", sv("")),
        ("is_boot", bv(false)),
        ("is_system", bv(false)),
        ("physical_sector_size", iv(512)),
        ("partition_count", iv(parts.len() as i64)),
        (
            "allocated_bytes",
            uv(parts.iter().map(|p| p.size).sum()),
        ),
        (
            "unallocated_bytes",
            uv(gaps.iter().map(|g| g.1).sum()),
        ),
        (
            "free_gaps",
            Value::Arr(
                gaps.iter()
                    .map(|(off, size)| {
                        Value::obj(vec![("offset", uv(*off)), ("size", uv(*size))])
                    })
                    .collect(),
            ),
        ),
        (
            "largest_gap_bytes",
            uv(gaps.iter().map(|g| g.1).max().unwrap_or(0)),
        ),
        ("partitions", Value::Arr(part_props)),
        ("warnings", str_arr(&[])),
    ]))
}

/// Property sheet for a virtual image file (GPT/MBR/RAW), read-only.
pub fn image_properties(path: &str, sector: u64) -> Result<Value, String> {
    let (mut f, size) = open_image_ro(path)?;
    let table = image_table(&mut f, size, sector)?;
    let mut out = vec![
        kv("path", sv(path)),
        kv("size_bytes", uv(size)),
        kv("partition_style", sv(table.style())),
        kv("sector_size", uv(sector)),
    ];
    let mut partitions: Vec<Value> = Vec::new();
    match &table {
        ImageTable::Gpt(t) => {
            out.push(kv("disk_guid", sv(&t.disk_guid)));
            out.push(kv("gpt_health", check_gpt(&mut f, size, sector)));
            for e in &t.entries {
                partitions.push(Value::obj(vec![
                    ("entry_index", iv(e.index as i64)),
                    ("name", sv(&e.name)),
                    ("offset", uv(e.offset(sector))),
                    ("size", uv(e.size(sector))),
                    ("type_guid", sv(&e.type_guid)),
                    ("type_name", sv(gpt_type_name(&e.type_guid))),
                    ("unique_guid", sv(&e.unique_guid)),
                    ("attributes", uv(e.attributes)),
                    ("attributes_hex", sv(&format!("0x{:016X}", e.attributes))),
                    (
                        "flags",
                        Value::obj(vec![
                            ("hidden", bv(e.attributes & GPT_ATTR_HIDDEN != 0)),
                            (
                                "no_drive_letter",
                                bv(e.attributes & GPT_ATTR_NO_DRIVE_LETTER != 0),
                            ),
                            ("read_only", bv(e.attributes & GPT_ATTR_READ_ONLY != 0)),
                            (
                                "platform_required",
                                bv(e.attributes & GPT_ATTR_PLATFORM_REQUIRED != 0),
                            ),
                            (
                                "legacy_bios_bootable",
                                bv(e.attributes & GPT_ATTR_LEGACY_BIOS_BOOTABLE != 0),
                            ),
                        ]),
                    ),
                    ("offset_aligned_1mib", bv(e.offset(sector) % MIB == 0)),
                ]));
            }
        }
        ImageTable::Mbr(mbr) => {
            out.push(kv("disk_signature", uv(mbr.disk_signature as u64)));
            for p in &mbr.partitions {
                partitions.push(Value::obj(vec![
                    ("entry_index", iv(p.index as i64)),
                    ("offset", uv(p.offset)),
                    ("size", uv(p.size)),
                    ("mbr_type", iv(p.ptype as i64)),
                    ("mbr_type_hex", sv(&format!("0x{:02X}", p.ptype))),
                    ("type_name", sv(mbr_type_name(p.ptype))),
                    (
                        "flags",
                        Value::obj(vec![
                            ("active", bv(p.bootable)),
                            ("hidden", bv(is_mbr_hidden_variant(p.ptype))),
                        ]),
                    ),
                    ("offset_aligned_1mib", bv(p.offset % MIB == 0)),
                ]));
            }
        }
        ImageTable::Raw(_) => {}
    }
    out.push(kv("partitions", Value::Arr(partitions)));
    Ok(Value::Obj(out))
}

// ---------------------------------------------------------------------------
// Hide / active / type-id: plan (from image, read-only) + virtual
// execute (image). Virtual executes address a partition by GPT
// entry_index (0-based slot) or unique_guid, or by MBR slot
// entry_index — NOT by Windows partition number, which is not a
// stable slot identity.
// ---------------------------------------------------------------------------

fn find_gpt_entry<'a>(
    table: &'a GptTable,
    entry_index: Option<usize>,
    unique_guid: Option<&str>,
) -> Result<&'a GptEntry, String> {
    let wanted_guid = unique_guid.map(|g| {
        g.trim()
            .trim_start_matches('{')
            .trim_end_matches('}')
            .to_lowercase()
    });
    for e in &table.entries {
        if let Some(g) = &wanted_guid {
            if &e.unique_guid == g {
                return Ok(e);
            }
        }
        if let Some(idx) = entry_index {
            if e.index == idx {
                return Ok(e);
            }
        }
    }
    Err(format!(
        "GPT entry not found (entry_index={:?}, unique_guid={:?})",
        entry_index, unique_guid
    ))
}

fn mbr_slot(f: &mut fs::File, entry_index: Option<usize>) -> Result<(Vec<u8>, usize), String> {
    let idx = match entry_index {
        Some(i) if i <= 3 => i,
        _ => return Err("MBR operations need entry_index 0..3".into()),
    };
    let raw = read_exact_at(f, 0, 512, "MBR")?;
    if raw[510] != 0x55 || raw[511] != 0xAA {
        return Err("MBR signature missing".into());
    }
    let off = 446 + idx * 16;
    if raw[off + 4] == 0 {
        return Err(format!("MBR slot {} is empty", idx));
    }
    Ok((raw, off))
}

fn write_mbr_sector(f: &mut fs::File, raw: &[u8]) -> Result<(), String> {
    write_at(f, 0, raw)?;
    f.sync_all().map_err(|e| e.to_string())
}

fn disk_number_text(disk_number: Option<i64>) -> String {
    match disk_number {
        Some(n) => n.to_string(),
        None => "<DISK_NUMBER>".to_string(),
    }
}

/// Plan hiding/unhiding a partition on an image. Hiding an ESP/MSR is
/// refused (already letterless; further hiding risks firmware/boot
/// confusion). Python additionally refuses hiding the system/boot
/// partition of a real layout — that state is not in an image table,
/// so it cannot be checked here.
pub fn plan_hide(
    path: &str,
    entry_index: Option<usize>,
    unique_guid: Option<&str>,
    hidden: bool,
    disk_number: Option<i64>,
    sector: u64,
) -> Result<Value, String> {
    let (mut f, size) = open_image_ro(path)?;
    let table = image_table(&mut f, size, sector)?;
    let dn = disk_number_text(disk_number);
    let mut warnings: Vec<String> = Vec::new();
    if hidden {
        warnings.push(
            "hiding removes any drive letter; shortcuts, services and paths using \
             it will break until unhidden"
                .to_string(),
        );
    } else {
        warnings.push(
            "unhiding clears hidden/no-letter flags; assigning a drive letter \
             afterwards is a separate step"
                .to_string(),
        );
    }
    let (partition, entry_idx, uniq, change, script) = match &table {
        ImageTable::Gpt(t) => {
            let e = find_gpt_entry(t, entry_index, unique_guid)?.clone();
            if hidden && (e.type_guid == GPT_ESP || e.type_guid == GPT_MSR) {
                return Err(format!(
                    "entry {} is {}; it already has no drive letter, hiding it \
                     further risks firmware/boot confusion",
                    e.index,
                    gpt_type_name(&e.type_guid)
                ));
            }
            let verb = if hidden { "set" } else { "clear" };
            let script = format!(
                "select disk {}\r\nselect partition {}\r\nattributes volume {} hidden\r\nattributes volume {} nodefaultdriveletter\r\n",
                dn,
                e.index + 1,
                verb,
                verb
            );
            let change = Value::obj(vec![
                (
                    "gpt_attributes_set",
                    if hidden {
                        Value::Arr(vec![sv("hidden"), sv("no_drive_letter")])
                    } else {
                        Value::Arr(vec![])
                    },
                ),
                (
                    "gpt_attributes_clear",
                    if hidden {
                        Value::Arr(vec![])
                    } else {
                        Value::Arr(vec![sv("hidden"), sv("no_drive_letter")])
                    },
                ),
            ]);
            (e.index + 1, e.index, Some(e.unique_guid.clone()), change, script)
        }
        ImageTable::Mbr(mbr) => {
            let idx = entry_index.ok_or("MBR operations need entry_index 0..3")?;
            let p = mbr
                .partitions
                .iter()
                .find(|p| p.index == idx)
                .ok_or_else(|| format!("MBR slot {} is empty", idx))?;
            let base = p.ptype & !0x10;
            if !MBR_HIDEABLE.contains(&base) {
                return Err(format!(
                    "MBR type 0x{:02X} has no conventional hidden variant; refusing",
                    p.ptype
                ));
            }
            let new_type = if hidden { base | 0x10 } else { base };
            let script = format!(
                "select disk {}\r\nselect partition {}\r\nset id={:02x} override\r\n",
                dn,
                idx + 1,
                new_type
            );
            let change = Value::obj(vec![
                ("mbr_type_from", iv(p.ptype as i64)),
                ("mbr_type_to", iv(new_type as i64)),
            ]);
            (idx + 1, idx, None, change, script)
        }
        ImageTable::Raw(_) => {
            return Err("hide needs GPT or MBR disk, got RAW".into());
        }
    };
    let identity = Value::obj(vec![
        ("path", sv(path)),
        ("size_bytes", uv(size)),
        ("partition_style", sv(table.style())),
    ]);
    let kind = if hidden { "hide" } else { "unhide" };
    let core = Value::obj(vec![
        ("kind", sv(kind)),
        ("disk_identity", identity.clone()),
        ("partition", iv(partition as i64)),
        (
            "unique_guid",
            uniq.as_ref().map(|g| sv(g)).unwrap_or(Value::Null),
        ),
        ("change", change.clone()),
    ]);
    Ok(Value::obj(vec![
        ("kind", sv(kind)),
        ("version", iv(PLAN_VERSION)),
        ("dry_run", bv(true)),
        ("confirm_required", bv(true)),
        ("destructive", bv(false)),
        ("disk_identity", identity),
        ("ref", sv(&format!("#{}", partition))),
        ("partition", iv(partition as i64)),
        ("entry_index", iv(entry_idx as i64)),
        (
            "unique_guid",
            uniq.map(|g| sv(&g)).unwrap_or(Value::Null),
        ),
        ("hidden", bv(hidden)),
        ("change", change),
        ("warnings", str_arr(&warnings)),
        ("diskpart_script", sv(&script)),
        ("plan_id", sv(&plan_id(&core))),
    ]))
}

/// Hide/unhide on an image file. GPT: hidden + no-drive-letter
/// attribute bits. MBR: type byte hidden variant. Dry-run default.
pub fn execute_hide_virtual(
    path: &str,
    entry_index: Option<usize>,
    unique_guid: Option<&str>,
    hidden: bool,
    confirm: bool,
    dry_run: bool,
    sector: u64,
) -> Result<Value, String> {
    let (mut f, size) = if dry_run {
        open_image_ro(path)?
    } else {
        check_confirm(confirm, dry_run, "hide/unhide (virtual)")?;
        open_image_rw(path)?
    };
    let table = image_table(&mut f, size, sector)?;
    let mut result: Vec<(String, Value)> = match table {
        ImageTable::Gpt(t) => {
            let mut t = *t;
            let idx = find_gpt_entry(&t, entry_index, unique_guid)?.index;
            let e = t.entries.iter_mut().find(|e| e.index == idx).unwrap();
            let before = e.attributes;
            if hidden {
                e.attributes |= GPT_ATTR_HIDDEN | GPT_ATTR_NO_DRIVE_LETTER;
            } else {
                e.attributes &= !(GPT_ATTR_HIDDEN | GPT_ATTR_NO_DRIVE_LETTER);
            }
            let after = e.attributes;
            let uniq = e.unique_guid.clone();
            let mut r = vec![
                kv("style", sv("GPT")),
                kv("entry_index", iv(idx as i64)),
                kv("unique_guid", sv(&uniq)),
                kv("hidden", bv(hidden)),
                kv("attributes_before", uv(before)),
                kv("attributes_after", uv(after)),
                kv("changed", bv(before != after)),
            ];
            if !dry_run && before != after {
                write_gpt(&mut f, &t)?;
                let health = check_gpt(&mut f, size, sector);
                if !health.get("ok").map(|v| v.is_true()).unwrap_or(false) {
                    return Err(format!(
                        "GPT check failed after hide: {}",
                        health.to_string_compact()
                    ));
                }
                r.push(kv("gpt_health", health));
            }
            r
        }
        ImageTable::Mbr(_) => {
            let idx = entry_index.unwrap_or(usize::MAX);
            let (mut raw, off) = mbr_slot(&mut f, entry_index)?;
            let before = raw[off + 4];
            let base = before & !0x10;
            if !MBR_HIDEABLE.contains(&base) {
                return Err(format!(
                    "MBR type 0x{:02X} has no conventional hidden variant; refusing",
                    before
                ));
            }
            let after = if hidden { base | 0x10 } else { base };
            raw[off + 4] = after;
            let r = vec![
                kv("style", sv("MBR")),
                kv("entry_index", iv(idx as i64)),
                kv("hidden", bv(hidden)),
                kv("mbr_type_before", iv(before as i64)),
                kv("mbr_type_after", iv(after as i64)),
                kv("changed", bv(before != after)),
            ];
            if !dry_run && before != after {
                write_mbr_sector(&mut f, &raw)?;
            }
            r
        }
        ImageTable::Raw(_) => {
            return Err(
                "hide: image has no partition table (RAW); initialise it first".into(),
            );
        }
    };
    result.push(kv("dry_run", bv(dry_run)));
    result.push(kv("executed", bv(!dry_run)));
    Ok(Value::Obj(result))
}

/// Plan setting the MBR active (boot) flag. GPT has no active flag —
/// UEFI firmware boots the ESP — so GPT is refused, not silently
/// mapped to something else.
pub fn plan_set_active(
    path: &str,
    entry_index: usize,
    disk_number: Option<i64>,
    sector: u64,
) -> Result<Value, String> {
    let (mut f, size) = open_image_ro(path)?;
    let table = image_table(&mut f, size, sector)?;
    match &table {
        ImageTable::Gpt(_) => Err(
            "GPT disks have no active-partition flag; UEFI boots via the EFI \
             System Partition + firmware boot entries. Refusing to fake it"
                .into(),
        ),
        ImageTable::Raw(_) => Err("active flag needs an MBR disk, got RAW".into()),
        ImageTable::Mbr(mbr) => {
            let p = mbr
                .partitions
                .iter()
                .find(|p| p.index == entry_index)
                .ok_or_else(|| format!("MBR slot {} is empty", entry_index))?;
            if matches!(p.ptype, 0x05 | 0x0F | 0x85) {
                return Err(
                    "extended partition cannot be the active boot partition".into(),
                );
            }
            let mut warnings: Vec<String> = Vec::new();
            warnings.push(
                "active flag alone does not make a partition bootable (boot code \
                 + bootmgr/BCD must exist on it)"
                    .to_string(),
            );
            if is_mbr_hidden_variant(p.ptype) {
                warnings.push(format!(
                    "slot {} is hidden; unhide it before booting from it",
                    entry_index
                ));
            }
            let others: Vec<String> = mbr
                .partitions
                .iter()
                .filter(|q| q.index != entry_index && q.bootable)
                .map(|q| format!("#{}", q.index + 1))
                .collect();
            if !others.is_empty() {
                warnings.push(format!(
                    "active flag moves from {:?} to #{}; exactly one partition stays active",
                    others,
                    entry_index + 1
                ));
            }
            let identity = Value::obj(vec![
                ("path", sv(path)),
                ("size_bytes", uv(size)),
                ("partition_style", sv("MBR")),
            ]);
            let core = Value::obj(vec![
                ("kind", sv("set_active")),
                ("disk_identity", identity.clone()),
                ("partition", iv(entry_index as i64 + 1)),
            ]);
            Ok(Value::obj(vec![
                ("kind", sv("set_active")),
                ("version", iv(PLAN_VERSION)),
                ("dry_run", bv(true)),
                ("confirm_required", bv(true)),
                ("destructive", bv(false)),
                ("disk_identity", identity),
                ("ref", sv(&format!("#{}", entry_index + 1))),
                ("partition", iv(entry_index as i64 + 1)),
                ("entry_index", iv(entry_index as i64)),
                ("unique_guid", Value::Null),
                ("warnings", str_arr(&warnings)),
                (
                    "diskpart_script",
                    sv(&format!(
                        "select disk {}\r\nselect partition {}\r\nactive\r\n",
                        disk_number_text(disk_number),
                        entry_index + 1
                    )),
                ),
                ("plan_id", sv(&plan_id(&core))),
            ]))
        }
    }
}

/// Set exactly one MBR slot active on an image. GPT refused.
pub fn execute_set_active_virtual(
    path: &str,
    entry_index: usize,
    confirm: bool,
    dry_run: bool,
    sector: u64,
) -> Result<Value, String> {
    let (mut f, size) = if dry_run {
        open_image_ro(path)?
    } else {
        check_confirm(confirm, dry_run, "set active (virtual)")?;
        open_image_rw(path)?
    };
    let table = image_table(&mut f, size, sector)?;
    match table {
        ImageTable::Gpt(_) => {
            return Err("GPT image has no active flag; UEFI boots via ESP".into());
        }
        ImageTable::Raw(_) => {
            return Err("set active: image has no MBR partition table (RAW)".into());
        }
        ImageTable::Mbr(_) => {}
    }
    let (mut raw, off) = mbr_slot(&mut f, Some(entry_index))?;
    if matches!(raw[off + 4], 0x05 | 0x0F | 0x85) {
        return Err("extended partition cannot be active".into());
    }
    let before: Vec<usize> = (0..4)
        .filter(|i| raw[446 + i * 16] == 0x80)
        .collect();
    for i in 0..4 {
        let slot = 446 + i * 16;
        if raw[slot + 4] != 0 {
            raw[slot] = if i == entry_index { 0x80 } else { 0x00 };
        }
    }
    let changed = before != vec![entry_index];
    if !dry_run && changed {
        write_mbr_sector(&mut f, &raw)?;
    }
    Ok(Value::obj(vec![
        ("style", sv("MBR")),
        ("entry_index", iv(entry_index as i64)),
        (
            "active_before",
            Value::Arr(before.iter().map(|i| iv(*i as i64)).collect()),
        ),
        ("active_after", Value::Arr(vec![iv(entry_index as i64)])),
        ("changed", bv(changed)),
        ("dry_run", bv(dry_run)),
        ("executed", bv(!dry_run)),
    ]))
}

fn type_alias(name: &str) -> Option<(&'static str, Value)> {
    // (native style, native value) — mirrors Python _TYPE_ALIASES.
    Some(match name {
        "basic" => ("gpt", sv(GPT_BASIC)),
        "ntfs" | "exfat" => ("mbr", iv(0x07)),
        "fat32" => ("mbr", iv(0x0C)),
        "fat32_chs" => ("mbr", iv(0x0B)),
        "fat16" => ("mbr", iv(0x06)),
        "esp" | "efi" => ("gpt", sv(GPT_ESP)),
        "msr" => ("gpt", sv(GPT_MSR)),
        "recovery" => ("gpt", sv(GPT_RECOVERY)),
        "linux" => ("gpt", sv(GPT_LINUX_FS)),
        "linux_swap" | "swap" => ("gpt", sv(GPT_LINUX_SWAP)),
        "bios_boot" => ("gpt", sv(GPT_BIOS_BOOT)),
        "hidden_ntfs" => ("mbr", iv(0x17)),
        "hidden_fat32" => ("mbr", iv(0x1C)),
        _ => return None,
    })
}

/// Parse a type-id request for a GPT or MBR disk. Accepts alias names,
/// MBR hex ("0x07" / "07"), ints, and GPT GUID strings. Returns the
/// GUID string (GPT) or int byte (MBR) as a Value. Refuses
/// zero/protective/extended types: those are structural, not a
/// partition identity. (Zero GUID also refused; Python only refused
/// MBR 0x00.)
pub fn parse_type_id(value: &Value, style: &str) -> Result<Value, String> {
    let style = style.to_uppercase();
    if let Value::Str(s) = value {
        let v = s
            .trim()
            .trim_start_matches('{')
            .trim_end_matches('}')
            .to_lowercase();
        if let Some((alias_style, alias_value)) = type_alias(&v) {
            if (style == "GPT" && alias_style == "gpt")
                || (style == "MBR" && alias_style == "mbr")
            {
                return Ok(alias_value);
            }
            // Cross-style alias: map the common identities.
            let cross: Option<Value> = match (style.as_str(), v.as_str()) {
                ("MBR", "esp") | ("MBR", "efi") => Some(iv(0xEF)),
                ("MBR", "recovery") => Some(iv(0x27)),
                ("MBR", "linux") => Some(iv(0x83)),
                ("MBR", "swap") | ("MBR", "linux_swap") => Some(iv(0x82)),
                ("GPT", "ntfs") | ("GPT", "exfat") | ("GPT", "fat32")
                | ("GPT", "fat16") | ("GPT", "fat32_chs") => Some(sv(GPT_BASIC)),
                _ => None,
            };
            if let Some(c) = cross {
                return Ok(c);
            }
            return Err(format!(
                "type alias {:?} has no {} equivalent",
                s, style
            ));
        }
        if style == "GPT" {
            let guid = normalize_guid(&v)
                .map_err(|_| format!("not a valid GPT type GUID: {:?}", s))?;
            if guid == ZERO_GUID {
                return Err(
                    "zero GUID means empty slot; refusing (that is delete, not retype)"
                        .into(),
                );
            }
            return Ok(sv(&guid));
        }
        if style != "MBR" {
            return Err(format!("type id needs GPT or MBR disk, got {}", style));
        }
        let hex = v.strip_prefix("0x").unwrap_or(&v);
        let (sign, hex) = match hex.strip_prefix('-') {
            Some(rest) => (-1i64, rest),
            None => (1i64, hex),
        };
        let parsed = i64::from_str_radix(hex, 16)
            .map(|n| sign * n)
            .map_err(|_| format!("not a valid MBR type id: {:?}", s))?;
        return parse_type_id(&iv(parsed), &style);
    }
    if style == "GPT" {
        return Err("GPT type id must be a GUID or alias, not a number".into());
    }
    if style != "MBR" {
        return Err(format!("type id needs GPT or MBR disk, got {}", style));
    }
    let n = match value {
        Value::Int(i) => *i,
        _ => return Err("MBR type id must be an int in 0..255".into()),
    };
    if !(0..=0xFF).contains(&n) {
        return Err("MBR type id must be an int in 0..255".into());
    }
    if n == 0x00 {
        return Err(
            "type 0x00 means empty slot; refusing (that is delete, not retype)".into(),
        );
    }
    if n == 0xEE {
        return Err("type 0xEE is the GPT protective entry; refusing".into());
    }
    if matches!(n, 0x05 | 0x0F | 0x85) {
        return Err(format!(
            "type 0x{:02X} is an extended-partition container; refusing",
            n
        ));
    }
    Ok(iv(n))
}

/// Plan changing a partition's type ID (MBR byte / GPT GUID) on an
/// image. Retyping system-role types (ESP/MSR/Recovery) is allowed
/// only as an explicit, warned plan.
pub fn plan_set_type_id(
    path: &str,
    new_type: &Value,
    entry_index: Option<usize>,
    unique_guid: Option<&str>,
    disk_number: Option<i64>,
    sector: u64,
) -> Result<Value, String> {
    let (mut f, size) = open_image_ro(path)?;
    let table = image_table(&mut f, size, sector)?;
    if matches!(table, ImageTable::Raw(_)) {
        return Err("set type id needs GPT or MBR disk, got RAW".into());
    }
    let parsed = parse_type_id(new_type, table.style())?;
    let dn = disk_number_text(disk_number);
    let mut warnings = vec![
        "changing the type ID does not convert the filesystem; the contents \
         stay exactly as they are"
            .to_string(),
    ];
    let (partition, entry_idx, uniq, change, script) = match &table {
        ImageTable::Gpt(t) => {
            let e = find_gpt_entry(t, entry_index, unique_guid)?.clone();
            let to = parsed.as_str().unwrap_or("").to_string();
            if matches!(e.type_guid.as_str(), GPT_ESP | GPT_MSR | GPT_RECOVERY)
                && to != e.type_guid
            {
                warnings.push(format!(
                    "entry {} is currently {}; retyping it away can make the disk \
                     unbootable / lose WinRE",
                    e.index,
                    gpt_type_name(&e.type_guid)
                ));
            }
            if to == GPT_ESP {
                warnings.push(
                    "ESP partitions must be FAT32; filesystem cannot be verified \
                     from the partition table alone"
                        .to_string(),
                );
            }
            if to == GPT_MSR {
                warnings.push("MSR must have no filesystem/drive letter".to_string());
            }
            let change = Value::obj(vec![
                ("type_guid_from", sv(&e.type_guid)),
                ("type_guid_to", sv(&to)),
                (
                    "type_name_to",
                    sv(match gpt_type_name(&to) {
                        "unknown" => "custom",
                        name => name,
                    }),
                ),
            ]);
            let script = format!(
                "select disk {}\r\nselect partition {}\r\nset id={} override\r\n",
                dn,
                e.index + 1,
                to
            );
            (e.index + 1, e.index, Some(e.unique_guid.clone()), change, script)
        }
        ImageTable::Mbr(mbr) => {
            let idx = entry_index.ok_or("MBR operations need entry_index 0..3")?;
            let p = mbr
                .partitions
                .iter()
                .find(|p| p.index == idx)
                .ok_or_else(|| format!("MBR slot {} is empty", idx))?;
            let to = match &parsed {
                Value::Int(i) => *i as u8,
                _ => return Err("internal: MBR type id not an int".into()),
            };
            let change = Value::obj(vec![
                ("mbr_type_from", iv(p.ptype as i64)),
                ("mbr_type_to", iv(to as i64)),
                (
                    "type_name_to",
                    sv(match mbr_type_name(to) {
                        "unknown" => "custom",
                        name => name,
                    }),
                ),
            ]);
            let script = format!(
                "select disk {}\r\nselect partition {}\r\nset id={:02x} override\r\n",
                dn,
                idx + 1,
                to
            );
            (idx + 1, idx, None, change, script)
        }
        ImageTable::Raw(_) => unreachable!(),
    };
    let identity = Value::obj(vec![
        ("path", sv(path)),
        ("size_bytes", uv(size)),
        ("partition_style", sv(table.style())),
    ]);
    let core = Value::obj(vec![
        ("kind", sv("set_type_id")),
        ("disk_identity", identity.clone()),
        ("partition", iv(partition as i64)),
        (
            "unique_guid",
            uniq.as_ref().map(|g| sv(g)).unwrap_or(Value::Null),
        ),
        ("change", change.clone()),
    ]);
    Ok(Value::obj(vec![
        ("kind", sv("set_type_id")),
        ("version", iv(PLAN_VERSION)),
        ("dry_run", bv(true)),
        ("confirm_required", bv(true)),
        ("destructive", bv(false)),
        ("disk_identity", identity),
        ("ref", sv(&format!("#{}", partition))),
        ("partition", iv(partition as i64)),
        ("entry_index", iv(entry_idx as i64)),
        (
            "unique_guid",
            uniq.map(|g| sv(&g)).unwrap_or(Value::Null),
        ),
        ("change", change),
        ("warnings", str_arr(&warnings)),
        ("diskpart_script", sv(&script)),
        ("plan_id", sv(&plan_id(&core))),
    ]))
}

/// Change type ID on an image file (GPT type GUID / MBR byte). Unique
/// GUID, geometry, attributes and contents are untouched.
pub fn execute_set_type_id_virtual(
    path: &str,
    new_type: &Value,
    entry_index: Option<usize>,
    unique_guid: Option<&str>,
    confirm: bool,
    dry_run: bool,
    sector: u64,
) -> Result<Value, String> {
    let (mut f, size) = if dry_run {
        open_image_ro(path)?
    } else {
        check_confirm(confirm, dry_run, "set type id (virtual)")?;
        open_image_rw(path)?
    };
    let table = image_table(&mut f, size, sector)?;
    if matches!(table, ImageTable::Raw(_)) {
        return Err("set type id: image has no partition table (RAW)".into());
    }
    let parsed = parse_type_id(new_type, table.style())?;
    let mut result: Vec<(String, Value)> = match table {
        ImageTable::Gpt(t) => {
            let mut t = *t;
            let idx = find_gpt_entry(&t, entry_index, unique_guid)?.index;
            let to = parsed.as_str().unwrap_or("").to_string();
            let e = t.entries.iter_mut().find(|e| e.index == idx).unwrap();
            let before = e.type_guid.clone();
            e.type_guid = to.clone();
            let uniq = e.unique_guid.clone();
            let mut r = vec![
                kv("style", sv("GPT")),
                kv("entry_index", iv(idx as i64)),
                kv("unique_guid", sv(&uniq)),
                kv("type_before", sv(&before)),
                kv("type_after", sv(&to)),
                kv("changed", bv(before != to)),
            ];
            if !dry_run && before != to {
                write_gpt(&mut f, &t)?;
                let health = check_gpt(&mut f, size, sector);
                if !health.get("ok").map(|v| v.is_true()).unwrap_or(false) {
                    return Err(format!(
                        "GPT check failed after type-id change: {}",
                        health.to_string_compact()
                    ));
                }
                r.push(kv("gpt_health", health));
            }
            r
        }
        ImageTable::Mbr(_) => {
            let idx = entry_index.unwrap_or(usize::MAX);
            let (mut raw, off) = mbr_slot(&mut f, entry_index)?;
            let before = raw[off + 4];
            let to = match &parsed {
                Value::Int(i) => *i as u8,
                _ => return Err("internal: MBR type id not an int".into()),
            };
            raw[off + 4] = to;
            let r = vec![
                kv("style", sv("MBR")),
                kv("entry_index", iv(idx as i64)),
                kv("type_before", iv(before as i64)),
                kv("type_after", iv(to as i64)),
                kv("changed", bv(before != to)),
            ];
            if !dry_run && before != to {
                write_mbr_sector(&mut f, &raw)?;
            }
            r
        }
        ImageTable::Raw(_) => unreachable!(),
    };
    result.push(kv("dry_run", bv(dry_run)));
    result.push(kv("executed", bv(!dry_run)));
    Ok(Value::Obj(result))
}

// ---------------------------------------------------------------------------
// Quick partition (templates) + initialise disk
// ---------------------------------------------------------------------------

/// Partition count already on an image (0 for missing/blank).
fn image_existing_partitions(path: &str, sector: u64) -> Result<(usize, String), String> {
    check_device_path(path)?;
    match fs::metadata(path) {
        Err(_) => Ok((0, "MISSING".to_string())),
        Ok(meta) => {
            if !meta.is_file() {
                return Err(format!("target is not a regular image file: {}", path));
            }
            let (mut f, size) = open_image_ro(path)?;
            let table = image_table(&mut f, size, sector)?;
            let count = match &table {
                ImageTable::Gpt(t) => t.entries.len(),
                ImageTable::Mbr(m) => m.partitions.len(),
                ImageTable::Raw(_) => 0,
            };
            Ok((count, table.style().to_string()))
        }
    }
}

/// Shared gate for destructive virtual executes (quick-partition /
/// init / PE disk). Returns info pairs; `blocked` lists reasons a
/// real write would be refused (dry-run reports them instead of
/// raising). Creates/truncates the image only on a confirmed real
/// execute. Device paths are refused up front (stronger than Python,
/// which only refused them at open_target time).
fn prepare_image_write(
    path: &str,
    size_bytes: Option<u64>,
    dry_run: bool,
    confirm: bool,
    overwrite_existing: bool,
    what: &str,
    sector: u64,
) -> Result<Vec<(String, Value)>, String> {
    let (existing, style) = image_existing_partitions(path, sector)?;
    let mut blocked: Vec<String> = Vec::new();
    if existing > 0 && !overwrite_existing {
        blocked.push(format!(
            "image already has {} partition(s) ({}); pass overwrite_existing=true \
             (with confirm=true) to replace its partition table",
            existing, style
        ));
    }
    let exists = Path::new(path).is_file();
    if exists {
        if let Some(planned) = size_bytes {
            let actual = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            if actual != planned {
                blocked.push(format!(
                    "image size {} != planned size {} (wrong image?)",
                    actual, planned
                ));
            }
        }
    }
    let mut info = vec![
        kv("path", sv(path)),
        kv("existing_partitions", iv(existing as i64)),
        kv("existing_style", sv(&style)),
        kv("blocked", str_arr(&blocked)),
        kv("would_create", bv(!exists)),
    ];
    if dry_run {
        return Ok(info);
    }
    check_confirm(confirm, dry_run, what)?;
    if !blocked.is_empty() {
        return Err(format!("{}: {}", what, blocked.join("; ")));
    }
    if !exists {
        let size = match size_bytes {
            Some(s) if s > 0 => s,
            _ => {
                return Err(format!(
                    "{}: image does not exist and no size_bytes given to create it",
                    what
                ))
            }
        };
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        f.set_len(size).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        info.push(kv("created", bv(true)));
    }
    Ok(info)
}

/// Validate a plan layout against the image size before any write, so
/// a hand-crafted plan cannot seek past EOF and extend the file.
fn validate_layout_values(layout: &[Value], size: u64, sector: u64) -> Result<(), String> {
    let mut ranges: Vec<(u64, u64, String)> = Vec::new();
    for p in layout {
        let offset = vu64(p, "offset").ok_or("layout entry missing offset")?;
        let psize = vu64(p, "size").ok_or("layout entry missing size")?;
        if psize == 0 || offset % sector != 0 || psize % sector != 0 {
            return Err(format!(
                "layout entry at {} size {} not sector-aligned/non-zero",
                offset, psize
            ));
        }
        if offset.checked_add(psize).map_or(true, |end| end > size) {
            return Err(format!(
                "layout entry at {} size {} exceeds image size {}",
                offset, psize, size
            ));
        }
        ranges.push((
            offset,
            offset + psize,
            vstr(p, "label").unwrap_or("?").to_string(),
        ));
    }
    ranges.sort();
    for w in ranges.windows(2) {
        if w[1].0 < w[0].1 {
            return Err(format!("layout entries {} and {} overlap", w[0].2, w[1].2));
        }
    }
    Ok(())
}

/// Write a plan layout as GPT/MBR table on an open image file.
/// Returns verification info from re-parsing what was written.
fn write_layout_table(
    f: &mut fs::File,
    size: u64,
    style: &str,
    layout: &[Value],
    sector: u64,
) -> Result<Vec<(String, Value)>, String> {
    validate_layout_values(layout, size, sector)?;
    if style == "GPT" {
        let entries_sectors =
            ((GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) as u64 + sector - 1) / sector;
        let total_lbas = size / sector;
        if total_lbas < 5 + 2 * entries_sectors {
            return Err(format!(
                "image too small for GPT: {} LBAs, need at least {}",
                total_lbas,
                5 + 2 * entries_sectors
            ));
        }
        let mut entries: Vec<GptEntry> = Vec::new();
        for (i, p) in layout.iter().enumerate() {
            let offset = vu64(p, "offset").unwrap();
            let psize = vu64(p, "size").unwrap();
            entries.push(GptEntry {
                index: i,
                type_guid: vstr(p, "type_guid").unwrap_or(GPT_BASIC).to_string(),
                unique_guid: new_uuid(),
                first_lba: offset / sector,
                last_lba: (offset + psize) / sector - 1,
                attributes: vu64(p, "attributes").unwrap_or(0),
                name: vstr(p, "label").unwrap_or("").to_string(),
            });
        }
        let table = GptTable {
            disk_guid: new_uuid(),
            entries,
            sector_size: sector,
            entry_count: GPT_ENTRY_COUNT,
            entry_size: GPT_ENTRY_SIZE,
            first_usable_lba: 2 + entries_sectors,
            last_usable_lba: total_lbas - 2 - entries_sectors,
            disk_size_bytes: size,
            disk_signature: 0,
            protective_mbr_bytes: None,
        };
        write_gpt(f, &table)?;
        let health = check_gpt(f, size, sector);
        if !health.get("ok").map(|v| v.is_true()).unwrap_or(false) {
            return Err(format!(
                "GPT verification failed: {}",
                health.to_string_compact()
            ));
        }
        return Ok(vec![
            kv("gpt_health", health),
            kv("disk_guid", sv(&table.disk_guid)),
        ]);
    }
    // MBR
    if size < 2 * sector {
        return Err("image too small for MBR table".into());
    }
    let mut parts: Vec<(u64, u64, u8, bool)> = Vec::new();
    for p in layout {
        parts.push((
            vu64(p, "offset").unwrap(),
            vu64(p, "size").unwrap(),
            vu64(p, "mbr_type").unwrap_or(0x07) as u8,
            p.get("active").map(|v| v.is_true()).unwrap_or(false),
        ));
    }
    let sig = random_u32() | 1;
    write_at(f, 0, &build_mbr(&parts, sector, sig)?)?;
    // Zero stale GPT headers so nothing mistakes this for a GPT disk.
    let total_lbas = size / sector;
    for lba in [1u64, total_lbas - 1] {
        write_at(f, lba * sector, &vec![0u8; sector as usize])?;
    }
    f.sync_all().map_err(|e| e.to_string())?;
    let mbr = parse_mbr(f, sector)?;
    if mbr.partitions.len() != layout.len() || mbr.protective {
        return Err("MBR verification failed".into());
    }
    Ok(vec![
        kv("disk_signature", uv(sig as u64)),
        kv("mbr_partitions", iv(mbr.partitions.len() as i64)),
    ])
}

pub fn quick_partition_templates() -> Value {
    crate::json::parse(
        r#"{
          "single_ntfs": {"title": "单分区 NTFS（整盘数据盘）", "style": "GPT",
            "partitions": [{"label": "Data", "fs": "NTFS", "rest": true}]},
          "two_equal_ntfs": {"title": "双分区 NTFS（各占一半）", "style": "GPT",
            "partitions": [{"label": "Data1", "fs": "NTFS", "percent": 50},
                           {"label": "Data2", "fs": "NTFS", "rest": true}]},
          "system_plus_data": {"title": "系统+数据（ESP/MSR/Windows 50%/Data）", "style": "GPT",
            "partitions": [
              {"label": "System", "fs": "FAT32", "role": "ESP", "size_bytes": 272629760},
              {"label": "Reserved", "fs": null, "role": "MSR", "size_bytes": 16777216},
              {"label": "Windows", "fs": "NTFS", "percent": 50, "letter": "C"},
              {"label": "Data", "fs": "NTFS", "rest": true}]},
          "single_fat32": {"title": "单分区 FAT32（交换/兼容盘）", "style": "MBR",
            "partitions": [{"label": "EXCHANGE", "fs": "FAT32", "rest": true, "active": true}]}
        }"#,
    )
    .expect("static template JSON")
}

fn fs_mbr_type(fs_name: Option<&str>) -> u8 {
    match fs_name {
        Some("FAT32") => 0x0C,
        Some("FAT16") => 0x06,
        _ => 0x07, // NTFS / exFAT / unknown
    }
}

fn role_gpt_type(role: &str) -> &'static str {
    match role {
        "ESP" => GPT_ESP,
        "MSR" => GPT_MSR,
        "RECOVERY" => GPT_RECOVERY,
        _ => GPT_BASIC,
    }
}

/// Quick-partition plan for a (new/blank) disk: template or custom
/// spec list (JSON array of objects). Each spec: label, fs, letter?,
/// role? (ESP/MSR/Recovery/basic), and exactly one of size_bytes /
/// percent (of usable space) / rest=true (at most one). Layout is
/// 1MiB-aligned; GPT keeps 1MiB head+tail reserve. Destructive on a
/// non-blank disk (diskpart clean) — the plan says so, execution
/// gates enforce it.
pub fn plan_quick_partition(
    disk_size_bytes: u64,
    template_id: Option<&str>,
    partitions: Option<&Value>,
    style: Option<&str>,
    disk_number: Option<i64>,
) -> Result<Value, String> {
    if disk_size_bytes < 64 * MIB {
        return Err("disk_size_bytes must be an int >= 64MiB".into());
    }
    let templates = quick_partition_templates();
    let (specs, style_owned): (Vec<Value>, Option<String>) = match partitions {
        Some(v) => {
            let arr = v
                .as_arr()
                .ok_or("partitions must be an array of spec objects")?;
            (arr.to_vec(), style.map(|s| s.to_string()))
        }
        None => {
            let tid = template_id.unwrap_or("");
            let tpl = templates.get(tid).ok_or_else(|| {
                format!(
                    "unknown template {:?}; available: [\"single_fat32\", \"single_ntfs\", \"system_plus_data\", \"two_equal_ntfs\"]",
                    template_id
                )
            })?;
            let arr = tpl
                .get("partitions")
                .and_then(|p| p.as_arr())
                .ok_or("template has no partitions")?
                .to_vec();
            (
                arr,
                style
                    .map(|s| s.to_string())
                    .or_else(|| vstr(tpl, "style").map(|s| s.to_string())),
            )
        }
    };
    let style = style_owned
        .unwrap_or_else(|| "GPT".to_string())
        .to_uppercase();
    if style != "GPT" && style != "MBR" {
        return Err(format!(
            "quick partition style must be GPT/MBR, got {}",
            style
        ));
    }
    if specs.is_empty() {
        return Err("no partitions in quick-partition spec".into());
    }
    if style == "MBR" && specs.len() > 4 {
        return Err(
            "MBR supports at most 4 primary partitions; use GPT or fewer partitions"
                .into(),
        );
    }
    if style == "MBR" && disk_size_bytes > 2 * 1024 * 1024 * 1024 * 1024 {
        return Err("disk exceeds MBR 2TiB limit; use GPT".into());
    }
    let usable_start = MIB;
    let usable_end = if style == "GPT" {
        align_down(disk_size_bytes - MIB, MIB)
    } else {
        align_down(disk_size_bytes, MIB)
    };
    if usable_end <= usable_start {
        return Err("disk too small for a partition layout".into());
    }
    let usable = usable_end - usable_start;
    // Resolve sizes.
    let mut sizes: Vec<Option<u64>> = Vec::new();
    let mut rest_idx: Option<usize> = None;
    let mut letters: Vec<char> = Vec::new();
    let mut norm_letters: Vec<Option<String>> = Vec::new();
    for (i, spec) in specs.iter().enumerate() {
        if !matches!(spec, Value::Obj(_)) {
            return Err(format!("partition spec {} is not an object", i));
        }
        let kinds: Vec<&str> = ["size_bytes", "percent", "rest"]
            .iter()
            .filter(|k| truthy(spec.get(k)))
            .cloned()
            .collect();
        if kinds.len() != 1 {
            return Err(format!(
                "partition spec {} ({:?}): exactly one of size_bytes/percent/rest required",
                i,
                vstr(spec, "label")
            ));
        }
        if truthy(spec.get("rest")) {
            if rest_idx.is_some() {
                return Err("at most one rest=true partition".into());
            }
            rest_idx = Some(i);
            sizes.push(None);
        } else if truthy(spec.get("percent")) {
            let pct = spec
                .get("percent")
                .and_then(|v| v.as_f64())
                .ok_or_else(|| format!("spec {}: percent must be 0..100", i))?;
            if !(pct > 0.0 && pct < 100.0) {
                return Err(format!("spec {}: percent must be 0..100", i));
            }
            sizes.push(Some(align_up_checked(
                (usable as f64 * pct / 100.0) as u64,
                MIB,
            )?));
        } else {
            let sb = match spec.get("size_bytes") {
                Some(Value::Int(n)) if *n > 0 => *n as u64,
                _ => {
                    return Err(format!(
                        "spec {}: size_bytes must be a positive int",
                        i
                    ))
                }
            };
            sizes.push(Some(align_up_checked(sb, MIB)?));
        }
        let letter = match spec.get("letter") {
            Some(Value::Str(s)) if !s.is_empty() => {
                let l = s.trim_end_matches(':').to_uppercase();
                let mut chars = l.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) if c.is_ascii_alphabetic() => {
                        if letters.contains(&c) {
                            return Err(format!("duplicate drive letter {}:", c));
                        }
                        letters.push(c);
                        Some(l)
                    }
                    _ => return Err(format!("spec {}: bad drive letter {:?}", i, l)),
                }
            }
            _ => None,
        };
        norm_letters.push(letter);
        if let Some(fs_v) = spec.get("fs") {
            if !matches!(fs_v, Value::Null) {
                let fs_name = fs_v.as_str().unwrap_or("").to_uppercase();
                if !matches!(fs_name.as_str(), "NTFS" | "FAT32" | "EXFAT" | "FAT16") {
                    return Err(format!(
                        "spec {}: unsupported fs {:?} (NTFS/FAT32/exFAT/FAT16)",
                        i,
                        fs_v.as_str()
                    ));
                }
            }
        }
    }
    let fixed_total: u64 = sizes.iter().filter_map(|s| *s).sum();
    let mut warnings: Vec<String> = Vec::new();
    let mut final_sizes: Vec<u64> = Vec::new();
    if let Some(ri) = rest_idx {
        let rest_size = align_down(usable.saturating_sub(fixed_total), MIB);
        if usable < fixed_total || rest_size < 16 * MIB {
            return Err(format!(
                "specs exceed usable space: fixed {} of {} leaves {} for the rest partition",
                fixed_total,
                usable,
                usable.saturating_sub(fixed_total)
            ));
        }
        for (i, s) in sizes.iter().enumerate() {
            final_sizes.push(if i == ri { rest_size } else { s.unwrap() });
        }
    } else {
        if fixed_total > usable {
            return Err(format!(
                "specs total {} exceeds usable {}",
                fixed_total, usable
            ));
        }
        if usable - fixed_total >= MIB {
            warnings.push(format!(
                "{} bytes left unallocated at the end (no rest partition)",
                usable - fixed_total
            ));
        }
        final_sizes = sizes.iter().map(|s| s.unwrap()).collect();
    }
    let mut layout: Vec<Value> = Vec::new();
    let mut offset = usable_start;
    for (i, (spec, size)) in specs.iter().zip(final_sizes.iter()).enumerate() {
        let role = vstr(spec, "role")
            .unwrap_or("BASIC")
            .to_uppercase();
        let fs_name: Option<String> = match spec.get("fs") {
            Some(Value::Str(s)) => Some(s.to_uppercase()),
            _ => None,
        };
        if role == "ESP" && fs_name.as_deref() != Some("FAT32") {
            return Err("ESP partition must be FAT32".into());
        }
        if role == "MSR" && fs_name.is_some() {
            return Err("MSR partition has no filesystem".into());
        }
        if style == "MBR" && (role == "MSR" || role == "RECOVERY") {
            return Err(format!("role {} needs GPT", role));
        }
        let label = vstr(spec, "label")
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                let mut c = role.chars();
                match c.next() {
                    Some(first) => {
                        first.to_uppercase().collect::<String>()
                            + &c.as_str().to_lowercase()
                    }
                    None => role.clone(),
                }
            });
        if fs_name.as_deref() == Some("FAT32") && *size > 32 * 1024 * 1024 * 1024 {
            warnings.push(format!(
                "{}: FAT32 volume {} bytes exceeds Windows' 32GiB format-tool limit \
                 (diskpart may still refuse); consider exFAT/NTFS",
                label, size
            ));
        }
        layout.push(Value::obj(vec![
            ("label", sv(&label)),
            ("offset", uv(offset)),
            ("size", uv(*size)),
            (
                "fs",
                fs_name.as_ref().map(|s| sv(s)).unwrap_or(Value::Null),
            ),
            (
                "letter",
                norm_letters[i]
                    .as_ref()
                    .map(|s| sv(s))
                    .unwrap_or(Value::Null),
            ),
            ("role", sv(&role)),
            (
                "type_guid",
                if style == "GPT" {
                    sv(role_gpt_type(&role))
                } else {
                    Value::Null
                },
            ),
            (
                "mbr_type",
                if style == "MBR" {
                    iv(if role == "ESP" {
                        0xEF
                    } else {
                        fs_mbr_type(fs_name.as_deref())
                    } as i64)
                } else {
                    Value::Null
                },
            ),
            (
                "active",
                bv(style == "MBR" && truthy(spec.get("active"))),
            ),
            (
                "attributes",
                uv(if role == "RECOVERY" {
                    GPT_ATTR_PLATFORM_REQUIRED | GPT_ATTR_NO_DRIVE_LETTER
                } else {
                    0
                }),
            ),
        ]));
        offset += size;
    }
    // diskpart script (real-disk step; generated, never run here)
    let dn = disk_number_text(disk_number);
    let mut lines: Vec<String> = vec![
        format!("select disk {}", dn),
        "clean".to_string(),
        format!("convert {}", style.to_lowercase()),
    ];
    for part in &layout {
        let size_mb = vu64(part, "size").unwrap_or(0) / MIB;
        let role = vstr(part, "role").unwrap_or("BASIC");
        if role == "ESP" {
            lines.push(format!("create partition efi size={}", size_mb));
        } else if role == "MSR" {
            lines.push(format!("create partition msr size={}", size_mb));
        } else {
            lines.push(format!("create partition primary size={}", size_mb));
        }
        if let Some(fs_name) = vstr(part, "fs") {
            // Sanitise label for script text (quotes/newlines).
            let label: String = vstr(part, "label")
                .unwrap_or("")
                .chars()
                .map(|c| if c == '"' || c == '\r' || c == '\n' { '\'' } else { c })
                .collect();
            lines.push(format!(
                "format quick fs={} label=\"{}\"",
                fs_name.to_lowercase(),
                label
            ));
        }
        if let Some(letter) = vstr(part, "letter") {
            lines.push(format!("assign letter={}", letter));
        }
        if role == "RECOVERY" {
            lines.push(format!("set id={}", GPT_RECOVERY));
            lines.push("gpt attributes=0x8000000000000001".to_string());
        }
        if part.get("active").map(|v| v.is_true()).unwrap_or(false) {
            lines.push("active".to_string());
        }
    }
    lines.push("list partition".to_string());
    warnings.push(
        "quick partition starts with diskpart clean: every existing partition \
         on the target disk is removed"
            .to_string(),
    );
    let core = Value::obj(vec![
        ("kind", sv("quick_partition")),
        ("style", sv(&style)),
        ("disk_size_bytes", uv(disk_size_bytes)),
        ("layout", Value::Arr(layout.clone())),
    ]);
    Ok(Value::obj(vec![
        ("kind", sv("quick_partition")),
        ("version", iv(PLAN_VERSION)),
        ("dry_run", bv(true)),
        ("confirm_required", bv(true)),
        ("destructive", bv(true)),
        (
            "template_id",
            template_id.map(|t| sv(t)).unwrap_or(Value::Null),
        ),
        ("style", sv(&style)),
        ("disk_size_bytes", uv(disk_size_bytes)),
        ("usable_bytes", uv(usable)),
        ("layout", Value::Arr(layout)),
        ("warnings", str_arr(&warnings)),
        ("diskpart_script", sv(&format!("{}\r\n", lines.join("\r\n")))),
        ("plan_id", sv(&plan_id(&core))),
    ]))
}

/// Apply a quick-partition plan to an image file: partition table +
/// boot-sector signature stubs (virtual format; real formatting is
/// the generated diskpart step). Existing partitions block the write
/// unless overwrite_existing=true; dry-run default.
pub fn execute_quick_partition_virtual(
    path: &str,
    plan: &Value,
    confirm: bool,
    dry_run: bool,
    overwrite_existing: bool,
    sector: u64,
) -> Result<Value, String> {
    if vstr(plan, "kind") != Some("quick_partition") {
        return Err("not a quick_partition plan".into());
    }
    let disk_size = vu64(plan, "disk_size_bytes")
        .ok_or("quick_partition plan missing disk_size_bytes")?;
    let style = vstr(plan, "style").unwrap_or("GPT").to_string();
    let layout: Vec<Value> = plan
        .get("layout")
        .and_then(|l| l.as_arr())
        .ok_or("quick_partition plan missing layout")?
        .to_vec();
    validate_layout_values(&layout, disk_size, sector)?;
    let info = prepare_image_write(
        path,
        Some(disk_size),
        dry_run,
        confirm,
        overwrite_existing,
        "quick partition (virtual)",
        sector,
    )?;
    let mut result = vec![
        kv("dry_run", bv(dry_run)),
        kv("executed", bv(false)),
        kv("style", sv(&style)),
        kv("layout", Value::Arr(layout.clone())),
    ];
    result.extend(info);
    if dry_run {
        return Ok(Value::Obj(result));
    }
    let (mut f, size) = open_image_rw(path)?;
    let written = write_layout_table(&mut f, size, &style, &layout, sector)?;
    result.extend(written);
    for part in &layout {
        if let Some(fs_name) = vstr(part, "fs") {
            if matches!(fs_name, "NTFS" | "FAT32" | "EXFAT") {
                let offset = vu64(part, "offset").unwrap();
                let psize = vu64(part, "size").unwrap();
                write_at(&mut f, offset, &boot_sector(fs_name, psize, sector)?)?;
            }
        }
    }
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    for pair in result.iter_mut() {
        if pair.0 == "executed" {
            pair.1 = bv(true);
        }
    }
    result.push(kv("properties", image_properties(path, sector)?));
    Ok(Value::Obj(result))
}

/// Plan initialising a disk (empty GPT/MBR table). A disk that
/// already has partitions loses them (diskpart clean); the
/// system/boot disk is refused outright at plan time
/// (`system_or_boot` mirrors Python's RealDisk is_system/is_boot).
pub fn plan_init_disk(
    style: &str,
    size_bytes: Option<u64>,
    disk_number: Option<i64>,
    system_or_boot: bool,
) -> Result<Value, String> {
    let style = if style.is_empty() {
        "GPT".to_string()
    } else {
        style.to_uppercase()
    };
    if style != "GPT" && style != "MBR" {
        return Err(format!("init style must be GPT/MBR, got {}", style));
    }
    if system_or_boot {
        return Err("refusing to initialise the system/boot disk".into());
    }
    if style == "MBR" {
        if let Some(size) = size_bytes {
            if size > 2 * 1024 * 1024 * 1024 * 1024 {
                return Err("disk exceeds MBR 2TiB limit; use GPT".into());
            }
        }
    }
    let script = format!(
        "select disk {}\r\nattributes disk clear readonly\r\nclean\r\nconvert {}\r\nonline\r\nlist disk\r\n",
        disk_number_text(disk_number),
        style.to_lowercase()
    );
    let core = Value::obj(vec![
        ("kind", sv("init_disk")),
        ("style", sv(&style)),
        (
            "size_bytes",
            size_bytes.map(uv).unwrap_or(Value::Null),
        ),
        ("current", Value::Null),
    ]);
    Ok(Value::obj(vec![
        ("kind", sv("init_disk")),
        ("version", iv(PLAN_VERSION)),
        ("dry_run", bv(true)),
        ("confirm_required", bv(true)),
        ("destructive", bv(true)),
        ("style", sv(&style)),
        (
            "size_bytes",
            size_bytes.map(uv).unwrap_or(Value::Null),
        ),
        ("current", Value::Null),
        ("warnings", str_arr(&[])),
        ("diskpart_script", sv(&script)),
        ("plan_id", sv(&plan_id(&core))),
    ]))
}

/// Initialise an image file to an empty GPT/MBR table. Stale GPT
/// header/entry areas are zeroed on MBR init so the image cannot be
/// misread as GPT afterwards. Dry-run default + confirm/overwrite
/// gates, same as quick-partition.
pub fn execute_init_disk_virtual(
    path: &str,
    style: &str,
    size_bytes: Option<u64>,
    confirm: bool,
    dry_run: bool,
    overwrite_existing: bool,
    sector: u64,
) -> Result<Value, String> {
    let style = if style.is_empty() {
        "GPT".to_string()
    } else {
        style.to_uppercase()
    };
    if style != "GPT" && style != "MBR" {
        return Err(format!("init style must be GPT/MBR, got {}", style));
    }
    check_sector(sector)?;
    let size_bytes = match size_bytes {
        Some(s) => Some(s),
        None => fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| m.len()),
    };
    // Refuse implausibly small images before creating anything.
    if let Some(size) = size_bytes {
        let entries_sectors =
            ((GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) as u64 + sector - 1) / sector;
        let min_size = if style == "GPT" {
            (5 + 2 * entries_sectors) * sector
        } else {
            2 * sector
        };
        if size < min_size {
            return Err(format!(
                "image size {} too small for {} table (need at least {})",
                size, style, min_size
            ));
        }
    }
    let info = prepare_image_write(
        path,
        size_bytes,
        dry_run,
        confirm,
        overwrite_existing,
        "init disk (virtual)",
        sector,
    )?;
    let mut result = vec![
        kv("dry_run", bv(dry_run)),
        kv("executed", bv(false)),
        kv("style", sv(&style)),
    ];
    result.extend(info);
    if dry_run {
        return Ok(Value::Obj(result));
    }
    let (mut f, size) = open_image_rw(path)?;
    // Zero old table areas first (head + tail GPT structures).
    let head = size.min(34 * sector);
    write_at(&mut f, 0, &vec![0u8; head as usize])?;
    let tail = size.min(33 * sector);
    write_at(&mut f, size - tail, &vec![0u8; tail as usize])?;
    f.sync_all().map_err(|e| e.to_string())?;
    let written = write_layout_table(&mut f, size, &style, &[], sector)?;
    result.extend(written);
    drop(f);
    for pair in result.iter_mut() {
        if pair.0 == "executed" {
            pair.1 = bv(true);
        }
    }
    result.push(kv("properties", image_properties(path, sector)?));
    Ok(Value::Obj(result))
}

// ---------------------------------------------------------------------------
// Bootable PE disk: layout + manifest validation + scripts.
// Boundary (honest): we ship no Microsoft PE binaries and implement
// no FAT32 filesystem, so file placement on a real USB stick is the
// generated Windows script step (diskpart + robocopy + bcdedit
// store), run by a human/gated executor on Windows. Virtual
// execution writes and re-verifies the partition table + FAT32
// boot-sector stub on an image file; it does not prove the stick
// boots on hardware.
// ---------------------------------------------------------------------------

pub fn pe_required_files(firmware: &str) -> Option<&'static [&'static str]> {
    match firmware {
        "uefi" => Some(&["EFI/Boot/bootx64.efi", "sources/boot.wim"]),
        "uefi+bios" => Some(&[
            "EFI/Boot/bootx64.efi",
            "sources/boot.wim",
            "bootmgr",
            "Boot/boot.sdi",
        ]),
        _ => None,
    }
}

pub fn pe_template_manifest() -> Value {
    crate::json::parse(
        r#"[
          {"path": "EFI/Boot/bootx64.efi", "required": true,
           "purpose": "UEFI fallback boot loader (from Windows/ADK media)"},
          {"path": "EFI/Microsoft/Boot/BCD", "required": false,
           "purpose": "UEFI BCD store (copied or generated by script)"},
          {"path": "sources/boot.wim", "required": true,
           "purpose": "WinPE image (ADK copype / MakeWinPEMedia output)"},
          {"path": "Boot/BCD", "required": false,
           "purpose": "BIOS BCD store (uefi+bios only)"},
          {"path": "Boot/boot.sdi", "required": false,
           "purpose": "RAM-disk SDI (uefi+bios / BCD ramdisk options)"},
          {"path": "bootmgr", "required": false,
           "purpose": "BIOS boot manager (uefi+bios only)"},
          {"path": "bootmgr.efi", "required": false,
           "purpose": "UEFI boot manager (optional with fallback loader)"}
        ]"#,
    )
    .expect("static PE manifest JSON")
}

/// Validate a supplied PE file manifest (JSON array of strings or
/// {path, size_bytes?, sha256?} objects). Returns (files, warnings,
/// total_known_bytes). Path traversal, duplicates, FAT32 4GiB file
/// limit and missing required boot files are hard refusals.
fn validate_pe_files(
    pe_files: &Value,
    firmware: &str,
    capacity: u64,
) -> Result<(Vec<Value>, Vec<String>, u64), String> {
    let required = pe_required_files(firmware).unwrap_or(&[]);
    let items = pe_files
        .as_arr()
        .ok_or("pe_files must be an array of paths / manifest objects")?;
    let mut files: Vec<Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut total: u64 = 0;
    let mut unknown = 0usize;
    for item in items {
        let (raw, size_v, sha_v) = match item {
            Value::Str(s) => (s.clone(), None, Value::Null),
            Value::Obj(_) => (
                vstr(item, "path").unwrap_or("").to_string(),
                item.get("size_bytes").cloned(),
                item.get("sha256").cloned().unwrap_or(Value::Null),
            ),
            _ => return Err("pe_files entries must be strings or objects".into()),
        };
        let path = raw.replace('\\', "/").trim_matches('/').to_string();
        let drive_prefix = raw.len() >= 2
            && raw.as_bytes()[0].is_ascii_alphabetic()
            && raw.as_bytes()[1] == b':';
        if path.is_empty()
            || path.split('/').any(|seg| seg == "..")
            || drive_prefix
            || raw.starts_with('/')
            || raw.starts_with('\\')
        {
            return Err(format!("unsafe PE file path: {:?}", raw));
        }
        let key = path.to_lowercase();
        if seen.contains(&key) {
            return Err(format!("duplicate PE file in manifest: {}", path));
        }
        seen.push(key);
        let size_out = match &size_v {
            None | Some(Value::Null) => {
                unknown += 1;
                Value::Null
            }
            Some(Value::Int(n)) if *n >= 0 => {
                let size = *n as u64;
                if size > FAT32_MAX_FILE {
                    return Err(format!(
                        "{} is {} bytes: FAT32 cannot hold a single file over 4GiB; \
                         split the WIM (DISM /Split-Image -> .swm) or use an NTFS \
                         data partition layout instead",
                        path, size
                    ));
                }
                total = total.saturating_add(size);
                uv(size)
            }
            Some(_) => {
                return Err(format!(
                    "{}: size_bytes must be a non-negative int",
                    path
                ))
            }
        };
        files.push(Value::obj(vec![
            ("path", sv(&path)),
            ("size_bytes", size_out),
            ("sha256", sha_v),
        ]));
    }
    let missing: Vec<&str> = required
        .iter()
        .filter(|r| !seen.contains(&r.to_lowercase()))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "PE manifest missing required boot file(s): {:?} (supply them from \
             Windows installation media / ADK WinPE; SharkDisk ships no \
             Microsoft binaries)",
            missing
        ));
    }
    if !seen.iter().any(|s| s == "efi/microsoft/boot/bcd") {
        warnings.push(
            "no EFI/Microsoft/Boot/BCD in manifest; the generated script creates \
             a BCD store with bcdedit — verify it before relying on boot"
                .to_string(),
        );
    }
    let reserve = (32 * MIB).max(capacity / 20);
    if total > capacity.saturating_sub(reserve) {
        return Err(format!(
            "PE files total {} bytes, exceeding usable FAT32 capacity {} \
             (partition {} minus filesystem reserve {})",
            total,
            capacity.saturating_sub(reserve),
            capacity,
            reserve
        ));
    }
    if unknown > 0 {
        warnings.push(format!(
            "{} manifest file(s) have unknown size; capacity check covered known \
             sizes only",
            unknown
        ));
    }
    Ok((files, warnings, total))
}

/// Plan a bootable PE USB/disk: single FAT32 partition (GPT ESP for
/// UEFI, MBR active 0x0C for UEFI+BIOS), validated PE file manifest,
/// diskpart + copy + BCD scripts. Plan/script only for real media —
/// see boundary note above.
pub fn plan_pe_boot_disk(
    target_size_bytes: u64,
    firmware: &str,
    pe_files: Option<&Value>,
    label: &str,
    disk_number: Option<i64>,
) -> Result<Value, String> {
    let firmware = if firmware.is_empty() {
        "uefi".to_string()
    } else {
        firmware.to_lowercase()
    };
    if pe_required_files(&firmware).is_none() {
        return Err(format!(
            "firmware must be uefi or uefi+bios, got {:?}",
            firmware
        ));
    }
    if target_size_bytes < 256 * MIB {
        return Err("PE target must be at least 256MiB".into());
    }
    let label = if label.is_empty() {
        "SHARKPE".to_string()
    } else {
        label.to_uppercase()
    };
    if label.len() > 11
        || label.is_empty()
        || !label
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, ' ' | '_' | '-'))
    {
        return Err("FAT32 label must be <=11 chars of A-Z 0-9 space _ -".into());
    }
    let style = if firmware == "uefi" { "GPT" } else { "MBR" };
    let offset = MIB;
    let size = if style == "GPT" {
        align_down(target_size_bytes - 2 * MIB, MIB)
    } else {
        align_down(target_size_bytes - MIB, MIB)
    };
    let layout = vec![Value::obj(vec![
        ("label", sv(&label)),
        ("offset", uv(offset)),
        ("size", uv(size)),
        ("fs", sv("FAT32")),
        ("letter", Value::Null),
        ("role", sv(if style == "GPT" { "ESP" } else { "BASIC" })),
        (
            "type_guid",
            if style == "GPT" {
                sv(GPT_ESP)
            } else {
                Value::Null
            },
        ),
        (
            "mbr_type",
            if style == "GPT" {
                Value::Null
            } else {
                iv(0x0C)
            },
        ),
        ("active", bv(style == "MBR")),
        ("attributes", uv(0)),
    ])];
    let mut warnings: Vec<String> = Vec::new();
    if target_size_bytes < 1024 * MIB {
        warnings.push(
            "target under 1GiB: a full WinPE boot.wim plus tools may not fit"
                .to_string(),
        );
    }
    let (files, total): (Vec<Value>, Value) = match pe_files {
        None => {
            warnings.push(
                "no PE file manifest supplied: using the template manifest; supply \
                 real bootx64.efi/boot.wim from Windows media or ADK WinPE before \
                 making media"
                    .to_string(),
            );
            let tpl = pe_template_manifest();
            (
                tpl.as_arr().map(|a| a.to_vec()).unwrap_or_default(),
                Value::Null,
            )
        }
        Some(v) => {
            let (files, file_warnings, total) =
                validate_pe_files(v, &firmware, size)?;
            warnings.extend(file_warnings);
            (files, uv(total))
        }
    };
    let dn = disk_number_text(disk_number);
    let mut diskpart: Vec<String> = vec![
        format!("select disk {}", dn),
        "clean".to_string(),
        format!("convert {}", style.to_lowercase()),
        format!(
            "create partition {} size={}",
            if style == "GPT" { "efi" } else { "primary" },
            size / MIB
        ),
        format!("format quick fs=fat32 label=\"{}\"", label),
        "assign letter=P".to_string(),
    ];
    if style == "MBR" {
        diskpart.push("active".to_string());
    }
    diskpart.push("list partition".to_string());
    let mut copy_script: Vec<String> = [
        "rem Run on Windows AFTER reviewing the diskpart output and",
        "rem confirming P: is the intended USB target (identity check).",
        r"robocopy <PE_SOURCE_DIR> P:\ /E /R:1 /W:1",
        r"rem If EFI\Microsoft\Boot\BCD was not copied, create it:",
        r"bcdedit /createstore P:\EFI\Microsoft\Boot\BCD",
        r#"bcdedit /store P:\EFI\Microsoft\Boot\BCD /create {bootmgr} /d "SharkDisk PE""#,
        r#"bcdedit /store P:\EFI\Microsoft\Boot\BCD /create /d "SharkDisk PE" /application osloader"#,
        r"rem capture the {guid} above as %PE_GUID%, then set device/",
        r"rem osdevice to ramdisk=[P:]\sources\boot.wim,{ramdiskoptions},",
        r"rem path \windows\system32\boot\winload.efi, systemroot",
        r"rem \windows, winpe yes; create {ramdiskoptions} with",
        r"rem ramdisksdidevice partition=P: and ramdisksdipath",
        r"rem \Boot\boot.sdi (see partition_real.pe_boot_commands).",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if firmware == "uefi+bios" {
        copy_script.push(r"rem BIOS boot code (Windows tool step):".to_string());
        copy_script.push(r"bootsect.exe /nt60 P: /mbr".to_string());
    }
    let boundary = "plan + script + virtual table verification only; no Microsoft \
                    binaries shipped, no FAT32 file placement implemented, not \
                    boot-tested on hardware";
    let core = Value::obj(vec![
        ("kind", sv("pe_boot_disk")),
        ("firmware", sv(&firmware)),
        ("style", sv(style)),
        ("target_size_bytes", uv(target_size_bytes)),
        ("layout", Value::Arr(layout.clone())),
    ]);
    Ok(Value::obj(vec![
        ("kind", sv("pe_boot_disk")),
        ("version", iv(PLAN_VERSION)),
        ("dry_run", bv(true)),
        ("confirm_required", bv(true)),
        ("destructive", bv(true)),
        ("firmware", sv(&firmware)),
        ("style", sv(style)),
        ("label", sv(&label)),
        ("target_size_bytes", uv(target_size_bytes)),
        ("layout", Value::Arr(layout)),
        ("files", Value::Arr(files)),
        ("files_total_bytes", total),
        ("warnings", str_arr(&warnings)),
        (
            "diskpart_script",
            sv(&format!("{}\r\n", diskpart.join("\r\n"))),
        ),
        (
            "copy_script",
            sv(&format!("{}\r\n", copy_script.join("\r\n"))),
        ),
        (
            "verify_steps",
            Value::Arr(vec![
                sv(&format!(
                    "re-read the partition table: single FAT32 {}",
                    if style == "GPT" {
                        "ESP (GPT)"
                    } else {
                        "active 0x0C (MBR)"
                    }
                )),
                sv("confirm EFI/Boot/bootx64.efi and sources/boot.wim exist on the \
                    stick with expected sizes/hashes"),
                sv("Secure Boot: boot loader/WIM must be Microsoft-signed (ADK/Windows \
                    media) or Secure Boot refuses it"),
                sv("test-boot on the target machine class before relying on it for \
                    partition work; keep a second rescue medium"),
            ]),
        ),
        ("boundary", sv(boundary)),
        ("plan_id", sv(&plan_id(&core))),
    ]))
}

/// Re-parse an image and check it matches a PE boot-disk plan's table
/// layout (style, single FAT32 partition, ESP type or active flag,
/// FAT32 boot-sector signature).
pub fn verify_pe_boot_image(path: &str, plan: &Value, sector: u64) -> Result<Value, String> {
    let props = image_properties(path, sector)?;
    let mut problems: Vec<String> = Vec::new();
    let want_style = vstr(plan, "style").unwrap_or("");
    let got_style = vstr(&props, "partition_style").unwrap_or("");
    if got_style != want_style {
        problems.push(format!("style {} != {}", got_style, want_style));
    }
    let partitions: Vec<Value> = props
        .get("partitions")
        .and_then(|p| p.as_arr())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    if partitions.len() != 1 {
        problems.push(format!(
            "expected 1 partition, found {}",
            partitions.len()
        ));
    } else {
        let part = &partitions[0];
        let want = plan
            .get("layout")
            .and_then(|l| l.as_arr())
            .and_then(|a| a.first().cloned())
            .ok_or("pe_boot_disk plan missing layout[0]")?;
        let want_offset = vu64(&want, "offset").unwrap_or(0);
        let want_size = vu64(&want, "size").unwrap_or(0);
        if vu64(part, "offset") != Some(want_offset)
            || vu64(part, "size") != Some(want_size)
        {
            problems.push(format!(
                "geometry {:?}+{:?} != planned {}+{}",
                vu64(part, "offset"),
                vu64(part, "size"),
                want_offset,
                want_size
            ));
        }
        if want_style == "GPT" && vstr(part, "type_guid") != Some(GPT_ESP) {
            problems.push("partition is not an EFI System Partition".to_string());
        }
        if want_style == "MBR"
            && !part
                .get("flags")
                .and_then(|fl| fl.get("active"))
                .map(|v| v.is_true())
                .unwrap_or(false)
        {
            problems.push("MBR partition is not marked active".to_string());
        }
        let (mut f, _size) = open_image_ro(path)?;
        match read_exact_at(&mut f, want_offset, 512, "FAT32 boot sector") {
            Ok(bs) => {
                if &bs[82..90] != b"FAT32   " || bs[510] != 0x55 || bs[511] != 0xAA {
                    problems.push("FAT32 boot-sector signature stub missing".to_string());
                }
            }
            Err(_) => {
                problems.push("FAT32 boot-sector signature stub missing".to_string());
            }
        }
    }
    Ok(Value::obj(vec![
        ("ok", bv(problems.is_empty())),
        ("problems", str_arr(&problems)),
        ("properties", props),
    ]))
}

/// Write a PE boot-disk plan's table + FAT32 boot-sector stub to an
/// image and verify by re-parse. File placement stays the generated
/// Windows script step (see boundary).
pub fn execute_pe_boot_disk_virtual(
    path: &str,
    plan: &Value,
    confirm: bool,
    dry_run: bool,
    overwrite_existing: bool,
    sector: u64,
) -> Result<Value, String> {
    if vstr(plan, "kind") != Some("pe_boot_disk") {
        return Err("not a pe_boot_disk plan".into());
    }
    let target_size = vu64(plan, "target_size_bytes")
        .ok_or("pe_boot_disk plan missing target_size_bytes")?;
    let style = vstr(plan, "style").unwrap_or("GPT").to_string();
    let layout: Vec<Value> = plan
        .get("layout")
        .and_then(|l| l.as_arr())
        .ok_or("pe_boot_disk plan missing layout")?
        .to_vec();
    validate_layout_values(&layout, target_size, sector)?;
    let info = prepare_image_write(
        path,
        Some(target_size),
        dry_run,
        confirm,
        overwrite_existing,
        "PE boot disk (virtual)",
        sector,
    )?;
    let mut result = vec![
        kv("dry_run", bv(dry_run)),
        kv("executed", bv(false)),
        kv("style", sv(&style)),
        kv("layout", Value::Arr(layout.clone())),
        kv(
            "boundary",
            plan.get("boundary").cloned().unwrap_or(Value::Null),
        ),
    ];
    result.extend(info);
    if dry_run {
        return Ok(Value::Obj(result));
    }
    let (mut f, size) = open_image_rw(path)?;
    let written = write_layout_table(&mut f, size, &style, &layout, sector)?;
    result.extend(written);
    let part = layout
        .first()
        .ok_or("pe_boot_disk plan layout is empty")?;
    let offset = vu64(part, "offset").unwrap_or(0);
    let psize = vu64(part, "size").unwrap_or(0);
    write_at(&mut f, offset, &boot_sector("FAT32", psize, sector)?)?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    let check = verify_pe_boot_image(path, plan, sector)?;
    if !check.get("ok").map(|v| v.is_true()).unwrap_or(false) {
        return Err(format!(
            "PE image verification failed: {}",
            check
                .get("problems")
                .map(|p| p.to_string_compact())
                .unwrap_or_default()
        ));
    }
    for pair in result.iter_mut() {
        if pair.0 == "executed" {
            pair.1 = bv(true);
        }
    }
    result.push(kv("verification", check));
    Ok(Value::Obj(result))
}

// ---------------------------------------------------------------------------
// Operation log: structured read of the existing logs/journals
// (cleanup.log / super-cleanup.log / rogue-cleanup.log written as
// "<ISO ts> <KIND> <detail> \"<json path>\"", plus engine/pe_executor
// JSON-lines journals). Read-only.
// ---------------------------------------------------------------------------

const LOG_NAMES: [&str; 3] = ["cleanup.log", "super-cleanup.log", "rogue-cleanup.log"];

fn default_data_dir() -> String {
    crate::core::data_dir().to_string_lossy().to_string()
}

/// List the log/journal files the operation-log page can read, with
/// existence/size/mtime. Missing files are reported, not hidden.
pub fn operation_log_sources(data_dir: Option<&str>, journal_paths: &[String]) -> Value {
    let data_dir = data_dir
        .map(|s| s.to_string())
        .unwrap_or_else(default_data_dir);
    let mut paths: Vec<String> = Vec::new();
    for name in LOG_NAMES {
        paths.push(format!("{}/{}", data_dir.trim_end_matches('/'), name));
        paths.push(format!("{}/{}.1", data_dir.trim_end_matches('/'), name));
    }
    for jp in journal_paths {
        paths.push(jp.clone());
    }
    let sources: Vec<Value> = paths
        .iter()
        .map(|p| {
            let name = Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| p.clone());
            let mut entry = vec![
                kv("path", sv(p)),
                kv("name", sv(&name)),
                kv("exists", bv(Path::new(p).is_file())),
            ];
            if let Ok(meta) = fs::metadata(p) {
                if meta.is_file() {
                    entry.push(kv("size_bytes", uv(meta.len())));
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    entry.push(kv("mtime_unix", iv(mtime)));
                }
            }
            Value::Obj(entry)
        })
        .collect();
    Value::obj(vec![
        ("data_dir", sv(&data_dir)),
        ("sources", Value::Arr(sources)),
    ])
}

fn read_tail(path: &str, max_bytes: u64) -> Result<String, String> {
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    if size > max_bytes {
        f.seek(SeekFrom::Start(size - max_bytes))
            .map_err(|e| e.to_string())?;
        // drop the partial first line
        let mut byte = [0u8; 1];
        loop {
            match f.read(&mut byte) {
                Ok(0) => break,
                Ok(_) if byte[0] == b'\n' => break,
                Ok(_) => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

struct LogEntry {
    ts: Option<String>,
    ts_unix: Value,
    source: String,
    kind: String,
    detail: String,
    path: String,
}

impl LogEntry {
    fn to_value(&self) -> Value {
        Value::obj(vec![
            (
                "ts",
                self.ts.as_ref().map(|t| sv(t)).unwrap_or(Value::Null),
            ),
            ("ts_unix", self.ts_unix.clone()),
            ("source", sv(&self.source)),
            ("kind", sv(&self.kind)),
            ("detail", sv(&self.detail)),
            ("path", sv(&self.path)),
        ])
    }
}

/// Format unix seconds as ISO UTC (Python used localtime; std has no
/// timezone conversion — see module boundary note).
fn format_ts_utc(secs: i64) -> String {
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
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", y, m, d, h, mi, s)
}

fn is_log_ts_prefix(line: &str) -> bool {
    // YYYY-MM-DDTHH:MM:SS  (19 chars)
    let b = line.as_bytes();
    if b.len() < 19 {
        return false;
    }
    let digit = |i: usize| b[i].is_ascii_digit();
    digit(0) && digit(1) && digit(2) && digit(3) && b[4] == b'-' && digit(5)
        && digit(6) && b[7] == b'-' && digit(8) && digit(9) && b[10] == b'T'
        && digit(11) && digit(12) && b[13] == b':' && digit(14) && digit(15)
        && b[16] == b':' && digit(17) && digit(18)
}

/// Parse "<ISO ts>[Z] <KIND> <detail> \"<json path>\"". The trailing
/// Z (Rust logger) is accepted in addition to the Python format.
fn parse_plain_log_line(line: &str) -> Option<(String, String, String, String)> {
    if !is_log_ts_prefix(line) {
        return None;
    }
    let ts = &line[..19];
    let rest = &line[19..];
    let rest = rest.strip_prefix('Z').unwrap_or(rest);
    let rest = rest.strip_prefix(' ')?;
    let (kind, remainder) = rest.split_once(' ')?;
    if kind.is_empty() {
        return None;
    }
    // detail is greedy; the quoted path is the rightmost valid JSON
    // string suffix preceded by a space.
    let bytes = remainder.as_bytes();
    let mut i = bytes.len();
    while i >= 2 {
        i -= 1;
        if bytes[i] == b'"' && bytes[i - 1] == b' ' {
            if let Ok(Value::Str(p)) = crate::json::parse(&remainder[i..]) {
                let detail = remainder[..i - 1].trim().to_string();
                return Some((ts.to_string(), kind.to_string(), detail, p));
            }
        }
    }
    None
}

/// Parse one log/journal file into structured entries. Unparseable
/// lines are counted and kept as kind=UNPARSED with the raw text,
/// never silently dropped.
fn parse_log_file(path: &str) -> Result<(Vec<LogEntry>, usize), String> {
    let source = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string());
    let text = read_tail(path, 16 * 1024 * 1024)?;
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut parse_errors = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.trim_start().starts_with('{') {
            if let Ok(rec @ Value::Obj(_)) = crate::json::parse(line) {
                let ts_unix = rec.get("ts").cloned().unwrap_or(Value::Null);
                let ts = match &ts_unix {
                    Value::Int(i) => Some(format_ts_utc(*i)),
                    Value::Float(fl) if fl.is_finite() => {
                        Some(format_ts_utc(*fl as i64))
                    }
                    _ => None,
                };
                let kind = match rec.get("type").or_else(|| rec.get("op")) {
                    Some(Value::Str(s)) if !s.is_empty() => s.clone(),
                    Some(other) if truthy(Some(other)) => {
                        other.to_string_compact().trim_matches('"').to_string()
                    }
                    _ => "JOURNAL".to_string(),
                };
                let detail_obj = match &rec {
                    Value::Obj(pairs) => Value::Obj(
                        pairs
                            .iter()
                            .filter(|(k, _)| {
                                !matches!(k.as_str(), "crc" | "ts" | "type" | "seq")
                            })
                            .cloned()
                            .collect(),
                    ),
                    _ => Value::Obj(vec![]),
                };
                let path_s = match rec.get("path") {
                    Some(Value::Str(s)) => s.clone(),
                    _ => String::new(),
                };
                entries.push(LogEntry {
                    ts,
                    ts_unix,
                    source: source.clone(),
                    kind,
                    detail: canonical(&detail_obj),
                    path: path_s,
                });
                continue;
            }
        }
        match parse_plain_log_line(line) {
            Some((ts, kind, detail, p)) => entries.push(LogEntry {
                ts: Some(ts),
                ts_unix: Value::Null,
                source: source.clone(),
                kind,
                detail,
                path: p,
            }),
            None => {
                parse_errors += 1;
                entries.push(LogEntry {
                    ts: None,
                    ts_unix: Value::Null,
                    source: source.clone(),
                    kind: "UNPARSED".to_string(),
                    detail: line.to_string(),
                    path: String::new(),
                });
            }
        }
    }
    Ok((entries, parse_errors))
}

/// Structured operation-log page data: newest-first entries from the
/// existing cleanup/super/rogue logs (incl. rotated .log.1) and any
/// journal files passed in, with per-kind/source summary counts.
/// Read-only; missing directory/files yield an empty result with the
/// sources that were checked.
pub fn read_operation_log(
    data_dir: Option<&str>,
    journal_paths: &[String],
    limit: usize,
    kinds: Option<&[String]>,
    query: Option<&str>,
    order: &str,
) -> Result<Value, String> {
    if limit == 0 {
        return Err("limit must be a positive int".into());
    }
    let limit = limit.min(5000);
    if order != "desc" && order != "asc" {
        return Err("order must be desc or asc".into());
    }
    for jp in journal_paths {
        if !(jp.ends_with(".journal") || jp.ends_with(".log") || jp.ends_with(".log.1")) {
            return Err(format!(
                "refusing to read {:?} as an operation log (only .journal/.log files)",
                jp
            ));
        }
    }
    let info = operation_log_sources(data_dir, journal_paths);
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut parse_errors = 0usize;
    let mut files_read: Vec<String> = Vec::new();
    if let Some(sources) = info.get("sources").and_then(|s| s.as_arr()) {
        for src in sources {
            if !src.get("exists").map(|v| v.is_true()).unwrap_or(false) {
                continue;
            }
            let p = vstr(src, "path").unwrap_or("");
            let (parsed, errors) = parse_log_file(p)?;
            entries.extend(parsed);
            parse_errors += errors;
            files_read.push(vstr(src, "name").unwrap_or("").to_string());
        }
    }
    // Chronological merge: ISO ts strings sort correctly; journal
    // entries carry a formatted ts too. Undated (unparsed) entries
    // keep file order and always sort after dated ones, in both
    // directions — they must not pose as the newest operation.
    let mut dated: Vec<LogEntry> = Vec::new();
    let mut undated: Vec<LogEntry> = Vec::new();
    for e in entries {
        if e.ts.is_some() {
            dated.push(e);
        } else {
            undated.push(e);
        }
    }
    dated.sort_by(|a, b| a.ts.cmp(&b.ts)); // stable
    let mut entries: Vec<LogEntry> = dated;
    entries.extend(undated);
    if let Some(wanted) = kinds {
        if !wanted.is_empty() {
            entries.retain(|e| wanted.iter().any(|k| k == &e.kind));
        }
    }
    if let Some(q) = query {
        if !q.is_empty() {
            let q = q.to_lowercase();
            entries.retain(|e| {
                e.kind.to_lowercase().contains(&q)
                    || e.detail.to_lowercase().contains(&q)
                    || e.path.to_lowercase().contains(&q)
            });
        }
    }
    let total = entries.len();
    let mut by_kind: Vec<(String, i64)> = Vec::new();
    let mut by_source: Vec<(String, i64)> = Vec::new();
    for e in &entries {
        for (map, key) in [(&mut by_kind, &e.kind), (&mut by_source, &e.source)] {
            match map.iter_mut().find(|(k, _)| k == key) {
                Some(pair) => pair.1 += 1,
                None => map.push((key.clone(), 1)),
            }
        }
    }
    by_kind.sort();
    by_source.sort();
    if order == "desc" {
        let mut dated: Vec<LogEntry> = Vec::new();
        let mut undated: Vec<LogEntry> = Vec::new();
        for e in entries {
            if e.ts.is_some() {
                dated.push(e);
            } else {
                undated.push(e);
            }
        }
        dated.reverse();
        entries = dated;
        entries.extend(undated);
    }
    let returned = limit.min(total);
    Ok(Value::obj(vec![
        (
            "entries",
            Value::Arr(
                entries
                    .iter()
                    .take(limit)
                    .map(|e| e.to_value())
                    .collect(),
            ),
        ),
        ("total", iv(total as i64)),
        ("returned", iv(returned as i64)),
        ("truncated", bv(total > limit)),
        (
            "summary",
            Value::obj(vec![
                (
                    "by_kind",
                    Value::Obj(
                        by_kind.into_iter().map(|(k, n)| (k, iv(n))).collect(),
                    ),
                ),
                (
                    "by_source",
                    Value::Obj(
                        by_source.into_iter().map(|(k, n)| (k, iv(n))).collect(),
                    ),
                ),
            ]),
        ),
        ("parse_errors", iv(parse_errors as i64)),
        ("files_read", str_arr(&files_read)),
        (
            "sources",
            info.get("sources").cloned().unwrap_or(Value::Arr(vec![])),
        ),
        (
            "data_dir",
            info.get("data_dir").cloned().unwrap_or(Value::Null),
        ),
    ]))
}
