//! WinPE partition executor (Rust parity with python/pe_executor.py +
//! the executor-facing parts of python/partition_real.py and
//! python/gpt_table.py).
//!
//! Consumes a plan.json produced by partition_real.plan_extend() (same
//! plan format, same plan_id hash, same journal record format) and
//! executes it as a recoverable storage transaction:
//!
//!   fs_shrink (diskpart, right-shrink) -> raw block copies (journaled)
//!   -> GPT table transition (backup copy, then primary) -> fs_extend
//!   (diskpart extend filesystem) -> verify -> COMPLETE
//!
//! Crash model (identical to the Python executor):
//! - Overlapping moves copy memmove-style (backwards when moving right),
//!   block_size <= displacement so a block never overlaps its own source.
//! - Every block: BLOCK_INTENT (source SHA-256) fsynced BEFORE the write,
//!   destination flushed+fsynced, read-back verified, BLOCK_COMMIT fsynced.
//!   Resume never restarts a move from zero: committed blocks are verified
//!   in place, an intent-only block is finished if the destination already
//!   matches, recopied if the source still matches, and execution STOPS if
//!   neither matches.
//! - Journal records are sequenced and checksummed (same CRC formula and
//!   JSON-lines framing as Python, so a journal written by one edition is
//!   readable by the other); a torn final record is tolerated, mid-journal
//!   corruption is a hard stop.
//! - The GPT transition is not atomic; journal fingerprints of the old and
//!   new tables decide recovery. The original table is never blindly
//!   restored after data has moved.
//! - Rollback is offered only before the table transition with copies fully
//!   verified. Partial copies must resume forward; post-transition
//!   failures resume forward or restore from the independent backup.
//!   Journal != backup. Post-TABLE_COMMIT copy steps report already_done
//!   (remounted NTFS legitimately rewrites metadata blocks).
//!
//! Safety: dry-run by default. Real execution requires all gates (confirm
//! + verified backup + clean shutdown + identity re-check + BitLocker
//! decrypted). Device paths (\\.\PhysicalDriveN) are refused unless
//! allow_device on Windows after gates, and then only with a
//! WindowsVolumeSafety provider (automount disable, drive-letter removal,
//! FSCTL lock/dismount, IOCTL_DISK_UPDATE_PROPERTIES, extent verify,
//! rescan). /dev/* is always refused. Tests run on image files only.
//!
//! Std only; Win32 via extern "system" FFI (kernel32).
//! Author: FX1921. GPL-3.0 with Additional Non-Commercial Term.

use crate::aomei::{crc32, normalize_guid, GptEntry, GptTable, GPT_BASIC, GPT_ESP, GPT_LDM_DATA,
                   GPT_LDM_METADATA, GPT_MSR, GPT_RECOVERY, GPT_STORAGE_SPACES};
use crate::json::Value;
use crate::sha256::{sha256_hex, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const MIB: u64 = 1024 * 1024;
const MAX_BLOCK: u64 = MIB;
pub const PLAN_VERSION: i64 = 1;
#[allow(dead_code)]
const ALIGN: u64 = MIB;
const MIN_ALIGN: u64 = 4096;

const PRIMITIVE_OPS: [&str; 5] = ["shrink_left", "shrink_right", "move", "extend_left",
                                  "extend_right"];
const COPY_OPS: [&str; 3] = ["shrink_left", "move", "extend_left"];
const FS_SHRINK_OPS: [&str; 2] = ["shrink_left", "shrink_right"];
const FS_EXTEND_OPS: [&str; 2] = ["extend_left", "extend_right"];
const REFUSE_MOVE_TYPES: [&str; 5] = [GPT_ESP, GPT_MSR, GPT_LDM_METADATA, GPT_LDM_DATA,
                                      GPT_STORAGE_SPACES];
const BITLOCKER_EXEMPT_TYPES: [&str; 6] = [GPT_ESP, GPT_MSR, GPT_RECOVERY, GPT_LDM_METADATA,
                                           GPT_LDM_DATA, GPT_STORAGE_SPACES];

pub type EResult<T> = Result<T, String>;
/// Test fault injection: returning Err models power loss at that point.
/// The executor must leave journal+target in a resumable state.
pub type FaultHook = Box<dyn FnMut(&str, &Value) -> EResult<()>>;
pub type DiskpartRunner = Box<dyn FnMut(&str) -> EResult<String>>;

// ---------------------------------------------------------------------------
// Value helpers
// ---------------------------------------------------------------------------

#[allow(dead_code)]
fn vg<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key)
}
fn vs<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}
fn vi(v: &Value, key: &str) -> Option<i64> {
    match v.get(key) {
        Some(Value::Int(i)) => Some(*i),
        Some(Value::Float(f)) if f.fract() == 0.0 && *f >= i64::MIN as f64
            && *f <= i64::MAX as f64 => Some(*f as i64),
        _ => None,
    }
}
fn vu(v: &Value, key: &str) -> Option<u64> {
    vi(v, key).and_then(|i| if i >= 0 { Some(i as u64) } else { None })
}
fn vb(v: &Value, key: &str) -> bool {
    v.get(key).map(|x| x.is_true()).unwrap_or(false)
}
fn varr<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key).and_then(|x| x.as_arr()).unwrap_or(&[])
}
fn o(pairs: Vec<(&str, Value)>) -> Value {
    Value::obj(pairs)
}
fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}
fn n(v: u64) -> Value {
    // Byte counts fit i64 for every realistic disk (< 8 EiB).
    Value::Int(v as i64)
}
fn set_field(v: &mut Value, key: &str, val: Value) {
    if let Value::Obj(pairs) = v {
        if let Some(slot) = pairs.iter_mut().find(|(k, _)| k == key) {
            slot.1 = val;
        } else {
            pairs.push((key.to_string(), val));
        }
    }
}
fn norm_guid(g: Option<&str>) -> Option<String> {
    match g {
        Some(t) if !t.trim().is_empty() => {
            Some(t.trim().trim_start_matches('{').trim_end_matches('}').to_lowercase())
        }
        _ => None,
    }
}
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Python-compatible JSON serialization.
//
// plan_id (partition_real.plan_hash) and the journal CRC are SHA-256 over
// json.dumps(..., sort_keys=True, separators=(",", ":")) with the default
// ensure_ascii=True. Byte-for-byte compatibility is what lets the Rust
// executor verify a Python-produced plan and resume a Python-written
// journal (and vice versa), so this serializer mirrors CPython exactly
// for the value types plans/journals carry: sorted keys, \uXXXX escapes
// for every non-ASCII char (surrogate pairs above the BMP), and CPython
// float repr.
// ---------------------------------------------------------------------------

fn py_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    // Rust Display is shortest round-trip in fixed notation; re-derive the
    // digit string + decimal point position, then format CPython-style
    // (fixed iff -4 < decpt <= 16, else scientific with signed >=2-digit
    // exponent).
    let text = format!("{}", f.abs());
    let (int_part, frac_part) = match text.split_once('.') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (text.clone(), String::new()),
    };
    let combined = format!("{}{}", int_part, frac_part);
    let first = combined.find(|c: char| c != '0').unwrap_or(0);
    let decpt = int_part.len() as i32 - first as i32;
    let digits_full = &combined[first..];
    let digits = digits_full.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let sign = if f < 0.0 { "-" } else { "" };
    if decpt > -4 && decpt <= 16 {
        if decpt <= 0 {
            format!("{}0.{}{}", sign, "0".repeat((-decpt) as usize), digits)
        } else if (decpt as usize) >= digits.len() {
            format!("{}{}{}.0", sign, digits,
                    "0".repeat(decpt as usize - digits.len()))
        } else {
            format!("{}{}.{}", sign, &digits[..decpt as usize],
                    &digits[decpt as usize..])
        }
    } else {
        let mant = if digits.len() > 1 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits.to_string()
        };
        let exp = decpt - 1;
        format!("{}{}e{}{:02}", sign, mant, if exp < 0 { "-" } else { "+" },
                exp.abs())
    }
}

fn py_json_string(text: &str, ensure_ascii: bool, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (ensure_ascii && (c as u32) >= 0x7f) => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// json.dumps(value, sort_keys=True, separators=(",", ":"),
/// ensure_ascii=...) — compact canonical form used for hashes/CRCs.
pub fn py_dumps_compact(v: &Value, ensure_ascii: bool) -> String {
    let mut out = String::new();
    py_write(v, ensure_ascii, true, &mut out);
    out
}

/// json.dumps(value, sort_keys=True) — default separators (", ", ": "),
/// the journal / snapshot / oplog line framing.
pub fn py_dumps_sorted(v: &Value, ensure_ascii: bool) -> String {
    let mut out = String::new();
    py_write(v, ensure_ascii, false, &mut out);
    out
}

fn py_write(v: &Value, ensure_ascii: bool, compact: bool, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::Float(f) => out.push_str(&py_float(*f)),
        Value::Str(t) => py_json_string(t, ensure_ascii, out),
        Value::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(if compact { "," } else { ", " });
                }
                py_write(item, ensure_ascii, compact, out);
            }
            out.push(']');
        }
        Value::Obj(pairs) => {
            // sort_keys=True; duplicate keys: last wins (json.loads
            // semantics, matching Value::get).
            let mut map: BTreeMap<&str, &Value> = BTreeMap::new();
            for (k, val) in pairs {
                map.insert(k.as_str(), val);
            }
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(if compact { "," } else { ", " });
                }
                py_json_string(k, ensure_ascii, out);
                out.push_str(if compact { ":" } else { ": " });
                py_write(val, ensure_ascii, compact, out);
            }
            out.push('}');
        }
    }
}

/// partition_real.plan_hash: stable id over the parts of the plan that
/// must not change between approval and execution (final_layout inside).
pub fn plan_hash(plan: &Value) -> String {
    let keys = ["version", "kind", "disk_identity", "target", "donor", "amount",
                "ops", "initial_layout", "final_layout", "exec_env_groups",
                "required_exec_env", "queue"];
    let mut pairs: Vec<(String, Value)> = Vec::new();
    for k in keys {
        if let Some(v) = plan.get(k) {
            pairs.push((k.to_string(), v.clone()));
        }
    }
    sha256_hex(py_dumps_compact(&Value::Obj(pairs), true).as_bytes())
}

// ---------------------------------------------------------------------------
// Base64 (snapshot regions; std has none)
// ---------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(B64[(b[0] >> 2) as usize] as char);
        out.push(B64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[(((b[1] & 0xf) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(text: &str) -> EResult<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::with_capacity(text.len());
    for c in text.bytes() {
        if c == b'=' {
            break;
        }
        let v = B64.iter().position(|x| *x == c)
            .ok_or_else(|| format!("invalid base64 character {:?}", c as char))?;
        vals.push(v as u8);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4 + 3);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return Err("truncated base64".into());
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() > 2 {
            out.push(((chunk[1] & 0xf) << 4) | (chunk[2] >> 2));
        }
        if chunk.len() > 3 {
            out.push(((chunk[2] & 3) << 6) | chunk[3]);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Journal
// ---------------------------------------------------------------------------

/// Append-only JSON-lines journal, sequenced + checksummed, fsynced on
/// every record. Lives on independent persistent media (never the WinPE
/// RAM drive X:, never solely on the disk being modified). Record format
/// identical to python/pe_executor.Journal.
pub struct Journal {
    pub path: String,
    pub records: Vec<Value>,
    pub torn_tail: bool,
    seq: i64,
}

impl Journal {
    pub fn open(path: &str) -> EResult<Journal> {
        if path.len() >= 2 && path[..2].eq_ignore_ascii_case("x:") {
            return Err("journal on X: (WinPE RAM drive) would vanish on reboot; \
                        put it on independent persistent media".into());
        }
        let mut journal = Journal { path: path.to_string(), records: Vec::new(),
                                    torn_tail: false, seq: 0 };
        if Path::new(path).exists() {
            let (valid_bytes, ends_with_newline) = journal.load()?;
            if journal.torn_tail {
                // Truncate the torn partial record: appending after it
                // would fuse it with the next record into a corrupt
                // mid-journal line. The torn record never became
                // durable, so dropping it is the correct recovery.
                let f = fs::OpenOptions::new().write(true).open(path)
                    .map_err(|e| e.to_string())?;
                f.set_len(valid_bytes).map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())?;
            } else if !journal.records.is_empty() && !ends_with_newline {
                // Final record intact but its newline was lost: repair
                // framing before appending anything else.
                let mut f = fs::OpenOptions::new().append(true).open(path)
                    .map_err(|e| e.to_string())?;
                f.write_all(b"\n").map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())?;
            }
        }
        journal.seq = journal.records.last()
            .and_then(|r| vi(r, "seq")).map(|v| v + 1).unwrap_or(0);
        Ok(journal)
    }

    fn crc(rec: &Value) -> String {
        let core = match rec {
            Value::Obj(pairs) => Value::Obj(
                pairs.iter().filter(|(k, _)| k != "crc").cloned().collect()),
            _ => rec.clone(),
        };
        sha256_hex(py_dumps_compact(&core, true).as_bytes())[..16].to_string()
    }

    fn load(&mut self) -> EResult<(u64, bool)> {
        let raw = fs::read(&self.path).map_err(|e| e.to_string())?;
        let ends_with_newline = raw.ends_with(b"\n") || raw.is_empty();
        let mut valid_bytes: u64 = 0;
        let lines: Vec<&[u8]> = raw.split(|b| *b == b'\n').collect();
        for (i, line) in lines.iter().enumerate() {
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            let is_last = lines[i + 1..].iter()
                .all(|l| l.iter().all(|b| b.is_ascii_whitespace()));
            let parsed = std::str::from_utf8(line)
                .map_err(|_| "invalid utf-8".to_string())
                .and_then(|t| crate::json::parse(t))
                .and_then(|rec| {
                    if vs(&rec, "crc") != Some(Journal::crc(&rec).as_str()) {
                        return Err("crc mismatch".to_string());
                    }
                    if vi(&rec, "seq") != Some(self.records.len() as i64) {
                        return Err("sequence gap".to_string());
                    }
                    Ok(rec)
                });
            match parsed {
                Ok(rec) => {
                    self.records.push(rec);
                    valid_bytes += line.len() as u64 + 1;
                }
                Err(e) => {
                    if is_last {
                        // Torn final write (power loss mid-append).
                        self.torn_tail = true;
                        break;
                    }
                    return Err(format!(
                        "journal corruption at line {} ({}); stopping, \
                         preserve the journal for manual recovery", i + 1, e));
                }
            }
        }
        Ok((valid_bytes, ends_with_newline))
    }

    pub fn append(&mut self, rec_type: &str, fields: Vec<(&str, Value)>)
        -> EResult<Value>
    {
        let mut pairs: Vec<(String, Value)> = vec![
            ("seq".into(), Value::Int(self.seq)),
            ("type".into(), s(rec_type)),
            ("ts".into(), Value::Int(now_unix())),
        ];
        for (k, v) in fields {
            pairs.push((k.to_string(), v));
        }
        let mut rec = Value::Obj(pairs);
        let crc = Journal::crc(&rec);
        set_field(&mut rec, "crc", s(&crc));
        let line = py_dumps_sorted(&rec, true) + "\n";
        let mut f = fs::OpenOptions::new().create(true).append(true)
            .open(&self.path).map_err(|e| e.to_string())?;
        f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        self.records.push(rec.clone());
        self.seq += 1;
        Ok(rec)
    }

    pub fn find(&self, rec_type: &str, matches: &[(&str, &Value)]) -> Vec<Value> {
        self.records.iter()
            .filter(|r| vs(r, "type") == Some(rec_type)
                && matches.iter().all(|(k, v)| r.get(k) == Some(*v)))
            .cloned().collect()
    }
    pub fn has(&self, rec_type: &str, matches: &[(&str, &Value)]) -> bool {
        !self.find(rec_type, matches).is_empty()
    }
    pub fn find_type(&self, rec_type: &str) -> Vec<Value> {
        self.find(rec_type, &[])
    }
}

// Journal segmentation + user operation log (separate concerns, as in
// Python): one segment file per Apply transaction (<base>.000, ...; a
// legacy unsegmented <base> counts as an existing segment); the oplog is
// a user-facing review log no recovery decision ever reads.

pub fn journal_segment_path(base: &str, index: i64) -> EResult<String> {
    if !(0..=999).contains(&index) {
        return Err(format!("journal segment index {} out of range 0..999", index));
    }
    Ok(format!("{}.{:03}", base, index))
}

pub fn list_journal_segments(base: &str) -> Vec<String> {
    let mut segments = Vec::new();
    if Path::new(base).is_file() {
        segments.push(base.to_string());
    }
    for i in 0..1000 {
        let path = journal_segment_path(base, i).unwrap();
        if Path::new(&path).is_file() {
            segments.push(path);
        }
    }
    segments
}

pub fn allocate_journal_segment(base: &str) -> EResult<String> {
    if base.len() >= 2 && base[..2].eq_ignore_ascii_case("x:") {
        return Err("journal on X: (WinPE RAM drive) would vanish on reboot; \
                    put it on independent persistent media".into());
    }
    for i in 0..1000 {
        let path = journal_segment_path(base, i)?;
        if !Path::new(&path).exists() {
            return Ok(path);
        }
    }
    Err("all 1000 journal segments exist; archive old segments before a \
         new transaction".into())
}

pub fn journal_segment_index(path: &str) -> Option<i64> {
    let tail = path.rsplit('.').next()?;
    if tail.len() == 3 && tail.chars().all(|c| c.is_ascii_digit()) {
        tail.parse().ok()
    } else {
        None
    }
}

pub struct OperationLog {
    pub path: String,
}

impl OperationLog {
    pub fn new(path: &str) -> EResult<OperationLog> {
        if path.len() >= 2 && path[..2].eq_ignore_ascii_case("x:") {
            return Err("operation log on X: (WinPE RAM drive) would vanish \
                        on reboot".into());
        }
        Ok(OperationLog { path: path.to_string() })
    }
    pub fn append(&self, event: &str, fields: Vec<(&str, Value)>) -> EResult<Value> {
        let mut pairs: Vec<(String, Value)> = vec![
            ("ts".into(), Value::Int(now_unix())),
            ("event".into(), s(event)),
        ];
        for (k, v) in fields {
            pairs.push((k.to_string(), v));
        }
        let rec = Value::Obj(pairs);
        if let Some(parent) = Path::new(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let line = py_dumps_sorted(&rec, false) + "\n";
        let mut f = fs::OpenOptions::new().create(true).append(true)
            .open(&self.path).map_err(|e| e.to_string())?;
        f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        Ok(rec)
    }
    pub fn read(&self) -> Vec<Value> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(_) => return Vec::new(),
        };
        text.lines().filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            match crate::json::parse(line) {
                Ok(v @ Value::Obj(_)) => Some(v),
                _ => None,
            }
        }).collect()
    }
}

// ---------------------------------------------------------------------------
// Target (image file or gated Windows raw device, sector-aligned IO)
// ---------------------------------------------------------------------------

pub struct Target {
    pub file: fs::File,
    pub size: u64,
    pub is_device: bool,
    pub sector: u64,
}

pub fn is_device_path(path: &str) -> bool {
    let low = path.replace('/', "\\").to_lowercase();
    low.starts_with("\\\\.\\physicaldrive") || low.starts_with("\\\\.\\volume")
}

pub fn physical_drive_number(path: &str) -> Option<i64> {
    let low = path.replace('/', "\\").to_lowercase();
    let idx = low.rfind("physicaldrive")?;
    low[idx + "physicaldrive".len()..].trim().parse().ok()
}

/// Open the target read/write. Regular files (virtual images) always
/// allowed. Windows raw device paths only with allow_device (set by the
/// caller ONLY after all gates pass, in WinPE). /dev/* always refused.
pub fn open_target(path: &str, allow_device: bool, size_bytes: Option<u64>,
                   sector: u64) -> EResult<Target> {
    let low = path.replace('/', "\\").to_lowercase();
    if low.starts_with("\\dev\\") || path.starts_with("/dev/") {
        return Err(format!("refusing device path {} (Linux devices are out \
                            of scope; tests use image files)", path));
    }
    if is_device_path(path) {
        if !cfg!(windows) {
            return Err("raw device access requires Windows/WinPE".into());
        }
        if !allow_device {
            return Err("refusing raw device without allow_device=True \
                        (gates + explicit opt-in required)".into());
        }
        let size = size_bytes
            .filter(|v| *v > 0)
            .ok_or("size_bytes required for device target")?;
        let file = fs::OpenOptions::new().read(true).write(true).open(path)
            .map_err(|e| format!("open {}: {}", path, e))?;
        return Ok(Target { file, size, is_device: true, sector });
    }
    let meta = fs::metadata(path)
        .map_err(|_| format!("target image file not found: {}", path))?;
    if !meta.is_file() {
        return Err(format!("target image file not found: {}", path));
    }
    let file = fs::OpenOptions::new().read(true).write(true).open(path)
        .map_err(|e| e.to_string())?;
    Ok(Target { file, size: meta.len(), is_device: false, sector })
}

impl Target {
    fn raw_read(&mut self, offset: u64, len: usize) -> EResult<Vec<u8>> {
        self.file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; len];
        let mut done = 0;
        while done < len {
            let got = self.file.read(&mut buf[done..])
                .map_err(|e| format!("read at {}: {}", offset + done as u64, e))?;
            if got == 0 {
                break;
            }
            done += got;
        }
        buf.truncate(done);
        Ok(buf)
    }
    fn raw_write(&mut self, offset: u64, data: &[u8]) -> EResult<()> {
        self.file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        self.file.write_all(data)
            .map_err(|e| format!("write at {}: {}", offset, e))
    }
    /// Exact read; on a device, sector-aligned transfers (a 4Kn device
    /// requires logical-sector alignment) with the requested window
    /// sliced out, mirroring python SectorAlignedIO.
    pub fn read_exact(&mut self, offset: u64, len: usize) -> EResult<Vec<u8>> {
        if !self.is_device {
            let data = self.raw_read(offset, len)?;
            if data.len() != len {
                return Err(format!("short read at {}: {} of {} bytes \
                                    (failing media? stopping, never \
                                    fabricating data)", offset, data.len(), len));
            }
            return Ok(data);
        }
        let sector = self.sector;
        let start = offset - offset % sector;
        let end = (offset + len as u64).div_ceil(sector) * sector;
        let block = self.raw_read(start, (end - start) as usize)?;
        let begin = (offset - start) as usize;
        if block.len() < begin + len {
            return Err(format!("short read at {}: {} of {} bytes", offset,
                               block.len().saturating_sub(begin), len));
        }
        Ok(block[begin..begin + len].to_vec())
    }
    /// Exact write + flush + fsync. Partial-sector device writes use a
    /// read-modify-write buffer for the containing sector.
    pub fn write_exact(&mut self, offset: u64, data: &[u8]) -> EResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        if !self.is_device {
            self.raw_write(offset, data)?;
        } else {
            let sector = self.sector;
            let start = offset - offset % sector;
            let end = (offset + data.len() as u64).div_ceil(sector) * sector;
            if start == offset && end == offset + data.len() as u64 {
                self.raw_write(start, data)?;
            } else {
                let prior = self.raw_read(start, (end - start) as usize)?;
                if prior.len() as u64 != end - start {
                    return Err(format!("short sector read for \
                                        read-modify-write at {}: {} of {}",
                                       start, prior.len(), end - start));
                }
                let mut merged = prior;
                let begin = (offset - start) as usize;
                merged[begin..begin + data.len()].copy_from_slice(data);
                self.raw_write(start, &merged)?;
            }
        }
        self.file.sync_all().map_err(|e| format!("fsync target: {}", e))
    }
    pub fn range_hash(&mut self, offset: u64, length: u64) -> EResult<String> {
        let mut h = Sha256::new();
        let mut done = 0u64;
        while done < length {
            let take = MIB.min(length - done);
            h.update(&self.read_exact(offset + done, take as usize)?);
            done += take;
        }
        Ok(h.finalize_hex())
    }
}

// ---------------------------------------------------------------------------
// Block copy engine (the crash-consistency core)
// ---------------------------------------------------------------------------

pub fn copy_block_size(src: u64, dst: u64, length: u64, sector: u64)
    -> EResult<u64>
{
    let mut block = MAX_BLOCK;
    let displacement = dst.abs_diff(src);
    let overlap = dst < src + length && src < dst + length;
    if overlap {
        if displacement == 0 {
            return Ok(block);
        }
        block = block.min(displacement);
    }
    block = sector.max(block / sector * sector);
    if overlap && block > displacement {
        return Err(format!("displacement {} smaller than sector {}; \
                            cannot copy safely", displacement, sector));
    }
    Ok(block)
}

pub struct CopyEngine {
    pub blocks_written: u64,
    pub blocks_skipped_verified: u64,
}

impl CopyEngine {
    pub fn new() -> CopyEngine {
        CopyEngine { blocks_written: 0, blocks_skipped_verified: 0 }
    }

    /// Journaled, resumable, verified raw copy. Idempotent: re-running
    /// after completion verifies hashes and writes nothing.
    #[allow(clippy::too_many_arguments)]
    pub fn copy_range(&mut self, target: &mut Target, journal: &mut Journal,
                      fault_hook: &mut FaultHook, op_id: &str, src: u64,
                      dst: u64, length: u64, sector: u64) -> EResult<Value> {
        if length == 0 || src == dst {
            return Ok(o(vec![("blocks", n(0)), ("written", n(0)),
                             ("skipped", n(0))]));
        }
        let block = copy_block_size(src, dst, length, sector)?;
        let nblocks = length.div_ceil(block);
        let overlap = dst < src + length && src < dst + length;
        // memmove direction: moving right into overlap -> highest first.
        let order: Vec<u64> = if overlap && dst > src {
            (0..nblocks).rev().collect()
        } else {
            (0..nblocks).collect()
        };
        let op_val = s(op_id);
        let mut intents: BTreeMap<u64, Value> = BTreeMap::new();
        for rec in journal.find("BLOCK_INTENT", &[("op", &op_val)]) {
            if let Some(idx) = vu(&rec, "block") {
                intents.insert(idx, rec);
            }
        }
        for (idx, rec) in &intents {
            let off = idx * block;
            if vu(rec, "src") != Some(src + off)
                || vu(rec, "dst") != Some(dst + off)
                || vu(rec, "length") != Some(block.min(length - off)) {
                return Err(format!("{} block {}: journal intent geometry \
                                    does not match recomputed copy geometry \
                                    (block size / length changed between \
                                    runs?); stopping", op_id, idx));
            }
        }
        let mut commits: BTreeMap<u64, Value> = BTreeMap::new();
        for rec in journal.find("BLOCK_COMMIT", &[("op", &op_val)]) {
            if let Some(idx) = vu(&rec, "block") {
                commits.insert(idx, rec);
            }
        }
        let (mut written, mut skipped) = (0u64, 0u64);
        for idx in order {
            let off = idx * block;
            let blen = block.min(length - off);
            let (s_off, d_off) = (src + off, dst + off);
            if let Some(rec) = commits.get(&idx) {
                let expected = vs(rec, "sha256").unwrap_or("").to_string();
                if sha256_hex(&target.read_exact(d_off, blen as usize)?)
                    != expected {
                    return Err(format!("{} block {}: committed destination \
                                        no longer matches journal hash; \
                                        stopping (disk changed under the \
                                        transaction)", op_id, idx));
                }
                skipped += 1;
                continue;
            }
            let (src_data, expected);
            if let Some(rec) = intents.get(&idx) {
                expected = vs(rec, "sha256").unwrap_or("").to_string();
                if sha256_hex(&target.read_exact(d_off, blen as usize)?)
                    == expected {
                    // Write landed before power loss; just commit it.
                    journal.append("BLOCK_COMMIT", vec![
                        ("op", s(op_id)), ("block", n(idx)),
                        ("sha256", s(&expected)),
                        ("recovered", Value::Bool(true))])?;
                    skipped += 1;
                    continue;
                }
                src_data = target.read_exact(s_off, blen as usize)?;
                if sha256_hex(&src_data) != expected {
                    return Err(format!("{} block {}: neither source nor \
                                        destination matches journal intent \
                                        hash; STOPPING for manual recovery / \
                                        backup restore", op_id, idx));
                }
                // source intact: fall through to recopy
            } else {
                src_data = target.read_exact(s_off, blen as usize)?;
                expected = sha256_hex(&src_data);
                journal.append("BLOCK_INTENT", vec![
                    ("op", s(op_id)), ("block", n(idx)), ("src", n(s_off)),
                    ("dst", n(d_off)), ("length", n(blen)),
                    ("sha256", s(&expected))])?;
                fault_hook("after_block_intent",
                           &o(vec![("op", s(op_id)), ("block", n(idx))]))?;
            }
            target.write_exact(d_off, &src_data)?;
            fault_hook("after_block_write",
                       &o(vec![("op", s(op_id)), ("block", n(idx))]))?;
            if sha256_hex(&target.read_exact(d_off, blen as usize)?) != expected {
                return Err(format!("{} block {}: read-back verification \
                                    failed", op_id, idx));
            }
            journal.append("BLOCK_COMMIT", vec![
                ("op", s(op_id)), ("block", n(idx)),
                ("sha256", s(&expected))])?;
            written += 1;
            self.blocks_written += 1;
            fault_hook("after_block_commit",
                       &o(vec![("op", s(op_id)), ("block", n(idx))]))?;
        }
        self.blocks_skipped_verified += skipped;
        Ok(o(vec![("blocks", n(nblocks)), ("written", n(written)),
                  ("skipped", n(skipped)), ("block_size", n(block))]))
    }
}

// ---------------------------------------------------------------------------
// Current-disk model (partition_real.RealDisk / RealPartition, executor
// subset) + plan validation / gates / simulation / diskpart scripts.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CurrentPartition {
    pub number: i64,
    pub offset: u64,
    pub size: u64,
    pub name: String,
    pub drive_letter: Option<String>,
    pub fs: Option<String>,
    pub label: Option<String>,
    pub used_bytes: Option<i64>,
    pub type_guid: Option<String>,
    pub unique_guid: Option<String>,
    pub is_system: bool,
    pub is_boot: bool,
    pub is_hidden: bool,
    pub bitlocker: Option<Value>,
    pub supported_size_min: Option<i64>,
    pub supported_size_max: Option<i64>,
    pub fs_size_bytes: Option<i64>,
}

impl CurrentPartition {
    pub fn from_dict(d: &Value) -> EResult<CurrentPartition> {
        Ok(CurrentPartition {
            number: vi(d, "number").ok_or("partition dict missing number")?,
            offset: vu(d, "offset").unwrap_or(0),
            size: vu(d, "size").unwrap_or(0),
            name: vs(d, "name").unwrap_or("").to_string(),
            drive_letter: vs(d, "drive_letter")
                .map(|t| t.trim_end_matches(':').to_uppercase()),
            fs: vs(d, "fs").map(|t| t.to_string()),
            label: vs(d, "label").map(|t| t.to_string()),
            used_bytes: vi(d, "used_bytes"),
            type_guid: norm_guid(vs(d, "type_guid")),
            unique_guid: norm_guid(vs(d, "unique_guid")),
            is_system: vb(d, "is_system"),
            is_boot: vb(d, "is_boot"),
            is_hidden: vb(d, "is_hidden"),
            bitlocker: match d.get("bitlocker") {
                Some(v @ Value::Obj(_)) => Some(v.clone()),
                _ => None,
            },
            supported_size_min: vi(d, "supported_size_min"),
            supported_size_max: vi(d, "supported_size_max"),
            fs_size_bytes: vi(d, "fs_size_bytes"),
        })
    }
    pub fn role(&self) -> &'static str {
        match self.type_guid.as_deref() {
            Some(GPT_ESP) => "ESP",
            Some(GPT_MSR) => "MSR",
            Some(GPT_RECOVERY) => "Recovery",
            Some(GPT_LDM_METADATA) | Some(GPT_LDM_DATA) => "DynamicDisk",
            Some(GPT_STORAGE_SPACES) => "StorageSpaces",
            _ if self.is_boot => "Windows",
            _ => "Data",
        }
    }
    pub fn ref_name(&self) -> String {
        if let Some(letter) = &self.drive_letter {
            return letter.clone();
        }
        let role = self.role();
        if role != "Data" {
            role.to_string()
        } else {
            format!("#{}", self.number)
        }
    }
    /// 'off' | 'suspended' | 'active' | 'unknown'
    pub fn bitlocker_state(&self) -> &'static str {
        let bl = match &self.bitlocker {
            None => return "unknown",
            Some(v) => v,
        };
        let vs_ = vs(bl, "volume_status").unwrap_or("");
        let ps = vs(bl, "protection_status").unwrap_or("");
        let pct = bl.get("encryption_pct").and_then(|v| v.as_f64());
        if vs_.to_lowercase().starts_with("fullydecrypted")
            || (pct == Some(0.0) && ps.eq_ignore_ascii_case("off")) {
            return "off";
        }
        if ps.eq_ignore_ascii_case("off") && !vs_.is_empty() {
            return "suspended";
        }
        if ps.eq_ignore_ascii_case("on") {
            return "active";
        }
        "unknown"
    }
    pub fn to_dict(&self) -> Value {
        let opt_s = |v: &Option<String>| match v {
            Some(t) => s(t),
            None => Value::Null,
        };
        let opt_n = |v: Option<i64>| match v {
            Some(t) => Value::Int(t),
            None => Value::Null,
        };
        o(vec![
            ("number", Value::Int(self.number)),
            ("offset", n(self.offset)),
            ("size", n(self.size)),
            ("name", s(&self.name)),
            ("drive_letter", opt_s(&self.drive_letter)),
            ("fs", opt_s(&self.fs)),
            ("label", opt_s(&self.label)),
            ("used_bytes", opt_n(self.used_bytes)),
            ("type_guid", opt_s(&self.type_guid)),
            ("unique_guid", opt_s(&self.unique_guid)),
            ("mbr_type", Value::Null),
            ("is_system", Value::Bool(self.is_system)),
            ("is_boot", Value::Bool(self.is_boot)),
            ("is_hidden", Value::Bool(self.is_hidden)),
            ("is_active", Value::Bool(false)),
            ("bitlocker", self.bitlocker.clone().unwrap_or(Value::Null)),
            ("role", s(self.role())),
            ("supported_size_min", opt_n(self.supported_size_min)),
            ("supported_size_max", opt_n(self.supported_size_max)),
            ("fs_size_bytes", opt_n(self.fs_size_bytes)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct CurrentDisk {
    pub number: i64,
    pub size_bytes: u64,
    pub partition_style: String,
    pub model: String,
    pub serial: String,
    pub logical_sector_size: u64,
    pub disk_guid: Option<String>,
    pub partitions: Vec<CurrentPartition>,
}

impl CurrentDisk {
    pub fn from_dict(d: &Value) -> EResult<CurrentDisk> {
        let mut partitions = Vec::new();
        for p in varr(d, "partitions") {
            partitions.push(CurrentPartition::from_dict(p)?);
        }
        partitions.sort_by_key(|p| p.offset);
        Ok(CurrentDisk {
            number: vi(d, "number").ok_or("disk dict missing number")?,
            size_bytes: vu(d, "size_bytes").unwrap_or(0),
            partition_style: vs(d, "partition_style").unwrap_or("RAW")
                .to_uppercase(),
            model: vs(d, "model").unwrap_or("").to_string(),
            serial: vs(d, "serial").unwrap_or("").trim().to_string(),
            logical_sector_size: vu(d, "logical_sector_size").unwrap_or(512),
            disk_guid: norm_guid(vs(d, "disk_guid")),
            partitions,
        })
    }
    pub fn find_current<'a>(&'a self, op: &Value) -> Option<&'a CurrentPartition> {
        if let Some(guid) = norm_guid(vs(op, "unique_guid")) {
            if let Some(p) = self.partitions.iter()
                .find(|p| p.unique_guid.as_deref() == Some(guid.as_str())) {
                return Some(p);
            }
        }
        let number = vi(op, "partition")?;
        self.partitions.iter().find(|p| p.number == number)
    }
}

fn exec_env_rank(env: &str) -> Option<i64> {
    match env {
        "online" => Some(0),
        "native-restart" => Some(1),
        "winpe" => Some(2),
        _ => None,
    }
}

/// partition_real.classify_exec_env: (exec_env, reason) for one primitive
/// op. `partition` is the layout dict the op touches; without it the op's
/// own fs field is the only evidence and start-moving ops grade winpe.
pub fn classify_exec_env(op: &Value, partition: Option<&Value>)
    -> EResult<(String, String)>
{
    let kind = vs(op, "op").unwrap_or("");
    if !PRIMITIVE_OPS.contains(&kind) {
        return Err(format!("unknown primitive op {:?}", kind));
    }
    let fs = partition.and_then(|p| vs(p, "fs")).or_else(|| vs(op, "fs"));
    if kind == "shrink_right" || kind == "extend_right" {
        if let Some(f) = fs {
            if f.eq_ignore_ascii_case("NTFS") {
                return Ok(("online".into(), format!(
                    "{}: diskpart resizes an NTFS volume online; start \
                     offset does not move", kind)));
            }
            return Ok(("winpe".into(), format!(
                "{}: filesystem {} is not resizable by diskpart online; \
                 offline WinPE minimum", kind, f)));
        }
        return Ok(("native-restart".into(), format!(
            "{}: filesystem unknown, cannot prove the online diskpart \
             path; reboot-scheduled minimum", kind)));
    }
    // Start-offset-changing primitives: raw relocation.
    let role = partition.and_then(|p| vs(p, "role"));
    let type_guid = norm_guid(partition.and_then(|p| vs(p, "type_guid")));
    let boot_or_system = partition
        .map(|p| vb(p, "is_boot") || vb(p, "is_system")).unwrap_or(false);
    if boot_or_system
        || matches!(role, Some("Windows") | Some("Recovery") | Some("ESP")
                    | Some("MSR"))
        || type_guid.as_deref().map(|g| REFUSE_MOVE_TYPES.contains(&g)
                                     || g == GPT_RECOVERY).unwrap_or(false) {
        return Ok(("winpe".into(), format!(
            "{}: start offset of a boot/system/recovery partition moves; \
             offline WinPE only", kind)));
    }
    if partition.is_none() {
        return Ok(("winpe".into(), format!(
            "{}: partition identity unknown; grading to the strongest \
             tier rather than guessing", kind)));
    }
    Ok(("native-restart".into(), format!(
        "{}: start offset of a data partition moves; a mounted volume \
         must not be raw-copied online, but no boot component is \
         involved (reboot-scheduled executor minimum, WinPE satisfies \
         it)", kind)))
}

fn annotate_exec_env(plan: &Value, partitions: &[Value]) -> EResult<Value> {
    let mut probe = plan.clone();
    let ops: Vec<Value> = varr(plan, "ops").to_vec();
    let mut new_ops = Vec::new();
    for op in &ops {
        let guid = norm_guid(vs(op, "unique_guid"));
        let part = partitions.iter().find(|p| {
            guid.is_some()
                && norm_guid(vs(p, "unique_guid")) == guid
        }).or_else(|| partitions.iter()
            .find(|p| vi(p, "number") == vi(op, "partition")));
        let (env, reason) = classify_exec_env(op, part)?;
        let mut op2 = op.clone();
        set_field(&mut op2, "exec_env", s(&env));
        set_field(&mut op2, "exec_env_reason", s(&reason));
        new_ops.push(op2);
    }
    // group_exec_env + required_exec_env
    let mut groups: Vec<Value> = Vec::new();
    for (i, op) in new_ops.iter().enumerate() {
        let env = vs(op, "exec_env").unwrap_or("");
        if exec_env_rank(env).is_none() {
            return Err(format!("op {} ({} {}) has no valid exec_env", i,
                               vs(op, "op").unwrap_or(""),
                               vs(op, "ref").unwrap_or("")));
        }
        let label = format!("{}:{}", vs(op, "op").unwrap_or(""),
                            vs(op, "ref").unwrap_or(""));
        let same = groups.last()
            .map(|g| vs(g, "exec_env") == Some(env)).unwrap_or(false);
        if same {
            let g = groups.last_mut().unwrap();
            if let Value::Obj(pairs) = g {
                for (k, v) in pairs.iter_mut() {
                    if k == "op_indexes" {
                        if let Value::Arr(a) = v {
                            a.push(Value::Int(i as i64));
                        }
                    }
                    if k == "ops" {
                        if let Value::Arr(a) = v {
                            a.push(s(&label));
                        }
                    }
                }
            }
        } else {
            groups.push(o(vec![
                ("exec_env", s(env)),
                ("op_indexes", Value::Arr(vec![Value::Int(i as i64)])),
                ("ops", Value::Arr(vec![s(&label)])),
            ]));
        }
    }
    let required = new_ops.iter().filter_map(|op| vs(op, "exec_env"))
        .max_by_key(|e| exec_env_rank(e).unwrap_or(-1))
        .unwrap_or("online").to_string();
    set_field(&mut probe, "ops", Value::Arr(new_ops));
    set_field(&mut probe, "exec_env_groups", Value::Arr(groups));
    set_field(&mut probe, "required_exec_env", s(&required));
    Ok(probe)
}

/// partition_real.validate_exec_env: recompute grading and compare with
/// what the plan claims (tamper/stale is a refusal).
pub fn validate_exec_env(plan: &Value, current: Option<&CurrentDisk>)
    -> EResult<Value>
{
    let partitions: Vec<Value> = match current {
        Some(disk) => disk.partitions.iter().map(|p| p.to_dict()).collect(),
        None => varr(plan, "initial_layout").to_vec(),
    };
    let probe = annotate_exec_env(plan, &partitions)?;
    for (claimed, derived) in varr(plan, "ops").iter()
        .zip(varr(&probe, "ops").iter()) {
        if let Some(env) = vs(claimed, "exec_env") {
            if Some(env) != vs(derived, "exec_env") {
                return Err(format!(
                    "exec_env tamper/stale: {} {} claims {:?}, recomputed \
                     {:?}; re-plan", vs(claimed, "op").unwrap_or(""),
                    vs(claimed, "ref").unwrap_or(""), env,
                    vs(derived, "exec_env").unwrap_or("")));
            }
        }
    }
    if let Some(groups) = plan.get("exec_env_groups") {
        if Some(groups) != probe.get("exec_env_groups") {
            return Err("exec_env_groups do not match the ops; re-plan".into());
        }
    }
    if let Some(req) = plan.get("required_exec_env") {
        if Some(req) != probe.get("required_exec_env") {
            return Err("required_exec_env does not match the ops; \
                        re-plan".into());
        }
    }
    Ok(o(vec![
        ("required_exec_env",
         probe.get("required_exec_env").cloned().unwrap_or(Value::Null)),
        ("exec_env_groups",
         probe.get("exec_env_groups").cloned().unwrap_or(Value::Null)),
    ]))
}

pub fn validate_copy_order_ops(ops: &[Value]) -> EResult<()> {
    let copies: Vec<&Value> = ops.iter()
        .filter(|op| vu(op, "copy_length").map(|v| v > 0).unwrap_or(false))
        .collect();
    for (i, a) in copies.iter().enumerate() {
        let a_dst = (vu(a, "copy_dst").unwrap_or(0),
                     vu(a, "copy_dst").unwrap_or(0)
                         + vu(a, "copy_length").unwrap_or(0));
        for b in &copies[i + 1..] {
            let b_src = (vu(b, "copy_src").unwrap_or(0),
                         vu(b, "copy_src").unwrap_or(0)
                             + vu(b, "copy_length").unwrap_or(0));
            if a_dst.0 < b_src.1 && b_src.0 < a_dst.1 {
                return Err(format!(
                    "unsafe copy order: {} destination {:?} overwrites {} \
                     source {:?} before it is copied; re-plan with safe \
                     ordering", vs(a, "ref").unwrap_or(""), a_dst,
                    vs(b, "ref").unwrap_or(""), b_src));
            }
        }
    }
    Ok(())
}

pub fn validate_op_phase_order(ops: &[Value]) -> EResult<()> {
    let phase = |kind: &str| match kind {
        "shrink_right" => Some(0),
        "shrink_left" | "move" => Some(1),
        "extend_left" | "extend_right" => Some(2),
        _ => None,
    };
    let mut seen: BTreeMap<i64, i64> = BTreeMap::new();
    let mut shrinks: BTreeSet<i64> = BTreeSet::new();
    let mut extends: BTreeSet<i64> = BTreeSet::new();
    for op in ops {
        let kind = vs(op, "op").unwrap_or("");
        let ph = phase(kind)
            .ok_or_else(|| format!("unknown primitive op {:?}", kind))?;
        let num = vi(op, "partition").unwrap_or(-1);
        if ph < *seen.get(&num).unwrap_or(&0) {
            return Err(format!(
                "op phase regression on partition #{}: {} after a \
                 later-phase op in the same transaction; split the queue \
                 into separate Applies", num, kind));
        }
        seen.insert(num, (*seen.get(&num).unwrap_or(&0)).max(ph));
        if FS_SHRINK_OPS.contains(&kind) && !shrinks.insert(num) {
            return Err(format!("partition #{}: two shrink primitives in \
                                one transaction; split the queue", num));
        }
        if FS_EXTEND_OPS.contains(&kind) && !extends.insert(num) {
            return Err(format!("partition #{}: two extend primitives in \
                                one transaction; split the queue", num));
        }
    }
    Ok(())
}

fn validate_layout(parts: &[CurrentPartition], disk_size: u64) -> EResult<()> {
    let mut sorted: Vec<&CurrentPartition> = parts.iter().collect();
    sorted.sort_by_key(|p| p.offset);
    let mut prev_end = 0u64;
    for p in sorted {
        if p.size == 0 {
            return Err(format!("{}: size must be > 0", p.ref_name()));
        }
        if p.offset + p.size > disk_size {
            return Err(format!("{}: [{}, {}) out of bounds for disk size {}",
                               p.ref_name(), p.offset, p.offset + p.size,
                               disk_size));
        }
        if p.offset < prev_end {
            return Err(format!("{}: overlaps previous partition (offset {} \
                                < {})", p.ref_name(), p.offset, prev_end));
        }
        prev_end = p.offset + p.size;
    }
    Ok(())
}

/// partition_real.simulate_plan: apply ops on a layout copy, validating
/// every intermediate state. Returns final layout dicts.
pub fn simulate_plan(disk: &CurrentDisk, plan: &Value) -> EResult<Vec<Value>> {
    let mut state: BTreeMap<i64, CurrentPartition> = disk.partitions.iter()
        .map(|p| (p.number, p.clone())).collect();
    validate_layout(&state.values().cloned().collect::<Vec<_>>(),
                    disk.size_bytes)?;
    for op in varr(plan, "ops") {
        let num = vi(op, "partition").unwrap_or(-1);
        let p = state.get_mut(&num).ok_or_else(|| format!(
            "op references unknown partition #{}", num))?;
        if Some(p.offset) != vu(op, "from_offset")
            || Some(p.size) != vu(op, "from_size") {
            return Err(format!(
                "simulation diverged at {} {}: layout has offset={} \
                 size={}, op expects offset={:?} size={:?}",
                vs(op, "op").unwrap_or(""), vs(op, "ref").unwrap_or(""),
                p.offset, p.size, vu(op, "from_offset"), vu(op, "from_size")));
        }
        p.offset = vu(op, "to_offset").unwrap_or(0);
        p.size = vu(op, "to_size").unwrap_or(0);
        if p.offset % MIN_ALIGN != 0 {
            return Err(format!("{}: new offset {} not {}-aligned",
                               vs(op, "ref").unwrap_or(""), p.offset,
                               MIN_ALIGN));
        }
        let snapshot: Vec<CurrentPartition> = state.values().cloned().collect();
        validate_layout(&snapshot, disk.size_bytes)?;
    }
    let mut final_parts: Vec<CurrentPartition> =
        state.into_values().collect();
    final_parts.sort_by_key(|p| p.offset);
    Ok(final_parts.iter().map(|p| p.to_dict()).collect())
}

fn layout_geometry(layout: &[Value]) -> Vec<(i64, u64, u64, Option<String>,
                                              Option<String>)> {
    let mut out: Vec<_> = layout.iter().map(|p| (
        vi(p, "number").unwrap_or(-1), vu(p, "offset").unwrap_or(0),
        vu(p, "size").unwrap_or(0), norm_guid(vs(p, "unique_guid")),
        norm_guid(vs(p, "type_guid")))).collect();
    out.sort();
    out
}

pub fn assert_final_matches_simulated(plan: &Value, simulated: &[Value])
    -> EResult<()>
{
    let final_layout = plan.get("final_layout").and_then(|v| v.as_arr())
        .ok_or("plan has no final_layout; re-plan")?;
    if layout_geometry(final_layout) != layout_geometry(simulated) {
        return Err("final_layout does not match the simulated result of \
                    the plan ops (tampered or stale plan); refusing — \
                    re-plan".into());
    }
    Ok(())
}

/// partition_real.validate_plan_geometry (fix #12 copy-geometry
/// invariants, checked before any write).
pub fn validate_plan_geometry(plan: &Value, disk_size: u64, sector: u64,
                              first_usable_lba: Option<u64>,
                              last_usable_lba: Option<u64>) -> EResult<()> {
    let initial = plan.get("initial_layout").and_then(|v| v.as_arr())
        .filter(|a| !a.is_empty())
        .ok_or("plan missing initial/final layout")?;
    let final_layout = plan.get("final_layout").and_then(|v| v.as_arr())
        .filter(|a| !a.is_empty())
        .ok_or("plan missing initial/final layout")?;
    for (label, layout) in [("initial", initial), ("final", final_layout)] {
        let parts: Vec<CurrentPartition> = layout.iter()
            .map(CurrentPartition::from_dict).collect::<EResult<_>>()?;
        validate_layout(&parts, disk_size)?;
        let numbers: Vec<i64> = layout.iter()
            .map(|p| vi(p, "number").unwrap_or(-1)).collect();
        if numbers.iter().collect::<BTreeSet<_>>().len() != numbers.len() {
            return Err(format!("{} layout: duplicate partition number",
                               label));
        }
        let guids: Vec<String> = layout.iter()
            .filter_map(|p| norm_guid(vs(p, "unique_guid"))).collect();
        if guids.iter().collect::<BTreeSet<_>>().len() != guids.len() {
            return Err(format!("{} layout: duplicate unique GUID", label));
        }
        if first_usable_lba.is_some() || last_usable_lba.is_some() {
            let lo = first_usable_lba.unwrap_or(0) * sector;
            let hi = last_usable_lba.map(|l| (l + 1) * sector)
                .unwrap_or(disk_size);
            for p in layout {
                let (off, size) = (vu(p, "offset").unwrap_or(0),
                                   vu(p, "size").unwrap_or(0));
                if off < lo || off + size > hi {
                    return Err(format!(
                        "{} layout: partition #{} [{},{}) outside GPT \
                         usable area [{},{}) (reserved area)", label,
                        vi(p, "number").unwrap_or(-1), off, off + size,
                        lo, hi));
                }
            }
        }
    }
    let init_by_num: BTreeMap<i64, &Value> = initial.iter()
        .map(|p| (vi(p, "number").unwrap_or(-1), p)).collect();
    let final_by_num: BTreeMap<i64, &Value> = final_layout.iter()
        .map(|p| (vi(p, "number").unwrap_or(-1), p)).collect();
    if init_by_num.keys().collect::<Vec<_>>()
        != final_by_num.keys().collect::<Vec<_>>() {
        return Err("initial/final partition sets differ".into());
    }
    for (num, ip) in &init_by_num {
        let fp = final_by_num[num];
        if norm_guid(vs(ip, "unique_guid")) != norm_guid(vs(fp, "unique_guid"))
            || norm_guid(vs(ip, "type_guid"))
                != norm_guid(vs(fp, "type_guid")) {
            return Err(format!("partition #{}: identity (GUID/type) \
                                changed between initial and final layout",
                               num));
        }
    }
    let touched: BTreeSet<i64> = varr(plan, "ops").iter()
        .map(|op| vi(op, "partition").unwrap_or(-1)).collect();
    for (num, ip) in &init_by_num {
        if !touched.contains(num) {
            let fp = final_by_num[num];
            if (vu(ip, "offset"), vu(ip, "size"))
                != (vu(fp, "offset"), vu(fp, "size")) {
                return Err(format!("untouched partition #{} differs in \
                                    final layout; refusing", num));
            }
        }
    }
    let mut state: BTreeMap<i64, (u64, u64)> = init_by_num.iter()
        .map(|(num, p)| (*num, (vu(p, "offset").unwrap_or(0),
                                vu(p, "size").unwrap_or(0)))).collect();
    for op in varr(plan, "ops") {
        let kind = vs(op, "op").unwrap_or("");
        let ref_name = vs(op, "ref").unwrap_or("");
        let num = vi(op, "partition").unwrap_or(-1);
        let ip = init_by_num.get(&num).ok_or_else(|| format!(
            "op {} references unknown partition #{}", kind, num))?;
        if norm_guid(vs(op, "unique_guid"))
            != norm_guid(vs(ip, "unique_guid")) {
            return Err(format!("op {} {}: unique GUID does not match \
                                initial layout", kind, ref_name));
        }
        let (from_off, from_size) = (vu(op, "from_offset").unwrap_or(0),
                                     vu(op, "from_size").unwrap_or(0));
        let (to_off, to_size) = (vu(op, "to_offset").unwrap_or(0),
                                 vu(op, "to_size").unwrap_or(0));
        if state[&num] != (from_off, from_size) {
            return Err(format!("op {} {}: from geometry {}/{} != simulated \
                                state {:?}", kind, ref_name, from_off,
                               from_size, state[&num]));
        }
        if to_off % sector != 0 || to_size % sector != 0 || to_size == 0
            || to_off + to_size > disk_size {
            return Err(format!("op {} {}: target geometry invalid/out of \
                                bounds", kind, ref_name));
        }
        if COPY_OPS.contains(&kind) {
            let expect = match kind {
                "shrink_left" => {
                    let amount = to_off as i128 - from_off as i128;
                    if amount <= 0
                        || to_size as i128 != from_size as i128 - amount {
                        return Err(format!(
                            "shrink_left {}: to_offset/to_size inconsistent \
                             (shift {}, {}->{})", ref_name, amount,
                            from_size, to_size));
                    }
                    (from_off, to_off, to_size)
                }
                "extend_left" => {
                    let amount = from_off as i128 - to_off as i128;
                    if amount <= 0
                        || to_size as i128 != from_size as i128 + amount {
                        return Err(format!(
                            "extend_left {}: to_offset/to_size inconsistent \
                             (shift {}, {}->{})", ref_name, amount,
                            from_size, to_size));
                    }
                    (from_off, to_off, from_size)
                }
                _ => {
                    if to_size != from_size {
                        return Err(format!("move {}: size changes ({}->{})",
                                           ref_name, from_size, to_size));
                    }
                    (from_off, to_off, from_size)
                }
            };
            let got = (vu(op, "copy_src"), vu(op, "copy_dst"),
                       vu(op, "copy_length"));
            if got != (Some(expect.0), Some(expect.1), Some(expect.2)) {
                return Err(format!("{} {}: copy geometry src/dst/length \
                                    {:?} != required {:?}; refusing \
                                    inconsistent copy", kind, ref_name,
                                   got, expect));
            }
            let (src0, dst0, length) = expect;
            if length == 0 || src0 % sector != 0 || dst0 % sector != 0
                || length % sector != 0 {
                return Err(format!("{} {}: copy range not sector-aligned/\
                                    positive", kind, ref_name));
            }
            let fp = final_by_num[&num];
            if src0 < vu(ip, "offset").unwrap_or(0)
                || src0 + length > vu(ip, "offset").unwrap_or(0)
                    + vu(ip, "size").unwrap_or(0) {
                return Err(format!("{} {}: copy source outside its initial \
                                    partition", kind, ref_name));
            }
            if dst0 < vu(fp, "offset").unwrap_or(0)
                || dst0 + length > vu(fp, "offset").unwrap_or(0)
                    + vu(fp, "size").unwrap_or(0) {
                return Err(format!("{} {}: copy destination outside its \
                                    final partition (GPT reserved area or \
                                    another partition)", kind, ref_name));
            }
            for (other_num, other) in &final_by_num {
                if *other_num == num {
                    continue;
                }
                let (o_off, o_size) = (vu(other, "offset").unwrap_or(0),
                                       vu(other, "size").unwrap_or(0));
                if dst0 < o_off + o_size && o_off < dst0 + length {
                    return Err(format!("{} {}: copy destination overlaps \
                                        partition #{} in final layout; \
                                        refusing", kind, ref_name,
                                       other_num));
                }
            }
        } else if kind == "shrink_right" {
            if to_off != from_off || to_size >= from_size {
                return Err(format!("shrink_right {}: must shrink rightward \
                                    from same offset", ref_name));
            }
            if vu(op, "copy_length").map(|v| v > 0).unwrap_or(false) {
                return Err(format!("shrink_right {}: must not carry a copy \
                                    range (diskpart shrinks filesystem + \
                                    partition)", ref_name));
            }
        } else if kind == "extend_right" {
            if to_off != from_off || to_size <= from_size {
                return Err(format!("extend_right {}: must grow rightward \
                                    from same offset", ref_name));
            }
            if vu(op, "copy_length").map(|v| v > 0).unwrap_or(false) {
                return Err(format!("extend_right {}: must not carry a copy \
                                    range", ref_name));
            }
        } else {
            return Err(format!("unknown op {:?}", kind));
        }
        state.insert(num, (to_off, to_size));
    }
    for (num, (off, size)) in &state {
        let fp = final_by_num[num];
        if (vu(fp, "offset"), vu(fp, "size")) != (Some(*off), Some(*size)) {
            return Err(format!("partition #{}: ops produce {}/{} but \
                                final_layout says {:?}/{:?}", num, off, size,
                               vu(fp, "offset"), vu(fp, "size")));
        }
    }
    Ok(())
}

pub fn bitlocker_gate_failures(plan: &Value, current: &CurrentDisk,
                               allow_suspended: bool) -> Vec<String> {
    let mut failures = Vec::new();
    for op in varr(plan, "ops") {
        let ref_name = vs(op, "ref").unwrap_or("");
        let cur = match current.find_current(op) {
            None => {
                failures.push(format!("bitlocker: {} not found on current \
                                       disk; cannot verify encryption state",
                                      ref_name));
                continue;
            }
            Some(p) => p,
        };
        match cur.bitlocker_state() {
            "active" => failures.push(format!(
                "bitlocker: {} protection is ON; decrypt fully (preferred) \
                 or suspend with recovery key saved + explicit \
                 acknowledgement", ref_name)),
            "suspended" if !allow_suspended => failures.push(format!(
                "bitlocker: {} is suspended, not decrypted; raw relocation \
                 of encrypted sectors is refused by default \
                 (allow_suspended_bitlocker=True to override with recovery \
                 key in hand)", ref_name)),
            "unknown" if !cur.type_guid.as_deref()
                .map(|g| BITLOCKER_EXEMPT_TYPES.contains(&g))
                .unwrap_or(false) => failures.push(format!(
                "bitlocker: {} state unknown (query failed, not run, or \
                 letterless volume unmatched); refusing to guess", ref_name)),
            _ => {}
        }
    }
    failures
}

#[derive(Clone, Copy, Default)]
pub struct Gates {
    pub confirm: bool,
    pub backup_verified: bool,
    pub clean_shutdown_confirmed: bool,
    pub allow_suspended_bitlocker: bool,
    pub allow_weak_identity: bool,
}

/// partition_real.check_gates: [] == all gates pass. Any unknown = refusal.
pub fn check_gates(plan: &Value, current: &CurrentDisk, gates: Gates)
    -> Vec<String>
{
    let mut failures = Vec::new();
    if !gates.confirm {
        failures.push("confirm: explicit confirm=True not given".into());
    }
    if !gates.backup_verified {
        failures.push("backup: no verified-backup marker (journal is not \
                       a backup)".into());
    }
    if !gates.clean_shutdown_confirmed {
        failures.push("environment: clean shutdown not confirmed (disable \
                       Fast Startup/hibernation, chkdsk clean)".into());
    }
    let ident = plan.get("disk_identity").cloned().unwrap_or(Value::Null);
    if Some(current.size_bytes) != vu(&ident, "size_bytes") {
        failures.push(format!("identity: disk size {} != planned {:?}",
                              current.size_bytes, vu(&ident, "size_bytes")));
    }
    if Some(current.partition_style.as_str()) != vs(&ident, "partition_style") {
        failures.push(format!("identity: partition style {} != planned {:?}",
                              current.partition_style,
                              vs(&ident, "partition_style")));
    }
    match vs(&ident, "serial") {
        Some(serial) if !serial.is_empty() => {
            if current.serial != serial {
                failures.push("identity: disk serial mismatch (wrong disk, \
                               or disk swapped since planning)".into());
            }
        }
        _ => {
            if !gates.allow_weak_identity {
                failures.push("identity: plan has no disk serial (weak \
                               identity); refusing unless \
                               allow_weak_identity=True after manual \
                               verification".into());
            }
        }
    }
    if let (Some(planned), Some(cur)) =
        (norm_guid(vs(&ident, "disk_guid")), &current.disk_guid) {
        if &planned != cur {
            failures.push("identity: GPT disk GUID mismatch".into());
        }
    }
    let cur_by_num: BTreeMap<i64, &CurrentPartition> = current.partitions
        .iter().map(|p| (p.number, p)).collect();
    if cur_by_num.len() != varr(plan, "initial_layout").len() {
        failures.push("identity: partition count changed since planning"
                      .into());
    }
    for init in varr(plan, "initial_layout") {
        let num = vi(init, "number").unwrap_or(-1);
        let cur = match cur_by_num.get(&num) {
            None => {
                failures.push(format!("identity: partition #{} no longer \
                                       exists", num));
                continue;
            }
            Some(p) => p,
        };
        if Some(cur.offset) != vu(init, "offset")
            || Some(cur.size) != vu(init, "size") {
            failures.push(format!(
                "identity: partition {} moved/resized since planning \
                 (offset {} vs {:?}, size {} vs {:?}); re-plan",
                cur.ref_name(), cur.offset, vu(init, "offset"), cur.size,
                vu(init, "size")));
        }
        if let (Some(planned), Some(cur_guid)) =
            (norm_guid(vs(init, "unique_guid")), &cur.unique_guid) {
            if &planned != cur_guid {
                failures.push(format!("identity: partition {} GUID mismatch",
                                      cur.ref_name()));
            }
        }
    }
    failures.extend(bitlocker_gate_failures(
        plan, current, gates.allow_suspended_bitlocker));
    for op in varr(plan, "ops") {
        if let Some(cur) = cur_by_num.get(&vi(op, "partition").unwrap_or(-1)) {
            if FS_SHRINK_OPS.contains(&vs(op, "op").unwrap_or("")) {
                if let Some(min) = cur.supported_size_min {
                    if vu(op, "to_size").map(|t| (t as i64) < min)
                        .unwrap_or(false) {
                        failures.push(format!(
                            "shrink: donor {} target size {:?} below current \
                             supported minimum {}; re-plan with a smaller \
                             amount", vs(op, "ref").unwrap_or(""),
                            vu(op, "to_size"), min));
                    }
                }
            }
        }
    }
    failures
}

/// partition_real.resolve_disk: exactly one match by serial + size +
/// style + disk GUID, or refusal.
pub fn resolve_disk(disks: Vec<CurrentDisk>, plan: &Value)
    -> EResult<CurrentDisk>
{
    let ident = plan.get("disk_identity").cloned().unwrap_or(Value::Null);
    let matches: Vec<CurrentDisk> = disks.into_iter().filter(|d| {
        Some(d.size_bytes) == vu(&ident, "size_bytes")
            && Some(d.partition_style.as_str())
                == vs(&ident, "partition_style")
            && vs(&ident, "serial").map(|s| s.is_empty() || d.serial == s)
                .unwrap_or(true)
            && match (norm_guid(vs(&ident, "disk_guid")), &d.disk_guid) {
                (Some(planned), Some(cur)) => &planned == cur,
                _ => true,
            }
    }).collect();
    if matches.len() != 1 {
        return Err(format!("identity re-resolution: {} disks match plan \
                            serial/size/style/GUID; refusing (wrong or \
                            ambiguous disk)", matches.len()));
    }
    Ok(matches.into_iter().next().unwrap())
}

/// partition_real.diskpart_fs_script (text generation; the executor runs
/// it through its diskpart runner on a real device only).
pub fn diskpart_fs_script(plan: &Value, disk_number: i64) -> EResult<String> {
    if disk_number < 0 {
        return Err(format!("disk_number must be a non-negative int, got {}",
                           disk_number));
    }
    let ident = plan.get("disk_identity").cloned().unwrap_or(Value::Null);
    let mut lines = vec![
        format!("rem SharkDisk plan {}",
                vs(plan, "plan_id").unwrap_or("?")),
        format!("rem disk serial={} guid={} size={} (number below \
                 re-resolved in this environment; plan-time number was {})",
                vs(&ident, "serial").unwrap_or("?"),
                vs(&ident, "disk_guid").unwrap_or("?"),
                vu(&ident, "size_bytes").map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                vi(&ident, "disk_number_at_plan_time")
                    .map(|v| v.to_string()).unwrap_or_else(|| "?".into())),
        format!("select disk {}", disk_number),
    ];
    for op in varr(plan, "ops") {
        let kind = vs(op, "op").unwrap_or("");
        if FS_SHRINK_OPS.contains(&kind) {
            let shrink_mb = (vu(op, "from_size").unwrap_or(0)
                - vu(op, "to_size").unwrap_or(0)) / MIB;
            lines.push(format!("select partition {}",
                               vi(op, "partition").unwrap_or(-1)));
            lines.push(format!("shrink desired={} minimum={}", shrink_mb,
                               shrink_mb));
            lines.push(format!("rem filesystem shrunk from the right{}",
                if kind == "shrink_left" {
                    "; raw copy + table rewrite by pe_executor moves it right"
                } else {
                    "; freed tail is used by later queue ops"
                }));
        } else if FS_EXTEND_OPS.contains(&kind) {
            lines.push(format!("select partition {}",
                               vi(op, "partition").unwrap_or(-1)));
            lines.push("extend filesystem".into());
            lines.push("rem partition boundary already enlarged by the \
                        executor's GPT transition; extend only the \
                        filesystem into it (plain 'extend' would hunt for \
                        adjacent free space that no longer exists)".into());
        }
    }
    lines.push("list partition".into());
    Ok(lines.join("\r\n") + "\r\n")
}

// ---------------------------------------------------------------------------
// Executor steps compilation
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct Step {
    pub kind: &'static str,
    pub op: Option<Value>,
}

impl Step {
    pub fn key(&self) -> String {
        match &self.op {
            Some(op) => format!("{}:{}", self.kind,
                                vs(op, "ref").unwrap_or("")),
            None => self.kind.to_string(),
        }
    }
}

/// Primitive ops -> executor steps in safe order (fs_shrink, copies +
/// ntfs_verify, write_table, fs_extend, verify_final).
pub fn compile_steps(plan: &Value) -> EResult<Vec<Step>> {
    validate_copy_order_ops(varr(plan, "ops"))?;
    validate_op_phase_order(varr(plan, "ops"))?;
    let mut steps = Vec::new();
    for op in varr(plan, "ops") {
        if FS_SHRINK_OPS.contains(&vs(op, "op").unwrap_or("")) {
            steps.push(Step { kind: "fs_shrink", op: Some(op.clone()) });
        }
    }
    for op in varr(plan, "ops") {
        if COPY_OPS.contains(&vs(op, "op").unwrap_or("")) {
            steps.push(Step { kind: "copy", op: Some(op.clone()) });
            steps.push(Step { kind: "ntfs_verify", op: Some(op.clone()) });
        }
    }
    steps.push(Step { kind: "write_table", op: None });
    for op in varr(plan, "ops") {
        if FS_EXTEND_OPS.contains(&vs(op, "op").unwrap_or("")) {
            steps.push(Step { kind: "fs_extend", op: Some(op.clone()) });
        }
    }
    steps.push(Step { kind: "verify_final", op: None });
    Ok(steps)
}

// ---------------------------------------------------------------------------
// GPT parse/check over Target (sector-aligned), entries from layout.
// Mirrors python/gpt_table.py; serialization via aomei::GptTable::regions.
// ---------------------------------------------------------------------------

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn le_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

pub fn parse_gpt_target(target: &mut Target, disk_size: u64, sector: u64,
                        which: &str) -> EResult<GptTable> {
    if !matches!(sector, 512 | 1024 | 2048 | 4096) || disk_size < 4 * sector {
        return Err(format!("implausible disk geometry: size={} sector={}",
                           disk_size, sector));
    }
    let total_lbas = disk_size / sector;
    let header_lba = if which == "primary" { 1 } else { total_lbas - 1 };
    let raw = target.read_exact(header_lba * sector, sector as usize)?;
    if raw.len() < 92 || &raw[..8] != b"EFI PART" {
        return Err(format!("{}: bad GPT signature {:?}", which,
                           &raw[..raw.len().min(8)]));
    }
    let hsize = le_u32(&raw, 12) as usize;
    let hcrc = le_u32(&raw, 16);
    let my_lba = le_u64(&raw, 24);
    let alt_lba = le_u64(&raw, 32);
    let first_usable = le_u64(&raw, 40);
    let last_usable = le_u64(&raw, 48);
    let disk_guid = crate::aomei::guid_from_bytes_le(&raw[56..72]);
    let entries_lba = le_u64(&raw, 72);
    let entry_count = le_u32(&raw, 80) as usize;
    let entry_size = le_u32(&raw, 84) as usize;
    let entries_crc = le_u32(&raw, 88);
    if hsize < 92 || hsize as u64 > sector {
        return Err(format!("{}: implausible header size {}", which, hsize));
    }
    crate::aomei::validate_entry_geometry(entry_count, entry_size,
                                          Some(disk_size))?;
    if !(0 < first_usable && first_usable <= last_usable
         && last_usable < total_lbas) {
        return Err(format!("{}: usable LBA range [{},{}] outside disk \
                            ({} LBAs)", which, first_usable, last_usable,
                           total_lbas));
    }
    if alt_lba >= total_lbas {
        return Err(format!("{}: alternate LBA {} outside disk ({} LBAs)",
                           which, alt_lba, total_lbas));
    }
    let array_sectors = (entry_count * entry_size) as u64 / sector
        + u64::from((entry_count * entry_size) as u64 % sector != 0);
    if entries_lba < 1 || entries_lba + array_sectors > total_lbas {
        return Err(format!("{}: entry array at LBA {} ({} sectors) outside \
                            disk ({} LBAs)", which, entries_lba,
                           array_sectors, total_lbas));
    }
    if entries_lba < first_usable && entries_lba + array_sectors > first_usable {
        return Err(format!("{}: primary entry array [{},{}) overlaps \
                            usable area from LBA {}", which, entries_lba,
                           entries_lba + array_sectors, first_usable));
    }
    if first_usable <= entries_lba && entries_lba <= last_usable {
        return Err(format!("{}: entry array starts inside usable area \
                            (LBA {})", which, entries_lba));
    }
    let mut zeroed = raw[..hsize].to_vec();
    zeroed[16..20].copy_from_slice(&[0, 0, 0, 0]);
    if crc32(&zeroed) != hcrc {
        return Err(format!("{}: header CRC mismatch", which));
    }
    if my_lba != header_lba {
        return Err(format!("{}: header MyLBA {} != {}", which, my_lba,
                           header_lba));
    }
    let expected_alt = if which == "primary" { total_lbas - 1 } else { 1 };
    if alt_lba != expected_alt {
        return Err(format!("{}: alternate LBA {} != {}", which, alt_lba,
                           expected_alt));
    }
    let array = target.read_exact(entries_lba * sector,
                                  entry_count * entry_size)?;
    if crc32(&array) != entries_crc {
        return Err(format!("{}: entry array CRC mismatch", which));
    }
    let mut entries = Vec::new();
    for i in 0..entry_count {
        let raw_e = &array[i * entry_size..(i + 1) * entry_size];
        if let Some(e) = GptEntry::from_bytes(i, raw_e)? {
            entries.push(e);
        }
    }
    crate::aomei::validate_gpt_entries(&entries, Some(entry_count),
                                       Some(first_usable), Some(last_usable),
                                       which)?;
    let mbr_bytes = target.read_exact(0, 512).ok();
    let signature = mbr_bytes.as_ref().map(|b| le_u32(b, 440)).unwrap_or(0);
    Ok(GptTable {
        disk_guid, entries, sector_size: sector, entry_count, entry_size,
        first_usable_lba: first_usable, last_usable_lba: last_usable,
        disk_size_bytes: disk_size, disk_signature: signature,
        protective_mbr_bytes: mbr_bytes,
    })
}

/// Non-raising health report: both copies, CRCs, agreement, protective
/// MBR. Same shape as python gpt_table.check_gpt.
pub fn check_gpt_target(target: &mut Target, disk_size: u64, sector: u64)
    -> Value
{
    let mut tables: Vec<Option<GptTable>> = Vec::new();
    let mut reports: Vec<Value> = Vec::new();
    for which in ["primary", "backup"] {
        match parse_gpt_target(target, disk_size, sector, which) {
            Ok(t) => {
                reports.push(o(vec![
                    ("ok", Value::Bool(true)),
                    ("entries", Value::Int(t.entries.len() as i64)),
                    ("fingerprint", s(&t.fingerprint())),
                ]));
                tables.push(Some(t));
            }
            Err(e) => {
                reports.push(o(vec![("ok", Value::Bool(false)),
                                    ("error", s(&e))]));
                tables.push(None);
            }
        }
    }
    let agree = match (&tables[0], &tables[1]) {
        (Some(a), Some(b)) => a.fingerprint() == b.fingerprint(),
        _ => false,
    };
    let protective = target.read_exact(0, 512)
        .map(|m| m[510] == 0x55 && m[511] == 0xAA && m[450] == 0xEE)
        .unwrap_or(false);
    let ok = agree && protective
        && reports.iter().all(|r| vb(r, "ok"));
    o(vec![
        ("primary", reports[0].clone()),
        ("backup", reports[1].clone()),
        ("agree", Value::Bool(agree)),
        ("protective_mbr", Value::Bool(protective)),
        ("ok", Value::Bool(ok)),
    ])
}

pub fn write_gpt_target(target: &mut Target, table: &GptTable,
                        fault_hook: &mut FaultHook) -> EResult<()> {
    for (name, offset, data) in table.regions()? {
        target.write_exact(offset, &data)?;
        fault_hook("after_table_region", &o(vec![("region", s(name))]))?;
    }
    Ok(())
}

/// gpt_table.entries_from_layout: preserve identity (index/type/unique/
/// attributes/name) from `existing` when the unique GUID matches.
pub fn entries_from_layout(final_layout: &[Value], sector: u64,
                           existing: Option<&GptTable>)
    -> EResult<Vec<GptEntry>>
{
    let mut used_indexes: BTreeSet<usize> = BTreeSet::new();
    if let Some(t) = existing {
        for e in &t.entries {
            used_indexes.insert(e.index);
        }
    }
    let mut entries = Vec::new();
    let mut seen_guids: BTreeSet<String> = BTreeSet::new();
    for p in final_layout {
        let (offset, size) = (vu(p, "offset").unwrap_or(0),
                              vu(p, "size").unwrap_or(0));
        if size == 0 {
            return Err(format!("partition at {} size {}: offset/size out \
                                of range", offset, size));
        }
        let guid = norm_guid(vs(p, "unique_guid")).unwrap_or_default();
        if !guid.is_empty() && !seen_guids.insert(guid.clone()) {
            return Err(format!("layout has duplicate unique GUID {}", guid));
        }
        if offset % sector != 0 || size % sector != 0 {
            return Err(format!("partition at {} size {} not sector-aligned \
                                ({}); refusing inexact LBA conversion",
                               offset, size, sector));
        }
        let first = offset / sector;
        let last = (offset + size) / sector - 1;
        let old = existing.and_then(|t| t.entries.iter()
            .find(|e| e.unique_guid == guid));
        match old {
            Some(old) => entries.push(GptEntry {
                index: old.index, type_guid: old.type_guid.clone(),
                unique_guid: old.unique_guid.clone(), first_lba: first,
                last_lba: last, attributes: old.attributes,
                name: old.name.clone(),
            }),
            None => {
                if guid.is_empty() {
                    return Err("layout partition without unique GUID; \
                                refusing to invent identity in the \
                                executor".into());
                }
                let mut idx = 0;
                while used_indexes.contains(&idx) {
                    idx += 1;
                }
                used_indexes.insert(idx);
                entries.push(GptEntry {
                    index: idx,
                    type_guid: norm_guid(vs(p, "type_guid"))
                        .unwrap_or_else(|| GPT_BASIC.to_string()),
                    unique_guid: normalize_guid(&guid)?,
                    first_lba: first, last_lba: last,
                    attributes: vu(p, "attributes").unwrap_or(0),
                    name: vs(p, "name").or_else(|| vs(p, "label"))
                        .unwrap_or("").to_string(),
                });
            }
        }
    }
    crate::aomei::validate_gpt_entries(
        &entries, existing.map(|t| t.entry_count),
        existing.map(|t| t.first_usable_lba),
        existing.map(|t| t.last_usable_lba), "layout")?;
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Volume safety (physical-device mode)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct VolumeInfo {
    pub guid_path: String,
    pub mount_points: Vec<String>,
    /// (disk_number, offset, length)
    pub extents: Vec<(i64, u64, u64)>,
}

impl VolumeInfo {
    pub fn to_value(&self) -> Value {
        o(vec![
            ("guid", s(&self.guid_path)),
            ("mounts", Value::Arr(self.mount_points.iter()
                .map(|m| s(m)).collect())),
            ("extents", Value::Arr(self.extents.iter().map(|(d, off, len)| {
                Value::Arr(vec![Value::Int(*d), n(*off), n(*len)])
            }).collect())),
        ])
    }
}

/// Exclusive volume ownership for a physical target disk in WinPE.
/// Sequence used by Executor: prepare() -> lock_dismount() -> (raw copy
/// + GPT transition) -> unlock_rescan() -> restore() on any exit.
/// Volumes are matched to the disk by disk extents, never by letter.
pub trait VolumeSafety {
    fn volumes(&mut self) -> EResult<Vec<VolumeInfo>>;
    fn prepare(&mut self) -> EResult<()>;
    fn lock_dismount(&mut self) -> EResult<()>;
    fn unlock_rescan(&mut self, expected_offsets: Option<&[u64]>)
        -> EResult<()>;
    /// Best effort; never masks the real error. Returns error strings.
    fn restore(&mut self) -> Vec<String>;
    fn assign_letter(&mut self, guid_path: &str, letter: &str)
        -> EResult<String>;
}

pub fn default_diskpart_runner() -> DiskpartRunner {
    Box::new(|script: &str| {
        use std::io::Write as _;
        let mut child = std::process::Command::new("diskpart.exe")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn diskpart.exe: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(script.as_bytes());
        }
        let out = child.wait_with_output()
            .map_err(|e| format!("diskpart.exe: {}", e))?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        println!("--- diskpart output ---\n{}", stdout);
        if !out.status.success() {
            let tail: String = stdout.chars().rev().take(500)
                .collect::<String>().chars().rev().collect();
            return Err(format!("diskpart failed rc={:?}: {}",
                               out.status.code(), tail));
        }
        Ok(stdout)
    })
}

fn tail_chars(text: &str, count: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    let start = chars.len().saturating_sub(count);
    chars[start..].iter().collect()
}

// ---------------------------------------------------------------------------
// Executor
// ---------------------------------------------------------------------------

pub type InventoryProvider = Box<dyn FnMut() -> EResult<Vec<CurrentDisk>>>;
pub type FsSizeProbe = Box<dyn FnMut(&Value) -> Option<u64>>;

pub struct Executor {
    pub plan: Value,
    pub target_path: String,
    pub journal_path: String,
    pub current_disk: CurrentDisk,
    pub dry_run: bool,
    pub gates: Gates,
    pub allow_device: bool,
    pub volume_safety: Option<Box<dyn VolumeSafety>>,
    pub diskpart_runner: Option<DiskpartRunner>,
    pub inventory_provider: Option<InventoryProvider>,
    pub fault_hook: Option<FaultHook>,
    pub fs_size_probe: Option<FsSizeProbe>,
    pub allow_journal_same_volume: bool,
    pub executor_env: String,
    /// None -> <journal>.oplog beside the segment (Python default).
    pub operation_log_path: Option<String>,
    pub sector: u64,
}

struct Ctx {
    safety: Option<Box<dyn VolumeSafety>>,
    runner: Option<DiskpartRunner>,
    hook: FaultHook,
    provider: Option<InventoryProvider>,
    probe: Option<FsSizeProbe>,
}

impl Executor {
    pub fn new(plan: Value, target_path: &str, journal_path: &str,
               current_disk: CurrentDisk) -> EResult<Executor> {
        let sector = plan.get("disk_identity")
            .and_then(|i| vu(i, "logical_sector_size")).unwrap_or(512);
        Ok(Executor {
            plan, target_path: target_path.to_string(),
            journal_path: journal_path.to_string(), current_disk,
            dry_run: true, gates: Gates::default(), allow_device: false,
            volume_safety: None, diskpart_runner: None,
            inventory_provider: None, fault_hook: None, fs_size_probe: None,
            allow_journal_same_volume: false,
            executor_env: "winpe".to_string(),
            operation_log_path: Some(format!("{}.oplog", journal_path)),
            sector,
        })
    }

    fn take_ctx(&mut self) -> Ctx {
        Ctx {
            safety: self.volume_safety.take(),
            runner: self.diskpart_runner.take(),
            hook: self.fault_hook.take()
                .unwrap_or_else(|| Box::new(|_, _| Ok(()))),
            provider: self.inventory_provider.take(),
            probe: self.fs_size_probe.take(),
        }
    }
    fn put_ctx(&mut self, ctx: Ctx) {
        self.volume_safety = ctx.safety;
        self.diskpart_runner = ctx.runner;
        self.fault_hook = Some(ctx.hook);
        self.inventory_provider = ctx.provider;
        self.fs_size_probe = ctx.probe;
    }

    #[allow(dead_code)] // parity with Python _oplog (defined, best-effort)
    fn oplog(&self, event: &str, fields: Vec<(&str, Value)>) {
        if let Some(path) = &self.operation_log_path {
            if let Ok(log) = OperationLog::new(path) {
                let mut all = vec![
                    ("plan_id", self.plan.get("plan_id").cloned()
                        .unwrap_or(Value::Null)),
                    ("kind", self.plan.get("kind").cloned()
                        .unwrap_or(Value::Null)),
                    ("journal_segment",
                     journal_segment_index(&self.journal_path)
                         .map(Value::Int).unwrap_or(Value::Null)),
                    ("required_exec_env",
                     self.plan.get("required_exec_env").cloned()
                         .unwrap_or(Value::Null)),
                ];
                all.extend(fields);
                let _ = log.append(event, all);
            }
        }
    }

    fn journal_state(&self) -> EResult<Option<Journal>> {
        if !Path::new(&self.journal_path).exists() {
            return Ok(None);
        }
        let journal = Journal::open(&self.journal_path)?;
        if journal.find_type("PLAN").is_empty() {
            Ok(None)
        } else {
            Ok(Some(journal))
        }
    }

    fn current_identity_failures(&self) -> Vec<String> {
        let ident = self.plan.get("disk_identity").cloned()
            .unwrap_or(Value::Null);
        let cur = &self.current_disk;
        let mut failures = Vec::new();
        if Some(cur.size_bytes) != vu(&ident, "size_bytes") {
            failures.push(format!("identity: current disk size {} != \
                                   planned {:?}", cur.size_bytes,
                                  vu(&ident, "size_bytes")));
        }
        if Some(cur.partition_style.as_str())
            != vs(&ident, "partition_style") {
            failures.push(format!("identity: current partition style {} \
                                   != planned {}", cur.partition_style,
                                  vs(&ident, "partition_style")
                                      .unwrap_or("")));
        }
        match vs(&ident, "serial") {
            Some(serial) if !serial.is_empty() => {
                if cur.serial != serial {
                    failures.push("identity: current disk serial mismatch \
                                   (wrong disk in front of the executor)"
                                  .into());
                }
            }
            _ => {
                if !self.gates.allow_weak_identity {
                    failures.push("identity: plan has no disk serial (weak \
                                   identity); refusing".into());
                }
            }
        }
        if let (Some(planned), Some(cur_guid)) =
            (norm_guid(vs(&ident, "disk_guid")), &cur.disk_guid) {
            if &planned != cur_guid {
                failures.push("identity: current GPT disk GUID mismatch"
                              .into());
            }
        }
        let planned_guids: BTreeSet<String> = varr(&self.plan,
            "initial_layout").iter()
            .filter_map(|p| norm_guid(vs(p, "unique_guid"))).collect();
        let current_guids: BTreeSet<String> = cur.partitions.iter()
            .filter_map(|p| p.unique_guid.clone()).collect();
        if !planned_guids.is_empty() && !current_guids.is_empty()
            && planned_guids != current_guids {
            failures.push("identity: current partition GUID set differs \
                           from plan (wrong disk, or partitions \
                           added/removed)".into());
        }
        failures
    }

    fn check_target_binding(&self, is_device: bool) -> EResult<()> {
        let failures = self.current_identity_failures();
        if !failures.is_empty() {
            return Err(format!("identity binding failed: {}",
                               failures.join("; ")));
        }
        if let Some(target_number) = physical_drive_number(&self.target_path) {
            if !is_device {
                return Err("PhysicalDrive target opened as non-device; \
                            refusing".into());
            }
            if self.current_disk.number != target_number {
                return Err(format!(
                    "target is PhysicalDrive{} but the identity-verified \
                     disk (serial {:?}) is disk {} in this environment; \
                     refusing to write the unverified disk", target_number,
                    self.current_disk.serial, self.current_disk.number));
            }
        }
        Ok(())
    }

    fn require_device_safety(&self, is_device: bool,
                             ctx: &Ctx) -> EResult<()> {
        if is_device && ctx.safety.is_none() {
            return Err("real-device writes require volume lock/dismount + \
                        automount control (WindowsVolumeSafety); refusing \
                        raw copy of a possibly-mounted volume".into());
        }
        Ok(())
    }

    fn refresh_after_table(&mut self, ctx: &mut Ctx) -> EResult<()> {
        let disks = match &mut ctx.provider {
            Some(provider) => provider(),
            None => default_inventory(&self.plan),
        };
        let disks = disks.map_err(|e| format!(
            "post-GPT inventory rescan failed; refusing filesystem \
             commands: {}", e))?;
        let current = resolve_disk(disks, &self.plan).map_err(|e| format!(
            "post-GPT inventory rescan failed; refusing filesystem \
             commands: {}", e))?;
        let expected: BTreeMap<Option<String>, &Value> =
            varr(&self.plan, "final_layout").iter()
                .map(|p| (norm_guid(vs(p, "unique_guid")), p)).collect();
        let actual: BTreeMap<Option<String>, &CurrentPartition> =
            current.partitions.iter()
                .filter(|p| p.unique_guid.is_some())
                .map(|p| (p.unique_guid.clone(), p)).collect();
        if expected.contains_key(&None)
            || expected.keys().collect::<Vec<_>>()
                != actual.keys().collect::<Vec<_>>() {
            return Err("post-GPT inventory partition GUID set differs from \
                        the planned final layout; refusing filesystem \
                        commands".into());
        }
        for (guid, layout) in &expected {
            let part = actual[guid];
            if (Some(part.offset), Some(part.size))
                != (vu(layout, "offset"), vu(layout, "size")) {
                return Err(format!(
                    "post-GPT inventory for {:?} reports {}/{}, expected \
                     {:?}/{:?}; refusing filesystem commands", guid,
                    part.offset, part.size, vu(layout, "offset"),
                    vu(layout, "size")));
            }
        }
        self.current_disk = current;
        Ok(())
    }

    fn check_journal_independent(&self, is_device: bool)
        -> EResult<Vec<String>>
    {
        let journal_abs = absolute_path(&self.journal_path);
        let parent = Path::new(&journal_abs).parent()
            .map(|p| p.to_path_buf()).unwrap_or_default();
        if !parent.is_dir() {
            return Err(format!("journal directory {} does not exist; \
                                refusing to start a transaction that \
                                cannot journal", parent.display()));
        }
        if absolute_path(&self.target_path) == journal_abs {
            return Err("journal path is the target itself".into());
        }
        let mut warnings = Vec::new();
        if is_device && !self.allow_journal_same_volume {
            let drive = if self.journal_path.len() >= 2
                && self.journal_path.as_bytes()[1] == b':' {
                format!("{}:", self.journal_path[..1].to_uppercase())
            } else {
                String::new()
            };
            if drive.is_empty() || drive == "X:" {
                return Err("journal for a device target must be on a named \
                            persistent volume (not X: RAM drive, not a \
                            relative path)".into());
            }
            let target_letters: BTreeSet<String> = self.current_disk
                .partitions.iter()
                .filter_map(|p| p.drive_letter.clone()).collect();
            if target_letters.contains(drive.trim_end_matches(':')) {
                return Err(format!("journal volume {} is a partition of \
                                    the target disk; journal must be on \
                                    independent media (it must survive the \
                                    disk being modified)", drive));
            }
        }
        Ok(warnings.drain(..).collect())
    }

    // -- on-disk transaction sentinel (fix #3, as in Python) --------------
    fn sentinel_candidates(&self, size: u64,
                           entry_geometry: Option<(usize, usize)>)
        -> Vec<u64>
    {
        let layouts: Vec<&Value> = varr(&self.plan, "initial_layout").iter()
            .chain(varr(&self.plan, "final_layout").iter()).collect();
        let first_off = layouts.iter().filter_map(|p| vu(p, "offset"))
            .min().unwrap_or(0);
        let last_end = layouts.iter()
            .map(|p| vu(p, "offset").unwrap_or(0) + vu(p, "size").unwrap_or(0))
            .max().unwrap_or(0);
        let entries_sectors = match entry_geometry {
            Some((count, esize)) => {
                (count * esize) as u64 / self.sector
                    + u64::from((count * esize) as u64 % self.sector != 0)
            }
            None => 32,
        };
        let head_reserved_end = (2 + entries_sectors) * self.sector;
        let tail_reserved_start =
            size.saturating_sub((1 + entries_sectors) * self.sector);
        let mut candidates = Vec::new();
        if first_off >= self.sector {
            let gap_head = first_off - self.sector;
            if gap_head >= head_reserved_end {
                candidates.push(gap_head);
            }
        }
        if last_end + self.sector <= tail_reserved_start {
            candidates.push(last_end);
        }
        let copy_ranges: Vec<(u64, u64)> = varr(&self.plan, "ops").iter()
            .filter(|op| vu(op, "copy_length").map(|v| v > 0).unwrap_or(false))
            .map(|op| (vu(op, "copy_dst").unwrap_or(0),
                       vu(op, "copy_dst").unwrap_or(0)
                           + vu(op, "copy_length").unwrap_or(0)))
            .collect();
        candidates.retain(|c| !copy_ranges.iter()
            .any(|(lo, hi)| *c < *hi && *lo < *c + self.sector));
        candidates.push(0); // protective-MBR bootstrap area (fallback)
        candidates
    }

    fn read_sentinel(&self, target: &mut Target, size: u64,
                     entry_geometry: Option<(usize, usize)>)
        -> Option<(u64, String)>
    {
        const MAGIC: &[u8] = b"SHARKDISK-TX-SENTINEL\x00";
        for off in self.sentinel_candidates(size, entry_geometry) {
            let raw = match target.read_exact(off, 128) {
                Ok(r) => r,
                Err(_) => continue,
            };
            if !raw.starts_with(MAGIC) {
                continue;
            }
            let body = &raw[MAGIC.len()..];
            let parsed = (|| -> Option<(String, String)> {
                let text = std::str::from_utf8(body).ok()?;
                let (plan_id, rest) = text.split_once('|')?;
                let crc_hex = rest.split('\0').next()?;
                Some((plan_id.to_string(), crc_hex.to_string()))
            })();
            match parsed {
                Some((plan_id, crc_hex)) => {
                    let mut crc_input = MAGIC.to_vec();
                    crc_input.extend_from_slice(plan_id.as_bytes());
                    if crc_hex == format!("{:08x}", crc32(&crc_input)) {
                        return Some((off, plan_id));
                    }
                    return Some((off, "<corrupt-sentinel>".to_string()));
                }
                None => continue,
            }
        }
        None
    }

    fn write_sentinel(&self, target: &mut Target, size: u64,
                      entry_geometry: Option<(usize, usize)>)
        -> EResult<u64>
    {
        const MAGIC: &[u8] = b"SHARKDISK-TX-SENTINEL\x00";
        let plan_id = vs(&self.plan, "plan_id").unwrap_or("").to_string();
        if let Some((off, existing)) =
            self.read_sentinel(target, size, entry_geometry) {
            if existing == plan_id {
                return Ok(off);
            }
            return Err(format!("on-disk transaction sentinel for plan {} \
                                present; refusing to start/continue a \
                                different transaction on this disk",
                               existing));
        }
        for off in self.sentinel_candidates(size, entry_geometry) {
            if off == 0 {
                if target.read_exact(0, 440)?.iter().any(|b| *b != 0) {
                    continue; // real bootstrap code: never overwrite
                }
            } else if target.read_exact(off, self.sector as usize)?
                .iter().any(|b| *b != 0) {
                continue; // gap sector in use
            }
            let mut crc_input = MAGIC.to_vec();
            crc_input.extend_from_slice(plan_id.as_bytes());
            let mut payload = MAGIC.to_vec();
            payload.extend_from_slice(plan_id.as_bytes());
            payload.push(b'|');
            payload.extend_from_slice(
                format!("{:08x}", crc32(&crc_input)).as_bytes());
            payload.resize(128, 0);
            target.write_exact(off, &payload)?;
            return Ok(off);
        }
        Err("no safe location for the on-disk transaction sentinel (no GPT \
             gap and protective MBR has bootstrap code); refusing to \
             start without one".into())
    }

    fn clear_sentinel(&self, target: &mut Target, size: u64,
                      entry_geometry: Option<(usize, usize)>)
        -> EResult<()>
    {
        if let Some((off, plan_id)) =
            self.read_sentinel(target, size, entry_geometry) {
            if plan_id != vs(&self.plan, "plan_id").unwrap_or("") {
                return Ok(()); // not ours
            }
            if off == 0 {
                target.write_exact(0, &[0u8; 128])?;
            } else {
                target.write_exact(off, &vec![0u8; self.sector as usize])?;
            }
        }
        Ok(())
    }

    // -- preflight ---------------------------------------------------------
    pub fn preflight(&self) -> EResult<Value> {
        let plan = &self.plan;
        if vi(plan, "version") != Some(PLAN_VERSION) {
            return Err(format!("unsupported plan version {:?}",
                               vi(plan, "version")));
        }
        if plan_hash(plan) != vs(plan, "plan_id").unwrap_or("") {
            return Err("plan hash mismatch: plan.json was modified after \
                        planning; re-plan".into());
        }
        if plan.get("disk_identity")
            .and_then(|i| vs(i, "partition_style")) != Some("GPT") {
            return Err("MBR execution is refused in this version (identity \
                        semantics, EBR chains, no redundant metadata); MBR \
                        discovery/planning/conversion-on-image only. See \
                        PE-DESIGN.md".into());
        }
        if exec_env_rank(&self.executor_env).is_none() {
            return Err(format!("executor_env must be one of (\"online\", \
                                \"native-restart\", \"winpe\"), got {:?}",
                               self.executor_env));
        }
        let ident = plan.get("disk_identity").cloned().unwrap_or(Value::Null);
        let resuming = self.journal_state()?.is_some();
        let (simulated, gate_failures);
        if resuming {
            let initial_disk = CurrentDisk {
                number: vi(&ident, "disk_number_at_plan_time").unwrap_or(0),
                size_bytes: vu(&ident, "size_bytes").unwrap_or(0),
                partition_style: "GPT".into(),
                model: String::new(),
                serial: vs(&ident, "serial").unwrap_or("").to_string(),
                logical_sector_size: self.sector,
                disk_guid: norm_guid(vs(&ident, "disk_guid")),
                partitions: varr(plan, "initial_layout").iter()
                    .map(CurrentPartition::from_dict)
                    .collect::<EResult<_>>()?,
            };
            simulated = simulate_plan(&initial_disk, plan)?;
            let mut failures = Vec::new();
            if !self.gates.confirm {
                failures.push("confirm: not confirmed".into());
            }
            if !self.gates.backup_verified {
                failures.push("backup: not confirmed".into());
            }
            if !self.gates.clean_shutdown_confirmed {
                failures.push("clean shutdown: not confirmed".into());
            }
            failures.extend(self.current_identity_failures());
            failures.extend(bitlocker_gate_failures(
                plan, &self.current_disk,
                self.gates.allow_suspended_bitlocker));
            gate_failures = failures;
        } else {
            simulated = simulate_plan(&self.current_disk, plan)?;
            gate_failures = check_gates(plan, &self.current_disk, self.gates);
        }
        assert_final_matches_simulated(plan, &simulated)?;
        validate_plan_geometry(plan, vu(&ident, "size_bytes").unwrap_or(0),
                               self.sector, None, None)?;
        let steps = compile_steps(plan)?;
        Ok(o(vec![
            ("plan_id", plan.get("plan_id").cloned().unwrap_or(Value::Null)),
            ("kind", plan.get("kind").cloned().unwrap_or(Value::Null)),
            ("dry_run", Value::Bool(self.dry_run)),
            ("gate_failures", Value::Arr(gate_failures.into_iter()
                .map(|f| s(&f)).collect())),
            ("steps", Value::Arr(steps.iter().map(|st| s(&st.key()))
                .collect())),
            ("warnings", plan.get("warnings").cloned()
                .unwrap_or(Value::Arr(vec![]))),
        ]))
    }

    fn check_table_matches(&self, target: &mut Target, size: u64,
                           layout: &[Value], what: &str)
        -> EResult<GptTable>
    {
        let table = parse_gpt_target(target, size, self.sector, "primary")?;
        if let Some(planned) = self.plan.get("disk_identity")
            .and_then(|i| norm_guid(vs(i, "disk_guid"))) {
            if table.disk_guid != planned {
                return Err(format!("{}: GPT disk GUID {} != planned {} \
                                    (wrong disk/image, however similar its \
                                    partitions look)", what,
                                   table.disk_guid, planned));
            }
        }
        for p in layout {
            let guid = norm_guid(vs(p, "unique_guid")).unwrap_or_default();
            let e = table.entries.iter().find(|e| e.unique_guid == guid)
                .ok_or_else(|| format!("{}: partition {} GUID {} not in \
                                        GPT", what,
                                       vs(p, "drive_letter").unwrap_or(""),
                                       guid))?;
            if let Some(t) = norm_guid(vs(p, "type_guid")) {
                if e.type_guid != t {
                    return Err(format!("{}: GPT entry {} type {} != \
                                        planned {}", what, guid,
                                       e.type_guid, t));
                }
            }
            if Some(e.offset(self.sector)) != vu(p, "offset")
                || Some(e.size(self.sector)) != vu(p, "size") {
                return Err(format!("{}: GPT entry for {} at {}/{} != \
                                    layout {:?}/{:?}", what, guid,
                                   e.offset(self.sector),
                                   e.size(self.sector), vu(p, "offset"),
                                   vu(p, "size")));
            }
        }
        if table.entries.len() != layout.len() {
            return Err(format!("{}: GPT has {} entries, layout has {}",
                               what, table.entries.len(), layout.len()));
        }
        Ok(table)
    }

    // -- execution ---------------------------------------------------------
    pub fn execute(&mut self) -> EResult<Value> {
        let report = self.preflight()?;
        if self.dry_run {
            let mut report = report;
            set_field(&mut report, "executed", Value::Bool(false));
            set_field(&mut report, "note", s("dry-run: nothing written. \
                Real execution requires dry_run=False + all gates."));
            return Ok(report);
        }
        if let Some(failures) = report.get("gate_failures")
            .and_then(|v| v.as_arr()) {
            if !failures.is_empty() {
                let msgs: Vec<String> = failures.iter()
                    .filter_map(|f| f.as_str().map(|t| t.to_string()))
                    .collect();
                return Err(format!("safety gates failed: {}",
                                   msgs.join("; ")));
            }
        }
        let size_bytes = self.plan.get("disk_identity")
            .and_then(|i| vu(i, "size_bytes"));
        let mut target = open_target(&self.target_path, self.allow_device,
                                     size_bytes, self.sector)?;
        let is_device = target.is_device;
        let mut ctx = self.take_ctx();
        let result = self.execute_inner(&mut target, report, &mut ctx);
        if is_device {
            if let Some(safety) = &mut ctx.safety {
                safety.restore();
            }
        }
        self.put_ctx(ctx);
        result
    }

    fn execute_inner(&mut self, target: &mut Target, mut report: Value,
                     ctx: &mut Ctx) -> EResult<Value> {
        let plan = self.plan.clone();
        let plan_id = vs(&plan, "plan_id").unwrap_or("").to_string();
        let size = target.size;
        let is_device = target.is_device;
        if Some(size) != plan.get("disk_identity")
            .and_then(|i| vu(i, "size_bytes")) {
            return Err(format!("target size {} != planned disk size {:?}",
                               size, plan.get("disk_identity")
                                   .and_then(|i| vu(i, "size_bytes"))));
        }
        self.check_target_binding(is_device)?;
        let warnings = self.check_journal_independent(is_device)?;
        set_field(&mut report, "journal_warnings",
                  Value::Arr(warnings.iter().map(|w| s(w)).collect()));
        self.require_device_safety(is_device, ctx)?;
        let mut journal = Journal::open(&self.journal_path)?;
        let existing = journal.find_type("PLAN");
        if let Some(first) = existing.first() {
            if vs(first, "plan_id") != Some(plan_id.as_str()) {
                return Err("journal belongs to a different plan; refusing \
                            to mix transactions (archive it only after \
                            manual review)".into());
            }
        }
        let plan_id_val = s(&plan_id);
        if journal.has("ROLLED_BACK", &[("plan_id", &plan_id_val)])
            || journal.has("ROLLBACK_INTENT", &[("plan_id", &plan_id_val)])
            || journal.has("ROLLBACK_STARTED", &[("plan_id", &plan_id_val)]) {
            return Err("transaction entered rollback; forward execution is \
                        permanently refused for this journal — finish the \
                        rollback or start a new transaction".into());
        }
        if let Some((_, sentinel_plan)) =
            self.read_sentinel(target, size, None) {
            if existing.is_empty() {
                return Err(format!(
                    "on-disk transaction sentinel for plan {} present but \
                     no journal PLAN record at {}; the disk may be \
                     mid-transaction with a lost/misplaced journal — \
                     refusing to start a new transaction (restore the \
                     journal or assess manually)", sentinel_plan,
                    self.journal_path));
            }
            if sentinel_plan != plan_id {
                return Err(format!("on-disk transaction sentinel belongs \
                                    to plan {}, not {}; refusing",
                                   sentinel_plan, plan_id));
            }
        }
        if journal.has("COMPLETE", &[("plan_id", &plan_id_val)]) {
            let health = check_gpt_target(target, size, self.sector);
            if !vb(&health, "ok") {
                return Err(format!("journal says COMPLETE but GPT check \
                                    fails: {}", health.to_string_compact()));
            }
            self.check_table_matches(target, size,
                                     varr(&plan, "final_layout"),
                                     "already-complete")?;
            self.clear_sentinel(target, size, None)?;
            set_field(&mut report, "executed", Value::Bool(false));
            set_field(&mut report, "already_complete", Value::Bool(true));
            return Ok(report);
        }
        let resuming = !existing.is_empty();
        let initial_table;
        if !resuming {
            let health = check_gpt_target(target, size, self.sector);
            if !vb(&health, "ok") {
                return Err(format!("GPT not healthy/consistent before \
                                    start: {}; repair first, refusing to \
                                    build on a damaged table",
                                   health.to_string_compact()));
            }
            initial_table = self.check_table_matches(
                target, size, varr(&plan, "initial_layout"), "initial")?;
            validate_plan_geometry(&plan, size, self.sector,
                                   Some(initial_table.first_usable_lba),
                                   Some(initial_table.last_usable_lba))?;
            let snap_digest = self.snapshot_table(target, &initial_table)?;
            journal.append("PLAN", vec![
                ("plan_id", s(&plan_id)),
                ("kind", plan.get("kind").cloned().unwrap_or(Value::Null)),
                ("identity", plan.get("disk_identity").cloned()
                    .unwrap_or(Value::Null)),
                ("initial_fingerprint", s(&initial_table.fingerprint())),
                ("snapshot_sha256", s(&snap_digest)),
            ])?;
            self.write_sentinel(target, size, Some((initial_table.entry_count,
                                                    initial_table.entry_size)))?;
        } else {
            let snap = self.load_snapshot(Some(&journal))?;
            let initial_fp = vs(&snap, "fingerprint").unwrap_or("")
                .to_string();
            if vs(&existing[0], "initial_fingerprint")
                != Some(initial_fp.as_str()) {
                return Err("snapshot fingerprint does not match journal \
                            PLAN record; stale snapshot, stopping".into());
            }
            let mut known: BTreeSet<String> =
                [initial_fp.clone()].into_iter().collect();
            for rec in journal.find_type("TABLE_INTENT") {
                if let Some(fp) = vs(&rec, "new_fingerprint") {
                    known.insert(fp.to_string());
                }
            }
            for rec in journal.find_type("FS_SHRINK_OBSERVED").into_iter()
                .chain(journal.find_type("FS_EXTEND_OBSERVED")) {
                if let Some(fp) = vs(&rec, "table_fingerprint") {
                    known.insert(fp.to_string());
                }
            }
            known.extend(self.derived_intermediate_fingerprints(
                &journal, &snap, size)?);
            let committed = journal.find_type("TABLE_COMMIT");
            let mut fps: BTreeMap<&str, Option<String>> = BTreeMap::new();
            for which in ["primary", "backup"] {
                fps.insert(which, parse_gpt_target(target, size, self.sector,
                                                   which).ok()
                    .map(|t| t.fingerprint()));
            }
            if let Some(last) = committed.last() {
                let new_fp = vs(last, "new_fingerprint").unwrap_or("");
                if fps["primary"].as_deref() != Some(new_fp)
                    || fps["backup"].as_deref() != Some(new_fp) {
                    return Err(format!(
                        "TABLE_COMMIT is durable but current GPT is not \
                         the committed final table {:?}; stopping before \
                         any filesystem step", fps));
                }
            } else {
                for (which, fp) in &fps {
                    if let Some(fp) = fp {
                        if !known.contains(fp) {
                            return Err(format!(
                                "{} GPT matches neither initial nor planned \
                                 intermediate/final state; stopping for \
                                 manual assessment", which));
                        }
                    }
                }
                if fps["primary"].is_none() && fps["backup"].is_none() {
                    return Err("both GPT copies unreadable on resume; \
                                stopping".into());
                }
                if fps["primary"].is_none()
                    && journal.find_type("TABLE_INTENT").is_empty() {
                    return Err("primary GPT damaged without a recorded \
                                table transition; not attributable to this \
                                transaction, stopping".into());
                }
            }
            initial_table = self.table_from_snapshot(&snap, size)?;
            validate_plan_geometry(&plan, size, self.sector,
                                   Some(initial_table.first_usable_lba),
                                   Some(initial_table.last_usable_lba))?;
            self.write_sentinel(target, size, Some((initial_table.entry_count,
                                                    initial_table.entry_size)))?;
        }
        let final_entries = entries_from_layout(
            varr(&plan, "final_layout"), self.sector, Some(&initial_table))?;
        let final_table = GptTable {
            disk_guid: initial_table.disk_guid.clone(),
            entries: final_entries,
            sector_size: self.sector,
            entry_count: initial_table.entry_count,
            entry_size: initial_table.entry_size,
            first_usable_lba: initial_table.first_usable_lba,
            last_usable_lba: initial_table.last_usable_lba,
            disk_size_bytes: size,
            disk_signature: initial_table.disk_signature,
            protective_mbr_bytes: initial_table.protective_mbr_bytes.clone(),
        };
        let mut engine = CopyEngine::new();
        let mut results: Vec<(String, Value)> = Vec::new();
        let mut volumes_locked = false;
        for step in compile_steps(&plan)? {
            if is_device && !volumes_locked && step.kind == "copy" {
                let safety = ctx.safety.as_mut()
                    .ok_or("volume safety provider missing")?;
                safety.prepare()?;
                safety.lock_dismount()?;
                volumes_locked = true;
            }
            (ctx.hook)("before_step",
                       &o(vec![("step", s(step.kind))]))?;
            let step_key = step.key();
            let result = self.run_step(&step, target, size, &mut journal,
                                       &mut engine, &initial_table,
                                       &final_table, is_device, ctx)?;
            results.push((step_key, result));
            if step.kind == "write_table"
                && (is_device || ctx.provider.is_some()) {
                self.refresh_after_table(ctx)?;
            }
            if is_device && volumes_locked && step.kind == "write_table" {
                let expected: Vec<u64> = varr(&plan, "final_layout").iter()
                    .filter(|p| vs(p, "fs").is_some())
                    .filter_map(|p| vu(p, "offset")).collect();
                ctx.safety.as_mut().ok_or("volume safety provider missing")?
                    .unlock_rescan(Some(&expected))?;
                volumes_locked = false;
            }
            self.write_sentinel(target, size, Some((initial_table.entry_count,
                                                    initial_table.entry_size)))?;
        }
        journal.append("COMPLETE", vec![("plan_id", s(&plan_id))])?;
        self.clear_sentinel(target, size, Some((initial_table.entry_count,
                                                initial_table.entry_size)))?;
        set_field(&mut report, "executed", Value::Bool(true));
        set_field(&mut report, "resumed", Value::Bool(resuming));
        set_field(&mut report, "results", Value::Obj(results));
        set_field(&mut report, "blocks_written", n(engine.blocks_written));
        set_field(&mut report, "blocks_skipped_verified",
                  n(engine.blocks_skipped_verified));
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_step(&mut self, step: &Step, target: &mut Target, size: u64,
                journal: &mut Journal, engine: &mut CopyEngine,
                initial_table: &GptTable, final_table: &GptTable,
                is_device: bool, ctx: &mut Ctx) -> EResult<Value> {
        match step.kind {
            "fs_shrink" | "fs_extend" => {
                self.fs_step(step, target, size, journal, is_device, ctx)
            }
            "copy" => {
                let op = step.op.clone().unwrap_or(Value::Null);
                let op_id = format!("copy:{}:{}->{}",
                                    vs(&op, "ref").unwrap_or(""),
                                    vu(&op, "copy_src").unwrap_or(0),
                                    vu(&op, "copy_dst").unwrap_or(0));
                let op_val = s(&op_id);
                if journal.has("OP_COMMIT", &[("op", &op_val)])
                    && !journal.find_type("TABLE_COMMIT").is_empty() {
                    // Post-transition resume: final layout published and
                    // volumes may have been remounted (NTFS legitimately
                    // rewrites metadata); committed-block hashes must not
                    // be re-verified or re-copied.
                    return Ok(o(vec![
                        ("already_done", Value::Bool(true)),
                        ("post_table_commit", Value::Bool(true)),
                    ]));
                }
                if !journal.has("BLOCK_INTENT", &[("op", &op_val)]) {
                    self.pre_copy_signature_check(target, &op, is_device)?;
                }
                if !journal.has("OP_BEGIN", &[("op", &op_val)]) {
                    let src_hash = target.range_hash(
                        vu(&op, "copy_src").unwrap_or(0),
                        vu(&op, "copy_length").unwrap_or(0))?;
                    journal.append("OP_BEGIN", vec![
                        ("op", s(&op_id)),
                        ("src", n(vu(&op, "copy_src").unwrap_or(0))),
                        ("dst", n(vu(&op, "copy_dst").unwrap_or(0))),
                        ("length", n(vu(&op, "copy_length").unwrap_or(0))),
                        ("block_size", n(copy_block_size(
                            vu(&op, "copy_src").unwrap_or(0),
                            vu(&op, "copy_dst").unwrap_or(0),
                            vu(&op, "copy_length").unwrap_or(0),
                            self.sector)?)),
                        ("sector", n(self.sector)),
                        ("range_sha256", s(&src_hash)),
                    ])?;
                }
                let res = engine.copy_range(
                    target, journal, &mut ctx.hook, &op_id,
                    vu(&op, "copy_src").unwrap_or(0),
                    vu(&op, "copy_dst").unwrap_or(0),
                    vu(&op, "copy_length").unwrap_or(0), self.sector)?;
                let begin = journal.find("OP_BEGIN", &[("op", &op_val)])
                    .into_iter().next().ok_or("OP_BEGIN missing")?;
                if vu(&begin, "length") != vu(&op, "copy_length")
                    || vu(&begin, "src") != vu(&op, "copy_src")
                    || vu(&begin, "dst") != vu(&op, "copy_dst") {
                    return Err(format!("{}: journal OP_BEGIN geometry does \
                                        not match plan; stopping", op_id));
                }
                let dst_hash = target.range_hash(
                    vu(&op, "copy_dst").unwrap_or(0),
                    vu(&op, "copy_length").unwrap_or(0))?;
                if Some(dst_hash.as_str()) != vs(&begin, "range_sha256") {
                    return Err(format!("{}: destination range hash != \
                                        source range hash after copy; \
                                        stopping", op_id));
                }
                if !journal.has("OP_COMMIT", &[("op", &op_val)]) {
                    journal.append("OP_COMMIT", vec![
                        ("op", s(&op_id)),
                        ("range_sha256", s(&dst_hash))])?;
                }
                Ok(res)
            }
            "ntfs_verify" => self.ntfs_verify(step, target, journal, is_device),
            "write_table" => self.write_table(target, size, journal,
                                              initial_table, final_table,
                                              ctx),
            "verify_final" => {
                let health = check_gpt_target(target, size, self.sector);
                if !vb(&health, "ok") {
                    return Err(format!("final GPT check failed: {}",
                                       health.to_string_compact()));
                }
                self.check_table_matches(target, size,
                                         varr(&self.plan.clone(),
                                              "final_layout"), "final")?;
                Ok(o(vec![
                    ("gpt_ok", Value::Bool(true)),
                    ("fingerprint", health.get("primary")
                        .and_then(|p| p.get("fingerprint")).cloned()
                        .unwrap_or(Value::Null)),
                ]))
            }
            other => Err(format!("unknown step {}", other)),
        }
    }

    fn partition_geometry(&self, target: &mut Target, size: u64, op: &Value)
        -> Option<(u64, u64)>
    {
        let table = parse_gpt_target(target, size, self.sector, "primary")
            .ok()?;
        let guid = norm_guid(vs(op, "unique_guid"))?;
        table.entries.iter().find(|e| e.unique_guid == guid)
            .map(|e| (e.offset(self.sector), e.size(self.sector)))
    }

    fn probe_fs_size(&self, target: &mut Target, op: &Value,
                     ctx: &mut Ctx) -> EResult<Option<u64>> {
        if let Some(probe) = &mut ctx.probe {
            return Ok(probe(op));
        }
        let size = self.plan.get("disk_identity")
            .and_then(|i| vu(i, "size_bytes")).unwrap_or(target.size);
        let offset = match self.partition_geometry(target, size, op) {
            Some((off, _)) => off,
            None => {
                if FS_SHRINK_OPS.contains(&vs(op, "op").unwrap_or("")) {
                    vu(op, "from_offset").unwrap_or(0)
                } else {
                    vu(op, "to_offset").unwrap_or(0)
                }
            }
        };
        let boot = target.read_exact(offset, 512)?;
        if &boot[3..11] != b"NTFS    " {
            return Ok(None);
        }
        let total_sectors = le_u64(&boot, 0x28);
        if total_sectors == 0 {
            return Ok(None);
        }
        Ok(Some(total_sectors * self.sector))
    }

    fn fs_size_ok(&self, observed: Option<u64>, to_size: u64) -> bool {
        observed.map(|v| {
            v + 2 * self.sector >= to_size && v <= to_size + self.sector
        }).unwrap_or(false)
    }

    fn fs_step(&mut self, step: &Step, target: &mut Target, size: u64,
               journal: &mut Journal, is_device: bool, ctx: &mut Ctx)
        -> EResult<Value>
    {
        let op = step.op.clone().unwrap_or(Value::Null);
        let tag = format!("{}:{}", step.kind, vs(&op, "ref").unwrap_or(""));
        let done_type = if step.kind == "fs_shrink" {
            "FS_SHRINK_OBSERVED"
        } else {
            "FS_EXTEND_OBSERVED"
        };
        let tag_val = s(&tag);
        let to_size = vu(&op, "to_size").unwrap_or(0);
        if journal.has(done_type, &[("step", &tag_val)]) {
            if is_device {
                if step.kind == "fs_shrink" {
                    let cur = self.partition_geometry(target, size, &op);
                    if cur.map(|(_, sz)| sz) != Some(to_size) {
                        return Err(format!(
                            "{}: recorded shrink no longer matches \
                             partition geometry {:?}; refusing to skip",
                            tag, cur));
                    }
                }
                let observed = self.probe_fs_size(target, &op, ctx)?;
                if !self.fs_size_ok(observed, to_size) {
                    return Err(format!(
                        "{}: recorded filesystem size {:?} does not verify \
                         planned size {}; refusing to skip", tag, observed,
                        to_size));
                }
            }
            return Ok(o(vec![("already_done", Value::Bool(true))]));
        }
        let had_intent = journal.has("FS_INTENT", &[("step", &tag_val)]);
        if is_device && step.kind == "fs_shrink" {
            // Reconcile a previous intent whose observation was lost.
            let cur = self.partition_geometry(target, size, &op);
            if cur.map(|(_, sz)| sz) == Some(to_size) {
                let observed = self.probe_fs_size(target, &op, ctx)?;
                if !self.fs_size_ok(observed, to_size) {
                    return Err(format!(
                        "{}: partition is shrunk but filesystem did not \
                         shrink to {} (observed {:?}); refusing to record \
                         recovery", tag, to_size, observed));
                }
                let fp = parse_gpt_target(target, size, self.sector,
                                          "primary")?.fingerprint();
                journal.append(done_type, vec![
                    ("step", s(&tag)), ("via", s("diskpart")),
                    ("recovered", Value::Bool(true)),
                    ("fs_size_bytes", n(observed.unwrap_or(0))),
                    ("table_fingerprint", s(&fp))])?;
                return Ok(o(vec![("done", Value::Bool(true)),
                                 ("recovered", Value::Bool(true)),
                                 ("fs_size_bytes",
                                  n(observed.unwrap_or(0)))]));
            }
            if let Some((_, cur_size)) = cur {
                if cur_size != vu(&op, "from_size").unwrap_or(0) {
                    return Err(format!(
                        "{}: partition size {} is neither planned \
                         from_size {:?} nor to_size {}; inconsistent \
                         external state, stopping", tag, cur_size,
                        vu(&op, "from_size"), to_size));
                }
            }
        }
        if step.kind == "fs_extend" && had_intent {
            let observed = if is_device || ctx.probe.is_some() {
                self.probe_fs_size(target, &op, ctx)?
            } else {
                None
            };
            if self.fs_size_ok(observed, to_size) {
                let fp = parse_gpt_target(target, size, self.sector,
                                          "primary")?.fingerprint();
                journal.append(done_type, vec![
                    ("step", s(&tag)), ("via", s("probe")),
                    ("recovered", Value::Bool(true)),
                    ("fs_size_bytes", n(observed.unwrap_or(0))),
                    ("table_fingerprint", s(&fp))])?;
                return Ok(o(vec![("done", Value::Bool(true)),
                                 ("recovered", Value::Bool(true)),
                                 ("fs_size_bytes",
                                  n(observed.unwrap_or(0)))]));
            }
        }
        if !had_intent {
            journal.append("FS_INTENT", vec![
                ("step", s(&tag)),
                ("op", s(vs(&op, "op").unwrap_or(""))),
                ("partition", Value::Int(vi(&op, "partition").unwrap_or(-1))),
                ("unique_guid", op.get("unique_guid").cloned()
                    .unwrap_or(Value::Null)),
                ("from_size", n(vu(&op, "from_size").unwrap_or(0))),
                ("to_size", n(to_size)),
            ])?;
        }
        (ctx.hook)("before_fs_step", &o(vec![("step", s(&tag))]))?;
        if is_device {
            let runner = ctx.runner.as_mut().ok_or(
                "device target requires a diskpart_runner for filesystem \
                 steps")?;
            let cur_part_number = self.current_disk.find_current(&op)
                .map(|p| p.number)
                .ok_or_else(|| format!(
                    "{}: partition GUID {:?} not found on the \
                     identity-verified current disk; refusing to give \
                     diskpart a guessed number", tag,
                    vs(&op, "unique_guid")))?;
            let mut script_op = op.clone();
            set_field(&mut script_op, "partition",
                      Value::Int(cur_part_number));
            let script_plan = o(vec![
                ("ops", Value::Arr(vec![script_op])),
                ("plan_id", self.plan.get("plan_id").cloned()
                    .unwrap_or(Value::Null)),
                ("disk_identity", self.plan.get("disk_identity").cloned()
                    .unwrap_or(Value::Null)),
            ]);
            let script = diskpart_fs_script(&script_plan,
                                            self.current_disk.number)?;
            println!("--- diskpart script ---\n{}", script);
            let out = runner(&script)?;
            let table = parse_gpt_target(target, size, self.sector,
                                         "primary")?;
            if step.kind == "fs_shrink" {
                let cur = self.partition_geometry(target, size, &op);
                if cur.map(|(_, sz)| sz) != Some(to_size) {
                    return Err(format!(
                        "{}: diskpart shrink did not achieve planned size \
                         {} (observed {:?}); refusing to copy a truncated \
                         range. diskpart output tail: {}", tag, to_size,
                        cur, tail_chars(&out, 300)));
                }
                let observed = self.probe_fs_size(target, &op, ctx)?;
                if !self.fs_size_ok(observed, to_size) {
                    return Err(format!(
                        "{}: filesystem did not shrink to {} (observed fs \
                         size {:?}); NOT recording OBSERVED or starting a \
                         raw copy. diskpart output tail: {}", tag, to_size,
                        observed, tail_chars(&out, 300)));
                }
                journal.append(done_type, vec![
                    ("step", s(&tag)), ("via", s("diskpart")),
                    ("fs_size_bytes", n(observed.unwrap_or(0))),
                    ("table_fingerprint", s(&table.fingerprint())),
                    ("output_tail", s(&tail_chars(&out, 500)))])?;
                (ctx.hook)("after_fs_step", &o(vec![("step", s(&tag))]))?;
                return Ok(o(vec![("done", Value::Bool(true)),
                                 ("via", s("diskpart")),
                                 ("fs_size_bytes",
                                  n(observed.unwrap_or(0)))]));
            } else {
                let observed = self.probe_fs_size(target, &op, ctx)?;
                if !self.fs_size_ok(observed, to_size) {
                    return Err(format!(
                        "{}: filesystem did not extend to {} (observed fs \
                         size {:?}); NOT recording OBSERVED/COMPLETE. Fix \
                         the cause and resume — re-entry probes before \
                         re-running diskpart. diskpart output tail: {}",
                        tag, to_size, observed, tail_chars(&out, 300)));
                }
                journal.append(done_type, vec![
                    ("step", s(&tag)), ("via", s("diskpart")),
                    ("fs_size_bytes", n(observed.unwrap_or(0))),
                    ("table_fingerprint", s(&table.fingerprint())),
                    ("output_tail", s(&tail_chars(&out, 500)))])?;
                (ctx.hook)("after_fs_step", &o(vec![("step", s(&tag))]))?;
                return Ok(o(vec![("done", Value::Bool(true)),
                                 ("via", s("diskpart")),
                                 ("fs_size_bytes",
                                  n(observed.unwrap_or(0)))]));
            }
        } else if ctx.probe.is_some() && step.kind == "fs_extend" {
            let observed = self.probe_fs_size(target, &op, ctx)?;
            if !self.fs_size_ok(observed, to_size) {
                return Err(format!(
                    "{}: filesystem did not extend to {} (observed fs size \
                     {:?}); NOT recording OBSERVED/COMPLETE", tag, to_size,
                    observed));
            }
            journal.append(done_type, vec![
                ("step", s(&tag)), ("via", s("image-probe")),
                ("fs_size_bytes", n(observed.unwrap_or(0)))])?;
        } else {
            journal.append(done_type, vec![
                ("step", s(&tag)), ("via", s("image-simulated")),
                ("note", s("no real filesystem on virtual image; payload \
                            range copy is the verified part"))])?;
        }
        (ctx.hook)("after_fs_step", &o(vec![("step", s(&tag))]))?;
        Ok(o(vec![("done", Value::Bool(true)),
                  ("via", s(if is_device { "diskpart" } else { "image" }))]))
    }

    fn derived_intermediate_fingerprints(&self, journal: &Journal,
                                         snap: &Value, size: u64)
        -> EResult<BTreeSet<String>>
    {
        let mut fps = BTreeSet::new();
        let shrink_val = s("shrink_left");
        let intents = journal.find("FS_INTENT", &[("op", &shrink_val)]);
        if intents.is_empty() {
            return Ok(fps);
        }
        let base = self.table_from_snapshot(snap, size)?;
        let ops_by_ref: BTreeMap<String, Value> = varr(&self.plan, "ops")
            .iter().map(|op| (vs(op, "ref").unwrap_or("").to_string(),
                              op.clone())).collect();
        let mut entries = base.entries.clone();
        for rec in &intents {
            let mut guid = norm_guid(vs(rec, "unique_guid"))
                .unwrap_or_default();
            if guid.is_empty() {
                let tag = vs(rec, "step").unwrap_or("");
                let ref_name = tag.split_once(':').map(|(_, r)| r)
                    .unwrap_or("");
                guid = ops_by_ref.get(ref_name)
                    .and_then(|op| norm_guid(vs(op, "unique_guid")))
                    .unwrap_or_default();
            }
            let to_size = vu(rec, "to_size").unwrap_or(0);
            if guid.is_empty() || to_size == 0 || to_size % self.sector != 0 {
                continue;
            }
            let mut changed = false;
            for e in entries.iter_mut() {
                if e.unique_guid == guid {
                    e.last_lba = e.first_lba + to_size / self.sector - 1;
                    changed = true;
                }
            }
            if !changed {
                continue;
            }
            let table = GptTable {
                disk_guid: base.disk_guid.clone(),
                entries: entries.clone(),
                sector_size: self.sector,
                entry_count: base.entry_count,
                entry_size: base.entry_size,
                first_usable_lba: base.first_usable_lba,
                last_usable_lba: base.last_usable_lba,
                disk_size_bytes: size,
                disk_signature: base.disk_signature,
                protective_mbr_bytes: base.protective_mbr_bytes.clone(),
            };
            fps.insert(table.fingerprint());
        }
        Ok(fps)
    }

    fn pre_copy_signature_check(&self, target: &mut Target, op: &Value,
                                is_device: bool) -> EResult<()> {
        if !vs(op, "fs").map(|f| f.eq_ignore_ascii_case("NTFS"))
            .unwrap_or(false) {
            return Ok(());
        }
        let boot = target.read_exact(vu(op, "copy_src").unwrap_or(0), 512)?;
        let oem = &boot[3..11];
        if oem == b"-FVE-FS-" {
            if !self.gates.allow_suspended_bitlocker {
                return Err(format!(
                    "{}: source is a BitLocker (-FVE-FS-) volume and \
                     suspended-BitLocker relocation was not explicitly \
                     allowed; refusing BEFORE copy (decrypt fully, or \
                     suspend + acknowledge with recovery key in hand)",
                    vs(op, "ref").unwrap_or("")));
            }
            return Ok(());
        }
        if oem != b"NTFS    " && is_device {
            return Err(format!(
                "{}: NTFS boot signature missing at source on a real \
                 device (OEM {:?}); refusing BEFORE copy — filesystem \
                 state does not match the plan",
                vs(op, "ref").unwrap_or(""),
                String::from_utf8_lossy(oem)));
        }
        Ok(())
    }

    fn ntfs_verify(&self, step: &Step, target: &mut Target,
                   journal: &mut Journal, is_device: bool)
        -> EResult<Value>
    {
        let op = step.op.clone().unwrap_or(Value::Null);
        if !vs(&op, "fs").map(|f| f.eq_ignore_ascii_case("NTFS"))
            .unwrap_or(false) {
            return Ok(o(vec![("skipped",
                              s(&format!("fs={:?}", vs(&op, "fs"))))]));
        }
        let boot = target.read_exact(vu(&op, "to_offset").unwrap_or(0), 512)?;
        let oem = &boot[3..11];
        if oem == b"-FVE-FS-" {
            if !self.gates.allow_suspended_bitlocker {
                return Err(format!(
                    "{}: BitLocker (-FVE-FS-) volume at destination but \
                     suspended-BitLocker relocation was not explicitly \
                     allowed; refusing to publish the final table",
                    vs(&op, "ref").unwrap_or("")));
            }
            let result = o(vec![("oem", s("-FVE-FS-")),
                                ("bitlocker_suspended", Value::Bool(true))]);
            journal.append("NTFS_VERIFY", vec![
                ("ref", s(vs(&op, "ref").unwrap_or(""))),
                ("oem", s("-FVE-FS-")),
                ("bitlocker_suspended", Value::Bool(true))])?;
            return Ok(result);
        }
        if oem != b"NTFS    " {
            if is_device {
                return Err(format!(
                    "{}: NTFS boot signature missing at destination on a \
                     real device; refusing to publish the final table",
                    vs(&op, "ref").unwrap_or("")));
            }
            return Ok(o(vec![("skipped", s("no NTFS boot signature at \
                destination (synthetic payload)"))]));
        }
        let hidden = le_u32(&boot, 0x1C) as u64;
        let total_sectors = le_u64(&boot, 0x28);
        let expected_hidden = vu(&op, "to_offset").unwrap_or(0) / self.sector;
        if is_device && total_sectors * self.sector
            > vu(&op, "to_size").unwrap_or(0) + self.sector {
            return Err(format!(
                "{}: NTFS total sectors declare {} bytes, larger than the \
                 {}-byte partition; filesystem was not shrunk to fit, \
                 refusing", vs(&op, "ref").unwrap_or(""),
                total_sectors * self.sector, vu(&op, "to_size").unwrap_or(0)));
        }
        let result = o(vec![
            ("oem", s("NTFS")),
            ("hidden_sectors", n(hidden)),
            ("expected_hidden_sectors", n(expected_hidden)),
            ("total_sectors", n(total_sectors)),
            ("hidden_matches", Value::Bool(hidden == expected_hidden)),
        ]);
        journal.append("NTFS_VERIFY", vec![
            ("ref", s(vs(&op, "ref").unwrap_or(""))),
            ("oem", s("NTFS")),
            ("hidden_sectors", n(hidden)),
            ("expected_hidden_sectors", n(expected_hidden)),
            ("total_sectors", n(total_sectors)),
            ("hidden_matches", Value::Bool(hidden == expected_hidden)),
        ])?;
        Ok(result)
    }

    fn write_table(&self, target: &mut Target, size: u64,
                   journal: &mut Journal, initial_table: &GptTable,
                   final_table: &GptTable, ctx: &mut Ctx)
        -> EResult<Value>
    {
        let new_fp = final_table.fingerprint();
        let new_fp_val = s(&new_fp);
        if journal.has("TABLE_COMMIT", &[("new_fingerprint", &new_fp_val)]) {
            let health = check_gpt_target(target, size, self.sector);
            let fp_of = |which: &str| health.get(which)
                .and_then(|r| vs(r, "fingerprint")).map(|t| t.to_string());
            if !vb(&health, "ok")
                || fp_of("primary").as_deref() != Some(new_fp.as_str())
                || fp_of("backup").as_deref() != Some(new_fp.as_str()) {
                return Err(format!("TABLE_COMMIT recorded but current GPT \
                                    is not the committed final table: {}",
                                   health.to_string_compact()));
            }
            return Ok(o(vec![("already_done", Value::Bool(true))]));
        }
        if !journal.has("TABLE_INTENT", &[("new_fingerprint", &new_fp_val)]) {
            journal.append("TABLE_INTENT", vec![
                ("old_fingerprint", s(&initial_table.fingerprint())),
                ("new_fingerprint", s(&new_fp))])?;
        }
        (ctx.hook)("before_table_write", &o(vec![]))?;
        write_gpt_target(target, final_table, &mut ctx.hook)?;
        let health = check_gpt_target(target, size, self.sector);
        if !vb(&health, "ok")
            || health.get("primary").and_then(|r| vs(r, "fingerprint"))
                != Some(new_fp.as_str()) {
            return Err(format!("GPT transition verification failed: {}",
                               health.to_string_compact()));
        }
        journal.append("TABLE_COMMIT",
                       vec![("new_fingerprint", s(&new_fp))])?;
        Ok(o(vec![("fingerprint", s(&new_fp))]))
    }

    // -- table snapshot / rollback -----------------------------------------
    fn snapshot_path(&self) -> String {
        format!("{}.tablebak", self.journal_path)
    }

    fn snapshot_table(&self, target: &mut Target, table: &GptTable)
        -> EResult<String>
    {
        let mut regions: Vec<(String, Value)> = Vec::new();
        for (name, offset, data) in table.regions()? {
            let exact = target.read_exact(offset, data.len())?;
            regions.push((name.to_string(), o(vec![
                ("offset", n(offset)),
                ("length", n(data.len() as u64)),
                ("data_b64", s(&b64_encode(&exact))),
            ])));
        }
        let entries: Vec<Value> = table.entries.iter().map(|e| o(vec![
            ("index", Value::Int(e.index as i64)),
            ("type_guid", s(&e.type_guid)),
            ("unique_guid", s(&e.unique_guid)),
            ("first_lba", n(e.first_lba)),
            ("last_lba", n(e.last_lba)),
            ("attributes", n(e.attributes)),
            ("name", s(&e.name)),
            ("offset", n(e.offset(self.sector))),
            ("size", n(e.size(self.sector))),
        ])).collect();
        let snap = o(vec![
            ("fingerprint", s(&table.fingerprint())),
            ("disk_guid", s(&table.disk_guid)),
            ("sector", n(self.sector)),
            ("entry_count", Value::Int(table.entry_count as i64)),
            ("entry_size", Value::Int(table.entry_size as i64)),
            ("first_usable_lba", n(table.first_usable_lba)),
            ("last_usable_lba", n(table.last_usable_lba)),
            ("entries", Value::Arr(entries)),
            ("disk_signature", Value::Int(table.disk_signature as i64)),
            ("protective_mbr_b64", match &table.protective_mbr_bytes {
                Some(bytes) => s(&b64_encode(bytes)),
                None => Value::Null,
            }),
            ("regions", Value::Obj(regions)),
        ]);
        let blob = py_dumps_sorted(&snap, true);
        let tmp = format!("{}.tmp", self.snapshot_path());
        {
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(blob.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp, self.snapshot_path()).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            if let Some(parent) = Path::new(&self.snapshot_path()).parent() {
                if let Ok(dir) = fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        Ok(sha256_hex(blob.as_bytes()))
    }

    fn load_snapshot(&self, journal: Option<&Journal>) -> EResult<Value> {
        let path = self.snapshot_path();
        if !Path::new(&path).exists() {
            return Err("table snapshot missing; cannot resume safely".into());
        }
        let blob = fs::read(&path).map_err(|e| e.to_string())?;
        if let Some(journal) = journal {
            let plan_recs = journal.find_type("PLAN");
            let expected = plan_recs.first()
                .and_then(|r| vs(r, "snapshot_sha256"));
            if let Some(expected) = expected {
                if sha256_hex(&blob) != expected {
                    return Err("table snapshot digest does not match \
                                journal PLAN record; stale or tampered \
                                snapshot, stopping".into());
                }
            }
        }
        crate::json::parse(&String::from_utf8_lossy(&blob))
    }

    fn table_from_snapshot(&self, snap: &Value, size: u64)
        -> EResult<GptTable>
    {
        let entries: Vec<GptEntry> = varr(snap, "entries").iter().map(|e| {
            GptEntry {
                index: vi(e, "index").unwrap_or(0) as usize,
                type_guid: vs(e, "type_guid").unwrap_or("").to_string(),
                unique_guid: vs(e, "unique_guid").unwrap_or("").to_string(),
                first_lba: vu(e, "first_lba").unwrap_or(0),
                last_lba: vu(e, "last_lba").unwrap_or(0),
                attributes: vu(e, "attributes").unwrap_or(0),
                name: vs(e, "name").unwrap_or("").to_string(),
            }
        }).collect();
        Ok(GptTable {
            disk_guid: vs(snap, "disk_guid").unwrap_or("").to_string(),
            entries,
            sector_size: vu(snap, "sector").unwrap_or(self.sector),
            entry_count: vi(snap, "entry_count").unwrap_or(128) as usize,
            entry_size: vi(snap, "entry_size").unwrap_or(128) as usize,
            first_usable_lba: vu(snap, "first_usable_lba").unwrap_or(0),
            last_usable_lba: vu(snap, "last_usable_lba").unwrap_or(0),
            disk_size_bytes: size,
            disk_signature: vi(snap, "disk_signature").unwrap_or(0) as u32,
            protective_mbr_bytes: vs(snap, "protective_mbr_b64")
                .map(b64_decode).transpose()?,
        })
    }

    pub fn rollback(&mut self) -> EResult<Value> {
        if self.dry_run {
            return Err("rollback requires dry_run=False".into());
        }
        let plan = self.plan.clone();
        let plan_id = vs(&plan, "plan_id").unwrap_or("").to_string();
        if plan_hash(&plan) != plan_id {
            return Err("plan hash mismatch; refusing rollback".into());
        }
        validate_plan_geometry(&plan, plan.get("disk_identity")
            .and_then(|i| vu(i, "size_bytes")).unwrap_or(0), self.sector,
            None, None)?;
        if !self.gates.confirm {
            return Err("rollback requires confirm=True (same gates as \
                        execution)".into());
        }
        if !self.gates.backup_verified {
            return Err("rollback requires backup_verified=True (same gates \
                        as execution)".into());
        }
        if !self.gates.clean_shutdown_confirmed {
            return Err("rollback requires clean_shutdown_confirmed=True \
                        (same gates as execution)".into());
        }
        let mut journal = Journal::open(&self.journal_path)?;
        let plan_recs = journal.find_type("PLAN");
        if plan_recs.is_empty()
            || vs(&plan_recs[0], "plan_id") != Some(plan_id.as_str()) {
            return Err("journal does not belong to this plan; refusing \
                        rollback (no target writes made)".into());
        }
        let plan_id_val = s(&plan_id);
        if journal.has("ROLLED_BACK", &[("plan_id", &plan_id_val)]) {
            return Ok(o(vec![("rolled_back", Value::Bool(true)),
                             ("already", Value::Bool(true))]));
        }
        if !journal.find_type("TABLE_INTENT").is_empty()
            || !journal.find_type("TABLE_COMMIT").is_empty() {
            return Err("table transition has started; automatic rollback \
                        refused — recover the transition forward or \
                        restore from backup".into());
        }
        if !journal.find_type("COMPLETE").is_empty() {
            return Err("transaction already complete".into());
        }
        let snap = self.load_snapshot(Some(&journal))?;
        if vs(&plan_recs[0], "initial_fingerprint")
            != vs(&snap, "fingerprint") {
            return Err("snapshot/journal fingerprint mismatch; refusing \
                        rollback".into());
        }
        let size_bytes = plan.get("disk_identity")
            .and_then(|i| vu(i, "size_bytes"));
        let mut target = open_target(&self.target_path, self.allow_device,
                                     size_bytes, self.sector)?;
        let is_device = target.is_device;
        let mut ctx = self.take_ctx();
        let result = self.rollback_inner(&mut target, &mut journal, &snap,
                                         &mut ctx);
        if is_device {
            if let Some(safety) = &mut ctx.safety {
                safety.restore();
            }
        }
        self.put_ctx(ctx);
        result
    }

    fn rollback_inner(&mut self, target: &mut Target,
                      journal: &mut Journal, snap: &Value, ctx: &mut Ctx)
        -> EResult<Value>
    {
        let plan = self.plan.clone();
        let plan_id = vs(&plan, "plan_id").unwrap_or("").to_string();
        let size = target.size;
        let is_device = target.is_device;
        if Some(size) != plan.get("disk_identity")
            .and_then(|i| vu(i, "size_bytes")) {
            return Err("target size mismatch; refusing rollback".into());
        }
        self.check_target_binding(is_device)?;
        self.check_journal_independent(is_device)?;
        if let Some((_, sentinel_plan)) =
            self.read_sentinel(target, size, None) {
            if sentinel_plan != plan_id {
                return Err(format!("on-disk sentinel belongs to plan {}; \
                                    refusing rollback of a different \
                                    transaction", sentinel_plan));
            }
        }
        let primary = parse_gpt_target(target, size, self.sector, "primary")
            .map_err(|e| format!("primary GPT unreadable ({}); refusing \
                                  automatic rollback — assess manually", e))?;
        let mut known: BTreeSet<String> = [vs(snap, "fingerprint")
            .unwrap_or("").to_string()].into_iter().collect();
        known.extend(self.derived_intermediate_fingerprints(
            journal, snap, size)?);
        for rec in journal.find_type("FS_SHRINK_OBSERVED") {
            if let Some(fp) = vs(&rec, "table_fingerprint") {
                known.insert(fp.to_string());
            }
        }
        if !known.contains(&primary.fingerprint()) {
            return Err("on-disk GPT matches neither the initial nor a \
                        planned intermediate state; refusing automatic \
                        rollback — assess manually".into());
        }
        for op in varr(&plan, "ops") {
            if vs(op, "op") != Some("shrink_left") {
                continue;
            }
            let cur = self.partition_geometry(target, size, op);
            let shrunk_on_disk = cur.map(|(_, sz)| sz)
                == vu(op, "to_size");
            let observed_diskpart = journal
                .find_type("FS_SHRINK_OBSERVED").iter()
                .any(|r| vs(r, "via") == Some("diskpart"));
            if is_device && shrunk_on_disk {
                return Err(format!(
                    "donor {} is actually shrunk on disk (partition size \
                     {:?}); automatic rollback cannot un-shrink NTFS \
                     metadata and is refused — resume forward or restore \
                     backup", vs(op, "ref").unwrap_or(""),
                    cur.map(|(_, sz)| sz)));
            }
            if is_device && observed_diskpart && !shrunk_on_disk {
                let mut probe_op = op.clone();
                set_field(&mut probe_op, "to_offset",
                          n(vu(op, "from_offset").unwrap_or(0)));
                let probe = self.probe_fs_size(target, &probe_op, ctx)?;
                if probe.map(|v| v + 2 * self.sector
                             < vu(op, "from_size").unwrap_or(0))
                    .unwrap_or(true) {
                    return Err(format!(
                        "journal records a real shrink of {} but on-disk \
                         geometry/fs size ({:?}, probe {:?}) cannot prove \
                         the filesystem is un-shrunk; refusing automatic \
                         rollback", vs(op, "ref").unwrap_or(""), cur,
                        probe));
                }
            }
        }
        for op in varr(&plan, "ops") {
            if !matches!(vs(op, "op"), Some("shrink_left") | Some("move")) {
                continue;
            }
            let op_id = format!("copy:{}:{}->{}",
                                vs(op, "ref").unwrap_or(""),
                                vu(op, "copy_src").unwrap_or(0),
                                vu(op, "copy_dst").unwrap_or(0));
            let op_val = s(&op_id);
            if journal.has("OP_BEGIN", &[("op", &op_val)])
                && !journal.has("OP_COMMIT", &[("op", &op_val)]) {
                return Err(format!("{} partially copied; rollback refused \
                                    — resume forward to a verified state \
                                    first", op_id));
            }
        }
        self.require_device_safety(is_device, ctx)?;
        if is_device {
            let safety = ctx.safety.as_mut()
                .ok_or("volume safety provider missing")?;
            safety.prepare()?;
            safety.lock_dismount()?;
        }
        // Direction record: only now, after every check passed.
        let plan_id_val = s(&plan_id);
        if !journal.has("ROLLBACK_INTENT", &[("plan_id", &plan_id_val)])
            && !journal.has("ROLLBACK_STARTED", &[("plan_id", &plan_id_val)]) {
            journal.append("ROLLBACK_INTENT",
                           vec![("plan_id", s(&plan_id))])?;
        }
        (ctx.hook)("after_rollback_intent", &o(vec![]))?;
        let mut engine = CopyEngine::new();
        let copy_ops: Vec<Value> = varr(&plan, "ops").iter()
            .filter(|op| matches!(vs(op, "op"),
                                  Some("shrink_left") | Some("move")))
            .cloned().collect();
        for op in copy_ops.iter().rev() {
            let op_id = format!("copy:{}:{}->{}",
                                vs(op, "ref").unwrap_or(""),
                                vu(op, "copy_src").unwrap_or(0),
                                vu(op, "copy_dst").unwrap_or(0));
            let op_val = s(&op_id);
            if !journal.has("OP_BEGIN", &[("op", &op_val)]) {
                continue;
            }
            let rev_id = format!("rollback:{}:{}->{}:{}",
                                 vs(op, "ref").unwrap_or(""),
                                 vu(op, "copy_dst").unwrap_or(0),
                                 vu(op, "copy_src").unwrap_or(0),
                                 vu(op, "copy_length").unwrap_or(0));
            let rev_val = s(&rev_id);
            if journal.has("ROLLBACK_OP_COMMIT", &[("op", &rev_val)]) {
                continue;
            }
            let begin = journal.find("OP_BEGIN", &[("op", &op_val)])
                .into_iter().next().ok_or("OP_BEGIN missing")?;
            if !journal.has("BLOCK_INTENT", &[("op", &rev_val)]) {
                if target.range_hash(vu(op, "copy_dst").unwrap_or(0),
                                     vu(op, "copy_length").unwrap_or(0))?
                    != vs(&begin, "range_sha256").unwrap_or("") {
                    return Err(format!(
                        "rollback source for {} no longer matches forward \
                         copy hash; refusing to overwrite original range",
                        vs(op, "ref").unwrap_or("")));
                }
            }
            engine.copy_range(target, journal, &mut ctx.hook, &rev_id,
                              vu(op, "copy_dst").unwrap_or(0),
                              vu(op, "copy_src").unwrap_or(0),
                              vu(op, "copy_length").unwrap_or(0),
                              self.sector)?;
            if target.range_hash(vu(op, "copy_src").unwrap_or(0),
                                 vu(op, "copy_length").unwrap_or(0))?
                != vs(&begin, "range_sha256").unwrap_or("") {
                return Err(format!("rollback of {} failed hash check",
                                   vs(op, "ref").unwrap_or("")));
            }
            journal.append("ROLLBACK_OP_COMMIT", vec![("op", s(&rev_id))])?;
            (ctx.hook)("after_rollback_op", &o(vec![("op", s(&rev_id))]))?;
        }
        for name in ["backup_entries", "backup_header", "primary_entries",
                     "primary_header", "protective_mbr"] {
            let region = snap.get("regions").and_then(|r| r.get(name))
                .ok_or_else(|| format!("snapshot region {} missing", name))?;
            let data = b64_decode(vs(region, "data_b64").unwrap_or(""))?;
            target.write_exact(vu(region, "offset").unwrap_or(0), &data)?;
        }
        let health = check_gpt_target(target, size, self.sector);
        if !vb(&health, "ok")
            || health.get("primary").and_then(|r| vs(r, "fingerprint"))
                != vs(snap, "fingerprint") {
            return Err(format!("rollback table verify failed: {}",
                               health.to_string_compact()));
        }
        if !journal.has("ROLLBACK_TABLE_RESTORED",
                        &[("plan_id", &plan_id_val)]) {
            journal.append("ROLLBACK_TABLE_RESTORED", vec![
                ("plan_id", s(&plan_id)),
                ("fingerprint", s(vs(snap, "fingerprint").unwrap_or("")))])?;
        }
        journal.append("ROLLED_BACK", vec![("plan_id", s(&plan_id))])?;
        self.clear_sentinel(target, size, None)?;
        Ok(o(vec![
            ("rolled_back", Value::Bool(true)),
            ("fingerprint", s(vs(snap, "fingerprint").unwrap_or(""))),
        ]))
    }
}

fn absolute_path(path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    }
}

// ---------------------------------------------------------------------------
// Windows volume safety + disk identity re-resolution (WinPE)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win32 {
    #![allow(non_snake_case)]
    pub type Handle = isize;
    extern "system" {
        pub fn CreateFileW(name: *const u16, access: u32, share: u32,
                           security: *mut std::ffi::c_void,
                           disposition: u32, flags: u32,
                           template: Handle) -> Handle;
        pub fn DeviceIoControl(device: Handle, code: u32,
                               in_buf: *mut std::ffi::c_void, in_len: u32,
                               out_buf: *mut std::ffi::c_void, out_len: u32,
                               returned: *mut u32,
                               overlapped: *mut std::ffi::c_void) -> i32;
        pub fn CloseHandle(handle: Handle) -> i32;
        pub fn GetLastError() -> u32;
        pub fn FindFirstVolumeW(name: *mut u16, len: u32) -> Handle;
        pub fn FindNextVolumeW(find: Handle, name: *mut u16, len: u32)
            -> i32;
        pub fn FindVolumeClose(find: Handle) -> i32;
        pub fn GetVolumePathNamesForVolumeNameW(
            volume: *const u16, paths: *mut u16, len: u32,
            returned_len: *mut u32) -> i32;
        pub fn DeleteVolumeMountPointW(mount: *const u16) -> i32;
        pub fn SetVolumeMountPointW(mount: *const u16, volume: *const u16)
            -> i32;
    }
    pub fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }
    pub fn last_error() -> u32 {
        unsafe { GetLastError() }
    }
    pub fn ioctl(handle: Handle, code: u32, in_buf: Option<&[u8]>,
                 out_buf: Option<&mut [u8]>) -> (bool, u32) {
        let mut returned: u32 = 0;
        let (in_ptr, in_len) = match in_buf {
            Some(b) => (b.as_ptr() as *mut std::ffi::c_void, b.len() as u32),
            None => (std::ptr::null_mut(), 0),
        };
        let (out_ptr, out_len) = match out_buf {
            Some(b) => (b.as_mut_ptr() as *mut std::ffi::c_void,
                        b.len() as u32),
            None => (std::ptr::null_mut(), 0),
        };
        let ok = unsafe {
            DeviceIoControl(handle, code, in_ptr, in_len, out_ptr, out_len,
                            &mut returned, std::ptr::null_mut())
        };
        (ok != 0, returned)
    }
    pub fn open(path: &str, access: u32) -> Result<Handle, String> {
        let w = wide(path);
        let handle = unsafe {
            CreateFileW(w.as_ptr(), access, 0x1 | 0x2, std::ptr::null_mut(),
                        3, 0, 0)
        };
        if handle == -1 || handle == 0 {
            return Err(format!("CreateFileW {} failed, Win32 error {}",
                               path, last_error()));
        }
        Ok(handle)
    }
}

/// WindowsVolumeSafety: see trait docs. Windows/WinPE only.
pub struct WindowsVolumeSafety {
    pub disk_number: i64,
    runner: Option<DiskpartRunner>,
    #[cfg(windows)]
    locked: Vec<(String, isize)>,
    automount_disabled: bool,
}

impl WindowsVolumeSafety {
    pub fn new(disk_number: i64, runner: Option<DiskpartRunner>)
        -> EResult<WindowsVolumeSafety>
    {
        if !cfg!(windows) {
            return Err("WindowsVolumeSafety requires Windows/WinPE".into());
        }
        Ok(WindowsVolumeSafety {
            disk_number, runner,
            #[cfg(windows)]
            locked: Vec::new(),
            automount_disabled: false,
        })
    }
    fn diskpart(&mut self, script: &str) -> EResult<String> {
        match &mut self.runner {
            Some(runner) => runner(script),
            None => default_diskpart_runner()(script),
        }
    }
}

#[cfg(windows)]
impl WindowsVolumeSafety {
    fn mount_points(&self, guid_path: &str) -> Vec<String> {
        let w = win32::wide(guid_path);
        let mut buf = vec![0u16; 1024];
        let mut need: u32 = 0;
        let ok = unsafe {
            win32::GetVolumePathNamesForVolumeNameW(
                w.as_ptr(), buf.as_mut_ptr(), 1024, &mut need)
        };
        if ok == 0 {
            return Vec::new();
        }
        let used = (need as usize).min(buf.len());
        String::from_utf16_lossy(&buf[..used])
            .split('\0').filter(|p| !p.is_empty())
            .map(|p| p.to_string()).collect()
    }
    fn open_volume(&self, guid_path: &str, write: bool)
        -> EResult<win32::Handle>
    {
        let access = 0x8000_0000u32 | if write { 0x4000_0000 } else { 0 };
        win32::open(guid_path.trim_end_matches('\\'), access)
            .map_err(|e| format!("volume safety: {}", e))
    }
    fn volume_extents(&self, guid_path: &str) -> Vec<(i64, u64, u64)> {
        let handle = match self.open_volume(guid_path, false) {
            Ok(h) => h,
            Err(_) => return Vec::new(),
        };
        let mut out = vec![0u8; 4096];
        let (ok, _) = win32::ioctl(handle, 0x0056_0000, None, Some(&mut out));
        unsafe { win32::CloseHandle(handle) };
        if !ok {
            return Vec::new();
        }
        let count = le_u32(&out, 0) as usize;
        let mut extents = Vec::new();
        for i in 0..count {
            let base = 8 + i * 24;
            if base + 24 > out.len() {
                break;
            }
            extents.push((le_u32(&out, base) as i64,
                          le_u64(&out, base + 8),
                          le_u64(&out, base + 16)));
        }
        extents
    }
    fn unlock_all(&mut self) {
        for (guid_path, handle) in std::mem::take(&mut self.locked) {
            win32::ioctl(handle, 0x0009_001C, None, None);
            unsafe { win32::CloseHandle(handle) };
            println!("volume safety: unlocked {}", guid_path);
        }
    }
}

#[cfg(windows)]
impl VolumeSafety for WindowsVolumeSafety {
    fn volumes(&mut self) -> EResult<Vec<VolumeInfo>> {
        let mut buf = vec![0u16; 260];
        let find = unsafe { win32::FindFirstVolumeW(buf.as_mut_ptr(), 260) };
        if find == -1 || find == 0 {
            return Err(format!("volume safety: FindFirstVolumeW failed, \
                                Win32 error {}", win32::last_error()));
        }
        let mut guid_paths = Vec::new();
        loop {
            let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
            guid_paths.push(String::from_utf16_lossy(&buf[..end]));
            let more = unsafe {
                win32::FindNextVolumeW(find, buf.as_mut_ptr(), 260)
            };
            if more == 0 {
                break;
            }
        }
        unsafe { win32::FindVolumeClose(find) };
        let mut result = Vec::new();
        for guid_path in guid_paths {
            let extents = self.volume_extents(&guid_path);
            if !extents.iter().any(|(d, _, _)| *d == self.disk_number) {
                continue;
            }
            result.push(VolumeInfo {
                mount_points: self.mount_points(&guid_path),
                guid_path, extents,
            });
        }
        Ok(result)
    }

    fn prepare(&mut self) -> EResult<()> {
        let out = self.diskpart("automount disable\r\n")?;
        self.automount_disabled = true;
        println!("volume safety: automount disabled: {}",
                 tail_chars(out.trim(), 200));
        for vol in self.volumes()? {
            for mp in &vol.mount_points {
                if mp.len() == 3 && mp.as_bytes()[1] == b':' {
                    let w = win32::wide(mp);
                    if unsafe { win32::DeleteVolumeMountPointW(w.as_ptr()) }
                        == 0 {
                        return Err(format!(
                            "volume safety: DeleteVolumeMountPointW {} \
                             failed, Win32 error {}", mp,
                            win32::last_error()));
                    }
                    println!("volume safety: removed letter {} from {}", mp,
                             vol.guid_path);
                }
            }
        }
        let vols = self.volumes()?;
        println!("volume safety: prepare done, target volumes: {:?}",
                 vols.iter().map(|v| (&v.guid_path, &v.extents))
                     .collect::<Vec<_>>());
        Ok(())
    }

    fn lock_dismount(&mut self) -> EResult<()> {
        if !self.locked.is_empty() {
            return Ok(());
        }
        let vols = self.volumes()?;
        if vols.is_empty() {
            return Err(format!(
                "volume safety: no volumes found on disk {}; refusing raw \
                 copy without exclusive ownership evidence",
                self.disk_number));
        }
        let result = (|| -> EResult<()> {
            for vol in &vols {
                let handle = self.open_volume(&vol.guid_path, true)?;
                self.locked.push((vol.guid_path.clone(), handle));
                for (code, name) in [(0x0009_0018u32, "FSCTL_LOCK_VOLUME"),
                                     (0x0009_0020, "FSCTL_DISMOUNT_VOLUME")] {
                    let (ok, _) = win32::ioctl(handle, code, None, None);
                    if !ok {
                        return Err(format!(
                            "volume safety: {} {} failed, Win32 error {} \
                             (open handles on the volume? refusing raw \
                             copy)", name, vol.guid_path,
                            win32::last_error()));
                    }
                }
                println!("volume safety: locked+dismounted {} extents={:?}",
                         vol.guid_path, vol.extents);
            }
            Ok(())
        })();
        if result.is_err() {
            self.unlock_all();
        }
        result
    }

    fn unlock_rescan(&mut self, expected_offsets: Option<&[u64]>)
        -> EResult<()>
    {
        self.unlock_all();
        // Force Windows to re-read the partition table before any volume
        // remounts (stale-extent remount corrupts moved partitions;
        // observed in WinPE physical validation 2026-12-17). Automount
        // must also come back before rescan or diskpart "extend
        // filesystem" fails with "no volume selected".
        let path = format!("\\\\.\\PhysicalDrive{}", self.disk_number);
        if let Ok(handle) = win32::open(&path, 0x8000_0000 | 0x4000_0000) {
            let (ok, _) = win32::ioctl(handle, 0x0007_0140, None, None);
            println!("volume safety: IOCTL_DISK_UPDATE_PROPERTIES ok={}", ok);
            unsafe { win32::CloseHandle(handle) };
        }
        let out = self.diskpart(
            "automount scrub\r\nautomount enable\r\nrescan\r\n")?;
        self.automount_disabled = false;
        println!("volume safety: rescan after GPT transition: {}",
                 tail_chars(out.trim(), 200));
        if let Some(expected) = expected_offsets {
            if !expected.is_empty() {
                let actual: BTreeSet<u64> = self.volumes()?.iter()
                    .flat_map(|v| v.extents.iter().map(|(_, off, _)| *off))
                    .collect();
                let missing: Vec<u64> = expected.iter()
                    .filter(|off| !actual.contains(off)).cloned().collect();
                if !missing.is_empty() {
                    return Err(format!(
                        "volume extents still stale after GPT transition \
                         (expected offsets {:?} not present in {:?}); \
                         refusing to remount/extend in this PE session -- \
                         reboot into WinPE and resume the transaction from \
                         the journal", missing, actual));
                }
            }
        }
        // automount scrub leaves volumes offline/letterless and diskpart
        // refuses "extend filesystem" on an offline volume; assigning a
        // letter onlines it (PE-session letters only).
        for vol in self.volumes()? {
            if vol.mount_points.iter()
                .any(|mp| mp.len() == 3 && mp.as_bytes()[1] == b':') {
                continue;
            }
            for letter in "WXYZQRSTUV".chars() {
                if self.assign_letter(&vol.guid_path,
                                      &format!("{}:", letter)).is_ok() {
                    println!("volume safety: assigned {}: to {} \
                              extents={:?}", letter, vol.guid_path,
                             vol.extents);
                    break;
                }
            }
        }
        Ok(())
    }

    fn restore(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        self.unlock_all();
        if self.automount_disabled {
            match self.diskpart("automount enable\r\nrescan\r\n") {
                Ok(_) => {
                    self.automount_disabled = false;
                    println!("volume safety: automount re-enabled + rescan");
                }
                Err(e) => errors.push(e),
            }
        }
        errors
    }

    fn assign_letter(&mut self, guid_path: &str, letter: &str)
        -> EResult<String>
    {
        let mp = format!("{}\\", letter.trim_end_matches('\\'));
        let w_mp = win32::wide(&mp);
        let w_guid = win32::wide(guid_path);
        if unsafe {
            win32::SetVolumeMountPointW(w_mp.as_ptr(), w_guid.as_ptr())
        } == 0 {
            return Err(format!(
                "volume safety: SetVolumeMountPointW {} -> {} failed, \
                 Win32 error {}", mp, guid_path, win32::last_error()));
        }
        Ok(mp)
    }
}

#[cfg(not(windows))]
impl VolumeSafety for WindowsVolumeSafety {
    fn volumes(&mut self) -> EResult<Vec<VolumeInfo>> {
        Err("WindowsVolumeSafety requires Windows/WinPE".into())
    }
    fn prepare(&mut self) -> EResult<()> {
        Err("WindowsVolumeSafety requires Windows/WinPE".into())
    }
    fn lock_dismount(&mut self) -> EResult<()> {
        Err("WindowsVolumeSafety requires Windows/WinPE".into())
    }
    fn unlock_rescan(&mut self, _e: Option<&[u64]>) -> EResult<()> {
        Err("WindowsVolumeSafety requires Windows/WinPE".into())
    }
    fn restore(&mut self) -> Vec<String> {
        Vec::new()
    }
    fn assign_letter(&mut self, _g: &str, _l: &str) -> EResult<String> {
        Err("WindowsVolumeSafety requires Windows/WinPE".into())
    }
}

/// One scanned physical disk (identity re-resolution evidence).
#[derive(Clone, Debug)]
pub struct ScannedDisk {
    pub number: i64,
    pub size: u64,
    pub serial: Option<String>,
    pub disk_guid: Option<String>,
    pub entries: Vec<GptEntry>,
}

impl ScannedDisk {
    pub fn to_value(&self, sector: u64) -> Value {
        o(vec![
            ("number", Value::Int(self.number)),
            ("size", n(self.size)),
            ("serial", self.serial.as_ref().map(|t| s(t))
                .unwrap_or(Value::Null)),
            ("disk_guid", self.disk_guid.as_ref().map(|t| s(t))
                .unwrap_or(Value::Null)),
            ("entries", Value::Arr(self.entries.iter().map(|e| o(vec![
                ("index", Value::Int(e.index as i64)),
                ("unique_guid", s(&e.unique_guid)),
                ("offset", n(e.offset(sector))),
                ("size", n(e.size(sector))),
                ("name", s(&e.name)),
            ])).collect())),
        ])
    }
}

#[cfg(windows)]
fn disk_size_and_serial(number: i64) -> (Option<u64>, Option<String>) {
    let path = format!("\\\\.\\PhysicalDrive{}", number);
    let handle = match win32::open(&path, 0x8000_0000) {
        Ok(h) => h,
        Err(_) => return (None, None),
    };
    let mut out = [0u8; 8];
    let (ok, _) = win32::ioctl(handle, 0x0007_405C, None, Some(&mut out));
    let size = if ok {
        let v = i64::from_le_bytes(out);
        if v > 0 { Some(v as u64) } else { None }
    } else {
        None
    };
    // STORAGE_PROPERTY_QUERY { PropertyId=0, QueryType=0, Additional[1] }
    let query = [0u8; 12];
    let mut desc = vec![0u8; 1024];
    let (ok, _) = win32::ioctl(handle, 0x002D_1400, Some(&query),
                               Some(&mut desc));
    let mut serial = None;
    if ok {
        println!("storage descriptor disk{}: {}", number,
                 desc[..64].iter().map(|b| format!("{:02x}", b))
                     .collect::<String>());
        let off = le_u32(&desc, 24) as usize;
        if off > 0 && off < desc.len() {
            let end = desc[off..].iter().position(|b| *b == 0)
                .map(|p| off + p).unwrap_or(desc.len());
            serial = Some(String::from_utf8_lossy(&desc[off..end])
                .trim().to_string());
        }
    }
    unsafe { win32::CloseHandle(handle) };
    (size, serial)
}

/// Scan PhysicalDrive0..7: size + serial (IOCTL_STORAGE_QUERY_PROPERTY)
/// + GPT disk GUID/entries. Windows/WinPE only.
pub fn scan_disks(sector: u64) -> EResult<Vec<ScannedDisk>> {
    #[cfg(not(windows))]
    {
        let _ = sector;
        Err("disk scan requires Windows/WinPE".into())
    }
    #[cfg(windows)]
    {
        let mut found = Vec::new();
        for number in 0..8i64 {
            let (size, serial) = disk_size_and_serial(number);
            let size = match size {
                Some(v) => v,
                None => continue,
            };
            let mut disk = ScannedDisk { number, size, serial,
                                         disk_guid: None, entries: vec![] };
            let path = format!("\\\\.\\PhysicalDrive{}", number);
            if let Ok(file) = fs::File::open(&path) {
                let mut target = Target { file, size, is_device: true,
                                          sector };
                match parse_gpt_target(&mut target, size, sector, "primary") {
                    Ok(table) => {
                        disk.disk_guid = Some(table.disk_guid);
                        disk.entries = table.entries;
                    }
                    Err(e) => println!("disk scan {}: gpt_error {}", number, e),
                }
            }
            println!("disk scan: {}", disk.to_value(sector)
                .to_string_compact());
            found.push(disk);
        }
        Ok(found)
    }
}

/// Re-resolve the planned disk by GPT GUID + size + serial (never by
/// assumed number). Exactly one match or refusal.
pub fn resolve_scanned_disk(plan: &Value, sector: u64)
    -> EResult<ScannedDisk>
{
    let ident = plan.get("disk_identity").cloned().unwrap_or(Value::Null);
    let matches: Vec<ScannedDisk> = scan_disks(sector)?.into_iter()
        .filter(|d| {
            Some(d.size) == vu(&ident, "size_bytes")
                && norm_guid(vs(&ident, "disk_guid"))
                    .map(|g| d.disk_guid.as_deref() == Some(g.as_str()))
                    .unwrap_or(true)
                && vs(&ident, "serial")
                    .map(|serial| serial.is_empty()
                         || d.serial.as_deref() == Some(serial))
                    .unwrap_or(true)
        }).collect();
    if matches.len() != 1 {
        return Err(format!("identity scan: {} disks match plan \
                            GUID/size/serial; refusing", matches.len()));
    }
    Ok(matches.into_iter().next().unwrap())
}

fn default_inventory(plan: &Value) -> EResult<Vec<CurrentDisk>> {
    // Post-GPT refresh without an injected provider: re-scan and build
    // the current disk from the fresh GPT (fs/label from final_layout,
    // as the Python physical runner's inventory_provider did).
    let sector = plan.get("disk_identity")
        .and_then(|i| vu(i, "logical_sector_size")).unwrap_or(512);
    let scanned = resolve_scanned_disk(plan, sector)?;
    Ok(vec![current_from_scanned(plan, &scanned, None)])
}

fn current_from_scanned(plan: &Value, scanned: &ScannedDisk,
                        layout: Option<&CurrentDisk>) -> CurrentDisk {
    let ident = plan.get("disk_identity").cloned().unwrap_or(Value::Null);
    let mut partitions = Vec::new();
    for e in &scanned.entries {
        let planned = varr(plan, "final_layout").iter()
            .find(|p| norm_guid(vs(p, "unique_guid"))
                  .as_deref() == Some(e.unique_guid.as_str()))
            .or_else(|| varr(plan, "initial_layout").iter()
                .find(|p| norm_guid(vs(p, "unique_guid"))
                      .as_deref() == Some(e.unique_guid.as_str())));
        let from_layout = layout.and_then(|d| d.partitions.iter()
            .find(|p| p.unique_guid.as_deref()
                  == Some(e.unique_guid.as_str())));
        partitions.push(CurrentPartition {
            number: e.index as i64 + 1,
            offset: e.offset(512),
            size: e.size(512),
            name: e.name.clone(),
            drive_letter: from_layout
                .and_then(|p| p.drive_letter.clone()),
            fs: planned.and_then(|p| vs(p, "fs").map(|t| t.to_string())),
            label: planned.and_then(|p| vs(p, "label").map(|t| t.to_string())),
            used_bytes: None,
            type_guid: Some(e.type_guid.clone()),
            unique_guid: Some(e.unique_guid.clone()),
            is_system: planned.map(|p| vb(p, "is_system")).unwrap_or(false),
            is_boot: planned.map(|p| vb(p, "is_boot")).unwrap_or(false),
            is_hidden: planned.map(|p| vb(p, "is_hidden")).unwrap_or(false),
            bitlocker: from_layout.and_then(|p| p.bitlocker.clone()),
            supported_size_min: from_layout
                .and_then(|p| p.supported_size_min),
            supported_size_max: from_layout
                .and_then(|p| p.supported_size_max),
            fs_size_bytes: None,
        });
    }
    CurrentDisk {
        number: scanned.number,
        size_bytes: scanned.size,
        partition_style: "GPT".into(),
        model: vs(&ident, "model").unwrap_or("").to_string(),
        serial: scanned.serial.clone().unwrap_or_default(),
        logical_sector_size: vu(&ident, "logical_sector_size")
            .unwrap_or(512),
        disk_guid: scanned.disk_guid.clone(),
        partitions,
    }
}

// ---------------------------------------------------------------------------
// PE command-line entry (staged into WinPE; dry-run unless fully gated)
// ---------------------------------------------------------------------------

fn py_dumps_pretty(v: &Value, indent: usize) -> String {
    match v {
        Value::Arr(items) if !items.is_empty() => {
            let pad = " ".repeat(indent + 2);
            let inner: Vec<String> = items.iter()
                .map(|item| format!("{}{}", pad,
                                    py_dumps_pretty(item, indent + 2)))
                .collect();
            format!("[\n{}\n{}]", inner.join(",\n"), " ".repeat(indent))
        }
        Value::Obj(pairs) if !pairs.is_empty() => {
            let mut map: BTreeMap<&str, &Value> = BTreeMap::new();
            for (k, val) in pairs {
                map.insert(k.as_str(), val);
            }
            let pad = " ".repeat(indent + 2);
            let inner: Vec<String> = map.iter().map(|(k, val)| {
                let mut key = String::new();
                py_json_string(k, true, &mut key);
                format!("{}{}: {}", pad, key,
                        py_dumps_pretty(val, indent + 2))
            }).collect();
            format!("{{\n{}\n{}}}", inner.join(",\n"), " ".repeat(indent))
        }
        _ => py_dumps_compact(v, true),
    }
}

pub const PE_EXECUTOR_USAGE: &str =
    "usage: sharkdisk pe-executor PLAN.json --target TARGET --journal PATH \
     [--layout-json PATH] [--execute] [--confirm] [--backup-verified] \
     [--clean-shutdown] [--allow-device] [--allow-suspended-bitlocker] \
     [--allow-weak-identity] [--rollback] [--executor-env winpe] \
     [--post-verify PAYLOAD-HASHES.json] [--result-json PATH]\n\
     TARGET is an image file, or \\\\.\\PhysicalDriveN / auto in WinPE \
     (identity re-resolved by GPT GUID+size+serial). Dry-run by default.";

struct CliOpts {
    plan_path: String,
    target: String,
    journal: String,
    layout_json: Option<String>,
    execute: bool,
    rollback: bool,
    allow_device: bool,
    gates: Gates,
    executor_env: String,
    post_verify: Option<String>,
    result_json: Option<String>,
    scan_disks: bool,
}

fn parse_cli(args: &[String]) -> Result<CliOpts, String> {
    let mut opts = CliOpts {
        plan_path: String::new(), target: String::new(),
        journal: String::new(), layout_json: None, execute: false,
        rollback: false, allow_device: false, gates: Gates::default(),
        executor_env: "winpe".into(), post_verify: None,
        result_json: None, scan_disks: false,
    };
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let mut value = |opts: &CliOpts| -> Result<String, String> {
            let _ = opts;
            i += 1;
            args.get(i).cloned()
                .ok_or_else(|| format!("{} requires a value", arg))
        };
        match arg {
            "--target" => opts.target = value(&opts)?,
            "--journal" => opts.journal = value(&opts)?,
            "--layout-json" => opts.layout_json = Some(value(&opts)?),
            "--executor-env" => opts.executor_env = value(&opts)?,
            "--post-verify" => opts.post_verify = Some(value(&opts)?),
            "--result-json" => opts.result_json = Some(value(&opts)?),
            "--execute" => opts.execute = true,
            "--confirm" => opts.gates.confirm = true,
            "--backup-verified" => opts.gates.backup_verified = true,
            "--clean-shutdown" => {
                opts.gates.clean_shutdown_confirmed = true
            }
            "--allow-device" => opts.allow_device = true,
            "--allow-suspended-bitlocker" => {
                opts.gates.allow_suspended_bitlocker = true
            }
            "--allow-weak-identity" => {
                opts.gates.allow_weak_identity = true
            }
            "--rollback" => opts.rollback = true,
            "--scan-disks" => opts.scan_disks = true,
            "--help" | "-h" => return Err(PE_EXECUTOR_USAGE.into()),
            other if !other.starts_with("--") && opts.plan_path.is_empty() => {
                opts.plan_path = other.to_string();
            }
            other => return Err(format!("unknown argument {}\n{}", other,
                                        PE_EXECUTOR_USAGE)),
        }
        i += 1;
    }
    if opts.scan_disks {
        return Ok(opts);
    }
    if opts.plan_path.is_empty() || opts.target.is_empty()
        || opts.journal.is_empty() {
        return Err(PE_EXECUTOR_USAGE.into());
    }
    Ok(opts)
}

fn read_json_file(path: &str) -> EResult<Value> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("read {}: {}", path, e))?;
    crate::json::parse(&text).map_err(|e| format!("parse {}: {}", path, e))
}

fn hash_file(path: &str) -> EResult<String> {
    let mut f = fs::File::open(path)
        .map_err(|e| format!("open {}: {}", path, e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; MIB as usize];
    loop {
        let got = f.read(&mut buf).map_err(|e| e.to_string())?;
        if got == 0 {
            break;
        }
        h.update(&buf[..got]);
    }
    Ok(h.finalize_hex())
}

/// Post-execute verification through real NTFS mounts (payload hashes +
/// read-only chkdsk), mirroring pe_runner_physical.py. Returns
/// (result_value, payloads_ok).
fn post_verify(plan: &Value, hashes: &Value,
               safety: &mut dyn VolumeSafety, execute_result: &Value)
    -> EResult<(Value, bool)>
{
    let vols = safety.volumes()?;
    println!("target volumes after: {}",
             Value::Arr(vols.iter().map(|v| v.to_value()).collect())
                 .to_string_compact());
    let payload_map: BTreeMap<i64, (&str, &str)> = [
        (3, ("payload-c.bin", "W")),
        (4, ("payload-rec.bin", "Y")),
        (5, ("payload-d.bin", "Z")),
    ].into_iter().collect();
    let mut vol_by_offset: BTreeMap<u64, VolumeInfo> = BTreeMap::new();
    for vol in &vols {
        for (_, off, _) in &vol.extents {
            vol_by_offset.insert(*off, vol.clone());
        }
    }
    let mut payloads: Vec<(String, Value)> = Vec::new();
    let mut chkdsk: Vec<(String, Value)> = Vec::new();
    for layout in varr(plan, "final_layout") {
        let num = vi(layout, "number").unwrap_or(-1);
        let (name, want_letter) = match payload_map.get(&num) {
            Some(v) => *v,
            None => continue,
        };
        let offset = vu(layout, "offset").unwrap_or(0);
        let vol = match vol_by_offset.get(&offset) {
            Some(v) => v.clone(),
            None => {
                payloads.push((name.to_string(), o(vec![
                    ("error", s(&format!("volume not found at offset {}",
                                         offset)))])));
                continue;
            }
        };
        let existing: Vec<String> = vol.mount_points.iter()
            .filter(|mp| mp.len() == 3 && mp.as_bytes()[1] == b':')
            .map(|mp| mp[..1].to_uppercase()).collect();
        let letter = if let Some(first) = existing.first() {
            first.clone()
        } else {
            safety.assign_letter(&vol.guid_path,
                                 &format!("{}:", want_letter))?;
            want_letter.to_string()
        };
        let path = format!("{}:\\{}", letter, name);
        let digest = hash_file(&path)?;
        let matched = vs(hashes, name) == Some(digest.as_str());
        println!("payload {} via {}: match={}", name, path, matched);
        payloads.push((name.to_string(), o(vec![
            ("letter", s(&letter)),
            ("sha256", s(&digest)),
            ("match", Value::Bool(matched)),
        ])));
        let out = std::process::Command::new("chkdsk.exe")
            .arg(format!("{}:", letter))
            .output()
            .map_err(|e| format!("chkdsk.exe: {}", e))?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let rc = out.status.code().unwrap_or(-1);
        println!("chkdsk {}: rc={}\n{}", letter, rc,
                 tail_chars(&stdout, 800));
        chkdsk.push((letter, o(vec![
            ("rc", Value::Int(rc as i64)),
            ("tail", s(&tail_chars(&stdout, 800))),
        ])));
    }
    let ok = payloads.len() == 3
        && payloads.iter().all(|(_, v)| vb(v, "match"));
    let result = o(vec![
        ("execute", execute_result.clone()),
        ("payloads", Value::Obj(payloads)),
        ("chkdsk", Value::Obj(chkdsk)),
    ]);
    println!("PHYSICAL RESULT payloads_ok = {}", ok);
    Ok((result, ok))
}

pub fn cli(args: &[String]) -> i32 {
    let opts = match parse_cli(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    if opts.scan_disks {
        return match scan_disks(512) {
            Ok(disks) => {
                for d in &disks {
                    println!("{}", d.to_value(512).to_string_compact());
                }
                0
            }
            Err(e) => {
                eprintln!("ERROR: {}", e);
                1
            }
        };
    }
    match cli_inner(&opts) {
        Ok(code) => code,
        Err((code, message)) => {
            eprintln!("ERROR: {}", message);
            code
        }
    }
}

fn cli_inner(opts: &CliOpts) -> Result<i32, (i32, String)> {
    let plan = read_json_file(&opts.plan_path).map_err(|e| (1, e))?;
    let sector = plan.get("disk_identity")
        .and_then(|i| vu(i, "logical_sector_size")).unwrap_or(512);
    let layout_disk: Option<CurrentDisk> = match &opts.layout_json {
        Some(path) => Some(CurrentDisk::from_dict(
            &read_json_file(path).map_err(|e| (1, e))?)
            .map_err(|e| (1, e))?),
        None => None,
    };
    let device_mode = opts.allow_device
        && (opts.target.eq_ignore_ascii_case("auto")
            || is_device_path(&opts.target));
    let mut target_path = opts.target.clone();
    let mut safety: Option<Box<dyn VolumeSafety>> = None;
    let current: CurrentDisk;
    let mut inventory_provider: Option<InventoryProvider> = None;
    if device_mode {
        // Identity re-resolution in THIS environment by GPT GUID + size +
        // serial; the resolved number is the only one diskpart/target
        // may use.
        let scanned = resolve_scanned_disk(&plan, sector)
            .map_err(|e| (2, format!("identity re-check: {}", e)))?;
        println!("target disk re-resolved: PhysicalDrive{} serial={:?} \
                  plan serial={:?}", scanned.number, scanned.serial,
                 plan.get("disk_identity").and_then(|i| vs(i, "serial")));
        if let Some(want) = physical_drive_number(&opts.target) {
            if want != scanned.number {
                return Err((2, format!(
                    "target is PhysicalDrive{} but identity re-resolution \
                     found the planned disk at PhysicalDrive{}; refusing",
                    want, scanned.number)));
            }
        }
        target_path = format!("\\\\.\\PhysicalDrive{}", scanned.number);
        let mut win_safety = WindowsVolumeSafety::new(
            scanned.number, Some(default_diskpart_runner()))
            .map_err(|e| (1, e))?;
        let vols = win_safety.volumes().map_err(|e| (1, e))?;
        println!("target volumes before: {}",
                 Value::Arr(vols.iter().map(|v| v.to_value()).collect())
                     .to_string_compact());
        let mut letter_by_offset: BTreeMap<u64, String> = BTreeMap::new();
        for vol in &vols {
            for mp in &vol.mount_points {
                if mp.len() == 3 && mp.as_bytes()[1] == b':' {
                    for (_, off, _) in &vol.extents {
                        letter_by_offset.insert(
                            *off, mp[..1].to_uppercase());
                    }
                }
            }
        }
        let journal_drive = if opts.journal.len() >= 2
            && opts.journal.as_bytes()[1] == b':' {
            opts.journal[..1].to_uppercase()
        } else {
            String::new()
        };
        if letter_by_offset.values().any(|l| l == &journal_drive) {
            return Err((1, "journal/data volume is on the target disk!"
                        .into()));
        }
        let mut disk = match &layout_disk {
            Some(layout) => {
                let mut disk = layout.clone();
                disk.number = scanned.number;
                disk.serial = scanned.serial.clone().unwrap_or_default();
                disk.disk_guid = scanned.disk_guid.clone();
                for part in disk.partitions.iter_mut() {
                    part.drive_letter =
                        letter_by_offset.get(&part.offset).cloned();
                }
                disk
            }
            None => current_from_scanned(&plan, &scanned, None),
        };
        println!("actual letters: {:?}",
                 disk.partitions.iter()
                     .map(|p| (p.number, p.drive_letter.clone()))
                     .collect::<Vec<_>>());
        disk.number = scanned.number;
        current = disk;
        safety = Some(Box::new(win_safety));
        let plan_clone = plan.clone();
        let layout_clone = layout_disk.clone();
        inventory_provider = Some(Box::new(move || {
            let scanned = resolve_scanned_disk(&plan_clone, sector)?;
            Ok(vec![current_from_scanned(&plan_clone, &scanned,
                                         layout_clone.as_ref())])
        }));
    } else {
        current = match layout_disk.clone() {
            Some(disk) => disk,
            None => return Err((2,
                "--layout-json is required for image targets (in WinPE \
                 use --allow-device --target auto for identity \
                 re-resolution by GPT GUID+size+serial)".into())),
        };
    }
    let mut executor = Executor::new(plan.clone(), &target_path,
                                     &opts.journal, current)
        .map_err(|e| (1, e))?;
    executor.dry_run = !opts.execute;
    executor.gates = opts.gates;
    executor.allow_device = opts.allow_device;
    executor.executor_env = opts.executor_env.clone();
    executor.diskpart_runner = Some(default_diskpart_runner());
    executor.volume_safety = safety;
    executor.inventory_provider = inventory_provider;
    let result = if opts.rollback {
        executor.rollback()
    } else {
        executor.execute()
    };
    let result = match result {
        Ok(r) => r,
        Err(e) => return Err((1, e)),
    };
    println!("{}", py_dumps_pretty(&result, 0));
    if let Some(hashes_path) = &opts.post_verify {
        let hashes = read_json_file(hashes_path).map_err(|e| (1, e))?;
        let safety = executor.volume_safety.as_mut()
            .ok_or((1, "--post-verify requires device mode \
                        (--allow-device)".to_string()))?;
        let (verify, ok) = post_verify(&plan, &hashes, safety.as_mut(),
                                       &result)
            .map_err(|e| (1, e))?;
        if let Some(result_path) = &opts.result_json {
            fs::write(result_path, py_dumps_pretty(&verify, 0))
                .map_err(|e| (1, e.to_string()))?;
        }
        return Ok(if ok { 0 } else { 5 });
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Tests (image files only; device paths refused)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "sharkdisk-pe-test-{}-{}-{}-{}", tag, std::process::id(),
            now_unix(), n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn guid(n: u32) -> String {
        format!("aaaaaaaa-0000-4000-8000-{:012}", n)
    }

    fn part_dict(number: i64, off_mib: u64, size_mib: u64, name: &str,
                 letter: Option<&str>, fs_name: &str, label: &str,
                 type_guid: &str, boot: bool, hidden: bool,
                 bitlocker: bool) -> Value {
        o(vec![
            ("number", Value::Int(number)),
            ("offset", n(off_mib * MIB)),
            ("size", n(size_mib * MIB)),
            ("name", s(name)),
            ("drive_letter", letter.map(s).unwrap_or(Value::Null)),
            ("fs", s(fs_name)),
            ("label", s(label)),
            ("used_bytes", Value::Null),
            ("type_guid", s(type_guid)),
            ("unique_guid", s(&guid(number as u32))),
            ("mbr_type", Value::Null),
            ("is_system", Value::Bool(number == 1)),
            ("is_boot", Value::Bool(boot)),
            ("is_hidden", Value::Bool(hidden)),
            ("is_active", Value::Bool(false)),
            ("bitlocker", if bitlocker {
                o(vec![("volume_status", s("FullyDecrypted")),
                       ("protection_status", s("Off")),
                       ("encryption_pct", Value::Int(0)),
                       ("lock_status", s("Unlocked"))])
            } else {
                Value::Null
            }),
            ("role", s(match number {
                1 => "ESP", 2 => "Windows", 3 => "Recovery", _ => "Data",
            })),
            ("supported_size_min", if number == 4 {
                n(4 * MIB)
            } else {
                Value::Null
            }),
            ("supported_size_max", Value::Null),
            ("fs_size_bytes", Value::Null),
        ])
    }

    struct Fixture {
        dir: PathBuf,
        img: String,
        journal: String,
        plan: Value,
        current: CurrentDisk,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn fixture(tag: &str) -> Fixture {
        let dir = temp_dir(tag);
        let img = dir.join("target.img").to_string_lossy().into_owned();
        let journal = dir.join("journal.log").to_string_lossy().into_owned();
        let initial = vec![
            part_dict(1, 1, 4, "System", None, "FAT32", "ESP", GPT_ESP,
                      false, true, false),
            part_dict(2, 5, 8, "Basic", Some("C"), "NTFS", "Windows",
                      GPT_BASIC, true, false, true),
            part_dict(3, 13, 4, "Recovery", None, "NTFS", "Recovery",
                      GPT_RECOVERY, false, true, false),
            part_dict(4, 17, 8, "Basic", Some("D"), "NTFS", "Data",
                      GPT_BASIC, false, false, true),
        ];
        let final_layout = vec![
            part_dict(1, 1, 4, "System", None, "FAT32", "ESP", GPT_ESP,
                      false, true, false),
            part_dict(2, 5, 10, "Basic", Some("C"), "NTFS", "Windows",
                      GPT_BASIC, true, false, true),
            part_dict(3, 15, 4, "Recovery", None, "NTFS", "Recovery",
                      GPT_RECOVERY, false, true, false),
            part_dict(4, 19, 6, "Basic", Some("D"), "NTFS", "Data",
                      GPT_BASIC, false, false, true),
        ];
        let ops = vec![
            o(vec![("op", s("shrink_left")), ("partition", Value::Int(4)),
                   ("ref", s("D")), ("unique_guid", s(&guid(4))),
                   ("from_offset", n(17 * MIB)), ("to_offset", n(19 * MIB)),
                   ("from_size", n(8 * MIB)), ("to_size", n(6 * MIB)),
                   ("fs", s("NTFS")), ("copy_src", n(17 * MIB)),
                   ("copy_dst", n(19 * MIB)), ("copy_length", n(6 * MIB))]),
            o(vec![("op", s("move")), ("partition", Value::Int(3)),
                   ("ref", s("Recovery")), ("unique_guid", s(&guid(3))),
                   ("from_offset", n(13 * MIB)), ("to_offset", n(15 * MIB)),
                   ("from_size", n(4 * MIB)), ("to_size", n(4 * MIB)),
                   ("fs", s("NTFS")), ("copy_src", n(13 * MIB)),
                   ("copy_dst", n(15 * MIB)), ("copy_length", n(4 * MIB))]),
            o(vec![("op", s("extend_right")), ("partition", Value::Int(2)),
                   ("ref", s("C")), ("unique_guid", s(&guid(2))),
                   ("from_offset", n(5 * MIB)), ("to_offset", n(5 * MIB)),
                   ("from_size", n(8 * MIB)), ("to_size", n(10 * MIB)),
                   ("fs", s("NTFS"))]),
        ];
        let mut plan = o(vec![
            ("version", Value::Int(1)),
            ("kind", s("extend")),
            ("created_unix", Value::Int(1_700_000_000)),
            ("disk_identity", o(vec![
                ("disk_number_at_plan_time", Value::Int(0)),
                ("serial", s("TEST-001")),
                ("size_bytes", n(32 * MIB)),
                ("partition_style", s("GPT")),
                ("model", s("TEST DISK")),
                ("disk_guid", s("bbbbbbbb-0000-4000-8000-0000000000aa")),
                ("logical_sector_size", Value::Int(512)),
            ])),
            ("target", s("C")),
            ("donor", s("D")),
            ("amount", n(2 * MIB)),
            ("ops", Value::Arr(ops)),
            ("warnings", Value::Arr(vec![])),
            ("initial_layout", Value::Arr(initial.clone())),
            ("final_layout", Value::Arr(final_layout)),
        ]);
        plan = annotate_exec_env(&plan, &initial).unwrap();
        let plan_id = plan_hash(&plan);
        set_field(&mut plan, "plan_id", s(&plan_id));
        // Image: pattern-filled partitions + initial GPT.
        {
            let mut f = fs::File::create(&img).unwrap();
            f.set_len(32 * MIB).unwrap();
            for (number, off_mib, size_mib) in
                [(1u8, 1u64, 4u64), (2, 5, 8), (3, 13, 4), (4, 17, 8)] {
                for block in 0..size_mib {
                    let byte = number * 16 + block as u8;
                    f.seek(SeekFrom::Start((off_mib + block) * MIB))
                        .unwrap();
                    f.write_all(&vec![byte; MIB as usize]).unwrap();
                }
            }
            let entries: Vec<GptEntry> = initial.iter().enumerate()
                .map(|(i, p)| GptEntry {
                    index: i,
                    type_guid: vs(p, "type_guid").unwrap().to_string(),
                    unique_guid: vs(p, "unique_guid").unwrap().to_string(),
                    first_lba: vu(p, "offset").unwrap() / 512,
                    last_lba: (vu(p, "offset").unwrap()
                        + vu(p, "size").unwrap()) / 512 - 1,
                    attributes: 0,
                    name: vs(p, "name").unwrap().to_string(),
                }).collect();
            let table = GptTable {
                disk_guid: "bbbbbbbb-0000-4000-8000-0000000000aa".into(),
                entries, sector_size: 512, entry_count: 128,
                entry_size: 128, first_usable_lba: 34,
                last_usable_lba: 32 * MIB / 512 - 34,
                disk_size_bytes: 32 * MIB, disk_signature: 0,
                protective_mbr_bytes: None,
            };
            crate::aomei::write_gpt(&mut f, &table).unwrap();
        }
        let current = CurrentDisk::from_dict(&o(vec![
            ("number", Value::Int(0)),
            ("size_bytes", n(32 * MIB)),
            ("partition_style", s("GPT")),
            ("model", s("TEST DISK")),
            ("serial", s("TEST-001")),
            ("logical_sector_size", Value::Int(512)),
            ("disk_guid", s("bbbbbbbb-0000-4000-8000-0000000000aa")),
            ("partitions", Value::Arr(initial)),
        ])).unwrap();
        Fixture { dir, img, journal, plan, current }
    }

    fn executor(fx: &Fixture) -> Executor {
        let mut ex = Executor::new(fx.plan.clone(), &fx.img, &fx.journal,
                                   fx.current.clone()).unwrap();
        ex.dry_run = false;
        ex.gates = Gates { confirm: true, backup_verified: true,
                           clean_shutdown_confirmed: true,
                           allow_suspended_bitlocker: false,
                           allow_weak_identity: false };
        ex.diskpart_runner = Some(Box::new(|_| {
            Err("diskpart must not run in image mode".into())
        }));
        ex
    }

    fn read_range(img: &str, off_mib: u64, size_mib: u64) -> Vec<u8> {
        let mut f = fs::File::open(img).unwrap();
        f.seek(SeekFrom::Start(off_mib * MIB)).unwrap();
        let mut buf = vec![0u8; (size_mib * MIB) as usize];
        f.read_exact(&mut buf).unwrap();
        buf
    }

    fn assert_range(img: &str, off_mib: u64, expected: &[u8]) {
        let got = read_range(img, off_mib, expected.len() as u64 / MIB);
        if got != expected {
            let idx = got.iter().zip(expected.iter())
                .position(|(a, b)| a != b).unwrap_or(0);
            panic!("range at {}MiB mismatch at byte {} (block {}): got {}                     want {}", off_mib, idx, idx / MIB as usize, got[idx],
                   expected[idx]);
        }
    }

    fn pattern(number: u8, blocks: u64) -> Vec<u8> {
        let mut out = Vec::new();
        for block in 0..blocks {
            out.extend(vec![number * 16 + block as u8; MIB as usize]);
        }
        out
    }

    #[test]
    fn canonical_json_matches_cpython() {
        let v = crate::json::parse(
            "{\"b\":1,\"a\":\"\\u00e9\\n\",\"c\":[true,null,1.5,100.0,\
             1e16,1e-05],\"d\":{\"z\":2,\"y\":\"\\ud83d\\ude00\"}}").unwrap();
        let blob = py_dumps_compact(&v, true);
        assert_eq!(blob, "{\"a\":\"\\u00e9\\n\",\"b\":1,\"c\":[true,null,\
                           1.5,100.0,1e+16,1e-05],\"d\":{\"y\":\
                           \"\\ud83d\\ude00\",\"z\":2}}");
        assert_eq!(sha256_hex(blob.as_bytes()),
                   "b71eae582ba31361fdbae90c2d5a71c804c6baba690cbe84f48ba2ca22df8955");
        assert_eq!(py_float(0.0), "0.0");
        assert_eq!(py_float(-0.0), "-0.0");
        assert_eq!(py_float(1e15), "1000000000000000.0");
        assert_eq!(py_float(0.0001), "0.0001");
        assert_eq!(py_float(2.5e-10), "2.5e-10");
        // journal line framing: sort_keys + default separators
        let rec = o(vec![("seq", Value::Int(0)), ("type", s("PLAN")),
                         ("ts", Value::Int(123)), ("crc", s("x"))]);
        assert_eq!(py_dumps_sorted(&rec, true),
                   "{\"crc\": \"x\", \"seq\": 0, \"ts\": 123, \
                    \"type\": \"PLAN\"}");
    }

    #[test]
    fn base64_roundtrip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba",
                     b"foobar", &[0u8, 255, 128, 1, 2, 3][..]] {
            assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
        }
        assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
        assert!(b64_decode("!!").is_err());
    }

    #[test]
    fn journal_torn_tail_and_mid_corruption() {
        let dir = temp_dir("journal");
        let path = dir.join("j.log").to_string_lossy().into_owned();
        {
            let mut j = Journal::open(&path).unwrap();
            j.append("PLAN", vec![("plan_id", s("abc"))]).unwrap();
            j.append("COMPLETE", vec![("plan_id", s("abc"))]).unwrap();
        }
        // Torn final record: tolerated + truncated on open.
        {
            let mut f = fs::OpenOptions::new().append(true)
                .open(&path).unwrap();
            f.write_all(b"{\"seq\": 2, \"type\": \"BLO").unwrap();
        }
        {
            let mut j = Journal::open(&path).unwrap();
            assert!(j.torn_tail);
            assert_eq!(j.records.len(), 2);
            j.append("EXTRA", vec![]).unwrap();
            assert_eq!(j.records.len(), 3);
        }
        // Mid-journal corruption: hard stop.
        let text = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines[0] = "{\"seq\": 0, \"type\": \"PLAN\", \"crc\": \"dead\"}";
        fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert!(Journal::open(&path).err().unwrap()
            .contains("journal corruption"));
        // X: refusal + segments + oplog
        assert!(Journal::open("X:\\journal.log").is_err());
        let base = dir.join("seg.log").to_string_lossy().into_owned();
        assert_eq!(allocate_journal_segment(&base).unwrap(),
                   format!("{}.000", base));
        fs::write(format!("{}.000", base), "").unwrap();
        assert_eq!(allocate_journal_segment(&base).unwrap(),
                   format!("{}.001", base));
        assert_eq!(journal_segment_index("a.log.042"), Some(42));
        let log = OperationLog::new(
            &dir.join("op.log").to_string_lossy()).unwrap();
        log.append("start", vec![("plan_id", s("abc"))]).unwrap();
        assert_eq!(log.read().len(), 1);
    }

    #[test]
    fn copy_engine_overlap_resume_and_tamper() {
        assert_eq!(copy_block_size(0, MIB, 4 * MIB, 512).unwrap(), MIB);
        assert_eq!(copy_block_size(0, 512, 4096, 512).unwrap(), 512);
        assert!(copy_block_size(0, 256, 4096, 512).is_err());
        let dir = temp_dir("copy");
        let img = dir.join("img.bin").to_string_lossy().into_owned();
        let jpath = dir.join("j.log").to_string_lossy().into_owned();
        {
            let mut f = fs::File::create(&img).unwrap();
            f.set_len(8 * MIB).unwrap();
            for block in 0..4u8 {
                f.seek(SeekFrom::Start(block as u64 * MIB)).unwrap();
                f.write_all(&vec![block + 1; MIB as usize]).unwrap();
            }
        }
        let mut target = open_target(&img, false, None, 512).unwrap();
        let mut journal = Journal::open(&jpath).unwrap();
        let mut engine = CopyEngine::new();
        // Power loss after first block write (intent durable, no commit).
        let mut calls = 0;
        let mut hook: FaultHook = Box::new(move |event, _| {
            if event == "after_block_write" {
                calls += 1;
                if calls == 1 {
                    return Err("SIMULATED POWER LOSS".into());
                }
            }
            Ok(())
        });
        // Move right by 1MiB into overlap: blocks copy backwards.
        let err = engine.copy_range(&mut target, &mut journal, &mut hook,
                                    "copy:T:0->1048576", 0, MIB, 4 * MIB,
                                    512).unwrap_err();
        assert!(err.contains("SIMULATED"));
        let mut hook2: FaultHook = Box::new(|_, _| Ok(()));
        let res = engine.copy_range(&mut target, &mut journal, &mut hook2,
                                    "copy:T:0->1048576", 0, MIB, 4 * MIB,
                                    512).unwrap();
        assert_eq!(vu(&res, "blocks"), Some(4));
        drop(target);
        assert_eq!(read_range(&img, 1, 4),
                   [vec![1u8; MIB as usize], vec![2; MIB as usize],
                    vec![3; MIB as usize], vec![4; MIB as usize]].concat());
        // Tamper a committed destination: re-run must stop.
        {
            let mut f = fs::OpenOptions::new().write(true)
                .open(&img).unwrap();
            f.seek(SeekFrom::Start(MIB)).unwrap();
            f.write_all(&[99]).unwrap();
        }
        let mut target = open_target(&img, false, None, 512).unwrap();
        let err = engine.copy_range(&mut target, &mut journal, &mut hook2,
                                    "copy:T:0->1048576", 0, MIB, 4 * MIB,
                                    512).unwrap_err();
        assert!(err.contains("committed destination"));
    }

    #[test]
    fn execute_image_full_and_already_complete() {
        let fx = fixture("full");
        let mut ex = executor(&fx);
        let result = ex.execute().unwrap();
        assert!(vb(&result, "executed"));
        assert!(!vb(&result, "resumed"));
        assert_eq!(vu(&result, "blocks_written"), Some(10));
        assert_range(&fx.img, 19, &pattern(4, 6));
        assert_range(&fx.img, 15, &pattern(3, 4));
        assert_range(&fx.img, 5, &pattern(2, 8));
        let journal = Journal::open(&fx.journal).unwrap();
        assert_eq!(journal.find_type("COMPLETE").len(), 1);
        assert_eq!(journal.find_type("BLOCK_COMMIT").len(), 10);
        assert!(Path::new(&format!("{}.tablebak", fx.journal)).exists());
        // Sentinel cleared.
        let mut f = fs::File::open(&fx.img).unwrap();
        f.seek(SeekFrom::Start(MIB - 512)).unwrap();
        let mut sector = [0u8; 512];
        f.read_exact(&mut sector).unwrap();
        assert!(sector.iter().all(|b| *b == 0));
        // Idempotent re-run.
        let mut ex2 = executor(&fx);
        let result2 = ex2.execute().unwrap();
        assert!(vb(&result2, "already_complete"));
        assert!(!vb(&result2, "executed"));
    }

    #[test]
    fn resume_after_power_loss_mid_copy() {
        let fx = fixture("resume");
        let count = Rc::new(RefCell::new(0));
        let count2 = count.clone();
        let mut ex = executor(&fx);
        ex.fault_hook = Some(Box::new(move |event, _| {
            if event == "after_block_commit" {
                *count2.borrow_mut() += 1;
                if *count2.borrow() == 2 {
                    return Err("SIMULATED POWER LOSS".into());
                }
            }
            Ok(())
        }));
        assert!(ex.execute().unwrap_err().contains("SIMULATED"));
        let mut ex2 = executor(&fx);
        let result = ex2.execute().unwrap();
        assert!(vb(&result, "executed"));
        assert!(vb(&result, "resumed"));
        assert_range(&fx.img, 19, &pattern(4, 6));
        assert_range(&fx.img, 15, &pattern(3, 4));
    }

    #[test]
    fn post_commit_copy_already_done() {
        let fx = fixture("postcommit");
        let fired = Rc::new(RefCell::new(false));
        let fired2 = fired.clone();
        let mut ex = executor(&fx);
        ex.fault_hook = Some(Box::new(move |event, info| {
            if event == "before_step"
                && vs(info, "step") == Some("fs_extend")
                && !*fired2.borrow() {
                *fired2.borrow_mut() = true;
                return Err("SIMULATED POWER LOSS".into());
            }
            Ok(())
        }));
        assert!(ex.execute().unwrap_err().contains("SIMULATED"));
        // Remounted NTFS legitimately rewrites a metadata byte in the
        // moved range; post-commit resume must not re-verify blocks.
        {
            let mut f = fs::OpenOptions::new().write(true)
                .open(&fx.img).unwrap();
            f.seek(SeekFrom::Start(19 * MIB + 4096)).unwrap();
            f.write_all(&[0xEE]).unwrap();
        }
        let mut ex2 = executor(&fx);
        let result = ex2.execute().unwrap();
        assert!(vb(&result, "executed"));
        let results = result.get("results").unwrap();
        let copy_d = results.get("copy:D").unwrap();
        assert!(vb(copy_d, "already_done"));
        assert!(vb(copy_d, "post_table_commit"));
    }

    #[test]
    fn rollback_pre_table_and_forward_refused() {
        let fx = fixture("rollback");
        let mut ex = executor(&fx);
        ex.fault_hook = Some(Box::new(|event, info| {
            if event == "before_step"
                && vs(info, "step") == Some("write_table") {
                return Err("SIMULATED POWER LOSS".into());
            }
            Ok(())
        }));
        assert!(ex.execute().unwrap_err().contains("SIMULATED"));
        let mut ex2 = executor(&fx);
        let result = ex2.rollback().unwrap();
        assert!(vb(&result, "rolled_back"));
        // Rollback reverses the copy range (6MiB); the tail beyond the
        // shrunk size is free space and keeps forward-copy bytes.
        let mut want_d = pattern(4, 6);
        want_d.extend(vec![68u8; MIB as usize]);
        want_d.extend(vec![69u8; MIB as usize]);
        assert_range(&fx.img, 17, &want_d);
        assert_range(&fx.img, 13, &pattern(3, 4));
        // Forward execution permanently refused for this journal.
        let mut ex3 = executor(&fx);
        assert!(ex3.execute().unwrap_err().contains("rollback"));
        // Rollback again: already.
        let mut ex4 = executor(&fx);
        assert!(vb(&ex4.rollback().unwrap(), "already"));
    }

    #[test]
    fn rollback_refused_after_table_intent() {
        let fx = fixture("rollback-late");
        let mut ex = executor(&fx);
        ex.fault_hook = Some(Box::new(|event, _| {
            if event == "after_table_region" {
                return Err("SIMULATED POWER LOSS".into());
            }
            Ok(())
        }));
        assert!(ex.execute().unwrap_err().contains("SIMULATED"));
        let mut ex2 = executor(&fx);
        assert!(ex2.rollback().unwrap_err()
            .contains("table transition has started"));
        // Forward resume still completes (backup GPT already final,
        // primary rewritten by resume).
        let mut ex3 = executor(&fx);
        assert!(vb(&ex3.execute().unwrap(), "executed"));
        assert_range(&fx.img, 19, &pattern(4, 6));
    }

    #[test]
    fn fs_extend_probe_failure_then_recovery() {
        let fx = fixture("probe");
        let mut ex = executor(&fx);
        ex.fs_size_probe = Some(Box::new(|_| Some(8 * MIB)));
        assert!(ex.execute().unwrap_err()
            .contains("filesystem did not extend"));
        let journal = Journal::open(&fx.journal).unwrap();
        assert_eq!(journal.find_type("TABLE_COMMIT").len(), 1);
        assert!(journal.find_type("COMPLETE").is_empty());
        let mut ex2 = executor(&fx);
        ex2.fs_size_probe = Some(Box::new(|_| Some(10 * MIB - 512)));
        let result = ex2.execute().unwrap();
        assert!(vb(&result, "executed"));
        let journal = Journal::open(&fx.journal).unwrap();
        let observed = journal.find_type("FS_EXTEND_OBSERVED");
        assert_eq!(observed.len(), 1);
        assert_eq!(vs(&observed[0], "via"), Some("probe"));
    }

    #[test]
    fn plan_tamper_gates_dry_run_and_device_refusal() {
        let fx = fixture("gates");
        // Dry-run writes nothing.
        let mut ex = executor(&fx);
        ex.dry_run = true;
        let report = ex.execute().unwrap();
        assert!(!vb(&report, "executed"));
        assert!(!Path::new(&fx.journal).exists());
        // Tampered plan: hash mismatch.
        let mut tampered = fx.plan.clone();
        set_field(&mut tampered, "amount", n(3 * MIB));
        let mut ex = Executor::new(tampered, &fx.img, &fx.journal,
                                   fx.current.clone()).unwrap();
        ex.dry_run = false;
        assert!(ex.execute().unwrap_err().contains("plan hash mismatch"));
        // Missing gates.
        let mut ex = executor(&fx);
        ex.gates.confirm = false;
        assert!(ex.execute().unwrap_err().contains("safety gates failed"));
        // Wrong serial identity.
        let mut ex = executor(&fx);
        ex.current_disk.serial = "OTHER".into();
        assert!(ex.execute().unwrap_err().contains("safety gates failed"));
        // Device paths refused without allow_device / on Linux / /dev.
        assert!(open_target("\\\\.\\PhysicalDrive2", false, Some(1), 512)
            .is_err());
        assert!(open_target("/dev/null", true, Some(1), 512).is_err());
        // exec_env tamper detection (recomputed grading).
        let mut plan2 = fx.plan.clone();
        if let Value::Obj(pairs) = &mut plan2 {
            for (k, v) in pairs.iter_mut() {
                if k == "ops" {
                    if let Value::Arr(ops) = v {
                        set_field(&mut ops[1], "exec_env", s("online"));
                    }
                }
            }
        }
        assert!(validate_exec_env(&plan2, None).unwrap_err()
            .contains("exec_env tamper"));
        assert!(validate_exec_env(&fx.plan, None).is_ok());
    }

    #[test]
    fn sentinel_blocks_new_transaction_without_journal() {
        let fx = fixture("sentinel");
        let mut ex = executor(&fx);
        ex.fault_hook = Some(Box::new(|event, info| {
            if event == "before_step" && vs(info, "step") == Some("copy") {
                return Err("SIMULATED POWER LOSS".into());
            }
            Ok(())
        }));
        assert!(ex.execute().unwrap_err().contains("SIMULATED"));
        // Journal lost: sentinel must stop a fresh transaction.
        fs::remove_file(&fx.journal).unwrap();
        let _ = fs::remove_file(format!("{}.tablebak", fx.journal));
        let mut ex2 = executor(&fx);
        assert!(ex2.execute().unwrap_err().contains("sentinel"));
    }

    #[test]
    fn diskpart_script_and_compile_steps() {
        let fx = fixture("script");
        let steps = compile_steps(&fx.plan).unwrap();
        let keys: Vec<String> = steps.iter().map(|st| st.key()).collect();
        assert_eq!(keys, vec!["fs_shrink:D", "copy:D", "ntfs_verify:D",
                              "copy:Recovery", "ntfs_verify:Recovery",
                              "write_table", "fs_extend:C", "verify_final"]);
        let script = diskpart_fs_script(&fx.plan, 2).unwrap();
        assert!(script.contains("select disk 2\r\n"));
        assert!(script.contains("shrink desired=2 minimum=2"));
        assert!(script.contains("extend filesystem"));
    }
}
