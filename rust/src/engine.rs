//! Virtual-disk partition engine — Rust port of python/engine.py.
//! Operates ONLY on image files.
//!
//! Layout model: partitions are byte regions in a raw image file; each
//! partition payload is preserved byte-for-byte across move/resize.
//! Journal + checksums provide crash-recovery semantics for the prototype.
//!
//! Hardening carried over from Python:
//!  - Every operation is pre-validated on a layout copy BEFORE any byte is
//!    written, so an invalid move/resize cannot corrupt a neighbour.
//!  - In-memory state rolls back if persisting metadata fails.
//!  - Metadata is written atomically (tmp + fsync + rename).
//!  - move() copies in chunks via a unique snapshot, always cleaned up.
//!  - payload_hash() errors on a truncated image instead of spinning.
//!  - create()/clone_to() refuse device paths and refuse to overwrite.
//!  - auto_extend_plan() moves blockers right-to-left.

use crate::json::Value;
use crate::sha256::Sha256;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const SECTOR: u64 = 512;
pub const CHUNK: usize = 1024 * 1024;

pub fn align(n: u64, a: u64) -> u64 {
    (n + a - 1) / a * a
}

#[derive(Clone, Debug, PartialEq)]
pub struct Partition {
    pub name: String,
    pub start: u64,
    pub size: u64,
    pub fs: String,
    pub used: u64,
}

impl Partition {
    pub fn new(name: &str, start: u64, size: u64, fs: &str, used: u64) -> Self {
        Partition {
            name: name.to_string(),
            start,
            size,
            fs: fs.to_string(),
            used,
        }
    }
    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("name", Value::Str(self.name.clone())),
            ("start", Value::Int(self.start as i64)),
            ("size", Value::Int(self.size as i64)),
            ("fs", Value::Str(self.fs.clone())),
            ("used", Value::Int(self.used as i64)),
        ])
    }
    pub fn from_json(v: &Value) -> Result<Partition, String> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or("partition name missing")?
            .to_string();
        let num = |k: &str| -> Result<u64, String> {
            match v.get(k) {
                Some(Value::Int(i)) if *i >= 0 => Ok(*i as u64),
                Some(Value::Float(f)) if f.is_finite() && *f >= 0.0 => Ok(*f as u64),
                _ => Err(format!("{}.{} is not a finite number", name, k)),
            }
        };
        Ok(Partition {
            start: num("start")?,
            size: num("size")?,
            used: num("used")?,
            fs: v
                .get("fs")
                .and_then(|x| x.as_str())
                .unwrap_or("NTFS")
                .to_string(),
            name,
        })
    }
}

pub fn check_image_path(path: &str) -> Result<String, String> {
    let low = path.replace('\\', "/").to_lowercase();
    if low.starts_with("/dev/") || low.starts_with("//./") || low == "/dev/null" {
        return Err(format!("refusing device path: {}", path));
    }
    Ok(path.to_string())
}

pub fn validate_layout(parts: &[Partition], disk_size: u64) -> Result<(), String> {
    let mut names = std::collections::HashSet::new();
    for p in parts {
        if p.name.is_empty() {
            return Err("partition name must be a non-empty string".into());
        }
        if !names.insert(p.name.clone()) {
            return Err(format!("duplicate partition name {}", p.name));
        }
        if p.size == 0 {
            return Err(format!("{}: start/size/used out of range", p.name));
        }
        if p.used > p.size {
            return Err(format!("{}: used > size", p.name));
        }
        if p.start.checked_add(p.size).map_or(true, |end| end > disk_size) {
            return Err(format!("{}: out of bounds", p.name));
        }
    }
    let mut sorted: Vec<&Partition> = parts.iter().collect();
    sorted.sort_by_key(|p| p.start);
    let mut prev_end = 0u64;
    for p in sorted {
        if p.start < prev_end {
            return Err(format!("overlap at {}", p.name));
        }
        prev_end = p.start + p.size;
    }
    Ok(())
}

fn unique_suffix() -> String {
    // pid + time-nanos is unique enough for tmp/snapshot names.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{:x}", std::process::id(), nanos)
}

pub struct VirtualDisk {
    pub path: String,
    pub size: u64,
    pub parts: Vec<Partition>,
}

impl VirtualDisk {
    pub fn new(path: &str, size_mb: f64) -> Result<VirtualDisk, String> {
        let path = check_image_path(path)?;
        if !size_mb.is_finite() || size_mb <= 0.0 {
            return Err("size_mb must be positive".into());
        }
        Ok(VirtualDisk {
            path,
            size: (size_mb * 1024.0 * 1024.0) as u64,
            parts: Vec::new(),
        })
    }

    /// Open an existing image + its `.json` metadata (Rust addition so the
    /// CLI can operate on images created earlier; Python kept state in
    /// the process).
    pub fn open(path: &str) -> Result<VirtualDisk, String> {
        let path = check_image_path(path)?;
        let meta_path = format!("{}.json", path);
        let text = fs::read_to_string(&meta_path)
            .map_err(|e| format!("cannot read {}: {}", meta_path, e))?;
        let v = crate::json::parse(&text).map_err(|e| format!("bad metadata: {}", e))?;
        let size = match v.get("size") {
            Some(Value::Int(i)) if *i > 0 => *i as u64,
            _ => return Err("metadata size missing/invalid".into()),
        };
        let arr = v
            .get("parts")
            .and_then(|p| p.as_arr())
            .ok_or("metadata parts missing/not an array")?;
        let mut parts = Vec::new();
        for p in arr {
            parts.push(Partition::from_json(p)?);
        }
        // Image file must actually be the declared size: a truncated
        // image whose cut lands after all payloads would otherwise
        // still report ok.
        let actual = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if actual != size {
            return Err(format!(
                "image size mismatch: metadata {} bytes, file {} bytes",
                size, actual
            ));
        }
        let vd = VirtualDisk { path, size, parts };
        vd.validate()?;
        Ok(vd)
    }

    fn meta_path(&self) -> PathBuf {
        PathBuf::from(format!("{}.json", self.path))
    }

    fn recovery_path(&self) -> PathBuf {
        PathBuf::from(format!("{}.recovery", self.path))
    }

    fn transaction_key(v: &Value) -> Value {
        match v {
            Value::Obj(pairs) => Value::Obj(
                pairs.iter()
                    .filter(|(k, _)| k != "phase")
                    .cloned()
                    .collect(),
            ),
            _ => Value::Null,
        }
    }

    fn ensure_clear(&self) -> Result<(), String> {
        if !self.incomplete_transactions().is_empty() {
            return Err("unresolved virtual-disk transaction; recovery is required before mutation".into());
        }
        Ok(())
    }

    fn write_recovery_marker(&self, entry: &Value) -> Result<(), String> {
        let path = self.recovery_path();
        let tmp = format!("{}.tmp-{}", path.display(), unique_suffix());
        let result = (|| -> Result<(), String> {
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(entry.to_string_compact().as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            drop(f);
            fs::rename(&tmp, &path).map_err(|e| e.to_string())
        })();
        let _ = fs::remove_file(tmp);
        result
    }

    fn save_meta_unchecked(&self) -> Result<(), String> {
        let tmp = format!("{}.json.tmp-{}", self.path, unique_suffix());
        let result = (|| -> Result<(), String> {
            let doc = Value::obj(vec![
                ("size", Value::Int(self.size as i64)),
                (
                    "parts",
                    Value::Arr(self.parts.iter().map(|p| p.to_json()).collect()),
                ),
            ]);
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(doc.to_string_compact().as_bytes())
                .map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            drop(f);
            fs::rename(&tmp, self.meta_path()).map_err(|e| e.to_string())?;
            Ok(())
        })();
        let _ = fs::remove_file(&tmp);
        result
    }

    pub fn save_meta(&self) -> Result<(), String> {
        self.ensure_clear()?;
        self.save_meta_unchecked()
    }

    pub fn journal(&self, entry: &Value) -> Result<(), String> {
        let phase = entry.get("phase").and_then(|p| p.as_str());
        if phase == Some("begin") {
            self.ensure_clear()?;
            self.write_recovery_marker(entry)?;
        } else if matches!(phase, Some("commit") | Some("rollback")) {
            let marker = fs::read_to_string(self.recovery_path())
                .map_err(|_| "transaction recovery marker is missing".to_string())?;
            let marker = crate::json::parse(&marker)
                .map_err(|_| "transaction recovery marker is corrupt".to_string())?;
            if Self::transaction_key(&marker) != Self::transaction_key(entry) {
                return Err("transaction completion does not match intent".into());
            }
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("{}.journal", self.path))
            .map_err(|e| e.to_string())?;
        f.write_all(entry.to_string_compact().as_bytes())
            .map_err(|e| e.to_string())?;
        f.write_all(b"\n").map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        if matches!(phase, Some("commit") | Some("rollback")) {
            fs::remove_file(self.recovery_path()).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Return unresolved/corrupt transaction evidence; never auto-replay.
    pub fn incomplete_transactions(&self) -> Vec<Value> {
        let path = format!("{}.journal", self.path);
        let marker = match fs::read_to_string(self.recovery_path()) {
            Ok(text) => match crate::json::parse(&text) {
                Ok(v) if v.get("phase").and_then(|x| x.as_str()) == Some("begin") => Some(v),
                _ => Some(Value::obj(vec![("error", Value::Str("corrupt recovery marker".into()))])),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(Value::obj(vec![("error", Value::Str(format!("cannot read recovery marker: {}", e)))])),
        };
        let mut open: Vec<Value> = Vec::new();
        let mut errors: Vec<Value> = Vec::new();
        match fs::read_to_string(&path) {
            Ok(text) => {
                for (line_no, line) in text.lines().enumerate() {
                    match crate::json::parse(line) {
                        Ok(e) => match e.get("phase").and_then(|p| p.as_str()) {
                            Some("begin") => open.push(e),
                            Some("commit") | Some("rollback") => {
                                let key = Self::transaction_key(&e);
                                if let Some(pos) = open.iter().rposition(|item| Self::transaction_key(item) == key) {
                                    open.remove(pos);
                                } else {
                                    errors.push(Value::obj(vec![
                                        ("error", Value::Str("unmatched transaction completion".into())),
                                        ("record", e),
                                    ]));
                                }
                            }
                            _ => errors.push(Value::obj(vec![(
                                "error",
                                Value::Str(format!("unknown journal phase at line {}", line_no + 1)),
                            )])),
                        },
                        Err(_) => errors.push(Value::obj(vec![(
                            "error",
                            Value::Str(format!("corrupt journal line {}", line_no + 1)),
                        )])),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if marker.is_some() {
                    errors.push(Value::obj(vec![("error", Value::Str("journal missing while recovery marker exists".into()))]));
                }
            }
            Err(e) => errors.push(Value::obj(vec![("error", Value::Str(format!("cannot read journal: {}", e)))])),
        }
        if let Some(m) = marker {
            if m.get("error").is_some() {
                errors.push(m);
            } else if !open.contains(&m) {
                open.push(m);
            }
        }
        open.extend(errors);
        open
    }

    pub fn get(&self, name: &str) -> Result<&Partition, String> {
        self.parts
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| format!("no such partition: {}", name))
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_layout(&self.parts, self.size)
    }

    /// Validate candidate, journal begin, persist, commit in memory.
    /// On any failure the old state is kept.
    fn apply(&mut self, new_parts: Vec<Partition>, journal_entry: Vec<(&str, Value)>) -> Result<(), String> {
        self.ensure_clear()?;
        validate_layout(&new_parts, self.size)?;
        let mut begin = journal_entry.clone();
        begin.push(("phase", Value::Str("begin".into())));
        self.journal(&Value::obj(begin))?;
        let old = std::mem::replace(&mut self.parts, new_parts);
        if let Err(e) = self.save_meta_unchecked() {
            self.parts = old;
            return Err(e);
        }
        let mut commit = journal_entry;
        commit.push(("phase", Value::Str("commit".into())));
        // Metadata is not a successful transaction until the durable
        // completion record is written. Keep the recovery marker intact
        // and report failure if the journal cannot acknowledge it.
        self.journal(&Value::obj(commit))?;
        Ok(())
    }

    fn fill(&self, p: &Partition) -> Result<(), String> {
        let seed = p.name.as_bytes();
        let mut block = vec![0u8; 65536];
        for (i, b) in block.iter_mut().enumerate() {
            *b = seed[i % seed.len().max(1)];
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        f.seek(SeekFrom::Start(p.start)).map_err(|e| e.to_string())?;
        let mut remaining = p.used;
        while remaining > 0 {
            let n = remaining.min(block.len() as u64) as usize;
            f.write_all(&block[..n])
                .map_err(|_| "short write while filling image".to_string())?;
            remaining -= n as u64;
        }
        f.sync_all().map_err(|e| e.to_string())
    }

    pub fn payload_hash(&self, p: &Partition) -> Result<String, String> {
        let mut f = fs::File::open(&self.path).map_err(|e| e.to_string())?;
        f.seek(SeekFrom::Start(p.start)).map_err(|e| e.to_string())?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        let mut remaining = p.used;
        while remaining > 0 {
            let want = remaining.min(CHUNK as u64) as usize;
            let n = f.read(&mut buf[..want]).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err(format!("image truncated: {} payload incomplete", p.name));
            }
            h.update(&buf[..n]);
            remaining -= n as u64;
        }
        Ok(h.finalize_hex())
    }

    fn file_hash(path: &str) -> Result<String, String> {
        let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(h.finalize_hex())
    }

    pub fn create(&mut self, parts: Vec<Partition>) -> Result<(), String> {
        self.ensure_clear()?;
        validate_layout(&parts, self.size)?; // before touching any file
        if Path::new(&self.path).exists() {
            return Err(format!(
                "image already exists, refusing to overwrite: {}",
                self.path
            ));
        }
        {
            let f = fs::File::create(&self.path).map_err(|e| e.to_string())?;
            f.set_len(self.size).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        self.parts = parts;
        let result = (|| -> Result<(), String> {
            for p in self.parts.clone() {
                self.fill(&p)?;
            }
            self.save_meta()
        })();
        if result.is_err() {
            self.parts = Vec::new();
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_file(self.meta_path());
        }
        result
    }

    pub fn move_part(&mut self, name: &str, new_start: u64) -> Result<Partition, String> {
        self.ensure_clear()?;
        let p = self.get(name)?.clone();
        let mut candidate = self.parts.clone();
        candidate.iter_mut().find(|x| x.name == name).unwrap().start = new_start;
        validate_layout(&candidate, self.size)?; // before writing any byte
        let before = self.payload_hash(&p)?;
        let snapshot = format!("{}.recovery-snapshot-{}", self.path, unique_suffix());
        let snapshot_result = (|| -> Result<(), String> {
            let mut src = fs::File::open(&self.path).map_err(|e| e.to_string())?;
            let mut dst = fs::OpenOptions::new().write(true).create_new(true).open(&snapshot)
                .map_err(|e| e.to_string())?;
            std::io::copy(&mut src, &mut dst).map_err(|e| e.to_string())?;
            dst.sync_all().map_err(|e| e.to_string())?;
            drop(dst);
            let len = fs::metadata(&snapshot).map_err(|e| e.to_string())?.len();
            if len != self.size || Self::file_hash(&snapshot)? != Self::file_hash(&self.path)? {
                return Err("recovery snapshot verification failed".into());
            }
            Ok(())
        })();
        if let Err(e) = snapshot_result {
            let _ = fs::remove_file(&snapshot);
            return Err(e);
        }
        let fields = vec![
            ("op", Value::Str("move".into())),
            ("name", Value::Str(name.into())),
            ("from", Value::Int(p.start as i64)),
            ("to", Value::Int(new_start as i64)),
            ("hash", Value::Str(before.clone())),
            ("recovery_snapshot", Value::Str(snapshot.clone())),
            ("recovery_snapshot_hash", Value::Str(Self::file_hash(&snapshot)?)),
        ];
        let mut begin = fields.clone();
        begin.push(("phase", Value::Str("begin".into())));
        self.journal(&Value::obj(begin))?;

        let old_start = p.start;
        let move_result = (|| -> Result<(), String> {
            let mut t = fs::File::open(&snapshot).map_err(|e| e.to_string())?;
            let mut f = fs::OpenOptions::new().write(true).open(&self.path).map_err(|e| e.to_string())?;
            t.seek(SeekFrom::Start(p.start)).map_err(|e| e.to_string())?;
            f.seek(SeekFrom::Start(new_start)).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; CHUNK];
            let mut remaining = p.used;
            while remaining > 0 {
                let want = remaining.min(CHUNK as u64) as usize;
                let n = t.read(&mut buf[..want]).map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("snapshot truncated during move".into());
                }
                f.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                remaining -= n as u64;
            }
            f.sync_all().map_err(|e| e.to_string())?;
            self.parts.iter_mut().find(|x| x.name == name).unwrap().start = new_start;
            let moved = self.get(name)?.clone();
            if self.payload_hash(&moved)? != before {
                return Err("payload corrupted on move".into())
            }
            self.save_meta_unchecked()
        })();
        if let Err(e) = move_result {
            self.parts.iter_mut().find(|x| x.name == name).unwrap().start = old_start;
            let rollback = (|| -> Result<(), String> {
                fs::copy(&snapshot, &self.path).map_err(|e| e.to_string())?;
                let f = fs::OpenOptions::new().write(true).open(&self.path).map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())?;
                if fs::metadata(&self.path).map_err(|e| e.to_string())?.len() != self.size
                    || Self::file_hash(&self.path)? != Self::file_hash(&snapshot)? {
                    return Err("restored image failed full snapshot verification".into());
                }
                self.save_meta_unchecked()?;
                let mut terminal = fields.clone();
                terminal.push(("phase", Value::Str("rollback".into())));
                self.journal(&Value::obj(terminal))?;
                Ok(())
            })();
            if let Err(rollback_error) = rollback {
                return Err(format!(
                    "move failed ({}); rollback failed ({}); verified recovery snapshot retained at {}",
                    e, rollback_error, snapshot
                ));
            }
            let _ = fs::remove_file(&snapshot);
            return Err(e);
        }
        let mut commit = fields;
        commit.push(("phase", Value::Str("commit".into())));
        self.journal(&Value::obj(commit))?;
        let _ = fs::remove_file(&snapshot);
        Ok(self.get(name)?.clone())
    }

    /// Restore an interrupted image move from its verified, journal-bound
    /// full-image snapshot. This API is deliberately limited to image files.
    pub fn recover_move_snapshot(&mut self) -> Result<(), String> {
        let pending = self.incomplete_transactions();
        if pending.len() != 1 {
            return Err("recovery requires exactly one unresolved transaction".into());
        }
        let entry = &pending[0];
        if entry.get("op").and_then(|v| v.as_str()) != Some("move")
            || entry.get("phase").and_then(|v| v.as_str()) != Some("begin")
        {
            return Err("only an interrupted move can use snapshot recovery".into());
        }
        let marker_text = fs::read_to_string(self.recovery_path())
            .map_err(|_| "recovery marker is missing or corrupt".to_string())?;
        let marker = crate::json::parse(&marker_text)
            .map_err(|_| "recovery marker is missing or corrupt".to_string())?;
        if marker.get("phase").and_then(|v| v.as_str()) != Some("begin")
            || Self::transaction_key(&marker) != Self::transaction_key(entry)
        {
            return Err("recovery marker does not match the pending move".into());
        }
        let snapshot = entry.get("recovery_snapshot").and_then(|v| v.as_str())
            .ok_or("recovery snapshot identity is missing")?.to_string();
        let expected_hash = entry.get("recovery_snapshot_hash").and_then(|v| v.as_str())
            .ok_or("recovery snapshot hash is missing")?.to_string();
        let snapshot_path = Path::new(&snapshot);
        let image_path = Path::new(&self.path);
        let snapshot_name = snapshot_path.file_name().and_then(|v| v.to_str())
            .ok_or("recovery snapshot path is invalid")?;
        let image_name = image_path.file_name().and_then(|v| v.to_str())
            .ok_or("image path is invalid")?;
        let snapshot_parent = snapshot_path.parent().unwrap_or(Path::new(".")).canonicalize()
            .map_err(|e| e.to_string())?;
        let image_parent = image_path.parent().unwrap_or(Path::new(".")).canonicalize()
            .map_err(|e| e.to_string())?;
        let metadata = fs::symlink_metadata(snapshot_path).map_err(|e| e.to_string())?;
        if snapshot_parent != image_parent
            || !snapshot_name.starts_with(&format!("{}.recovery-snapshot-", image_name))
            || !metadata.is_file() || metadata.file_type().is_symlink()
        {
            return Err("recovery snapshot is outside the image recovery area".into());
        }
        if metadata.len() != self.size || Self::file_hash(&snapshot)? != expected_hash {
            return Err("recovery snapshot failed length or hash verification".into());
        }
        let name = entry.get("name").and_then(|v| v.as_str())
            .ok_or("recovery partition name is missing")?;
        let old_start = match entry.get("from") {
            Some(Value::Int(n)) if *n >= 0 => *n as u64,
            _ => return Err("recovery move origin is invalid".into()),
        };
        let mut candidate = self.parts.clone();
        let part = candidate.iter_mut().find(|p| p.name == name)
            .ok_or("recovery partition is missing from metadata")?;
        part.start = old_start;
        validate_layout(&candidate, self.size)?;

        let source = fs::File::open(&snapshot).map_err(|e| e.to_string())?;
        let mut restored = fs::OpenOptions::new().write(true).open(&self.path)
            .map_err(|e| e.to_string())?;
        restored.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let copied = std::io::copy(&mut source.take(self.size), &mut restored)
            .map_err(|e| e.to_string())?;
        if copied != self.size {
            return Err("recovery snapshot was truncated during restore".into());
        }
        restored.sync_all().map_err(|e| e.to_string())?;
        drop(restored);
        if fs::metadata(&self.path).map_err(|e| e.to_string())?.len() != self.size
            || Self::file_hash(&self.path)? != expected_hash
        {
            return Err("restored image failed full snapshot verification".into());
        }
        let previous = std::mem::replace(&mut self.parts, candidate);
        if let Err(e) = self.save_meta_unchecked() {
            self.parts = previous;
            return Err(e);
        }
        let mut terminal = match entry {
            Value::Obj(pairs) => pairs.clone(),
            _ => return Err("recovery transaction record is invalid".into()),
        };
        if let Some((_, phase)) = terminal.iter_mut().find(|(k, _)| k == "phase") {
            *phase = Value::Str("rollback".into());
        } else {
            terminal.push(("phase".into(), Value::Str("rollback".into())));
        }
        self.journal(&Value::Obj(terminal))?;
        let _ = fs::remove_file(snapshot_path);
        Ok(())
    }

    pub fn resize(&mut self, name: &str, new_size: u64) -> Result<Partition, String> {
        self.get(name)?;
        let mut candidate = self.parts.clone();
        candidate.iter_mut().find(|x| x.name == name).unwrap().size = new_size;
        self.apply(
            candidate,
            vec![
                ("op", Value::Str("resize".into())),
                ("name", Value::Str(name.into())),
                ("to", Value::Int(new_size as i64)),
            ],
        )?;
        Ok(self.get(name)?.clone())
    }

    pub fn split(&mut self, name: &str, at: u64, new_name: &str) -> Result<Partition, String> {
        let p = self.get(name)?.clone();
        if !(p.used <= at && at < p.size) {
            return Err("split point must be >= used and < size".into());
        }
        let mut candidate = self.parts.clone();
        let cp = candidate.iter_mut().find(|x| x.name == name).unwrap();
        let new_part = Partition::new(new_name, cp.start + at, cp.size - at, &cp.fs.clone(), 0);
        cp.size = at;
        candidate.push(new_part);
        candidate.sort_by_key(|x| x.start);
        self.apply(
            candidate,
            vec![
                ("op", Value::Str("split".into())),
                ("name", Value::Str(name.into())),
                ("at", Value::Int(at as i64)),
            ],
        )?;
        Ok(self.get(new_name)?.clone())
    }

    pub fn merge(&mut self, a: &str, b: &str) -> Result<Partition, String> {
        let pa = self.get(a)?.clone();
        let pb = self.get(b)?.clone();
        if pa.start + pa.size != pb.start {
            return Err("partitions are not adjacent".into());
        }
        if pb.used != 0 {
            return Err("merge target must be empty in prototype".into());
        }
        let mut candidate = self.parts.clone();
        candidate.iter_mut().find(|x| x.name == a).unwrap().size += pb.size;
        candidate.retain(|x| x.name != b);
        self.apply(
            candidate,
            vec![
                ("op", Value::Str("merge".into())),
                ("a", Value::Str(a.into())),
                ("b", Value::Str(b.into())),
            ],
        )?;
        Ok(self.get(a)?.clone())
    }

    pub fn clone_to(&self, dst_path: &str) -> Result<String, String> {
        self.ensure_clear()?;
        let dst_path = check_image_path(dst_path)?;
        if Path::new(&dst_path).exists() {
            return Err(format!(
                "destination exists, refusing to overwrite: {}",
                dst_path
            ));
        }
        let tmp = format!("{}.tmp-{}", dst_path, unique_suffix());
        let result = (|| -> Result<(), String> {
            let mut src = fs::File::open(&self.path).map_err(|e| e.to_string())?;
            let mut dst = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            std::io::copy(&mut src, &mut dst).map_err(|e| e.to_string())?;
            dst.sync_all().map_err(|e| e.to_string())?;
            drop(dst);
            fs::rename(&tmp, &dst_path).map_err(|e| e.to_string())
        })();
        let _ = fs::remove_file(&tmp);
        result?;
        if let Err(e) = fs::copy(self.meta_path(), format!("{}.json", dst_path)) {
            let _ = fs::remove_file(&dst_path);
            return Err(e.to_string());
        }
        Ok(dst_path)
    }

    pub fn check(&self) -> Result<Value, String> {
        self.validate()?;
        let incomplete = self.incomplete_transactions();
        let mut hashes: Vec<(String, Value)> = Vec::new();
        for p in &self.parts {
            let h = self.payload_hash(p)?;
            hashes.push((p.name.clone(), Value::Str(h[..12].to_string())));
        }
        Ok(Value::obj(vec![
            ("ok", Value::Bool(incomplete.is_empty())),
            ("parts", Value::Int(self.parts.len() as i64)),
            (
                "incomplete_transactions",
                Value::Arr(incomplete),
            ),
            ("hashes", Value::Obj(hashes)),
        ]))
    }
}

/// One-click extend plan: shrink donor from the left, move blockers
/// right-to-left into the freed space, extend target. Plan only.
/// `names` are partition names left-to-right; amount in caller's unit.
pub fn auto_extend_plan(
    names: &[String],
    target: &str,
    donor: &str,
    amount: f64,
) -> Result<Vec<Value>, String> {
    if !amount.is_finite() || amount <= 0.0 {
        return Err("amount must be a finite number > 0".into());
    }
    let mut seen = std::collections::HashSet::new();
    for n in names {
        if !seen.insert(n.clone()) {
            return Err("duplicate partition names".into());
        }
    }
    let ti = names
        .iter()
        .position(|n| n == target)
        .ok_or("target/donor not in partition list")?;
    let di = names
        .iter()
        .position(|n| n == donor)
        .ok_or("target/donor not in partition list")?;
    if di <= ti {
        return Err("donor must be right of target in prototype".into());
    }
    let amount_v = if amount == amount.trunc() && amount.abs() < 9e15 {
        Value::Int(amount as i64)
    } else {
        Value::Float(amount)
    };
    let op = |op: &str, name: &str| {
        Value::obj(vec![
            ("op", Value::Str(op.into())),
            ("name", Value::Str(name.into())),
            ("amount", amount_v.clone()),
        ])
    };
    let mut ops = vec![op("shrink_left", donor)];
    // Rightmost blocker first: it moves into the space freed by the donor,
    // then each next blocker moves into the space the previous one vacated.
    for name in names[ti + 1..di].iter().rev() {
        ops.push(op("move_right", name));
    }
    ops.push(op("extend_right", target));
    Ok(ops)
}
