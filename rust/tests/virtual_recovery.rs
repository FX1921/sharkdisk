//! Virtual images only. No device paths or live partition operations.
use sharkdisk::engine::{Partition, VirtualDisk};
use sharkdisk::json::Value;
use sharkdisk::sha256::Sha256;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;

struct Fixture(PathBuf);

impl Fixture {
    fn create() -> (Self, VirtualDisk) {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "virtual-{}-{:?}", std::process::id(), std::thread::current().id()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("disk.img");
        let mut vd = VirtualDisk::new(path.to_str().unwrap(), 1.0 / 16.0).unwrap();
        vd.create(vec![Partition::new("A", 0, 32768, "NTFS", 16384)]).unwrap();
        fs::write(path, (0..65536).map(|i| (i % 251) as u8).collect::<Vec<_>>()).unwrap();
        (Self(dir), vd)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn unrelated_commit_cannot_clear_interruption() {
    let (d, mut vd) = Fixture::create();
    for (name, phase) in [("A", "begin"), ("B", "commit")] {
        let entry = Value::obj(vec![
            ("op", Value::Str("move".into())),
            ("name", Value::Str(name.into())),
            ("phase", Value::Str(phase.into())),
        ]);
        if name == "A" {
            vd.journal(&entry).unwrap();
        } else {
            let mut f = fs::OpenOptions::new().append(true).open(format!("{}.journal", vd.path)).unwrap();
            writeln!(f, "{}", entry.to_string_compact()).unwrap();
        }
    }
    let report = vd.check().unwrap();
    assert_eq!(report.get("ok"), Some(&Value::Bool(false)));
    let pending = report.get("incomplete_transactions").unwrap().as_arr().unwrap();
    assert_eq!(pending[0].get("name").unwrap().as_str(), Some("A"));
    let original = fs::read(&vd.path).unwrap();
    let clone = d.0.join("clone.img");
    assert!(vd.move_part("A", 1024).is_err());
    assert!(vd.resize("A", 32769).is_err());
    assert!(vd.save_meta().is_err());
    assert!(vd.clone_to(clone.to_str().unwrap()).is_err());
    assert!(!clone.exists());
    assert_eq!(fs::read(&vd.path).unwrap(), original);
}

#[test]
fn missing_journal_does_not_clear_durable_recovery_marker() {
    let (d, mut vd) = Fixture::create();
    vd.journal(&Value::obj(vec![
        ("op", Value::Str("move".into())),
        ("name", Value::Str("A".into())),
        ("from", Value::Int(0)),
        ("to", Value::Int(1024)),
        ("hash", Value::Str("snapshot-hash".into())),
        ("phase", Value::Str("begin".into())),
    ])).unwrap();
    fs::remove_file(format!("{}.journal", vd.path)).unwrap();
    let report = vd.check().unwrap();
    assert_eq!(report.get("ok"), Some(&Value::Bool(false)));
    assert!(report.get("incomplete_transactions").unwrap().as_arr().unwrap().len() >= 1);
    assert!(vd.move_part("A", 1024).is_err());
    assert!(vd.clone_to(d.0.join("clone.img").to_str().unwrap()).is_err());
}

#[test]
fn failed_move_restores_bytes_and_keeps_verified_snapshot_when_rollback_cannot_commit() {
    let (d, mut vd) = Fixture::create();
    let original = fs::read(&vd.path).unwrap();
    let meta = format!("{}.json", vd.path);
    fs::remove_file(&meta).unwrap();
    fs::create_dir(&meta).unwrap();

    let error = vd.move_part("A", 1024).unwrap_err();
    assert!(error.contains("verified recovery snapshot retained"));
    assert_eq!(fs::read(&vd.path).unwrap(), original);
    assert_eq!(vd.get("A").unwrap().start, 0);
    let snapshots: Vec<_> = fs::read_dir(&d.0).unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("disk.img.recovery-snapshot-"))
        .collect();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(fs::read(&snapshots[0]).unwrap(), original);
    assert_eq!(vd.check().unwrap().get("ok"), Some(&Value::Bool(false)));
    assert!(vd.move_part("A", 2048).is_err());

    let interrupted = fs::read(&vd.path).unwrap();
    let snapshot_bytes = fs::read(&snapshots[0]).unwrap();
    let mut corrupted = snapshot_bytes.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 1;
    fs::write(&snapshots[0], &corrupted).unwrap();
    assert!(vd.recover_move_snapshot().unwrap_err().contains("snapshot failed"));
    assert_eq!(fs::read(&vd.path).unwrap(), interrupted);
    fs::write(&snapshots[0], &snapshot_bytes).unwrap();

    fs::remove_dir(&meta).unwrap();
    fs::write(&meta, r#"{"size":65536,"parts":[{"name":"A","start":0,"size":32768,"fs":"NTFS","used":16384}]}"#).unwrap();
    let mut reopened = VirtualDisk::open(&vd.path).unwrap();
    reopened.recover_move_snapshot().unwrap();
    assert_eq!(fs::read(&vd.path).unwrap(), original);
    assert_eq!(reopened.get("A").unwrap().start, 0);
    assert_eq!(reopened.check().unwrap().get("ok"), Some(&Value::Bool(true)));
    assert!(!snapshots[0].exists());
}

#[test]
fn interrupted_move_recovers_after_reopening_image() {
    let (d, vd) = Fixture::create();
    let original = fs::read(&vd.path).unwrap();
    let before = vd.payload_hash(&vd.get("A").unwrap().clone()).unwrap();
    let snapshot = d.0.join("disk.img.recovery-snapshot-crash");
    fs::write(&snapshot, &original).unwrap();
    let mut snapshot_hasher = Sha256::new();
    snapshot_hasher.update(&original);
    let snapshot_hash = snapshot_hasher.finalize_hex();
    let begin = Value::obj(vec![
        ("op", Value::Str("move".into())),
        ("name", Value::Str("A".into())),
        ("from", Value::Int(0)),
        ("to", Value::Int(1024)),
        ("hash", Value::Str(before)),
        ("recovery_snapshot", Value::Str(snapshot.to_string_lossy().into())),
        ("recovery_snapshot_hash", Value::Str(snapshot_hash)),
        ("phase", Value::Str("begin".into())),
    ]);
    vd.journal(&begin).unwrap();

    let mut image = fs::OpenOptions::new().write(true).open(&vd.path).unwrap();
    image.seek(SeekFrom::Start(1024)).unwrap();
    image.write_all(&original[..16384]).unwrap();
    image.sync_all().unwrap();
    let meta = Value::obj(vec![
        ("size", Value::Int(65536)),
        ("parts", Value::Arr(vec![Partition::new("A", 1024, 32768, "NTFS", 16384).to_json()])),
    ]);
    fs::write(format!("{}.json", vd.path), meta.to_string_compact()).unwrap();
    drop(image);
    drop(vd);

    let mut reopened = VirtualDisk::open(d.0.join("disk.img").to_str().unwrap()).unwrap();
    assert_eq!(reopened.check().unwrap().get("ok"), Some(&Value::Bool(false)));
    reopened.recover_move_snapshot().unwrap();
    assert_eq!(fs::read(&reopened.path).unwrap(), original);
    assert_eq!(reopened.get("A").unwrap().start, 0);
    assert_eq!(reopened.check().unwrap().get("ok"), Some(&Value::Bool(true)));
    assert!(!snapshot.exists());
}
