//! P1 parity tests: duplicate finder, secure erase gate, WinToGo
//! plan, NTFS->FAT32 rebuild. Temp images only.
use sharkdisk::engine::{Partition, VirtualDisk};
use sharkdisk::json::Value;
use sharkdisk::p1;
use std::fs;
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sharkdisk-p1-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}
fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}
fn num(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0) as u64
}

#[test]
fn duplicates_scan_plan_execute() {
    let dir = tmpdir("dups");
    fs::create_dir_all(dir.join("sub")).unwrap();
    let payload = vec![b'A'; 200_000];
    for rel in ["a.bin", "sub/b.bin", "sub/c.bin"] {
        fs::write(dir.join(rel), &payload).unwrap();
    }
    let mut tricky = payload.clone();
    tricky[100_000] = b'B';
    fs::write(dir.join("tricky.bin"), &tricky).unwrap();
    fs::write(dir.join("unique.bin"), b"unique").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("a.bin"), dir.join("link.bin")).unwrap();

    let scan = p1::find_duplicates(&[dir.to_string_lossy().to_string()], 1, 200_000).unwrap();
    assert_eq!(num(&scan, "group_count"), 1);
    assert_eq!(num(&scan, "reclaimable_bytes"), 400_000);
    #[cfg(unix)]
    assert_eq!(num(&scan, "skipped_symlinks"), 1);

    let plan = p1::plan_duplicate_cleanup(&scan, None).unwrap();
    assert_eq!(num(&plan, "delete_count"), 2);
    let dry = p1::execute_duplicate_cleanup(&plan, false, true).unwrap();
    assert_eq!(dry.get("executed"), Some(&Value::Bool(false)));
    // delete-all refused
    let groups = scan.get("groups").unwrap().as_arr().unwrap();
    let all: Vec<String> = groups[0]
        .get("files")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .map(|f| f.get("path").unwrap().as_str().unwrap().to_string())
        .collect();
    assert!(p1::plan_duplicate_cleanup(&scan, Some(&all)).is_err());
    // changed file skipped
    let victim = plan.get("delete").unwrap().as_arr().unwrap()[0]
        .get("path")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    fs::write(&victim, b"changed").unwrap();
    let res = p1::execute_duplicate_cleanup(&plan, true, false).unwrap();
    assert_eq!(res.get("deleted").unwrap().as_arr().unwrap().len(), 1);
    assert_eq!(res.get("skipped").unwrap().as_arr().unwrap().len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn secure_erase_plan_and_virtual() {
    let nvme = p1::plan_secure_erase(&Value::obj(vec![
        ("media_type", s("SSD")),
        ("bus", s("NVMe")),
        ("sanitize_supported", Value::Bool(true)),
    ]))
    .unwrap();
    assert_eq!(nvme.get("method").unwrap().as_str(), Some("nvme_sanitize"));
    assert_eq!(nvme.get("blocked").unwrap().as_arr().unwrap().len(), 0);
    let sys = p1::plan_secure_erase(&Value::obj(vec![
        ("media_type", s("SSD")),
        ("bus", s("NVMe")),
        ("is_system", Value::Bool(true)),
    ]))
    .unwrap();
    assert!(!sys.get("blocked").unwrap().as_arr().unwrap().is_empty());
    let usb = p1::plan_secure_erase(&Value::obj(vec![
        ("media_type", s("SSD")),
        ("bus", s("USB")),
    ]))
    .unwrap();
    assert_eq!(usb.get("method").unwrap().as_str(), Some("overwrite_fallback"));

    let dir = tmpdir("erase");
    let img = dir.join("erase.img");
    fs::write(&img, vec![0x5au8; 4 * 1024 * 1024]).unwrap();
    let path = img.to_string_lossy().to_string();
    let dry = p1::execute_secure_erase_virtual(&path, false, true, None, false, false).unwrap();
    assert_eq!(dry.get("executed"), Some(&Value::Bool(false)));
    assert!(p1::execute_secure_erase_virtual(
        &path, true, false, Some("erase"), true, true
    )
    .is_err());
    assert!(p1::execute_secure_erase_virtual(
        &path,
        true,
        false,
        Some(p1::SECURE_ERASE_PHRASE),
        true,
        false
    )
    .is_err());
    let res = p1::execute_secure_erase_virtual(
        &path,
        true,
        false,
        Some(p1::SECURE_ERASE_PHRASE),
        true,
        true,
    )
    .unwrap();
    assert_eq!(res.get("verified_all_zero"), Some(&Value::Bool(true)));
    assert!(fs::read(&img).unwrap().iter().all(|b| *b == 0));
    assert!(p1::execute_secure_erase_virtual(
        "/dev/sda",
        true,
        false,
        Some(p1::SECURE_ERASE_PHRASE),
        true,
        true
    )
    .is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wintogo_plan() {
    let plan = p1::plan_wintogo(64 * 1024 * 1024 * 1024, "uefi", None, "fixed", "Windows")
        .unwrap();
    assert_eq!(plan.get("style").unwrap().as_str(), Some("GPT"));
    assert_eq!(plan.get("layout").unwrap().as_arr().unwrap().len(), 3);
    assert!(plan
        .get("apply_script")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("bcdboot"));
    let bios = p1::plan_wintogo(32 * 1024 * 1024 * 1024, "bios", None, "fixed", "Windows")
        .unwrap();
    assert_eq!(bios.get("style").unwrap().as_str(), Some("MBR"));
    assert!(p1::plan_wintogo(8 * 1024 * 1024 * 1024, "uefi", None, "fixed", "Windows").is_err());
    assert!(p1::plan_wintogo(
        32 * 1024 * 1024 * 1024,
        "uefi",
        Some(40 * 1024 * 1024 * 1024),
        "fixed",
        "Windows"
    )
    .is_err());
    // Virtual execute: sparse 64GiB image, table verified by re-parse.
    let dir = tmpdir("wintogo");
    let img = dir.join("wintogo.img");
    let path = img.to_string_lossy().to_string();
    let dry = p1::execute_wintogo_virtual(&path, &plan, false, true, false).unwrap();
    assert_eq!(dry.get("executed"), Some(&Value::Bool(false)));
    assert!(p1::execute_wintogo_virtual(&path, &plan, false, false, false).is_err());
    let res = p1::execute_wintogo_virtual(&path, &plan, true, false, false).unwrap();
    assert_eq!(res.get("executed"), Some(&Value::Bool(true)));
    let props = res.get("properties").unwrap();
    assert_eq!(props.get("partition_style").unwrap().as_str(), Some("GPT"));
    assert_eq!(props.get("partitions").unwrap().as_arr().unwrap().len(), 3);
    // Overwrite gate.
    assert!(p1::execute_wintogo_virtual(&path, &plan, true, false, false).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn convert_plan_and_virtual() {
    let src = Value::obj(vec![
        ("fs", s("NTFS")),
        ("size_bytes", Value::Int(64 * 1024 * 1024 * 1024)),
        ("used_bytes", Value::Int(10 * 1024 * 1024 * 1024)),
    ]);
    let plan = p1::plan_convert_ntfs_to_fat32(
        &src,
        &[Value::obj(vec![
            ("path", s("docs/a.txt")),
            ("size_bytes", Value::Int(100)),
        ])],
    )
    .unwrap();
    assert_eq!(plan.get("blocked").unwrap().as_arr().unwrap().len(), 0);
    let big = p1::plan_convert_ntfs_to_fat32(
        &src,
        &[Value::obj(vec![
            ("path", s("movie.mkv")),
            ("size_bytes", Value::Int(5 * 1024 * 1024 * 1024)),
        ])],
    )
    .unwrap();
    assert!(!big.get("blocked").unwrap().as_arr().unwrap().is_empty());
    assert_eq!(big.get("file_problems").unwrap().as_arr().unwrap().len(), 1);

    let dir = tmpdir("convert");
    let img = dir.join("vd.img");
    let mut vd = VirtualDisk::new(&img.to_string_lossy(), 64.0).unwrap();
    vd.create(vec![Partition::new(
        "data",
        1024 * 1024,
        32 * 1024 * 1024,
        "NTFS",
        8 * 1024 * 1024,
    )])
    .unwrap();
    let dry = p1::execute_convert_virtual(&mut vd, "data", false, true).unwrap();
    assert_eq!(dry.get("executed"), Some(&Value::Bool(false)));
    assert!(p1::execute_convert_virtual(&mut vd, "data", false, false).is_err());
    let res = p1::execute_convert_virtual(&mut vd, "data", true, false).unwrap();
    assert_eq!(res.get("payload_preserved"), Some(&Value::Bool(true)));
    assert_eq!(vd.get("data").unwrap().fs, "FAT32");
    assert!(p1::execute_convert_virtual(&mut vd, "data", true, false).is_err());
    let _ = fs::remove_dir_all(&dir);
}
