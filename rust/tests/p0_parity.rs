//! P0 AOMEI-gap parity tests mirroring python/tests/test_p0_features.py:
//! allocate / hide / active / type-id / properties / quick-partition /
//! init-disk / PE boot disk / operation log. Plans + virtual-image
//! execution only; no real devices. Every destructive virtual execute
//! is checked for dry-run default and the confirm gate.
//!
//! Images are <=64MiB except the PE virtual execute: the PE plan
//! minimum is 256MiB (mirroring Python), so that image is a sparse
//! 256MiB file (set_len, only table + stub sectors written) in
//! temp_dir and removed on drop. Run with TMPDIR on real disk, e.g.
//! TMPDIR=~/workspace/.tmp-test cargo test --release --test p0_parity

use sharkdisk::aomei::*;
use sharkdisk::engine::{Partition, VirtualDisk};
use sharkdisk::json::{self, Value};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::SystemTime;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "sharkdisk-p0-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&d).unwrap();
        TempDir(fs::canonicalize(&d).unwrap())
    }
    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().to_string()
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or_else(|| {
        panic!("missing string {} in {}", k, v.to_string_compact())
    })
}
fn i(v: &Value, k: &str) -> i64 {
    match v.get(k) {
        Some(Value::Int(n)) => *n,
        other => panic!("missing int {} in {:?} ({})", k, other, v.to_string_compact()),
    }
}
fn b(v: &Value, k: &str) -> bool {
    v.get(k).map(|x| x.is_true()).unwrap_or(false)
}
fn arr<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v.get(k)
        .and_then(|x| x.as_arr())
        .unwrap_or_else(|| panic!("missing array {} in {}", k, v.to_string_compact()))
}
fn ops(plan: &Value) -> Vec<String> {
    arr(plan, "ops")
        .iter()
        .map(|o| s(o, "op").to_string())
        .collect()
}

fn virtual_disk(path: &str) -> VirtualDisk {
    let mut vd = VirtualDisk::new(path, 64.0).unwrap();
    vd.parts = vec![
        Partition::new("C", MIB, 16 * MIB, "NTFS", 8 * MIB),
        Partition::new("D", 17 * MIB, 16 * MIB, "NTFS", 4 * MIB),
        Partition::new("E", 33 * MIB, 24 * MIB, "NTFS", 8 * MIB),
    ];
    vd
}

#[test]
fn feature_matrix_and_helpers() {
    let ids: Vec<String> = p0_feature_matrix()
        .as_arr()
        .unwrap()
        .iter()
        .map(|f| s(f, "id").to_string())
        .collect();
    for required in [
        "allocate",
        "hide_partition",
        "active_partition",
        "type_id",
        "properties",
        "quick_partition",
        "init_disk",
        "pe_boot_disk",
        "operation_log",
    ] {
        assert!(ids.iter().any(|x| x == required), "{}", required);
    }
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(
        normalize_guid("{EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}").unwrap(),
        GPT_BASIC
    );
    assert!(normalize_guid("not-a-guid").is_err());
}

#[test]
fn allocate_capacity_and_plans_both_directions() {
    let td = TempDir::new("alloc-plan");
    let vd = virtual_disk(&td.path("plan.img")); // plan only, no file
    // donor right of target, blocker D
    let cap = allocate_capacity(&vd, "E", "C", 2 * MIB, 4 * MIB).unwrap();
    assert!(b(&cap, "can_allocate"));
    assert_eq!(s(&cap, "direction"), "donor_right_of_target");
    assert_eq!(arr(&cap, "blockers").len(), 1);
    assert_eq!(arr(&cap, "blockers")[0].as_str(), Some("D"));
    // donor E: floor = max(4MiB, used 8MiB + headroom 2MiB) = 10MiB,
    // max = align_down(24 - 10) = 14MiB
    assert_eq!(i(&cap, "max_amount_bytes"), 14 * MIB as i64);
    let plan = plan_allocate(&vd, "E", "C", 4 * MIB, 2 * MIB, 4 * MIB).unwrap();
    assert_eq!(s(&plan, "kind"), "allocate");
    assert!(b(&plan, "executor_compatible"));
    assert_eq!(ops(&plan), vec!["shrink_left", "move", "extend_right"]);
    let final_layout = arr(&plan, "final_layout");
    let by_name = |n: &str| {
        final_layout
            .iter()
            .find(|p| s(p, "name") == n)
            .unwrap()
            .clone()
    };
    assert_eq!(i(&by_name("C"), "size"), 20 * MIB as i64);
    assert_eq!(i(&by_name("E"), "size"), 20 * MIB as i64);
    assert_eq!(i(&by_name("D"), "offset"), 21 * MIB as i64);
    assert_eq!(
        i(plan.get("before_after").unwrap().get("C").unwrap(), "to_size"),
        20 * MIB as i64
    );
    assert_eq!(arr(&plan, "wizard_steps").len(), 4);
    assert_eq!(s(&plan, "plan_id").len(), 64);
    // refusals: beyond capacity, same partition, zero amount
    assert!(plan_allocate(&vd, "E", "C", 15 * MIB, 2 * MIB, 4 * MIB).is_err());
    assert!(plan_allocate(&vd, "C", "C", MIB, 2 * MIB, 4 * MIB).is_err());
    assert!(plan_allocate(&vd, "E", "C", 0, 2 * MIB, 4 * MIB).is_err());

    // donor left of target: shrink_right/move/extend_left, plan-only real exec
    let plan_l = plan_allocate(&vd, "C", "E", 4 * MIB, 2 * MIB, 4 * MIB).unwrap();
    assert_eq!(s(&plan_l, "direction"), "donor_left_of_target");
    assert!(!b(&plan_l, "executor_compatible"));
    assert_eq!(ops(&plan_l), vec!["shrink_right", "move", "extend_left"]);
    let fl = arr(&plan_l, "final_layout");
    let by_name_l = |n: &str| fl.iter().find(|p| s(p, "name") == n).unwrap().clone();
    assert_eq!(i(&by_name_l("C"), "size"), 12 * MIB as i64);
    assert_eq!(i(&by_name_l("D"), "offset"), 13 * MIB as i64);
    assert_eq!(i(&by_name_l("E"), "offset"), 29 * MIB as i64);
    assert_eq!(i(&by_name_l("E"), "size"), 28 * MIB as i64);
    assert!(arr(&plan_l, "warnings")
        .iter()
        .any(|w| w.as_str().unwrap_or("").contains("plan-only")));
}

#[test]
fn allocate_virtual_execute_both_directions() {
    let td = TempDir::new("alloc-exec");
    for (donor, target) in [("E", "C"), ("C", "E")] {
        let path = td.path(&format!("alloc-{}.img", donor));
        let mut vd = VirtualDisk::new(&path, 64.0).unwrap();
        vd.create(vec![
            Partition::new("C", MIB, 16 * MIB, "NTFS", 8 * MIB),
            Partition::new("D", 17 * MIB, 16 * MIB, "NTFS", 4 * MIB),
            Partition::new("E", 33 * MIB, 24 * MIB, "NTFS", 8 * MIB),
        ])
        .unwrap();
        let hashes: Vec<(String, String)> = vd
            .parts
            .iter()
            .map(|p| (p.name.clone(), vd.payload_hash(p).unwrap()))
            .collect();
        let target_before = vd.get(target).unwrap().size;
        // dry-run default: reports, writes nothing
        let dry = execute_allocate_virtual(&mut vd, donor, target, 4 * MIB, false, true)
            .unwrap();
        assert!(b(&dry, "dry_run") && !b(&dry, "executed"));
        assert_eq!(vd.get(target).unwrap().size, target_before);
        // confirm gate
        assert!(
            execute_allocate_virtual(&mut vd, donor, target, 4 * MIB, false, false)
                .is_err(),
            "allocate virtual without confirm must be refused"
        );
        let res = execute_allocate_virtual(&mut vd, donor, target, 4 * MIB, true, false)
            .unwrap();
        assert!(b(&res, "executed"));
        assert_eq!(vd.get(target).unwrap().size, target_before + 4 * MIB);
        // payload hashes unchanged for every partition
        for (name, digest) in &hashes {
            let p = vd.get(name).unwrap().clone();
            assert_eq!(&vd.payload_hash(&p).unwrap(), digest, "hash {}", name);
        }
        assert_eq!(arr(&res, "payload_hashes_preserved").len(), 3);
        vd.validate().unwrap();
        // beyond donor used floor refused
        assert!(
            execute_allocate_virtual(&mut vd, donor, target, 500 * MIB, true, false)
                .is_err()
        );
    }
}

#[test]
fn properties_virtual_disk() {
    let td = TempDir::new("props");
    let vd = virtual_disk(&td.path("props.img"));
    let props = partition_properties(&vd, "C").unwrap();
    assert_eq!(s(&props, "role"), "Data");
    assert_eq!(i(&props, "free_bytes"), 8 * MIB as i64);
    assert_eq!(props.get("used_pct").unwrap().as_f64(), Some(50.0));
    assert!(b(&props, "offset_aligned_1mib"));
    assert_eq!(i(&props, "free_after_bytes"), 0);
    assert!(b(&props, "movable"));
    assert!(partition_properties(&vd, "Z").is_err());
    let dprops = disk_properties(&vd).unwrap();
    assert_eq!(i(&dprops, "partition_count"), 3);
    // 1MiB head + 7MiB tail (64 - 57)
    assert_eq!(i(&dprops, "unallocated_bytes"), 8 * MIB as i64);
    assert_eq!(arr(&dprops, "partitions").len(), 3);
}

fn make_gpt_image(td: &TempDir, name: &str) -> String {
    let plan = plan_quick_partition(64 * MIB, Some("two_equal_ntfs"), None, None, None)
        .unwrap();
    let img = td.path(name);
    let res = execute_quick_partition_virtual(&img, &plan, true, false, false, 512)
        .unwrap();
    assert!(b(&res, "executed"));
    img
}

#[test]
fn hide_active_type_id_gpt_image() {
    let td = TempDir::new("gpt-flags");
    let img = make_gpt_image(&td, "gpt.img");

    // plan + dry-run writes nothing
    let plan = plan_hide(&img, Some(0), None, true, Some(0), 512).unwrap();
    assert!(s(&plan, "diskpart_script").contains("attributes volume set hidden"));
    let dry = execute_hide_virtual(&img, Some(0), None, true, false, true, 512).unwrap();
    assert!(b(&dry, "dry_run") && b(&dry, "changed"));
    let props = image_properties(&img, 512).unwrap();
    assert_eq!(s(&props, "partition_style"), "GPT");
    assert!(!b(arr(&props, "partitions")[0].get("flags").unwrap(), "hidden"));
    // confirm gate
    assert!(execute_hide_virtual(&img, Some(0), None, true, false, false, 512).is_err());
    // execute + verify flags
    let res = execute_hide_virtual(&img, Some(0), None, true, true, false, 512).unwrap();
    assert!(b(&res, "executed"));
    assert!(b(res.get("gpt_health").unwrap(), "ok"));
    let props = image_properties(&img, 512).unwrap();
    let flags = arr(&props, "partitions")[0].get("flags").unwrap().clone();
    assert!(b(&flags, "hidden") && b(&flags, "no_drive_letter"));
    // unhide by unique GUID
    let uniq = s(&arr(&props, "partitions")[0], "unique_guid").to_string();
    execute_hide_virtual(&img, None, Some(&uniq), false, true, false, 512).unwrap();
    let props = image_properties(&img, 512).unwrap();
    assert!(!b(arr(&props, "partitions")[0].get("flags").unwrap(), "hidden"));

    // active on GPT refused, plan and execute
    assert!(plan_set_active(&img, 0, Some(0), 512).is_err());
    assert!(execute_set_active_virtual(&img, 0, true, false, 512).is_err());

    // type id: alias -> recovery GUID
    let tid_plan = plan_set_type_id(
        &img,
        &Value::Str("linux".into()),
        Some(0),
        None,
        Some(0),
        512,
    )
    .unwrap();
    assert_eq!(
        s(tid_plan.get("change").unwrap(), "type_guid_to"),
        GPT_LINUX_FS
    );
    let tid = execute_set_type_id_virtual(
        &img,
        &Value::Str("recovery".into()),
        Some(1),
        None,
        true,
        false,
        512,
    )
    .unwrap();
    assert_eq!(s(&tid, "type_after"), GPT_RECOVERY);
    let props = image_properties(&img, 512).unwrap();
    assert_eq!(
        s(&arr(&props, "partitions")[1], "type_name"),
        "Windows Recovery Environment"
    );
    // zero GUID refused
    assert!(execute_set_type_id_virtual(
        &img,
        &Value::Str(ZERO_GUID.into()),
        Some(1),
        None,
        true,
        false,
        512
    )
    .is_err());

    // device paths refused (read and write paths)
    assert!(image_properties("/dev/null", 512).is_err());
    assert!(execute_hide_virtual("/dev/null", Some(0), None, true, true, false, 512).is_err());
    assert!(execute_hide_virtual(
        r"\\.\PhysicalDrive0",
        Some(0),
        None,
        true,
        true,
        false,
        512
    )
    .is_err());
}

#[test]
fn parse_type_id_aliases_and_refusals() {
    assert_eq!(
        parse_type_id(&Value::Str("esp".into()), "MBR").unwrap(),
        Value::Int(0xEF)
    );
    assert_eq!(
        parse_type_id(&Value::Str("ntfs".into()), "GPT").unwrap(),
        Value::Str(GPT_BASIC.into())
    );
    assert_eq!(
        parse_type_id(&Value::Str("0x0c".into()), "MBR").unwrap(),
        Value::Int(0x0C)
    );
    for bad in [
        Value::Int(0x00),
        Value::Int(0xEE),
        Value::Int(0x05),
        Value::Int(0x0F),
        Value::Str("0x100".into()),
        Value::Str("nonsense".into()),
        Value::Bool(true),
    ] {
        assert!(parse_type_id(&bad, "MBR").is_err(), "bad MBR type {:?}", bad);
    }
    assert!(parse_type_id(&Value::Str("not-a-guid".into()), "GPT").is_err());
    assert!(parse_type_id(&Value::Int(7), "GPT").is_err());
    assert!(parse_type_id(&Value::Str("msr".into()), "MBR").is_err());
}

#[test]
fn hide_active_type_id_mbr_image() {
    let td = TempDir::new("mbr-flags");
    let specs = json::parse(
        r#"[{"label":"A","fs":"NTFS","percent":25,"letter":"D"},
            {"label":"B","fs":"FAT32","rest":true}]"#,
    )
    .unwrap();
    let plan = plan_quick_partition(64 * MIB, None, Some(&specs), Some("MBR"), None)
        .unwrap();
    assert_eq!(i(&arr(&plan, "layout")[0], "size"), 16 * MIB as i64);
    assert_eq!(i(&arr(&plan, "layout")[1], "mbr_type"), 0x0C);
    let img = td.path("mbr.img");
    execute_quick_partition_virtual(&img, &plan, true, false, false, 512).unwrap();

    // plans
    let act = plan_set_active(&img, 1, Some(1), 512).unwrap();
    assert!(s(&act, "diskpart_script").trim_end().ends_with("active"));
    let hide_plan = plan_hide(&img, Some(1), None, true, Some(1), 512).unwrap();
    assert_eq!(i(hide_plan.get("change").unwrap(), "mbr_type_from"), 0x0C);
    assert_eq!(i(hide_plan.get("change").unwrap(), "mbr_type_to"), 0x1C);
    assert!(s(&hide_plan, "diskpart_script").contains("set id=1c"));

    // set active: exactly one
    let res = execute_set_active_virtual(&img, 1, true, false, 512).unwrap();
    assert_eq!(arr(&res, "active_after").len(), 1);
    let res = execute_set_active_virtual(&img, 0, true, false, 512).unwrap();
    assert_eq!(arr(&res, "active_before")[0], Value::Int(1));
    let props = image_properties(&img, 512).unwrap();
    assert_eq!(s(&props, "partition_style"), "MBR");
    let actives: Vec<bool> = arr(&props, "partitions")
        .iter()
        .map(|p| b(p.get("flags").unwrap(), "active"))
        .collect();
    assert_eq!(actives, vec![true, false]);
    // confirm gate
    assert!(execute_set_active_virtual(&img, 1, false, false, 512).is_err());

    // hide via type bit, unhide, retype to linux, hide then refused
    execute_hide_virtual(&img, Some(1), None, true, true, false, 512).unwrap();
    let props = image_properties(&img, 512).unwrap();
    assert_eq!(i(&arr(&props, "partitions")[1], "mbr_type"), 0x1C);
    assert!(b(arr(&props, "partitions")[1].get("flags").unwrap(), "hidden"));
    execute_hide_virtual(&img, Some(1), None, false, true, false, 512).unwrap();
    execute_set_type_id_virtual(
        &img,
        &Value::Int(0x83),
        Some(1),
        None,
        true,
        false,
        512,
    )
    .unwrap();
    let props = image_properties(&img, 512).unwrap();
    assert_eq!(s(&arr(&props, "partitions")[1], "type_name"), "Linux filesystem");
    assert!(
        execute_hide_virtual(&img, Some(1), None, true, true, false, 512).is_err(),
        "hide linux type via type bit must be refused"
    );
    // extended type refused at execute too
    assert!(execute_set_type_id_virtual(
        &img,
        &Value::Int(0x05),
        Some(1),
        None,
        true,
        false,
        512
    )
    .is_err());
}

#[test]
fn quick_partition_plan_and_virtual() {
    let td = TempDir::new("quick");
    let templates = quick_partition_templates();
    for key in ["single_ntfs", "two_equal_ntfs", "system_plus_data", "single_fat32"] {
        assert!(templates.get(key).is_some(), "{}", key);
    }
    // system_plus_data layout math (plan only, 1GiB)
    let qp = plan_quick_partition(GIB, Some("system_plus_data"), None, None, None).unwrap();
    let roles: Vec<String> = arr(&qp, "layout")
        .iter()
        .map(|p| s(p, "role").to_string())
        .collect();
    assert_eq!(roles, vec!["ESP", "MSR", "BASIC", "BASIC"]);
    assert_eq!(i(&arr(&qp, "layout")[0], "size"), 260 * MIB as i64);
    let last = &arr(&qp, "layout")[3];
    assert_eq!(i(last, "offset") + i(last, "size"), (GIB - MIB) as i64);
    assert!(s(&qp, "diskpart_script").contains("create partition efi size=260"));
    assert!(s(&qp, "diskpart_script").contains("clean"));
    assert!(b(&qp, "destructive"));

    // refusals
    let five = json::parse(
        r#"[{"label":"0","fs":"NTFS","percent":10},{"label":"1","fs":"NTFS","percent":10},
            {"label":"2","fs":"NTFS","percent":10},{"label":"3","fs":"NTFS","percent":10},
            {"label":"4","fs":"NTFS","percent":10}]"#,
    )
    .unwrap();
    assert!(plan_quick_partition(GIB, None, Some(&five), Some("MBR"), None).is_err());
    let dup_letter = json::parse(
        r#"[{"label":"A","fs":"NTFS","rest":true,"letter":"D"},
            {"label":"B","fs":"NTFS","size_bytes":67108864,"letter":"D"}]"#,
    )
    .unwrap();
    assert!(plan_quick_partition(GIB, None, Some(&dup_letter), None, None).is_err());
    let exceed = json::parse(
        r#"[{"label":"A","fs":"NTFS","size_bytes":262144000},
            {"label":"B","fs":"NTFS","rest":true}]"#,
    )
    .unwrap();
    assert!(plan_quick_partition(256 * MIB, None, Some(&exceed), None, None).is_err());
    assert!(plan_quick_partition(GIB, Some("nope"), None, None, None).is_err());
    assert!(plan_quick_partition(32 * MIB, Some("single_ntfs"), None, None, None).is_err());

    // virtual execute on 64MiB image: dry / confirm / execute / overwrite gates
    let plan = plan_quick_partition(64 * MIB, Some("two_equal_ntfs"), None, None, None)
        .unwrap();
    let img = td.path("quick.img");
    let dry = execute_quick_partition_virtual(&img, &plan, false, true, false, 512).unwrap();
    assert!(b(&dry, "dry_run") && b(&dry, "would_create"));
    assert!(!PathBuf::from(&img).exists());
    assert!(execute_quick_partition_virtual(&img, &plan, false, false, false, 512).is_err());
    let res = execute_quick_partition_virtual(&img, &plan, true, false, false, 512).unwrap();
    assert!(b(&res, "executed"));
    assert!(b(res.get("gpt_health").unwrap(), "ok"));
    let props = res.get("properties").unwrap();
    assert_eq!(arr(props, "partitions").len(), 2);
    // NTFS boot-sector stub at first partition offset
    let mut f = fs::File::open(&img).unwrap();
    f.seek(SeekFrom::Start(i(&arr(&plan, "layout")[0], "offset") as u64))
        .unwrap();
    let mut buf = [0u8; 11];
    f.read_exact(&mut buf).unwrap();
    assert_eq!(&buf[3..11], b"NTFS    ");
    drop(f);
    // existing partitions block re-run without overwrite gate
    let blocked = execute_quick_partition_virtual(&img, &plan, false, true, false, 512)
        .unwrap();
    assert!(!arr(&blocked, "blocked").is_empty());
    assert_eq!(i(&blocked, "existing_partitions"), 2);
    assert!(
        execute_quick_partition_virtual(&img, &plan, true, false, false, 512).is_err(),
        "overwrite without overwrite_existing must be refused"
    );
    let res2 = execute_quick_partition_virtual(&img, &plan, true, false, true, 512).unwrap();
    assert!(b(&res2, "executed"));
}

#[test]
fn init_disk_plan_and_virtual() {
    let td = TempDir::new("init");
    let plan = plan_init_disk("GPT", Some(64 * MIB), Some(2), false).unwrap();
    assert!(s(&plan, "diskpart_script").contains("convert gpt"));
    assert!(plan_init_disk("GPT", Some(64 * MIB), Some(0), true).is_err());
    assert!(plan_init_disk("MBR", Some(3 * 1024 * GIB), None, false).is_err());
    assert!(plan_init_disk("XYZ", None, None, false).is_err());

    // dry-run does not create; confirm gate
    let img = td.path("init.img");
    let dry = execute_init_disk_virtual(&img, "GPT", Some(64 * MIB), false, true, false, 512)
        .unwrap();
    assert!(b(&dry, "dry_run") && !PathBuf::from(&img).exists());
    assert!(
        execute_init_disk_virtual(&img, "GPT", Some(64 * MIB), false, false, false, 512)
            .is_err()
    );
    let res = execute_init_disk_virtual(&img, "GPT", Some(64 * MIB), true, false, false, 512)
        .unwrap();
    assert!(b(&res, "executed"));
    let props = res.get("properties").unwrap();
    assert_eq!(arr(props, "partitions").len(), 0);
    assert!(b(props.get("gpt_health").unwrap(), "ok"));

    // put a partition on it, then re-init MBR: overwrite gate + stale GPT zeroed
    let qp = plan_quick_partition(64 * MIB, Some("single_ntfs"), None, None, None).unwrap();
    execute_quick_partition_virtual(&img, &qp, true, false, true, 512).unwrap();
    assert!(
        execute_init_disk_virtual(&img, "MBR", None, true, false, false, 512).is_err(),
        "init over partitions without overwrite must be refused"
    );
    let res = execute_init_disk_virtual(&img, "MBR", None, true, false, true, 512).unwrap();
    assert_eq!(s(res.get("properties").unwrap(), "partition_style"), "RAW");
    let mut f = fs::File::open(&img).unwrap();
    f.seek(SeekFrom::Start(512)).unwrap();
    let mut buf = [0u8; 8];
    f.read_exact(&mut buf).unwrap();
    assert_ne!(&buf, b"EFI PART", "stale GPT header must be zeroed");
}

#[test]
fn pe_boot_disk_plan_and_virtual() {
    let td = TempDir::new("pe");
    let pe_files = json::parse(
        r#"[{"path":"EFI/Boot/bootx64.efi","size_bytes":1048576},
            {"path":"sources/boot.wim","size_bytes":419430400},
            {"path":"EFI/Microsoft/Boot/BCD","size_bytes":65536}]"#,
    )
    .unwrap();
    let pe = plan_pe_boot_disk(512 * MIB, "uefi", Some(&pe_files), "SHARKPE", None).unwrap();
    assert_eq!(s(&pe, "style"), "GPT");
    assert_eq!(s(&arr(&pe, "layout")[0], "type_guid"), GPT_ESP);
    assert_eq!(i(&pe, "files_total_bytes"), (401 * MIB + 64 * 1024) as i64);
    assert!(s(&pe, "diskpart_script").contains("format quick fs=fat32"));
    assert!(s(&pe, "copy_script").contains("robocopy"));
    assert!(s(&pe, "copy_script").contains("bcdedit"));
    assert!(s(&pe, "boundary").contains("not boot-tested"));

    // refusals: missing required, traversal, FAT32 4GiB, capacity
    let missing = json::parse(r#"[{"path":"sources/boot.wim","size_bytes":1048576}]"#).unwrap();
    assert!(plan_pe_boot_disk(512 * MIB, "uefi", Some(&missing), "", None).is_err());
    let traversal = json::parse(
        r#"[{"path":"EFI/Boot/bootx64.efi","size_bytes":1},
            {"path":"sources/boot.wim","size_bytes":1},
            {"path":"../evil.exe","size_bytes":1}]"#,
    )
    .unwrap();
    assert!(plan_pe_boot_disk(512 * MIB, "uefi", Some(&traversal), "", None).is_err());
    let big_wim = json::parse(
        r#"[{"path":"EFI/Boot/bootx64.efi","size_bytes":1048576},
            {"path":"sources/boot.wim","size_bytes":5368709120}]"#,
    )
    .unwrap();
    let err = plan_pe_boot_disk(8 * GIB, "uefi", Some(&big_wim), "", None).unwrap_err();
    assert!(err.contains("FAT32"), "{}", err);
    assert!(plan_pe_boot_disk(384 * MIB, "uefi", Some(&pe_files), "", None).is_err());
    assert!(plan_pe_boot_disk(128 * MIB, "uefi", None, "", None).is_err());
    assert!(plan_pe_boot_disk(512 * MIB, "bios", None, "", None).is_err());

    // uefi+bios: MBR active FAT32 + bootsect step
    let pe_bios_files = json::parse(
        r#"[{"path":"EFI/Boot/bootx64.efi","size_bytes":1048576},
            {"path":"sources/boot.wim","size_bytes":104857600},
            {"path":"bootmgr","size_bytes":1048576},
            {"path":"Boot/boot.sdi","size_bytes":1048576}]"#,
    )
    .unwrap();
    let pe_mbr = plan_pe_boot_disk(512 * MIB, "uefi+bios", Some(&pe_bios_files), "", None)
        .unwrap();
    assert_eq!(s(&pe_mbr, "style"), "MBR");
    assert!(b(&arr(&pe_mbr, "layout")[0], "active"));
    assert_eq!(i(&arr(&pe_mbr, "layout")[0], "mbr_type"), 0x0C);
    assert!(s(&pe_mbr, "copy_script").contains("bootsect"));

    // template manifest warns honestly
    let pe_tpl = plan_pe_boot_disk(512 * MIB, "uefi", None, "", None).unwrap();
    assert!(arr(&pe_tpl, "warnings")
        .iter()
        .any(|w| w.as_str().unwrap_or("").contains("template")));

    // virtual execute: 256MiB sparse image (plan minimum), dry/confirm gates
    let small_files = json::parse(
        r#"[{"path":"EFI/Boot/bootx64.efi","size_bytes":1048576},
            {"path":"sources/boot.wim","size_bytes":104857600}]"#,
    )
    .unwrap();
    let pe_small = plan_pe_boot_disk(256 * MIB, "uefi", Some(&small_files), "", None).unwrap();
    let img = td.path("pe.img");
    let dry = execute_pe_boot_disk_virtual(&img, &pe_small, false, true, false, 512).unwrap();
    assert!(b(&dry, "dry_run") && !PathBuf::from(&img).exists());
    assert!(execute_pe_boot_disk_virtual(&img, &pe_small, false, false, false, 512).is_err());
    let res = execute_pe_boot_disk_virtual(&img, &pe_small, true, false, false, 512).unwrap();
    assert!(b(&res, "executed"));
    assert!(b(res.get("verification").unwrap(), "ok"));
    let check = verify_pe_boot_image(&img, &pe_small, 512).unwrap();
    assert!(b(&check, "ok"), "{}", check.to_string_compact());
    // overwrite gate on re-run
    assert!(execute_pe_boot_disk_virtual(&img, &pe_small, true, false, false, 512).is_err());
}

#[test]
fn operation_log_read_filter_summary() {
    let td = TempDir::new("oplog");
    let data = td.0.join("sharkdisk-data");
    fs::create_dir_all(&data).unwrap();
    fs::write(
        data.join("cleanup.log"),
        "2026-12-15T10:00:00 DEL 12345 \"C:\\\\Temp\\\\a file.tmp\"\n\
         2026-12-15T10:00:01 SKIP review, do not delete \"C:\\\\Docs\\\\x.log\"\n\
         this line is not a log line\n\
         2026-12-15T10:00:02Z DEL 42 \"C:\\\\Temp\\\\rust-z.tmp\"\n",
    )
    .unwrap();
    fs::write(
        data.join("cleanup.log.1"),
        "2026-12-14T09:00:00 DEL 999 \"C:\\\\Temp\\\\old.tmp\"\n",
    )
    .unwrap();
    fs::write(
        data.join("super-cleanup.log"),
        "2026-12-15T11:00:00 SUPER_BEGIN paths=2 force_kill=False admin=True \"\"\n\
         2026-12-15T11:00:05 SUPER_END deleted=2 freed=13344 \"\"\n",
    )
    .unwrap();
    let journal = td.path("tx.journal");
    fs::write(
        &journal,
        "{\"ts\":1798761600,\"type\":\"PLAN\",\"plan_id\":\"abc123\",\"kind\":\"allocate\"}\n\
         {\"ts\":1798761660,\"type\":\"COMPLETE\",\"plan_id\":\"abc123\"}\n",
    )
    .unwrap();
    let data_s = data.to_string_lossy().to_string();
    let log = read_operation_log(
        Some(&data_s),
        std::slice::from_ref(&journal),
        200,
        None,
        None,
        "desc",
    )
    .unwrap();
    assert_eq!(i(&log, "total"), 9, "{}", log.to_string_compact());
    assert_eq!(i(&log, "parse_errors"), 1);
    let summary = log.get("summary").unwrap();
    assert_eq!(i(summary.get("by_kind").unwrap(), "DEL"), 3);
    assert_eq!(i(summary.get("by_source").unwrap(), "cleanup.log.1"), 1);
    // newest first: journal entries (2027) lead; UNPARSED stays last
    let entries = arr(&log, "entries");
    assert!(matches!(s(&entries[0], "kind"), "PLAN" | "COMPLETE"));
    assert_eq!(s(&entries[entries.len() - 1], "kind"), "UNPARSED");

    let del = read_operation_log(
        Some(&data_s),
        &[],
        200,
        Some(&["DEL".to_string()]),
        None,
        "desc",
    )
    .unwrap();
    assert_eq!(i(&del, "total"), 3);
    assert!(s(&arr(&del, "entries")[0], "path").ends_with("rust-z.tmp")
        || s(&arr(&del, "entries")[0], "path").ends_with("a file.tmp"));

    let found = read_operation_log(Some(&data_s), &[], 200, None, Some("SUPER_END"), "desc")
        .unwrap();
    assert_eq!(i(&found, "total"), 1);

    let limited = read_operation_log(Some(&data_s), &[], 2, None, None, "desc").unwrap();
    assert_eq!(i(&limited, "returned"), 2);
    assert!(b(&limited, "truncated"));

    let asc = read_operation_log(Some(&data_s), &[], 200, None, None, "asc").unwrap();
    assert_eq!(s(&arr(&asc, "entries")[0], "kind"), "DEL"); // 2026-12-14 rotated

    let empty = read_operation_log(
        Some(&td.path("missing")),
        &[],
        200,
        None,
        None,
        "desc",
    )
    .unwrap();
    assert_eq!(i(&empty, "total"), 0);
    assert_eq!(arr(&empty, "entries").len(), 0);

    assert!(read_operation_log(
        Some(&data_s),
        &["/etc/passwd".to_string()],
        200,
        None,
        None,
        "desc"
    )
    .is_err());
    assert!(read_operation_log(Some(&data_s), &[], 0, None, None, "desc").is_err());
    assert!(read_operation_log(Some(&data_s), &[], 200, None, None, "sideways").is_err());

    let sources = operation_log_sources(Some(&data_s), &[]);
    assert!(arr(&sources, "sources")
        .iter()
        .any(|src| s(src, "name") == "cleanup.log" && b(src, "exists")));
}
