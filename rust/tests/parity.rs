//! Parity tests mirroring python/tests/{test_app_mcp,test_engine,
//! test_hardening}.py case for case. Temp files only; never real disks.

use sharkdisk::audit;
use sharkdisk::core;
use sharkdisk::engine::{auto_extend_plan, Partition, VirtualDisk};
use sharkdisk::json::{self, Value};
use sharkdisk::mcp;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const MB: u64 = 1024 * 1024;
// core::OP_LOCK is process-global (one scan/cleanup at a time, like
// Python); serialize tests that go through do_scan/do_cleanup.
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn tempdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    // CARGO_TARGET_TMPDIR (disk-backed) over /tmp: engine tests create
    // 128MB images, which can exhaust a small tmpfs /tmp.
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let base = if base.is_absolute() {
        base
    } else {
        std::env::current_dir().unwrap().join(base)
    };
    // current_dir()/CARGO_TARGET_TMPDIR may surface as a Windows extended
    // path (\\?\). Keep the temp fixture absolute but in ordinary spelling.
    let base = PathBuf::from(base.to_string_lossy().replace("\\\\?\\", ""));
    let d = base.join(format!(
        "dm-rust-test-{}-{}-{}",
        tag,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

fn old_file(p: &Path, data: &[u8]) -> PathBuf {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
    let old = SystemTime::now() - Duration::from_secs(30 * 24 * 60 * 60);
    let times = fs::FileTimes::new().set_modified(old);
    fs::OpenOptions::new()
        .write(true)
        .open(p)
        .unwrap()
        .set_times(times)
        .unwrap();
    p.to_path_buf()
}

fn j(s: &str) -> Value {
    json::parse(s).unwrap()
}

// ---- test_app_mcp.py ---------------------------------------------------

#[test]
fn scan_classify_and_cleanup_flow() {
    let _serial = serial();
    let d = tempdir("app");
    let junk = old_file(&d.join("cache/old.tmp"), &vec![b'x'; 2048]);
    let keep = d.join("Documents/secret.txt");
    fs::create_dir_all(keep.parent().unwrap()).unwrap();
    fs::write(&keep, "keep me").unwrap();

    let body = Value::obj(vec![
        ("roots", Value::Arr(vec![Value::Str(d.to_string_lossy().into())])),
        ("mode", Value::Str("quick".into())),
    ]);
    let r = core::do_scan(&body);
    assert!(r.get("error").is_none(), "{}", r.to_string_compact());
    let rows = r.get("rows").unwrap().as_arr().unwrap();
    let verdict_of = |p: &Path| {
        let expected = fs::canonicalize(p).unwrap().to_string_lossy().into_owned();
        rows.iter()
            .find(|row| row.get("path").unwrap().as_str() == Some(expected.as_str()))
            .map(|row| row.get("verdict").unwrap().as_str().unwrap().to_string())
    };
    assert_eq!(verdict_of(&junk).as_deref(), Some("SAFE_CACHE_CANDIDATE"));
    assert_eq!(verdict_of(&keep).as_deref(), Some("KEEP_NEVER_TOUCH"));

    // cleanup_plan dry run
    let plan = mcp::cleanup_plan(Some(&Value::Arr(vec![
        Value::Str(junk.to_string_lossy().into()),
        Value::Str(keep.to_string_lossy().into()),
    ])));
    let would = plan.get("would_delete").unwrap().as_arr().unwrap();
    assert_eq!(would.len(), 1);
    assert_eq!(
        would[0].get("path").unwrap().as_str(),
        Some(junk.to_string_lossy().as_ref())
    );
    assert!(junk.exists() && keep.exists());

    // confirm gate: no confirm -> nothing deleted
    let out = mcp::call_tool(
        Some("cleanup_execute"),
        &Value::obj(vec![(
            "paths",
            Value::Arr(vec![Value::Str(junk.to_string_lossy().into())]),
        )]),
    );
    assert!(out.get("error").is_some() && junk.exists());

    // confirmed: deletes only the safe file, skips Documents
    let out = mcp::call_tool(
        Some("cleanup_execute"),
        &Value::obj(vec![
            (
                "paths",
                Value::Arr(vec![
                    Value::Str(junk.to_string_lossy().into()),
                    Value::Str(keep.to_string_lossy().into()),
                ]),
            ),
            ("confirm", Value::Bool(true)),
        ]),
    );
    assert_eq!(out.get("deleted"), Some(&Value::Int(1)), "{}", out.to_string_compact());
    assert!(!junk.exists() && keep.exists());
    assert_eq!(out.get("skipped").unwrap().as_arr().unwrap().len(), 1);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn partition_plan_and_gates() {
    let parts = j(r#"[{"name":"C","size_gb":100,"used_gb":90},
                      {"name":"Recovery","size_gb":1,"used_gb":1},
                      {"name":"D","size_gb":300,"used_gb":200}]"#);
    let plan = mcp::call_tool(
        Some("partition_plan"),
        &Value::obj(vec![
            ("parts", parts),
            ("target", Value::Str("C".into())),
            ("donor", Value::Str("D".into())),
            ("amount_gb", Value::Int(50)),
        ]),
    );
    let ops: Vec<&str> = plan
        .get("ops")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .map(|o| o.get("op").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(ops, ["shrink_left", "move_right", "extend_right"]);
    assert!(mcp::call_tool(Some("partition_execute"), &j("{}"))
        .get("error")
        .is_some());
    let out = mcp::call_tool(Some("partition_execute"), &j(r#"{"confirm":true}"#));
    assert!(out
        .get("error")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("WinPE"));
}

#[test]
fn mcp_stdio_wire() {
    let exe = env!("CARGO_BIN_EXE_sharkdisk");
    let msgs = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"health","arguments":{}}}"#,
    ];
    let mut child = std::process::Command::new(exe)
        .arg("--mcp")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(msgs.join("\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<Value> = text.lines().map(|l| json::parse(l).unwrap()).collect();
    assert_eq!(lines.len(), 3, "notification must not get a reply: {}", text);
    assert_eq!(
        lines[0]
            .get("result")
            .unwrap()
            .get("serverInfo")
            .unwrap()
            .get("name")
            .unwrap()
            .as_str(),
        Some("sharkdisk")
    );
    let names: Vec<&str> = lines[1]
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .map(|t| t.get("name").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "drives",
            "scan",
            "health",
            "cleanup_plan",
            "cleanup_execute",
            "system_cleanup_options",
            "system_cleanup_execute",
            "partition_plan",
            "partition_execute",
            "super_cleanup_plan",
            "super_cleanup_execute",
            "rogue_scan",
            "rogue_cleanup_execute"
        ]
    );
    let health_text = lines[2]
        .get("result")
        .unwrap()
        .get("content")
        .unwrap()
        .as_arr()
        .unwrap()[0]
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(health_text.contains("supported"));
}

#[test]
fn page_and_api_served() {
    // Spawn the real binary on a free-ish port.
    let exe = env!("CARGO_BIN_EXE_sharkdisk");
    let port = 18765 + (std::process::id() % 500) as u16;
    let mut child = std::process::Command::new(exe)
        .args(["--no-browser", "--port", &port.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let result = (|| -> Result<(), String> {
        let mut page = String::new();
        for _ in 0..50 {
            if let Ok(resp) = http(port, "GET", "/", &[], "") {
                page = resp;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        for needle in ["扫盘清理", "健康检查", "分区调整"] {
            if !page.contains(needle) {
                return Err(format!("page missing {}", needle));
            }
        }
        let token = extract_token(&page).ok_or("no token in page")?;
        let resp = http(port, "GET", "/api/drives", &[("X-DM-Token", &token)], "")?;
        let body = resp.split("\r\n\r\n").nth(1).ok_or("no body")?;
        let drives = json::parse(body).map_err(|e| e)?;
        if drives
            .get("drives")
            .and_then(|d| d.as_arr())
            .map(|a| a.is_empty())
            .unwrap_or(true)
        {
            return Err(format!("no drives: {}", body));
        }
        // no token -> 403
        let resp = http(port, "GET", "/api/drives", &[], "")?;
        if !resp.starts_with("HTTP/1.1 403") {
            return Err(format!("expected 403 without token: {}", &resp[..80.min(resp.len())]));
        }
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result.unwrap();
}

fn extract_token(page: &str) -> Option<String> {
    let marker = "const TOKEN='";
    let start = page.find(marker)? + marker.len();
    let end = page[start..].find('\'')? + start;
    Some(page[start..end].to_string())
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Result<String, String> {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n",
        method,
        path,
        port,
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    Ok(resp)
}

// ---- test_engine.py ----------------------------------------------------

fn make_vd(d: &Path) -> VirtualDisk {
    let mut vd = VirtualDisk::new(&d.join("disk.img").to_string_lossy(), 128.0).unwrap();
    vd.create(vec![
        Partition::new("C", 1 * MB, 40 * MB, "NTFS", 25 * MB),
        Partition::new("Recovery", 41 * MB, 5 * MB, "NTFS", 2 * MB),
        Partition::new("D", 46 * MB, 80 * MB, "NTFS", 40 * MB),
    ])
    .unwrap();
    vd
}

#[test]
fn engine_move_resize_split_merge_clone() {
    let d = tempdir("engine");
    let mut vd = make_vd(&d);
    let h0: Vec<(String, String)> = vd
        .parts
        .clone()
        .iter()
        .map(|p| (p.name.clone(), vd.payload_hash(p).unwrap()))
        .collect();
    vd.resize("D", 60 * MB).unwrap();
    vd.move_part("D", 66 * MB).unwrap();
    vd.move_part("Recovery", 61 * MB).unwrap();
    vd.resize("C", 60 * MB).unwrap();
    for (name, h) in &h0 {
        let p = vd.get(name).unwrap().clone();
        assert_eq!(&vd.payload_hash(&p).unwrap(), h, "payload changed for {}", name);
    }
    assert_eq!(vd.check().unwrap().get("ok"), Some(&Value::Bool(true)));
    vd.split("D", 50 * MB, "E").unwrap();
    vd.merge("D", "E").unwrap();
    vd.clone_to(&d.join("clone.img").to_string_lossy()).unwrap();
    assert!(d.join("clone.img").exists() && d.join("clone.img.json").exists());
    let names: Vec<String> = vd.parts.iter().map(|p| p.name.clone()).collect();
    let plan = auto_extend_plan(&names, "C", "D", (20 * MB) as f64).unwrap();
    let ops: Vec<&str> = plan
        .iter()
        .map(|o| o.get("op").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(ops, ["shrink_left", "move_right", "extend_right"]);
    let _ = fs::remove_dir_all(&d);
}

// ---- test_hardening.py -------------------------------------------------

#[test]
fn strict_confirm_gate() {
    let _serial = serial();
    let d = tempdir("confirm");
    let junk = old_file(&d.join("cache/a.tmp"), b"x");
    for bad in [j(r#""true""#), j("1"), j(r#""yes""#), Value::Null] {
        let out = core::do_cleanup_in(
            &Value::obj(vec![
                (
                    "paths",
                    Value::Arr(vec![Value::Str(junk.to_string_lossy().into())]),
                ),
                ("confirm", bad),
            ]),
            &d.join("data"),
        );
        assert!(out.get("error").is_some() && junk.exists(), "{}", out.to_string_compact());
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn relative_dir_missing_never_deleted() {
    let _serial = serial();
    let d = tempdir("rel");
    let junk = old_file(&d.join("cache/a.tmp"), b"x");
    let out = core::do_cleanup_in(
        &Value::obj(vec![
            (
                "paths",
                Value::Arr(vec![
                    Value::Str("cache/a.tmp".into()),
                    Value::Str(d.join("cache").to_string_lossy().into()),
                    Value::Str(d.join("nope.tmp").to_string_lossy().into()),
                ]),
            ),
            ("confirm", Value::Bool(true)),
        ]),
        &d.join("data"),
    );
    assert_eq!(out.get("deleted"), Some(&Value::Int(0)));
    assert!(junk.exists());
    // paths as bare string rejected, not iterated by character
    let out = core::do_cleanup_in(
        &Value::obj(vec![
            ("paths", Value::Str(junk.to_string_lossy().into())),
            ("confirm", Value::Bool(true)),
        ]),
        &d.join("data"),
    );
    assert!(out.get("error").is_some());
    assert!(mcp::cleanup_plan(Some(&Value::Str(junk.to_string_lossy().into())))
        .get("error")
        .is_some());
    let out = mcp::call_tool(
        Some("cleanup_execute"),
        &Value::obj(vec![
            ("paths", Value::Str(junk.to_string_lossy().into())),
            ("confirm", Value::Bool(true)),
        ]),
    );
    assert!(out.get("error").is_some() && junk.exists());
    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn link_ancestor_escape_blocked() {
    let _serial = serial();
    let d = tempdir("link");
    let secret = old_file(&d.join("Documents/cache/secret.tmp"), b"secret");
    let link = d.join("linkdir");
    std::os::unix::fs::symlink(d.join("Documents"), &link).unwrap();
    let via_link = link.join("cache/secret.tmp");
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let (ok, why, _, _) = core::evaluate_cleanup_path(&via_link.to_string_lossy(), now);
    assert!(!ok, "escape allowed: {}", why);
    let out = core::do_cleanup_in(
        &Value::obj(vec![
            (
                "paths",
                Value::Arr(vec![Value::Str(via_link.to_string_lossy().into())]),
            ),
            ("confirm", Value::Bool(true)),
        ]),
        &d.join("data"),
    );
    assert_eq!(out.get("deleted"), Some(&Value::Int(0)));
    assert!(secret.exists());

    // symlink file itself never deleted
    let junk = old_file(&d.join("cache/a.tmp"), b"x");
    let sl = d.join("cache/link.tmp");
    std::os::unix::fs::symlink(&junk, &sl).unwrap();
    let out = core::do_cleanup_in(
        &Value::obj(vec![
            (
                "paths",
                Value::Arr(vec![Value::Str(sl.to_string_lossy().into())]),
            ),
            ("confirm", Value::Bool(true)),
        ]),
        &d.join("data"),
    );
    assert_eq!(out.get("deleted"), Some(&Value::Int(0)));
    assert!(junk.exists() && sl.exists());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn log_outside_cache_not_safe() {
    let d = tempdir("log");
    let log = old_file(&d.join("project/audit.log"), b"x");
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let (ok, why, _, _) = core::evaluate_cleanup_path(&log.to_string_lossy(), now);
    assert!(!ok, "{}", why);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn scan_roots_dedupe_and_reject() {
    let d = tempdir("roots");
    let junk = old_file(&d.join("cache/a.tmp"), b"x");
    let r = audit::scan(
        &[
            d.to_string_lossy().into(),
            d.join("cache").to_string_lossy().into(),
        ],
        "quick",
        100.0,
        None,
        &[],
    )
    .unwrap();
    let mut paths: Vec<&str> = r.rows.iter().map(|row| row.path.as_str()).collect();
    let total = paths.len();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), total, "duplicate rows from overlapping roots");
    assert!(audit::scan(&[junk.to_string_lossy().into()], "quick", 100.0, None, &[]).is_err());
    assert!(audit::scan(&[], "quick", 100.0, None, &[]).is_err());
    assert!(audit::scan(&[d.to_string_lossy().into()], "bogus", 100.0, None, &[]).is_err());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn deep_false_duplicate_guard() {
    let d = tempdir("deep");
    let big = d.join("deep");
    fs::create_dir_all(&big).unwrap();
    let head = vec![b'H'; MB as usize];
    let tail = vec![b'T'; MB as usize];
    let mk = |name: &str, mid: u8| {
        let mut data = head.clone();
        data.extend(vec![mid; MB as usize]);
        data.extend(&tail);
        fs::write(big.join(name), data).unwrap();
    };
    mk("f1.bin", b'A');
    mk("f2.bin", b'B');
    mk("f3.bin", b'A');
    let r = audit::scan(&[big.to_string_lossy().into()], "deep", 1.0, None, &[]).unwrap();
    let flat: Vec<&String> = r.duplicate_groups.values().flatten().collect();
    assert!(flat.iter().any(|p| p.ends_with("f1.bin")));
    assert!(flat.iter().any(|p| p.ends_with("f3.bin")));
    assert!(!flat.iter().any(|p| p.ends_with("f2.bin")), "false duplicate");
    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn fifo_skipped() {
    let d = tempdir("fifo");
    fs::create_dir_all(d.join("cache")).unwrap();
    let ok = std::process::Command::new("mkfifo")
        .arg(d.join("cache/pipe.tmp"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(ok);
    let r = audit::scan(
        &[d.join("cache").to_string_lossy().into()],
        "full",
        100.0,
        None,
        &[],
    )
    .unwrap();
    assert!(r.rows.iter().all(|row| !row.path.contains("pipe")));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn partition_plan_validation() {
    let parts = j(r#"[{"name":"C","size_gb":100,"used_gb":90},
                      {"name":"D","size_gb":300,"used_gb":200}]"#);
    // NaN/Inf cannot arrive via JSON; f64-level guard tested via engine.
    for bad in [j("-5"), j("0"), j(r#""50""#), j("true")] {
        let out = core::do_partition_plan(&Value::obj(vec![
            ("parts", parts.clone()),
            ("target", Value::Str("C".into())),
            ("donor", Value::Str("D".into())),
            ("amount_gb", bad),
        ]));
        assert!(out.get("error").is_some(), "{}", out.to_string_compact());
    }
    assert!(auto_extend_plan(
        &["C".into(), "D".into()],
        "C",
        "D",
        f64::NAN
    )
    .is_err());
    assert!(auto_extend_plan(
        &["C".into(), "D".into()],
        "C",
        "D",
        f64::INFINITY
    )
    .is_err());
    let same = core::do_partition_plan(&Value::obj(vec![
        ("parts", parts.clone()),
        ("target", Value::Str("C".into())),
        ("donor", Value::Str("C".into())),
        ("amount_gb", Value::Int(10)),
    ]));
    assert!(same.get("error").is_some());
    let reversed = core::do_partition_plan(&Value::obj(vec![
        ("parts", parts.clone()),
        ("target", Value::Str("D".into())),
        ("donor", Value::Str("C".into())),
        ("amount_gb", Value::Int(10)),
    ]));
    assert!(reversed.get("error").is_some());
    let dup_parts = j(r#"[{"name":"C","size_gb":100,"used_gb":90},
                          {"name":"D","size_gb":300,"used_gb":200},
                          {"name":"C","size_gb":1,"used_gb":0}]"#);
    let dup = core::do_partition_plan(&Value::obj(vec![
        ("parts", dup_parts),
        ("target", Value::Str("C".into())),
        ("donor", Value::Str("D".into())),
        ("amount_gb", Value::Int(10)),
    ]));
    assert!(dup.get("error").is_some());
    // donor free-space guard (1GB margin)
    let greedy = core::do_partition_plan(&Value::obj(vec![
        ("parts", parts),
        ("target", Value::Str("C".into())),
        ("donor", Value::Str("D".into())),
        ("amount_gb", Value::Int(100)),
    ]));
    assert!(greedy.get("error").is_some());
}

#[test]
fn multi_blocker_right_to_left() {
    let names: Vec<String> = ["C", "R1", "R2", "D"].iter().map(|s| s.to_string()).collect();
    let plan = auto_extend_plan(&names, "C", "D", 10.0).unwrap();
    let order: Vec<&str> = plan
        .iter()
        .map(|o| o.get("name").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(order, ["D", "R2", "R1", "C"]);
}

#[test]
fn engine_prevalidation_and_refusals() {
    let d = tempdir("hard");
    let mut vd = make_vd(&d);
    let h0: Vec<(String, String)> = vd
        .parts
        .clone()
        .iter()
        .map(|p| (p.name.clone(), vd.payload_hash(p).unwrap()))
        .collect();
    // overlapping move refused BEFORE writing
    assert!(vd.move_part("D", 10 * MB).is_err());
    for (name, h) in &h0 {
        let p = vd.get(name).unwrap().clone();
        assert_eq!(&vd.payload_hash(&p).unwrap(), h);
    }
    assert_eq!(vd.get("D").unwrap().start, 46 * MB);
    // shrink below used refused, state unchanged
    assert!(vd.resize("C", 10 * MB).is_err());
    assert_eq!(vd.get("C").unwrap().size, 40 * MB);
    // create refuses overwrite; clone refuses overwrite; device refused
    let mut again = VirtualDisk::new(&d.join("disk.img").to_string_lossy(), 128.0).unwrap();
    assert!(again
        .create(vec![Partition::new("X", 0, MB, "NTFS", 0)])
        .is_err());
    vd.clone_to(&d.join("clone.img").to_string_lossy()).unwrap();
    assert!(vd.clone_to(&d.join("clone.img").to_string_lossy()).is_err());
    assert!(VirtualDisk::new("/dev/sda", 128.0).is_err());
    assert!(VirtualDisk::new(r"\\.\PhysicalDrive0", 128.0).is_err());
    // truncated image: payload_hash errors instead of hanging
    let img = fs::read(d.join("disk.img")).unwrap();
    fs::write(d.join("trunc.img"), &img[..10 * MB as usize]).unwrap();
    let mut vd2 = VirtualDisk::new(&d.join("trunc.img").to_string_lossy(), 128.0).unwrap();
    vd2.parts = vec![Partition::new("C", 1 * MB, 40 * MB, "NTFS", 25 * MB)];
    assert!(vd2.payload_hash(&vd2.parts[0].clone()).is_err());
    // open() round-trip (metadata persisted)
    let reopened = VirtualDisk::open(&d.join("disk.img").to_string_lossy()).unwrap();
    assert_eq!(reopened.parts.len(), 3);
    assert_eq!(reopened.check().unwrap().get("ok"), Some(&Value::Bool(true)));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn health_non_windows_structured() {
    let h = audit::health_check();
    #[cfg(not(windows))]
    {
        assert_eq!(h.get("supported"), Some(&Value::Bool(false)));
        assert!(h.get("reason").unwrap().as_str().unwrap().contains("Windows"));
        assert_eq!(h.get("disks").unwrap().as_arr().unwrap().len(), 0);
    }
    #[cfg(windows)]
    {
        assert_eq!(h.get("supported"), Some(&Value::Bool(true)));
    }
}

#[test]
fn http_token_host_gates() {
    let d = tempdir("http");
    let junk = old_file(&d.join("cache/a.tmp"), b"x");
    let exe = env!("CARGO_BIN_EXE_sharkdisk");
    let port = 19265 + (std::process::id() % 500) as u16;
    let mut child = std::process::Command::new(exe)
        .args(["--no-browser", "--port", &port.to_string()])
        .env("DM_DATA_DIR", d.join("data"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let result = (|| -> Result<(), String> {
        let mut page = String::new();
        for _ in 0..50 {
            if let Ok(resp) = http(port, "GET", "/", &[], "") {
                page = resp;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let token = extract_token(&page).ok_or("no token")?;
        let body = format!(
            r#"{{"confirm":true,"paths":[{}]}}"#,
            json::escape(&junk.to_string_lossy())
        );
        // cross-site style POST without token: refused, nothing deleted
        let resp = http(
            port,
            "POST",
            "/api/cleanup",
            &[("Content-Type", "application/json")],
            &body,
        )?;
        if !resp.starts_with("HTTP/1.1 403") || !junk.exists() {
            return Err(format!("no-token POST not refused: {}", &resp[..80.min(resp.len())]));
        }
        // evil Host (DNS rebinding): refused even with token (raw request)
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let req = format!(
            "POST /api/cleanup HTTP/1.1\r\nHost: evil.example\r\n\
             Content-Type: application/json\r\nX-DM-Token: {}\r\n\
             Content-Length: {}\r\n\r\n{}",
            token,
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut resp = String::new();
        s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
        if !resp.starts_with("HTTP/1.1 403") || !junk.exists() {
            return Err(format!("evil-Host POST not refused: {}", &resp[..80.min(resp.len())]));
        }
        // legitimate page call works
        let resp = http(
            port,
            "POST",
            "/api/cleanup",
            &[
                ("Content-Type", "application/json"),
                ("X-DM-Token", &token),
            ],
            &body,
        )?;
        if !resp.starts_with("HTTP/1.1 200") || junk.exists() {
            return Err(format!("legit cleanup failed: {}", resp));
        }
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result.unwrap();
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn codex_review_regressions() {
    let _serial = serial();
    let d = tempdir("codex");
    // cleanup_plan dedupes repeated paths (count once)
    let junk = old_file(&d.join("cache/a.tmp"), b"12345");
    let plan = mcp::cleanup_plan(Some(&Value::Arr(vec![
        Value::Str(junk.to_string_lossy().into()),
        Value::Str(junk.to_string_lossy().into()),
    ])));
    assert_eq!(plan.get("would_delete").unwrap().as_arr().unwrap().len(), 1);
    assert_eq!(plan.get("would_free_bytes"), Some(&Value::Int(5)));

    // open() rejects truncated image even if cut is after all payloads,
    // and rejects metadata without a parts array
    let mut vd = make_vd(&d);
    vd.resize("D", 60 * MB).unwrap();
    let img = d.join("disk.img");
    let bytes = fs::read(&img).unwrap();
    fs::write(d.join("short.img"), &bytes[..100 * MB as usize]).unwrap();
    fs::copy(d.join("disk.img.json"), d.join("short.img.json")).unwrap();
    assert!(VirtualDisk::open(&d.join("short.img").to_string_lossy()).is_err());
    fs::write(d.join("noparts.img"), &bytes).unwrap();
    fs::write(
        d.join("noparts.img.json"),
        format!(r#"{{"size":{}}}"#, 128 * MB),
    )
    .unwrap();
    assert!(VirtualDisk::open(&d.join("noparts.img").to_string_lossy()).is_err());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn system_cleanup_tick_options() {
    let opts = sharkdisk::core::cleanup_options();
    let arr = opts.get("options").unwrap().as_arr().unwrap();
    assert!(arr.iter().any(|o| o.get("id").unwrap().as_str() == Some("winsxs_resetbase")));
    for o in arr {
        assert!(o.get("function").unwrap().as_str().map(|x| !x.is_empty()).unwrap_or(false));
        assert!(o.get("permission").unwrap().as_str().map(|x| !x.is_empty()).unwrap_or(false));
        assert!(o.get("consequence").unwrap().as_str().map(|x| !x.is_empty()).unwrap_or(false));
    }
    let body = sharkdisk::json::parse(r#"{"options":["system_temp"]}"#).unwrap();
    assert!(sharkdisk::core::do_system_cleanup(&body).get("error").is_some());
    let body = sharkdisk::json::parse(
        r#"{"confirm":true,"dry_run":true,"options":["winsxs_resetbase"]}"#).unwrap();
    let out = sharkdisk::core::do_system_cleanup(&body);
    let results = out.get("results").unwrap().as_arr().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].get("id").unwrap().as_str(), Some("winsxs_resetbase"));
}

#[test]
fn scan_detail_page() {
    // Fine-scan detail page: concrete files, important-tick warning,
    // WinSxS tick = authorization (ResetBase excluded from select-all).
    let page = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/src/page.html")).unwrap();
    for s in ["细扫结果：逐个文件勾选要删的", "catFilter", "pathSearch",
              "warnImportant", "这个文件重要，不要勾选", "删了的后果",
              "已自动取消勾选", "勾选 = 授予权限并授权清理这一项",
              "授权清理 WinSxS 旧组件备份", "确认授予权限，勾选清理",
              "pendingPerms", "没勾权限不清", "未授予权限，未清理",
              "软件已自动识别并勾选不重要的文件，你可以自己增减勾选",
              "特别重要，谨慎处理，不要勾选",
              "4. 系统级清理（勾选才清，没勾跳过）",
              "像注册条款一样逐项看", "本次扫描未发现"] {
        assert!(page.contains(s), "page missing: {s}");
    }
}

// --- Super cleanup + rogue deep cleanup (mirror test_super_cleanup.py)
use sharkdisk::super_cleanup as sc;

fn super_gates() -> Vec<(&'static str, Value)> {
    vec![
        ("confirm", Value::Bool(true)),
        ("super_grant", Value::Bool(true)),
        ("second_confirm", Value::Bool(true)),
        ("confirm_phrase", Value::Str("超级清理".into())),
        ("force_kill_processes", Value::Bool(true)),
    ]
}
fn body_with(extra: Vec<(&str, Value)>) -> Value {
    let mut pairs = super_gates();
    pairs.extend(extra);
    Value::obj(pairs)
}
fn mk(dir: &Path, name: &str) -> String {
    let p = name
        .split(|c| c == '/' || c == '\\')
        .filter(|part| !part.is_empty())
        .fold(dir.to_path_buf(), |path, part| path.join(part));
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, vec![b'x'; 100]).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn super_cleanup_gates_plan_delete() {
    let _g = serial();
    let d = tempdir("super");
    let data = d.join("data");
    let f1 = mk(&d, "Windows/System32/fake.dll");
    let f2 = mk(&d, "Documents/secret.key");
    // gates: missing / string confirm / wrong phrase all refused
    for bad in [
        Value::obj(vec![("paths", Value::Arr(vec![Value::Str(f1.clone())]))]),
        body_with(vec![
            ("confirm", Value::Str("true".into())),
            ("paths", Value::Arr(vec![Value::Str(f1.clone())])),
        ]),
        body_with(vec![
            ("confirm_phrase", Value::Str("super".into())),
            ("paths", Value::Arr(vec![Value::Str(f1.clone())])),
        ]),
    ] {
        let out = sc::do_super_cleanup_in(&bad, &data, None);
        assert!(out.get("error").is_some(), "{out:?}");
        assert!(Path::new(&f1).exists());
    }
    let plan = sc::super_cleanup_plan(
        Some(&Value::Arr(vec![
            Value::Str(f1.clone()),
            Value::Str(f2.clone()),
            Value::Str("relative.txt".into()),
        ])),
        Some(&data),
    );
    assert_eq!(plan.get("would_delete").unwrap().as_arr().unwrap().len(), 2, "{plan:?}");
    assert_eq!(plan.get("refused").unwrap().as_arr().unwrap().len(), 1);
    let out = sc::do_super_cleanup_in(
        &body_with(vec![(
            "paths",
            Value::Arr(vec![Value::Str(f1.clone()), Value::Str(f2.clone())]),
        )]),
        &data,
        None,
    );
    assert_eq!(out.get("deleted").unwrap().as_f64(), Some(2.0), "{out:?}");
    assert!(!Path::new(&f1).exists() && !Path::new(&f2).exists());
    let log = fs::read_to_string(data.join("super-cleanup.log")).unwrap();
    assert!(log.contains("SUPER_BEGIN") && log.contains("SUPER_DEL"));

    // Exercise the real non-admin refusal only on a locked file inside this
    // disposable fixture. The handle denies delete sharing; force-kill stays
    // off, and the branch returns before any elevation command is launched.
    #[cfg(windows)]
    if !sc::is_admin() {
        use std::os::windows::fs::OpenOptionsExt;
        let locked = mk(&d, "nonadmin-lock.tmp");
        let _hold = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0x1 | 0x2) // FILE_SHARE_READ | FILE_SHARE_WRITE
            .open(&locked)
            .unwrap();
        let mut gates = super_gates();
        gates.retain(|(key, _)| *key != "force_kill_processes");
        gates.extend([
            ("force_kill_processes", Value::Bool(false)),
            ("paths", Value::Arr(vec![Value::Str(locked.clone())])),
        ]);
        let refused = sc::do_super_cleanup_in(&Value::obj(gates), &data, None);
        assert!(matches!(refused.get("needs_elevation"), Some(Value::Bool(true))),
                "{refused:?}");
        assert_eq!(refused.get("deleted").unwrap().as_f64(), Some(0.0),
                   "{refused:?}");
        assert!(Path::new(&locked).exists());
    }
}

#[test]
fn super_cleanup_critical_processes_refused() {
    let (ok, why) = sc::kill_process(1234, "lsass.exe", None);
    assert!(!ok && why.contains("关键系统进程"));
    let (ok, _) = sc::kill_process(std::process::id(), "sharkdisk", None);
    assert!(!ok);
}

#[test]
fn rogue_scan_virtual_and_cleanup() {
    let _g = serial();
    let d = tempdir("rogue");
    let data = d.join("data");
    mk(&d, "Program Files/360/360Safe/360tray.exe");
    mk(&d, "Windows/System32/drivers/360Safe.sys");
    mk(&d, "keep/normal.txt");
    let snap = Value::Arr(vec![
        Value::obj(vec![
            ("kind", Value::Str("service".into())),
            ("name", Value::Str("Q360AMPPL".into())),
            ("detail", Value::Str("360 service".into())),
        ]),
        Value::obj(vec![
            ("kind", Value::Str("driver".into())),
            ("name", Value::Str("360Safe".into())),
            ("detail", Value::Str("360 driver".into())),
        ]),
        Value::obj(vec![
            ("kind", Value::Str("task".into())),
            ("name", Value::Str("\\360Update".into())),
            ("detail", Value::Str("360tray.exe".into())),
        ]),
        Value::obj(vec![
            ("kind", Value::Str("registry".into())),
            (
                "key",
                Value::Str(
                    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\360Safe"
                        .into(),
                ),
            ),
            ("name", Value::Str("360安全卫士".into())),
            ("detail", Value::Str("Qihoo".into())),
        ]),
    ]);
    let out = sc::do_rogue_scan(&Value::obj(vec![
        ("roots", Value::Arr(vec![Value::Str(d.to_string_lossy().into_owned())])),
        ("virtual_snapshot", snap),
    ]));
    assert_eq!(out.get("file_count").unwrap().as_f64(), Some(2.0), "{out:?}");
    let items = out.get("items").unwrap().as_arr().unwrap();
    assert_eq!(items.len(), 6, "virtual snapshot must replace live system enumeration: {out:?}");
    let items = out.get("items").unwrap().clone();
    // Dry run lists commands, deletes nothing.
    let plan = sc::do_rogue_cleanup_in(
        &body_with(vec![("dry_run", Value::Bool(true)), ("items", items.clone())]),
        &data,
        None,
    );
    let flat = format!("{:?}", plan);
    assert!(flat.contains("Q360AMPPL") && flat.contains("schtasks") && flat.contains("reg"));
    // Execute with injected runner (virtual env): all done, files gone.
    let cmds = std::cell::RefCell::new(Vec::new());
    let runner = |cmd: &[String]| {
        cmds.borrow_mut().push(cmd.to_vec());
        0
    };
    let out2 = sc::do_rogue_cleanup_in(
        &body_with(vec![("items", items)]),
        &data,
        Some(&runner),
    );
    assert_eq!(
        out2.get("failed").unwrap().as_arr().unwrap().len(),
        0,
        "{out2:?}"
    );
    assert!(!d.join("Program Files/360/360Safe/360tray.exe").exists());
    assert!(d.join("keep/normal.txt").exists());
    assert!(cmds.borrow().iter().any(|c| c[0] == "sc"));
    let log = fs::read_to_string(data.join("rogue-cleanup.log")).unwrap();
    assert!(log.contains("ROGUE_BEGIN") && log.contains("ROGUE_END"));
}

#[test]
fn super_cleanup_mcp_and_page() {
    let names: Vec<String> = mcp::tools()
        .iter()
        .map(|t| t.get("name").unwrap().as_str().unwrap().to_string())
        .collect();
    for n in ["super_cleanup_plan", "super_cleanup_execute", "rogue_scan", "rogue_cleanup_execute"] {
        assert!(names.iter().any(|x| x == n), "missing {n}");
    }
    let out = mcp::call_tool(
        Some("super_cleanup_execute"),
        &Value::obj(vec![("paths", Value::Arr(vec![Value::Str("/tmp/x".into())]))]),
    );
    assert!(out.get("error").is_some());
    let page = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/page.html")).unwrap();
    for needle in [
        "tab-super", "超级清理", "授予最高权限", "强制关闭占用进程",
        "二次确认", "superPhrase", "软件深度清理（全部已装软件）", "swScan", "swExec",
                   "/api/installed-software", "/api/software-cleanup",
                   "rogueScan",
        "rogueExec", "/api/super-cleanup", "/api/rogue-scan",
        "/api/rogue-cleanup", "background:#ffffff",
    ] {
        assert!(page.contains(needle), "page missing {needle}");
    }
}
