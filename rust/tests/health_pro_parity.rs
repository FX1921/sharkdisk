//! Professional health upgrade parity with python/tests/test_health_pro.py:
//! SMART raw parse, transparent score, read-only surface scan engine
//! (fake reader/clock), disk-number validation, async job API gates.
//! No real disk is touched.

use sharkdisk::health_pro::{
    self, ReadOutcome, SurfaceJobManager, SurfaceReader, SurfaceScanner,
};
use sharkdisk::json::{parse, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// entries: (id, value, worst, raw); thresholds: (id, threshold).
fn smart_blobs(
    entries: &[(u8, u8, u8, u64)],
    thresholds: &[(u8, u8)],
) -> (Vec<u8>, Vec<u8>) {
    let mut data = vec![0u8; 512];
    let mut thr = vec![0u8; 512];
    data[0] = 0x10; // revision low byte, ignored by parser
    for (i, &(id, value, worst, raw)) in entries.iter().enumerate() {
        let off = 2 + i * 12;
        data[off] = id;
        data[off + 3] = value;
        data[off + 4] = worst;
        data[off + 5..off + 11].copy_from_slice(&raw.to_le_bytes()[..6]);
    }
    for (i, &(id, t)) in thresholds.iter().enumerate() {
        let off = 2 + i * 12;
        thr[off] = id;
        thr[off + 1] = t;
    }
    (data, thr)
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn smart_parse_and_threshold_status() {
    let (data, thr) = smart_blobs(
        &[
            (5, 100, 100, 3),     // reallocated raw>0 -> warning (critical)
            (9, 98, 98, 12345),   // power-on hours -> ok
            (197, 100, 100, 0),   // pending 0 -> ok
            (198, 1, 1, 7),       // value 1 <= threshold 5 -> failed
            (194, 70, 60, 41),    // temperature raw 41 -> ok
            (231, 8, 8, 8),       // SSD life left 8 -> warning
            (250, 100, 100, 0),   // known catalog, ok
            (253, 100, 100, 0),   // unknown id -> vendor-specific name
        ],
        &[(5, 5), (197, 0), (198, 5), (231, 5)],
    );
    let attrs = health_pro::parse_smart_attributes(&data, Some(&thr));
    assert_eq!(attrs.len(), 8);
    let by_id = |id: u8| attrs.iter().find(|a| a.id == id).unwrap();
    assert_eq!(by_id(5).raw, 3);
    assert_eq!(by_id(5).status, "warning");
    assert!(by_id(5).critical);
    assert!(by_id(5).name_zh.contains("重映射"));
    assert_eq!(by_id(5).name_en, "Reallocated Sectors Count");
    assert_eq!(by_id(9).raw, 12345);
    assert_eq!(by_id(9).status, "ok");
    assert_eq!(by_id(9).threshold, None); // missing stays None, never 0-faked
    assert_eq!(by_id(197).status, "ok");
    assert!(by_id(197).critical);
    assert_eq!(by_id(198).status, "failed");
    assert_eq!(by_id(198).threshold, Some(5));
    assert_eq!(by_id(194).status, "ok");
    assert_eq!(by_id(231).status, "warning");
    assert!(by_id(253).name_en.starts_with("Vendor-specific"));
    // JSON contract fields
    let j = by_id(5).to_json();
    for k in [
        "id", "name_en", "name_zh", "value", "worst", "threshold", "raw",
        "status", "critical",
    ] {
        assert!(j.get(k).is_some(), "missing {}", k);
    }
    // base64 transport form (PowerShell)
    let sec = health_pro::smart_section(
        Some(&b64_encode(&data)),
        Some(&b64_encode(&thr)),
        Some(true),
        None,
    );
    assert_eq!(sec.get("supported"), Some(&Value::Bool(true)));
    assert_eq!(sec.get("predict_failure"), Some(&Value::Bool(true)));
    assert_eq!(sec.get("attributes").unwrap().as_arr().unwrap().len(), 8);
    // garbage / short blobs never invent attributes
    assert!(health_pro::parse_smart_attributes(&[], None).is_empty());
    assert!(health_pro::parse_smart_attributes(&[0u8; 512], None).is_empty());
    // honest unsupported section (NVMe-style)
    let sec = health_pro::smart_section(None, None, None, None);
    assert_eq!(sec.get("supported"), Some(&Value::Bool(false)));
    assert_eq!(sec.get("attributes").unwrap().as_arr().unwrap().len(), 0);
    assert!(sec.get("note").unwrap().as_str().unwrap().len() > 0);
}

#[test]
fn score_deductions_transparent() {
    let healthy = parse(
        r#"{"health_status":"Healthy","operational_status":"Online",
            "temperature_c":40,"wear_percent":10,
            "smart":{"supported":false,"attributes":[]},
            "event_errors":{"count":0}}"#,
    )
    .unwrap();
    let (score, grade, ded, recs) = health_pro::score_disk(&healthy);
    assert_eq!((score, grade), (100, "A"));
    assert!(ded.is_empty() && !recs.is_empty());

    let bad = parse(
        r#"{"health_status":"Warning","operational_status":"Online",
            "temperature_c":72,"temperature_max_c":85,
            "wear_percent":92,"read_errors_uncorrected":2,
            "read_latency_max_ms":6000,
            "smart":{"supported":true,"predict_failure":true,
                     "attributes":[
                       {"id":5,"name_zh":"重映射扇区数","raw":12,
                        "status":"warning","critical":true},
                       {"id":198,"name_zh":"离线不可纠正","raw":3,
                        "status":"failed","critical":true}]},
            "event_errors":{"count":25}}"#,
    )
    .unwrap();
    let (score, grade, ded, recs) = health_pro::score_disk(&bad);
    let total: i64 = ded
        .iter()
        .map(|d| match d.get("points") {
            Some(Value::Int(p)) => *p,
            _ => 0,
        })
        .sum();
    assert_eq!(score, (100 - total).max(0));
    assert!(score < 50 && (grade == "D" || grade == "F"));
    let reasons = ded
        .iter()
        .filter_map(|d| d.get("reason").and_then(|r| r.as_str()))
        .collect::<Vec<_>>()
        .join(" ");
    for kw in [
        "HealthStatus", "PredictFailure", "阈值", "温度", "磨损",
        "不可纠正", "系统日志",
    ] {
        assert!(reasons.contains(kw), "{}", kw);
    }
    assert!(recs.iter().any(|r| r.contains("备份")));

    // missing counters deduct nothing (never treated as 0 or as bad)
    let sparse = parse(r#"{"health_status":"Healthy"}"#).unwrap();
    assert_eq!(health_pro::score_disk(&sparse).0, 100);
    // enrich fills contract defaults honestly
    let mut pairs = match parse(r#"{"friendly_name":"X"}"#).unwrap() {
        Value::Obj(p) => p,
        _ => unreachable!(),
    };
    health_pro::enrich_disk(&mut pairs);
    let d = Value::Obj(pairs);
    for k in [
        "disk_number",
        "partition_style",
        "is_boot",
        "is_system",
        "logical_sector_bytes",
        "physical_sector_bytes",
    ] {
        assert_eq!(d.get(k), Some(&Value::Null), "{}", k);
    }
    assert_eq!(
        d.get("smart").unwrap().get("supported"),
        Some(&Value::Bool(false))
    );
    let ev = d.get("event_errors").unwrap();
    assert_eq!(ev.get("days"), Some(&Value::Int(30)));
    assert_eq!(ev.get("count"), Some(&Value::Int(0)));
    assert_eq!(d.get("score"), Some(&Value::Int(100)));
    assert_eq!(d.get("grade").unwrap().as_str(), Some("A"));
    assert!(!d
        .get("recommendations")
        .unwrap()
        .as_arr()
        .unwrap()
        .is_empty());
}

#[test]
fn event_disk_attribution() {
    let ev = |m: &str| {
        parse(&format!(
            r#"{{"message":{}}}"#,
            sharkdisk::json::escape(m)
        ))
        .unwrap()
    };
    assert_eq!(
        health_pro::event_disk_number(&ev(
            r"The device, \Device\Harddisk2\DR2, has a bad block"
        )),
        Some(2)
    );
    assert_eq!(health_pro::event_disk_number(&ev("Disk 0 reset")), Some(0));
    assert_eq!(health_pro::event_disk_number(&ev("no reference")), None);
    let events = vec![
        parse(&format!(
            r#"{{"time":"t","provider":"disk","id":7,"message":"{}"}}"#,
            "x".repeat(900)
        ))
        .unwrap(),
        parse(r#"{"time":"t","provider":"Ntfs","id":55,"message":"y"}"#).unwrap(),
    ];
    let s = health_pro::summarise_events(&events, 30, 20);
    assert_eq!(s.get("count"), Some(&Value::Int(2)));
    assert_eq!(
        s.get("by_provider").unwrap().get("disk"),
        Some(&Value::Int(1))
    );
    assert_eq!(
        s.get("by_provider").unwrap().get("Ntfs"),
        Some(&Value::Int(1))
    );
    let recent = s.get("recent").unwrap().as_arr().unwrap();
    assert_eq!(
        recent[0].get("message").unwrap().as_str().unwrap().len(),
        500
    );
}

#[test]
fn surface_engine_histogram_bad_slow() {
    let clock = Arc::new(Mutex::new(0.0f64));
    let clock_reader = Arc::clone(&clock);
    let lat = |offset: u64| -> f64 {
        match offset {
            0 => 1.0,
            4096 => 5.0,
            8192 => 30.0,
            12288 => 100.0,
            16384 => 200.0,
            _ => 900.0,
        }
    };
    let reader: SurfaceReader = Box::new(move |offset, length| {
        if offset == 24576 {
            *clock_reader.lock().unwrap() += 0.01;
            return Err("CRC error".into());
        }
        *clock_reader.lock().unwrap() += lat(offset) / 1000.0;
        Ok(ReadOutcome::bytes(length as usize))
    });
    let clock_fn = Arc::clone(&clock);
    let mut sc = SurfaceScanner::with_options(
        7 * 4096,
        4096,
        "full",
        reader,
        512,
        1024,
        Some(Box::new(move || *clock_fn.lock().unwrap())),
    )
    .unwrap();
    let cancel = AtomicBool::new(false);
    let snap = sc.run(&cancel, None);
    assert_eq!(snap.state, "done");
    assert_eq!(snap.verdict, "bad_blocks_found");
    assert_eq!(snap.histogram.lt3, 1);
    assert_eq!(snap.histogram.ms3_10, 1);
    assert_eq!(snap.histogram.ms10_50, 1);
    assert_eq!(snap.histogram.ms50_150, 1);
    assert_eq!(snap.histogram.ms150_500, 1);
    assert_eq!(snap.histogram.gt500, 1);
    assert_eq!(snap.histogram.error, 1);
    assert_eq!(snap.bad_blocks[0].offset, 24576);
    assert_eq!(snap.bad_blocks[0].lba, 24576 / 512);
    assert!(snap.bad_blocks[0].error.contains("CRC"));
    let slow_offsets: Vec<u64> = snap.slow_blocks.iter().map(|b| b.offset).collect();
    assert_eq!(slow_offsets, vec![16384, 20480]);
    assert_eq!(snap.percent, 100.0);
    assert_eq!(snap.blocks_done, 7);
    assert!(snap.speed_mbps > 0.0);
    assert_eq!(snap.eta_s, None);
    let j = snap.to_json();
    for k in [
        "state", "mode", "total_bytes", "scanned_bytes", "percent",
        "blocks_total", "blocks_done", "elapsed_s", "eta_s", "speed_mbps",
        "current_offset", "histogram", "bad_blocks", "slow_blocks",
        "verdict", "error",
    ] {
        assert!(j.get(k).is_some(), "missing {}", k);
    }
    // short read counts as a bad block, never as ok
    let short: SurfaceReader = Box::new(|_, length| {
        Ok(ReadOutcome::with_latency((length / 2) as usize, 1.0))
    });
    let mut sc = SurfaceScanner::new(4096, 4096, "full", short).unwrap();
    let snap = sc.run(&AtomicBool::new(false), None);
    assert_eq!(snap.histogram.error, 1);
    assert!(snap.bad_blocks[0].error.contains("short read"));
}

#[test]
fn surface_quick_sampling_and_cancel() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_reader = Arc::clone(&seen);
    let reader: SurfaceReader = Box::new(move |offset, length| {
        seen_reader.lock().unwrap().push(offset);
        Ok(ReadOutcome::with_latency(length as usize, 1.0))
    });
    let total = 10000 * 4096u64;
    let mut sc = SurfaceScanner::with_options(
        total, 4096, "quick", reader, 512, 100, None,
    )
    .unwrap();
    let snap = sc.run(&AtomicBool::new(false), None);
    assert_eq!(snap.verdict, "ok_sampled");
    assert!(snap.blocks_total <= 101 && snap.blocks_total < 10000);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen[0], 0);
    assert_eq!(*seen.last().unwrap(), total - 4096); // first + last
    let strides: std::collections::HashSet<u64> =
        seen.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(strides.len() <= 2); // even stride (+ final partial stride)

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_reader = Arc::clone(&cancel);
    let calls = Arc::new(Mutex::new(0u32));
    let calls_reader = Arc::clone(&calls);
    let reader: SurfaceReader = Box::new(move |_, length| {
        let mut c = calls_reader.lock().unwrap();
        *c += 1;
        if *c == 3 {
            cancel_reader.store(true, Ordering::SeqCst);
        }
        Ok(ReadOutcome::bytes(length as usize))
    });
    let mut sc = SurfaceScanner::new(100 * 4096, 4096, "full", reader).unwrap();
    let snap = sc.run(&cancel, None);
    assert_eq!(snap.state, "cancelled");
    assert_eq!(snap.verdict, "cancelled");
    assert_eq!(snap.blocks_done, 3);
    assert!(snap.percent < 100.0);
}

#[test]
fn disk_number_validation() {
    assert_eq!(health_pro::validate_disk_number(Some(&Value::Int(0))), Ok(0));
    assert_eq!(health_pro::validate_disk_number(Some(&Value::Int(3))), Ok(3));
    assert_eq!(
        health_pro::physical_drive_path(2).unwrap(),
        r"\\.\PhysicalDrive2"
    );
    for bad in [
        Value::Bool(true),
        Value::Str("0".into()),
        Value::Float(1.0),
        Value::Int(-1),
        Value::Int(1024),
        Value::Null,
        Value::Str("0; format c:".into()),
    ] {
        assert!(
            health_pro::validate_disk_number(Some(&bad)).is_err(),
            "accepted {:?}",
            bad
        );
    }
    assert!(health_pro::validate_disk_number(None).is_err());
    assert!(health_pro::physical_drive_path(1024).is_err());
}

fn wait_state(mgr: &SurfaceJobManager, job_id: &str) -> Value {
    for _ in 0..200 {
        let st = mgr.status(Some(job_id));
        if st.get("state").and_then(|v| v.as_str()) != Some("running") {
            return st;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    mgr.status(Some(job_id))
}

#[test]
fn surface_job_manager_gates_and_lifecycle() {
    let mgr = SurfaceJobManager::with_factories(
        Arc::new(|_| {
            Ok(Box::new(|_: u64, length: u64| {
                Ok(ReadOutcome::bytes(length as usize))
            }) as SurfaceReader)
        }),
        Arc::new(|_| Ok(8 * 4096)),
    );
    let start = |body: &str| mgr.start(&parse(body).unwrap());
    // strict confirm gate
    assert!(start(r#"{"disk_number":0,"mode":"quick"}"#).get("error").is_some());
    assert!(start(r#"{"disk_number":0,"mode":"quick","confirm":"true"}"#)
        .get("error")
        .is_some());
    assert!(start(r#"{"disk_number":"0","mode":"quick","confirm":true}"#)
        .get("error")
        .is_some());
    assert!(start(r#"{"disk_number":0,"mode":"deep","confirm":true}"#)
        .get("error")
        .is_some());
    assert!(start(r#"{"disk_number":0,"mode":"full","block_kb":3,"confirm":true}"#)
        .get("error")
        .is_some());
    let ok = start(r#"{"disk_number":0,"mode":"full","block_kb":4,"confirm":true}"#);
    let job_id = ok
        .get("job_id")
        .and_then(|v| v.as_str())
        .expect("job_id")
        .to_string();
    let st = wait_state(&mgr, &job_id);
    assert_eq!(st.get("state").unwrap().as_str(), Some("done"));
    assert_eq!(st.get("verdict").unwrap().as_str(), Some("ok"));
    assert_eq!(st.get("disk_number"), Some(&Value::Int(0)));
    assert_eq!(st.get("percent").unwrap().as_f64(), Some(100.0));
    for k in [
        "job_id", "state", "disk_number", "mode", "total_bytes",
        "scanned_bytes", "percent", "blocks_total", "blocks_done",
        "elapsed_s", "eta_s", "speed_mbps", "current_offset", "histogram",
        "bad_blocks", "slow_blocks", "verdict", "error",
    ] {
        assert!(st.get(k).is_some(), "missing {}", k);
    }
    assert!(mgr.status(Some("nope")).get("error").is_some());
    assert!(mgr.cancel(Some("nope")).get("error").is_some());
    assert!(mgr.status(None).get("error").is_some());

    // one job at a time: slow reader blocks the second start
    let gate = Arc::new(AtomicBool::new(false));
    let gate_reader = Arc::clone(&gate);
    let mgr2 = SurfaceJobManager::with_factories(
        Arc::new(move |_| {
            let gate = Arc::clone(&gate_reader);
            Ok(Box::new(move |_: u64, length: u64| {
                while !gate.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(ReadOutcome::bytes(length as usize))
            }) as SurfaceReader)
        }),
        Arc::new(|_| Ok(4 * 4096)),
    );
    let first = mgr2.start(
        &parse(r#"{"disk_number":1,"mode":"full","block_kb":4,"confirm":true}"#)
            .unwrap(),
    );
    let first_id = first
        .get("job_id")
        .and_then(|v| v.as_str())
        .expect("first job_id")
        .to_string();
    let second = mgr2.start(
        &parse(r#"{"disk_number":1,"mode":"full","block_kb":4,"confirm":true}"#)
            .unwrap(),
    );
    assert!(second
        .get("error")
        .and_then(|v| v.as_str())
        .map(|e| e.contains("已有"))
        .unwrap_or(false));
    mgr2.cancel(Some(&first_id));
    gate.store(true, Ordering::SeqCst);
    let st = wait_state(&mgr2, &first_id);
    assert_eq!(st.get("state").unwrap().as_str(), Some("cancelled"));

    // open failure (e.g. no admin) surfaces honestly as job error
    let mgr3 = SurfaceJobManager::with_factories(
        Arc::new(|_| Err("Permission denied: need administrator".into())),
        Arc::new(|_| Ok(4096)),
    );
    let job = mgr3.start(
        &parse(r#"{"disk_number":0,"mode":"quick","confirm":true}"#).unwrap(),
    );
    let job_id = job
        .get("job_id")
        .and_then(|v| v.as_str())
        .expect("job_id")
        .to_string();
    let st = wait_state(&mgr3, &job_id);
    assert_eq!(st.get("state").unwrap().as_str(), Some("error"));
    assert!(st
        .get("error")
        .and_then(|v| v.as_str())
        .map(|e| e.contains("administrator"))
        .unwrap_or(false));
}

#[test]
fn health_ps_and_server_routes() {
    let ps = sharkdisk::audit::HEALTH_PS;
    assert!(ps.contains("MSStorageDriver_FailurePredictData"));
    assert!(ps.contains("MSStorageDriver_FailurePredictThresholds"));
    assert!(ps.contains("MSStorageDriver_FailurePredictStatus"));
    assert!(ps.contains("Get-Disk"));
    assert!(ps.contains("Get-PhysicalDisk"));
    assert!(ps.contains("Get-WinEvent"));
    assert!(!ps.contains("SerialNumber")); // serial never collected
    let server_src = include_str!("../src/server.rs");
    for route in [
        "/api/health/surface/start",
        "/api/health/surface/status",
        "/api/health/surface/cancel",
    ] {
        assert!(server_src.contains(route), "missing {}", route);
    }
    // non-Windows health stays a structured unsupported, disks empty
    #[cfg(not(windows))]
    {
        let h = sharkdisk::audit::health_check();
        assert_eq!(h.get("supported"), Some(&Value::Bool(false)));
        assert_eq!(h.get("disks").unwrap().as_arr().unwrap().len(), 0);
        // real surface target refuses honestly off Windows
        assert!(health_pro::windows_disk_size(0).is_err());
        assert!(health_pro::open_physical_drive_reader(0).is_err());
    }
}
