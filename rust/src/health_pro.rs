//! Professional drive-health logic — Rust port of python/health_pro.py
//! (SMART catalog/parser/score/events + read-only surface scan engine
//! and async job manager). Std only, no crates.
//!
//! Everything here is read-only:
//!  - SMART attribute parsing from the raw 512-byte VendorSpecific blobs
//!    that Windows WMI (root\wmi MSStorageDriver_FailurePredictData /
//!    Thresholds) exposes for ATA/SATA disks. NVMe disks normally have
//!    no such blob; callers must report supported=false honestly
//!    instead of inventing attributes.
//!  - A transparent 0-100 health score: every deduction is listed with
//!    its reason, so the number can always be explained.
//!
//! Missing counters stay null ("未暴露"); nothing is faked as 0. Serial
//! numbers are never collected or stored.

use crate::json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

pub const UNSUPPORTED_NOTE: &str = "此盘未通过 Windows WMI 暴露 ATA SMART 属性（NVMe / USB 桥接盘常见）；温度、磨损等以可靠性计数器为准，完整 SMART 日志需厂商工具或 smartctl。未伪造任何属性。";
pub const NVME_NOTE: &str = "NVMe 盘不通过 Windows WMI 暴露 ATA SMART 属性；温度/磨损/通电/累计读写量来自 NVMe SMART/健康日志页 02h（见详细报告）。未伪造属性。";
pub const SMART_SOURCE: &str = "WMI MSStorageDriver_FailurePredictData";

// ---------------------------------------------------------------- SMART ---

/// (id, name_en, name_zh, critical). Critical = a non-zero raw value (or
/// a threshold breach) is a recognised failure precursor. Mirror of
/// SMART_CATALOG in python/health_pro.py — keep the two in sync.
pub static SMART_CATALOG: &[(u8, &str, &str, bool)] = &[
    (1, "Raw Read Error Rate", "原始读取错误率", false),
    (2, "Throughput Performance", "吞吐性能", false),
    (3, "Spin-Up Time", "起转时间", false),
    (4, "Start/Stop Count", "启停次数", false),
    (5, "Reallocated Sectors Count", "重映射扇区数（坏道已替换）", true),
    (6, "Read Channel Margin", "读通道裕量", false),
    (7, "Seek Error Rate", "寻道错误率", false),
    (8, "Seek Time Performance", "寻道时间性能", false),
    (9, "Power-On Hours", "通电时间（小时）", false),
    (10, "Spin Retry Count", "主轴重试次数", true),
    (11, "Calibration Retry Count", "校准重试次数", false),
    (12, "Power Cycle Count", "通电周期次数", false),
    (13, "Soft Read Error Rate", "软读取错误率", false),
    (22, "Current Helium Level", "氦气余量", true),
    (100, "Erase/Program Cycles", "擦写周期", false),
    (160, "Uncorrectable Sector Count", "不可纠正扇区数", true),
    (161, "Valid Spare Blocks", "有效备用块", false),
    (163, "Initial Bad Blocks", "初始坏块数", false),
    (164, "Total Erase Count", "总擦除次数", false),
    (165, "Maximum Erase Count", "最大擦除次数", false),
    (166, "Minimum Erase Count", "最小擦除次数", false),
    (167, "Average Erase Count", "平均擦除次数", false),
    (168, "Max NAND Erase Count", "NAND 最大擦除次数", false),
    (169, "Remaining Life Percentage", "剩余寿命百分比", false),
    (170, "Available Reserved Space", "可用保留空间", true),
    (171, "Program Fail Count", "编程失败次数", true),
    (172, "Erase Fail Count", "擦除失败次数", true),
    (173, "Wear Leveling Count", "磨损均衡计数", false),
    (174, "Unexpected Power Loss", "意外断电次数", false),
    (175, "Program Fail Count (chip)", "编程失败（芯片）", true),
    (176, "Erase Fail Count (chip)", "擦除失败（芯片）", true),
    (177, "Wear Range Delta", "磨损范围差", false),
    (178, "Used Reserved Block Count", "已用保留块数", false),
    (179, "Used Reserved Block Count (total)", "已用保留块总数", false),
    (180, "Unused Reserved Block Count", "未用保留块数", false),
    (181, "Program Fail Count (total)", "编程失败总数", true),
    (182, "Erase Fail Count (total)", "擦除失败总数", true),
    (183, "SATA Downshift Error Count", "SATA 降速错误次数", false),
    (184, "End-to-End Error", "端到端错误（缓存校验）", true),
    (185, "Head Stability", "磁头稳定性", false),
    (186, "Induced Op-Vibration Detection", "振动检测", false),
    (187, "Reported Uncorrectable Errors", "报告的不可纠正错误", true),
    (188, "Command Timeout", "命令超时次数", true),
    (189, "High Fly Writes", "高飞写入次数", false),
    (190, "Airflow Temperature", "气流温度", false),
    (191, "G-Sense Error Rate", "震动感应错误率", false),
    (192, "Power-Off Retract Count", "断电磁头收回次数", false),
    (193, "Load/Unload Cycle Count", "磁头加载/卸载次数", false),
    (194, "Temperature", "温度", false),
    (195, "Hardware ECC Recovered", "硬件 ECC 纠正次数", false),
    (196, "Reallocation Event Count", "重映射事件次数", true),
    (197, "Current Pending Sector Count", "待处理扇区数（疑似坏道）", true),
    (198, "Offline Uncorrectable", "离线不可纠正扇区数", true),
    (199, "UltraDMA CRC Error Count", "接口 CRC 错误次数（线缆/接口）", true),
    (200, "Multi-Zone Error Rate", "多区域错误率", false),
    (201, "Soft Read Error Rate", "软读取错误率", false),
    (202, "Data Address Mark Errors", "数据地址标记错误", false),
    (203, "Run Out Cancel", "溢出取消", false),
    (204, "Soft ECC Correction", "软 ECC 纠正", false),
    (205, "Thermal Asperity Rate", "热粗糙度率", false),
    (206, "Flying Height", "磁头飞行高度", false),
    (207, "Spin High Current", "起转大电流", false),
    (208, "Spin Buzz", "起转蜂鸣", false),
    (209, "Offline Seek Performance", "离线寻道性能", false),
    (210, "Vibration During Write", "写入振动", false),
    (211, "Vibration During Read", "读取振动", false),
    (212, "Shock During Write", "写入冲击", false),
    (220, "Disk Shift", "盘体位移", false),
    (221, "G-Sense Error Rate", "震动感应错误率", false),
    (222, "Loaded Hours", "加载小时数", false),
    (223, "Load/Unload Retry Count", "加载/卸载重试次数", false),
    (224, "Load Friction", "加载摩擦", false),
    (225, "Load/Unload Cycle Count", "加载/卸载周期", false),
    (226, "Load-In Time", "加载时间", false),
    (227, "Torque Amplification Count", "扭矩放大次数", false),
    (228, "Power-Off Retract Cycle", "断电收回周期", false),
    (230, "GMR Head Amplitude", "磁头振幅", false),
    (231, "SSD Life Left", "SSD 剩余寿命", true),
    (232, "Endurance Remaining", "耐久余量", false),
    (233, "Media Wearout Indicator", "介质磨损指示", true),
    (234, "Average Erase Count / NAND Writes", "平均擦除/NAND 写入", false),
    (235, "Good Block Count / NAND Writes", "好块数/NAND 写入", false),
    (240, "Head Flying Hours", "磁头飞行小时", false),
    (241, "Total LBAs Written", "总写入 LBA", false),
    (242, "Total LBAs Read", "总读取 LBA", false),
    (243, "Total LBAs Written Expanded", "总写入 LBA（扩展）", false),
    (244, "Total LBAs Read Expanded", "总读取 LBA（扩展）", false),
    (249, "NAND Writes (1GiB)", "NAND 写入量（GiB）", false),
    (250, "Read Error Retry Rate", "读错误重试率", false),
    (251, "Minimum Spares Remaining", "最小备用块余量", true),
    (252, "Newly Added Bad Flash Block", "新增坏闪存块", true),
    (254, "Free Fall Sensor", "自由落体传感器", false),
];

/// Critical attributes where raw > 0 alone is already a warning, even if
/// the normalised value has not crossed its threshold yet.
pub const RAW_WARNING_IDS: &[u8] = &[
    5, 10, 160, 171, 172, 175, 176, 181, 182, 184, 187, 188, 196, 197, 198, 199, 252,
];

fn catalog_entry(id: u8) -> Option<&'static (u8, &'static str, &'static str, bool)> {
    SMART_CATALOG
        .binary_search_by_key(&id, |e| e.0)
        .ok()
        .map(|i| &SMART_CATALOG[i])
}

/// Small standard-alphabet base64 decoder (PowerShell
/// [Convert]::ToBase64String output). Whitespace is ignored, padding
/// may be omitted; anything else invalid yields None (never guessed).
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    let pad = clean.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &clean[..clean.len() - pad];
    if body.is_empty() || body.contains(&b'=') {
        return None;
    }
    // Padded input must be a multiple of 4; unpadded length % 4 == 1
    // can never be valid base64.
    if (pad > 0 && clean.len() % 4 != 0) || body.len() % 4 == 1 {
        return None;
    }
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a') as u32 + 26),
            b'0'..=b'9' => Some((b - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4 + 3);
    for chunk in body.chunks(4) {
        let mut acc: u32 = 0;
        for &b in chunk {
            acc = (acc << 6) | val(b)?;
        }
        // Left-align a short final chunk into a full 24-bit group.
        acc <<= 6 * (4 - chunk.len());
        let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        let take = match chunk.len() {
            4 => 3,
            3 => 2,
            2 => 1,
            _ => return None,
        };
        out.extend_from_slice(&bytes[..take]);
    }
    Some(out)
}

#[derive(Clone, Debug, PartialEq)]
pub struct SmartAttribute {
    pub id: u8,
    pub name_en: String,
    pub name_zh: String,
    pub value: u8,
    pub worst: u8,
    pub threshold: Option<u8>,
    pub raw: u64,
    pub critical: bool,
    pub status: &'static str, // "ok" | "warning" | "failed"
}

impl SmartAttribute {
    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("id", Value::Int(self.id as i64)),
            ("name_en", Value::Str(self.name_en.clone())),
            ("name_zh", Value::Str(self.name_zh.clone())),
            ("value", Value::Int(self.value as i64)),
            ("worst", Value::Int(self.worst as i64)),
            (
                "threshold",
                self.threshold
                    .map(|t| Value::Int(t as i64))
                    .unwrap_or(Value::Null),
            ),
            ("raw", Value::Int(self.raw as i64)),
            ("critical", Value::Bool(self.critical)),
            ("status", Value::Str(self.status.to_string())),
        ])
    }
}

/// ok | warning | failed for one attribute (mirror of Python
/// smart_status). failed: normalised value at/below a non-zero vendor
/// threshold. warning: critical raw counter non-zero, value close to
/// threshold, or a known-bad temperature / SSD-life reading.
pub fn smart_status(id: u8, value: Option<i64>, threshold: Option<i64>, raw: Option<u64>) -> &'static str {
    if let (Some(t), Some(v)) = (threshold, value) {
        if t != 0 && v <= t {
            return "failed";
        }
    }
    if RAW_WARNING_IDS.contains(&id) && raw.map(|r| r != 0).unwrap_or(false) {
        return "warning";
    }
    if let (Some(t), Some(v)) = (threshold, value) {
        if t != 0 && v <= t + 10 {
            return "warning";
        }
    }
    if id == 194 {
        if let Some(r) = raw {
            if (r & 0xFF) >= 65 {
                return "warning";
            }
        }
    }
    if (id == 231 || id == 233) && value.map(|v| v <= 10).unwrap_or(false) {
        return "warning";
    }
    "ok"
}

/// Parse MSStorageDriver VendorSpecific blobs into attributes.
///
/// Layout (ATA SMART READ DATA / READ THRESHOLDS, 512 bytes): byte 0-1
/// revision, then 30 entries of 12 bytes at offset 2. Data entry: id,
/// flags(2), value, worst, raw(6, little-endian), reserved. Threshold
/// entry: id, threshold, reserved(10). Entries with id 0 are padding
/// and skipped. Short/garbage blobs yield [] (never invented).
pub fn parse_smart_attributes(data: &[u8], thresholds: Option<&[u8]>) -> Vec<SmartAttribute> {
    let mut thr: [Option<u8>; 256] = [None; 256];
    if let Some(blob) = thresholds {
        for i in 0..30 {
            let off = 2 + i * 12;
            if off + 12 > blob.len() {
                break;
            }
            let tid = blob[off];
            if tid != 0 {
                thr[tid as usize] = Some(blob[off + 1]);
            }
        }
    }
    let mut attrs = Vec::new();
    for i in 0..30 {
        let off = 2 + i * 12;
        if off + 12 > data.len() {
            break;
        }
        let e = &data[off..off + 12];
        let aid = e[0];
        if aid == 0 {
            continue;
        }
        let (value, worst) = (e[3], e[4]);
        let mut raw: u64 = 0;
        for (j, &b) in e[5..11].iter().enumerate() {
            raw |= (b as u64) << (8 * j);
        }
        let threshold = thr[aid as usize];
        let (name_en, name_zh, critical) = match catalog_entry(aid) {
            Some((_, en, zh, crit)) => (en.to_string(), zh.to_string(), *crit),
            None => (
                format!("Vendor-specific attribute {}", aid),
                format!("厂商自定义属性 {}", aid),
                RAW_WARNING_IDS.contains(&aid),
            ),
        };
        attrs.push(SmartAttribute {
            id: aid,
            name_en,
            name_zh,
            value,
            worst,
            threshold,
            raw,
            critical,
            status: smart_status(
                aid,
                Some(value as i64),
                threshold.map(|t| t as i64),
                Some(raw),
            ),
        });
    }
    attrs
}

/// Build the contract smart{} dict from base64 blobs; honest when
/// unsupported (no blob / undecodable / no attributes parsed).
pub fn smart_section(
    data_b64: Option<&str>,
    thresholds_b64: Option<&str>,
    predict_failure: Option<bool>,
    note: Option<String>,
) -> Value {
    let attrs = match data_b64.filter(|s| !s.is_empty()).and_then(base64_decode) {
        Some(data) => {
            let thr = thresholds_b64
                .filter(|s| !s.is_empty())
                .and_then(base64_decode);
            parse_smart_attributes(&data, thr.as_deref())
        }
        None => Vec::new(),
    };
    let predict = predict_failure.map(Value::Bool).unwrap_or(Value::Null);
    if !attrs.is_empty() {
        Value::obj(vec![
            ("supported", Value::Bool(true)),
            ("source", Value::Str(SMART_SOURCE.to_string())),
            ("predict_failure", predict),
            (
                "attributes",
                Value::Arr(attrs.iter().map(|a| a.to_json()).collect()),
            ),
            ("note", note.map(Value::Str).unwrap_or(Value::Null)),
        ])
    } else {
        Value::obj(vec![
            ("supported", Value::Bool(false)),
            ("source", Value::Null),
            ("predict_failure", predict),
            ("attributes", Value::Arr(vec![])),
            (
                "note",
                Value::Str(note.unwrap_or_else(|| UNSUPPORTED_NOTE.to_string())),
            ),
        ])
    }
}

// ------------------------------------------------------------ event log ---

/// Disk number explicitly named in an event message, else None.
/// Mirror of Python regex (?:Harddisk|Disk|磁盘|硬盘)\s*(\d+),
/// case-insensitive.
pub fn event_disk_number(event: &Value) -> Option<i64> {
    let msg = event.get("message").and_then(|v| v.as_str()).unwrap_or("");
    let chars: Vec<char> = msg.chars().collect();
    let lower: Vec<char> = chars.iter().map(|c| c.to_ascii_lowercase()).collect();
    let patterns: &[&[char]] = &[
        &['h', 'a', 'r', 'd', 'd', 'i', 's', 'k'],
        &['d', 'i', 's', 'k'],
        &['磁', '盘'],
        &['硬', '盘'],
    ];
    for i in 0..lower.len() {
        for pat in patterns {
            if lower.len() - i < pat.len() || &lower[i..i + pat.len()] != *pat {
                continue;
            }
            let mut j = i + pat.len();
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && chars[j].is_ascii_digit() {
                let mut n: i64 = 0;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    n = n
                        .saturating_mul(10)
                        .saturating_add((chars[j] as u8 - b'0') as i64);
                    j += 1;
                }
                return Some(n);
            }
        }
    }
    None
}

/// {days, count, by_provider, recent[{time,provider,id,message}]}.
/// by_provider keeps first-seen provider order (Python dict order);
/// recent messages are truncated to 500 chars.
pub fn summarise_events(events: &[Value], days: i64, recent_cap: usize) -> Value {
    let mut order: Vec<String> = Vec::new();
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for e in events {
        let p = e
            .get("provider")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        if !counts.contains_key(&p) {
            order.push(p.clone());
        }
        *counts.entry(p).or_insert(0) += 1;
    }
    let by_provider = Value::Obj(
        order
            .iter()
            .map(|p| (p.clone(), Value::Int(counts[p])))
            .collect(),
    );
    let recent: Vec<Value> = events
        .iter()
        .take(recent_cap)
        .map(|e| {
            let message = match e.get("message") {
                Some(Value::Str(s)) => s.chars().take(500).collect::<String>(),
                Some(Value::Null) | None => String::new(),
                Some(other) => other.to_string_compact().chars().take(500).collect(),
            };
            Value::obj(vec![
                ("time", e.get("time").cloned().unwrap_or(Value::Null)),
                (
                    "provider",
                    e.get("provider").cloned().unwrap_or(Value::Null),
                ),
                ("id", e.get("id").cloned().unwrap_or(Value::Null)),
                ("message", Value::Str(message)),
            ])
        })
        .collect();
    Value::obj(vec![
        ("days", Value::Int(days)),
        ("count", Value::Int(events.len() as i64)),
        ("by_provider", by_provider),
        ("recent", Value::Arr(recent)),
    ])
}

/// Distribute events per disk: an explicitly disk-number-named event
/// goes to the matching disk; with a single disk every event belongs
/// to it; otherwise unnamed (or unmatched) events are returned as
/// unassigned, never guessed onto a disk.
pub fn assign_events(
    disk_numbers: &[Option<i64>],
    events: &[Value],
) -> (Vec<Vec<Value>>, Vec<Value>) {
    let mut per_disk: Vec<Vec<Value>> = disk_numbers.iter().map(|_| Vec::new()).collect();
    let mut unassigned: Vec<Value> = Vec::new();
    for e in events {
        let num = event_disk_number(e);
        let target = num.and_then(|n| disk_numbers.iter().position(|d| *d == Some(n)));
        if let Some(idx) = target {
            per_disk[idx].push(e.clone());
        } else if disk_numbers.len() == 1 {
            per_disk[0].push(e.clone());
        } else {
            unassigned.push(e.clone());
        }
    }
    (per_disk, unassigned)
}

/// Integer disk_number of a disk object (float integral values count,
/// mirroring Python == semantics); None when missing/non-numeric.
pub fn disk_number_of(d: &Value) -> Option<i64> {
    match d.get("disk_number") {
        Some(Value::Int(i)) => Some(*i),
        Some(Value::Float(f)) if f.is_finite() && f.fract() == 0.0 => Some(*f as i64),
        _ => None,
    }
}

// ---------------------------------------------------------------- score ---

fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(i)) => Some(*i as f64),
        Some(Value::Float(f)) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// Format a numeric JSON value the way Python f"{v}" would (int stays
/// int, 70.0 stays "70.0").
fn fmt_num(v: Option<&Value>) -> String {
    match v {
        Some(Value::Int(i)) => format!("{}", i),
        Some(Value::Float(f)) => format!("{:?}", f),
        _ => String::new(),
    }
}

pub fn grade_for(score: i64) -> &'static str {
    if score >= 90 {
        "A"
    } else if score >= 80 {
        "B"
    } else if score >= 65 {
        "C"
    } else if score >= 50 {
        "D"
    } else {
        "F"
    }
}

/// Transparent 0-100 score (mirror of Python score_disk). Returns
/// (score, grade, deductions[{points,reason}], recommendations).
/// Missing counters deduct nothing and are never treated as 0.
pub fn score_disk(d: &Value) -> (i64, &'static str, Vec<Value>, Vec<String>) {
    let mut deductions: Vec<Value> = Vec::new();
    let mut recs: Vec<String> = Vec::new();
    let deduct = |points: i64, reason: String, deductions: &mut Vec<Value>| {
        if points > 0 {
            deductions.push(Value::obj(vec![
                ("points", Value::Int(points)),
                ("reason", Value::Str(reason)),
            ]));
        }
    };

    let hs_raw = d.get("health_status").and_then(|v| v.as_str()).unwrap_or("");
    let hs = hs_raw.to_lowercase();
    if !hs.is_empty() && hs != "healthy" {
        deduct(
            if hs == "warning" { 25 } else { 50 },
            format!("Windows HealthStatus = {}", hs_raw),
            &mut deductions,
        );
        recs.push("Windows 已报告此盘不健康：先备份重要数据，再考虑换盘。".into());
    }
    let op = d
        .get("operational_status")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !op.is_empty() && !op.contains("Online") && !op.contains("OK") {
        deduct(
            20,
            format!("运行状态 OperationalStatus = {}", op),
            &mut deductions,
        );
    }
    let smart = d.get("smart");
    if smart
        .and_then(|s| s.get("predict_failure"))
        .map(|v| v.is_true())
        .unwrap_or(false)
    {
        deduct(
            50,
            "SMART 预测此盘即将故障（PredictFailure）".into(),
            &mut deductions,
        );
        recs.push("SMART 已预测故障：立即备份，尽快换盘，不要再写入重要数据。".into());
    }
    let empty: &[Value] = &[];
    let attrs: &[Value] = smart
        .and_then(|s| s.get("attributes"))
        .and_then(|a| a.as_arr())
        .unwrap_or(empty);
    let attr_label = |a: &Value| {
        format!(
            "{} {}",
            fmt_num(a.get("id")),
            a.get("name_zh").and_then(|v| v.as_str()).unwrap_or("")
        )
    };
    let failed: Vec<&Value> = attrs
        .iter()
        .filter(|a| a.get("status").and_then(|v| v.as_str()) == Some("failed"))
        .collect();
    if !failed.is_empty() {
        deduct(
            (20 * failed.len() as i64).min(40),
            format!(
                "SMART 属性跌破厂商阈值：{}",
                failed
                    .iter()
                    .map(|a| attr_label(a))
                    .collect::<Vec<_>>()
                    .join("、")
            ),
            &mut deductions,
        );
        recs.push("有 SMART 属性已跌破阈值：备份后换盘。".into());
    }
    let warn_crit: Vec<&Value> = attrs
        .iter()
        .filter(|a| {
            a.get("status").and_then(|v| v.as_str()) == Some("warning")
                && a.get("critical").map(|v| v.is_true()).unwrap_or(false)
        })
        .collect();
    if !warn_crit.is_empty() {
        deduct(
            (8 * warn_crit.len() as i64).min(24),
            format!(
                "关键 SMART 原始计数非零：{}",
                warn_crit
                    .iter()
                    .map(|a| format!("{}={}", attr_label(a), fmt_num(a.get("raw"))))
                    .collect::<Vec<_>>()
                    .join("、")
            ),
            &mut deductions,
        );
        recs.push(
            "关键 SMART 计数非零（坏道/待处理扇区/接口错误等）：备份数据，跑一次只读坏道检测确认，并留意计数是否继续增长。"
                .into(),
        );
    }
    let temp = num(d.get("temperature_c"));
    let tmax = num(d.get("temperature_max_c"));
    if let Some(temp) = temp {
        if let Some(tmax) = tmax.filter(|t| *t != 0.0) {
            if temp >= tmax - 5.0 {
                deduct(
                    20,
                    format!(
                        "温度 {}°C 接近上限 {}°C",
                        fmt_num(d.get("temperature_c")),
                        fmt_num(d.get("temperature_max_c"))
                    ),
                    &mut deductions,
                );
            } else if temp >= 70.0 {
                deduct(15, format!("温度偏高 {}°C", fmt_num(d.get("temperature_c"))), &mut deductions);
            } else if temp >= 60.0 {
                deduct(8, format!("温度偏高 {}°C", fmt_num(d.get("temperature_c"))), &mut deductions);
            } else if temp >= 55.0 {
                deduct(4, format!("温度略高 {}°C", fmt_num(d.get("temperature_c"))), &mut deductions);
            }
        } else if temp >= 70.0 {
            deduct(15, format!("温度偏高 {}°C", fmt_num(d.get("temperature_c"))), &mut deductions);
        } else if temp >= 60.0 {
            deduct(8, format!("温度偏高 {}°C", fmt_num(d.get("temperature_c"))), &mut deductions);
        } else if temp >= 55.0 {
            deduct(4, format!("温度略高 {}°C", fmt_num(d.get("temperature_c"))), &mut deductions);
        }
        if temp >= 60.0 {
            recs.push("温度偏高：改善散热/风道，SSD 加散热片，避免长时间满载。".into());
        }
    }
    if let Some(wear) = num(d.get("wear_percent")) {
        let w = fmt_num(d.get("wear_percent"));
        if wear >= 90.0 {
            deduct(30, format!("磨损 {}%，寿命将尽", w), &mut deductions);
        } else if wear >= 80.0 {
            deduct(20, format!("磨损 {}%", w), &mut deductions);
        } else if wear >= 70.0 {
            deduct(12, format!("磨损 {}%", w), &mut deductions);
        } else if wear >= 50.0 {
            deduct(5, format!("磨损 {}%", w), &mut deductions);
        }
        if wear >= 70.0 {
            recs.push("磨损较高：规划换盘，重要数据保持异盘/云端备份。".into());
        }
    }
    for (key, label) in [
        ("read_errors_uncorrected", "读不可纠正错误"),
        ("write_errors_uncorrected", "写不可纠正错误"),
    ] {
        if let Some(v) = num(d.get(key)) {
            if v != 0.0 {
                deduct(25, format!("{} {} 次", label, v as i64), &mut deductions);
                recs.push(format!(
                    "出现{}：先备份，再做只读坏道检测；计数增长就换盘。",
                    label
                ));
            }
        }
    }
    for (key, label) in [
        ("read_errors_total", "读错误总数"),
        ("write_errors_total", "写错误总数"),
    ] {
        if let Some(v) = num(d.get(key)) {
            if v != 0.0 {
                deduct(5, format!("{} {} 次", label, v as i64), &mut deductions);
            }
        }
    }
    let lat = [
        "read_latency_max_ms",
        "write_latency_max_ms",
        "flush_latency_max_ms",
    ]
    .iter()
    .map(|k| num(d.get(k)).unwrap_or(0.0))
    .fold(f64::NEG_INFINITY, f64::max);
    let lat = if lat.is_finite() { lat } else { 0.0 };
    if lat >= 5000.0 {
        deduct(10, format!("最大延迟 {} ms（卡顿明显）", lat as i64), &mut deductions);
    } else if lat >= 1000.0 {
        deduct(5, format!("最大延迟 {} ms", lat as i64), &mut deductions);
    }
    if lat >= 1000.0 {
        recs.push("最大延迟很高：可能有慢扇区/重试，做只读坏道检测看慢块分布。".into());
    }
    let ev = num(d.get("event_errors").and_then(|e| e.get("count")));
    if let Some(ev) = ev {
        if ev != 0.0 {
            deduct(
                if ev >= 20.0 {
                    15
                } else if ev >= 5.0 {
                    8
                } else {
                    3
                },
                format!("近 30 天系统日志磁盘相关错误 {} 条", ev as i64),
                &mut deductions,
            );
            recs.push(
                "系统日志里有磁盘相关错误：看下方事件明细，若持续新增先备份再检测。".into(),
            );
        }
    }
    if let Some(poh) = num(d.get("power_on_hours")) {
        if poh != 0.0 && poh >= 40000.0 {
            deduct(
                5,
                format!("通电时间 {} 小时（高龄盘）", poh as i64),
                &mut deductions,
            );
            recs.push("通电时间很长：老盘请保持备份，重要数据不要只放这一块。".into());
        }
    }
    let total: i64 = deductions
        .iter()
        .filter_map(|x| match x.get("points") {
            Some(Value::Int(p)) => Some(*p),
            _ => None,
        })
        .sum();
    let score = (100 - total).max(0);
    if recs.is_empty() {
        recs.push("各项指标正常：保持定期备份即可，可偶尔跑快速坏道抽检。".into());
    }
    (score, grade_for(score), deductions, recs)
}

// --------------------------------------------------------------- enrich ---

/// Set a field on an object pair list: replace in place when present
/// (last occurrence wins, duplicates dropped), else append.
pub fn set_field(pairs: &mut Vec<(String, Value)>, key: &str, value: Value) {
    let mut replaced = false;
    pairs.retain(|(k, _)| {
        if k == key {
            if replaced {
                return false;
            }
            replaced = true;
        }
        true
    });
    if let Some(slot) = pairs.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value;
    } else {
        pairs.push((key.to_string(), value));
    }
}

fn ensure_field(pairs: &mut Vec<(String, Value)>, key: &str, value: Value) {
    if !pairs.iter().any(|(k, _)| k == key) {
        pairs.push((key.to_string(), value));
    }
}

/// Reliability-counter fields: absent means "not exposed" -> null,
/// never a faked 0.
pub const COUNTER_FIELDS: &[&str] = &[
    "temperature_c",
    "temperature_max_c",
    "wear_percent",
    "power_on_hours",
    "start_stop_cycles",
    "load_unload_cycles",
    "read_errors_total",
    "read_errors_uncorrected",
    "write_errors_total",
    "write_errors_uncorrected",
    "read_latency_max_ms",
    "write_latency_max_ms",
    "flush_latency_max_ms",
    "manufacture_date",
];

/// Fill contract fields (defaults honest null/unsupported), strip the
/// private _smart_* transport fields, and score the disk. smart /
/// event_errors already present as objects are preserved.
pub fn enrich_disk(pairs: &mut Vec<(String, Value)>) {
    pairs.retain(|(k, _)| !k.starts_with("_smart_"));
    for k in [
        "disk_number",
        "partition_style",
        "is_boot",
        "is_system",
        "logical_sector_bytes",
        "physical_sector_bytes",
    ] {
        ensure_field(pairs, k, Value::Null);
    }
    for k in COUNTER_FIELDS {
        ensure_field(pairs, k, Value::Null);
    }
    let has_smart = pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "smart")
        .map(|(_, v)| matches!(v, Value::Obj(_)))
        .unwrap_or(false);
    if !has_smart {
        set_field(pairs, "smart", smart_section(None, None, None, None));
    }
    let has_events = pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "event_errors")
        .map(|(_, v)| matches!(v, Value::Obj(_)))
        .unwrap_or(false);
    if !has_events {
        set_field(pairs, "event_errors", summarise_events(&[], 30, 20));
    }
    let snapshot = Value::Obj(pairs.clone());
    let (score, grade, deductions, recs) = score_disk(&snapshot);
    set_field(pairs, "score", Value::Int(score));
    set_field(pairs, "grade", Value::Str(grade.to_string()));
    set_field(pairs, "score_deductions", Value::Arr(deductions));
    set_field(
        pairs,
        "recommendations",
        Value::Arr(recs.into_iter().map(Value::Str).collect()),
    );
}

// --------------------------------------------------------- surface scan ---

pub const HISTOGRAM_BUCKETS: &[&str] = &[
    "lt3", "ms3_10", "ms10_50", "ms50_150", "ms150_500", "gt500", "error",
];
pub const SLOW_MS: f64 = 150.0;
pub const MAX_LISTED_BLOCKS: usize = 1000;

pub fn bucket_for(latency_ms: f64) -> &'static str {
    if latency_ms < 3.0 {
        "lt3"
    } else if latency_ms < 10.0 {
        "ms3_10"
    } else if latency_ms < 50.0 {
        "ms10_50"
    } else if latency_ms < 150.0 {
        "ms50_150"
    } else if latency_ms < 500.0 {
        "ms150_500"
    } else {
        "gt500"
    }
}

/// Strict int disk number (bool/str/float rejected), 0..=1023.
pub fn validate_disk_number(value: Option<&Value>) -> Result<u32, String> {
    match value {
        Some(Value::Int(i)) => {
            if (0..=1023).contains(i) {
                Ok(*i as u32)
            } else {
                Err("disk_number 超出范围（0-1023）".into())
            }
        }
        _ => Err("disk_number 必须是整数".into()),
    }
}

/// The only real target ever constructed, from a validated int.
pub fn physical_drive_path(disk_number: u32) -> Result<String, String> {
    if disk_number > 1023 {
        return Err("disk_number 超出范围（0-1023）".into());
    }
    Ok(format!(r"\\.\PhysicalDrive{}", disk_number))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Histogram {
    pub lt3: u64,
    pub ms3_10: u64,
    pub ms10_50: u64,
    pub ms50_150: u64,
    pub ms150_500: u64,
    pub gt500: u64,
    pub error: u64,
}

impl Histogram {
    fn bump(&mut self, bucket: &str) {
        match bucket {
            "lt3" => self.lt3 += 1,
            "ms3_10" => self.ms3_10 += 1,
            "ms10_50" => self.ms10_50 += 1,
            "ms50_150" => self.ms50_150 += 1,
            "ms150_500" => self.ms150_500 += 1,
            "gt500" => self.gt500 += 1,
            _ => self.error += 1,
        }
    }
    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("lt3", Value::Int(self.lt3 as i64)),
            ("ms3_10", Value::Int(self.ms3_10 as i64)),
            ("ms10_50", Value::Int(self.ms10_50 as i64)),
            ("ms50_150", Value::Int(self.ms50_150 as i64)),
            ("ms150_500", Value::Int(self.ms150_500 as i64)),
            ("gt500", Value::Int(self.gt500 as i64)),
            ("error", Value::Int(self.error as i64)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BadBlock {
    pub offset: u64,
    pub lba: u64,
    pub length: u64,
    pub error: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SlowBlock {
    pub offset: u64,
    pub lba: u64,
    pub length: u64,
    pub latency_ms: f64,
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

#[derive(Clone, Debug, PartialEq)]
pub struct SurfaceSnapshot {
    pub state: String,
    pub mode: String,
    pub total_bytes: u64,
    pub scanned_bytes: u64,
    pub percent: f64,
    pub blocks_total: u64,
    pub blocks_done: u64,
    pub elapsed_s: f64,
    pub eta_s: Option<f64>,
    pub speed_mbps: f64,
    pub current_offset: u64,
    pub histogram: Histogram,
    pub bad_blocks: Vec<BadBlock>,
    pub slow_blocks: Vec<SlowBlock>,
    pub verdict: String,
    pub error: Option<String>,
}

impl SurfaceSnapshot {
    pub fn to_json(&self) -> Value {
        Value::obj(vec![
            ("state", Value::Str(self.state.clone())),
            ("mode", Value::Str(self.mode.clone())),
            ("total_bytes", Value::Int(self.total_bytes as i64)),
            ("scanned_bytes", Value::Int(self.scanned_bytes as i64)),
            ("percent", Value::Float(self.percent)),
            ("blocks_total", Value::Int(self.blocks_total as i64)),
            ("blocks_done", Value::Int(self.blocks_done as i64)),
            ("elapsed_s", Value::Float(self.elapsed_s)),
            (
                "eta_s",
                self.eta_s.map(Value::Float).unwrap_or(Value::Null),
            ),
            ("speed_mbps", Value::Float(self.speed_mbps)),
            ("current_offset", Value::Int(self.current_offset as i64)),
            ("histogram", self.histogram.to_json()),
            (
                "bad_blocks",
                Value::Arr(
                    self.bad_blocks
                        .iter()
                        .map(|b| {
                            Value::obj(vec![
                                ("offset", Value::Int(b.offset as i64)),
                                ("lba", Value::Int(b.lba as i64)),
                                ("length", Value::Int(b.length as i64)),
                                ("error", Value::Str(b.error.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "slow_blocks",
                Value::Arr(
                    self.slow_blocks
                        .iter()
                        .map(|b| {
                            Value::obj(vec![
                                ("offset", Value::Int(b.offset as i64)),
                                ("lba", Value::Int(b.lba as i64)),
                                ("length", Value::Int(b.length as i64)),
                                ("latency_ms", Value::Float(b.latency_ms)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("verdict", Value::Str(self.verdict.clone())),
            (
                "error",
                self.error
                    .as_ref()
                    .map(|e| Value::Str(e.clone()))
                    .unwrap_or(Value::Null),
            ),
        ])
    }
}

/// One read's outcome. `latency_ms: None` = engine times the call with
/// its clock (real reader); `Some` = explicit latency (fake readers).
#[derive(Clone, Copy, Debug)]
pub struct ReadOutcome {
    pub bytes: usize,
    pub latency_ms: Option<f64>,
}

impl ReadOutcome {
    pub fn bytes(n: usize) -> Self {
        ReadOutcome { bytes: n, latency_ms: None }
    }
    pub fn with_latency(n: usize, latency_ms: f64) -> Self {
        ReadOutcome { bytes: n, latency_ms: Some(latency_ms) }
    }
}

/// Injected reader: (offset, length) -> outcome, Err = bad block
/// (the OSError equivalent). A panicking reader is a job error,
/// never silently counted as a bad block.
pub type SurfaceReader =
    Box<dyn FnMut(u64, u64) -> Result<ReadOutcome, String> + Send>;
pub type SurfaceClock = Box<dyn Fn() -> f64 + Send>;

/// Read-only block scan. quick = evenly sampled stride across the
/// whole disk (first+last block included); full = every block.
/// Offsets are computed on the fly (no giant offset list for a
/// multi-TB full scan). Cancel via AtomicBool, checked per block.
pub struct SurfaceScanner {
    total_bytes: u64,
    block_bytes: u64,
    mode: String,
    reader: SurfaceReader,
    sector_bytes: u64,
    clock: SurfaceClock,
    total_blocks: u64,
    stride_blocks: u64,
    sampled: bool,
    blocks_total: u64,
    blocks_done: u64,
    scanned_bytes: u64,
    current_offset: u64,
    histogram: Histogram,
    bad_blocks: Vec<BadBlock>,
    slow_blocks: Vec<SlowBlock>,
    state: String,
    error: Option<String>,
    started: Option<f64>,
    elapsed: f64,
}

impl SurfaceScanner {
    pub fn new(
        total_bytes: u64,
        block_bytes: u64,
        mode: &str,
        reader: SurfaceReader,
    ) -> Result<Self, String> {
        Self::with_options(total_bytes, block_bytes, mode, reader, 512, 1024, None)
    }

    pub fn with_options(
        total_bytes: u64,
        block_bytes: u64,
        mode: &str,
        reader: SurfaceReader,
        sector_bytes: u64,
        quick_samples: u64,
        clock: Option<SurfaceClock>,
    ) -> Result<Self, String> {
        if mode != "quick" && mode != "full" {
            return Err("mode 必须是 quick 或 full".into());
        }
        if total_bytes == 0 {
            return Err("total_bytes 必须为正整数".into());
        }
        if block_bytes < 4096 || block_bytes % 512 != 0 || block_bytes > 64 * 1024 * 1024 {
            return Err("block_bytes 必须是 512 的倍数（4KB-64MB）".into());
        }
        let sector_bytes = if sector_bytes != 0 && sector_bytes % 512 == 0 {
            sector_bytes
        } else {
            512
        };
        let total_blocks = total_bytes.div_ceil(block_bytes);
        let quick_samples = quick_samples.max(1);
        let sampled = mode == "quick" && total_blocks > quick_samples;
        let stride_blocks = if sampled {
            total_blocks.div_ceil(quick_samples)
        } else {
            1
        };
        let blocks_total = if sampled {
            let sampled_count = total_blocks.div_ceil(stride_blocks);
            // Append the last block when the stride misses it.
            if (sampled_count - 1) * stride_blocks == total_blocks - 1 {
                sampled_count
            } else {
                sampled_count + 1
            }
        } else {
            total_blocks
        };
        let clock: SurfaceClock = clock.unwrap_or_else(|| {
            let origin = Instant::now();
            Box::new(move || origin.elapsed().as_secs_f64())
        });
        Ok(SurfaceScanner {
            total_bytes,
            block_bytes,
            mode: mode.to_string(),
            reader,
            sector_bytes,
            clock,
            total_blocks,
            stride_blocks,
            sampled,
            blocks_total,
            blocks_done: 0,
            scanned_bytes: 0,
            current_offset: 0,
            histogram: Histogram::default(),
            bad_blocks: Vec::new(),
            slow_blocks: Vec::new(),
            state: "running".into(),
            error: None,
            started: None,
            elapsed: 0.0,
        })
    }

    fn offset_at(&self, index: u64) -> u64 {
        if !self.sampled {
            return index * self.block_bytes;
        }
        let sampled_count = self.total_blocks.div_ceil(self.stride_blocks);
        if index < sampled_count {
            index * self.stride_blocks * self.block_bytes
        } else {
            (self.total_blocks - 1) * self.block_bytes
        }
    }

    fn length_at(&self, offset: u64) -> u64 {
        let remain = self.total_bytes - offset;
        let length = self.block_bytes.min(remain);
        let aligned = (length / self.sector_bytes) * self.sector_bytes;
        if aligned == 0 {
            length
        } else {
            aligned
        }
    }

    pub fn state(&self) -> &str {
        &self.state
    }

    pub fn verdict(&self) -> String {
        match self.state.as_str() {
            "running" => "running".into(),
            "cancelled" => "cancelled".into(),
            "error" => "error".into(),
            _ => {
                if self.histogram.error > 0 {
                    "bad_blocks_found".into()
                } else if !self.slow_blocks.is_empty()
                    || self.histogram.ms150_500 > 0
                    || self.histogram.gt500 > 0
                {
                    "slow_blocks_found".into()
                } else if self.mode == "quick" {
                    "ok_sampled".into()
                } else {
                    "ok".into()
                }
            }
        }
    }

    pub fn snapshot(&self) -> SurfaceSnapshot {
        let mut elapsed = self.elapsed;
        if self.state == "running" {
            if let Some(started) = self.started {
                elapsed = (self.clock)() - started;
            }
        }
        let speed = if elapsed > 0.0 {
            self.scanned_bytes as f64 / 1048576.0 / elapsed
        } else {
            0.0
        };
        let percent = if self.blocks_total > 0 {
            100.0 * self.blocks_done as f64 / self.blocks_total as f64
        } else {
            100.0
        };
        let eta = if self.state == "running" && self.blocks_done > 0 && elapsed > 0.0 {
            Some(
                elapsed / self.blocks_done as f64
                    * (self.blocks_total - self.blocks_done) as f64,
            )
        } else {
            None
        };
        SurfaceSnapshot {
            state: self.state.clone(),
            mode: self.mode.clone(),
            total_bytes: self.total_bytes,
            scanned_bytes: self.scanned_bytes,
            percent: round2(percent),
            blocks_total: self.blocks_total,
            blocks_done: self.blocks_done,
            elapsed_s: round2(elapsed),
            eta_s: eta.map(round2),
            speed_mbps: round2(speed),
            current_offset: self.current_offset,
            histogram: self.histogram.clone(),
            bad_blocks: self.bad_blocks.clone(),
            slow_blocks: self.slow_blocks.clone(),
            verdict: self.verdict(),
            error: self.error.clone(),
        }
    }

    pub fn run(
        &mut self,
        cancel: &AtomicBool,
        on_progress: Option<&mut dyn FnMut(&SurfaceSnapshot)>,
    ) -> SurfaceSnapshot {
        let mut on_progress = on_progress;
        self.started = Some((self.clock)());
        let mut index: u64 = 0;
        while index < self.blocks_total {
            if cancel.load(Ordering::SeqCst) {
                self.state = "cancelled".into();
                break;
            }
            let offset = self.offset_at(index);
            self.current_offset = offset;
            let length = self.length_at(offset);
            let t0 = (self.clock)();
            let reader = &mut self.reader;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                reader(offset, length)
            }));
            match outcome {
                Err(_) => {
                    // Reader bug / open failure surfaced honestly as a
                    // job error, not counted as a bad block.
                    self.state = "error".into();
                    self.error = Some("reader panicked".into());
                    break;
                }
                Ok(Err(e)) => {
                    self.histogram.error += 1;
                    if self.bad_blocks.len() < MAX_LISTED_BLOCKS {
                        self.bad_blocks.push(BadBlock {
                            offset,
                            lba: offset / self.sector_bytes,
                            length,
                            error: e,
                        });
                    }
                }
                Ok(Ok(out)) => {
                    if (out.bytes as u64) < length {
                        self.histogram.error += 1;
                        if self.bad_blocks.len() < MAX_LISTED_BLOCKS {
                            self.bad_blocks.push(BadBlock {
                                offset,
                                lba: offset / self.sector_bytes,
                                length,
                                error: format!(
                                    "short read: {}/{} bytes",
                                    out.bytes, length
                                ),
                            });
                        }
                    } else {
                        let latency_ms = out
                            .latency_ms
                            .unwrap_or_else(|| ((self.clock)() - t0) * 1000.0);
                        self.histogram.bump(bucket_for(latency_ms));
                        if latency_ms >= SLOW_MS
                            && self.slow_blocks.len() < MAX_LISTED_BLOCKS
                        {
                            self.slow_blocks.push(SlowBlock {
                                offset,
                                lba: offset / self.sector_bytes,
                                length,
                                latency_ms: round2(latency_ms),
                            });
                        }
                    }
                }
            }
            self.blocks_done += 1;
            self.scanned_bytes += length;
            if let Some(started) = self.started {
                self.elapsed = (self.clock)() - started;
            }
            if let Some(cb) = on_progress.as_deref_mut() {
                cb(&self.snapshot());
            }
            index += 1;
        }
        if self.state == "running" {
            self.state = "done".into();
        }
        if let Some(started) = self.started {
            self.elapsed = (self.clock)() - started;
        }
        self.snapshot()
    }
}

/// Real read-only reader for \\.\PhysicalDriveN (Windows only).
/// Opening a physical drive usually needs administrator rights; the
/// error is surfaced honestly by the job, never hidden.
pub fn open_physical_drive_reader(disk_number: u32) -> Result<SurfaceReader, String> {
    let path = physical_drive_path(disk_number)?;
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("物理盘坏道检测只支持 Windows 真机".into())
    }
    #[cfg(windows)]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::File::open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(5)
            {
                format!(
                    "打不开 {}（{}）：通常需要以管理员身份运行 SharkDisk",
                    path, e
                )
            } else {
                format!("打不开 {}：{}", path, e)
            }
        })?;
        let mut buf: Vec<u8> = Vec::new();
        Ok(Box::new(move |offset: u64, length: u64| {
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| e.to_string())?;
            if buf.len() < length as usize {
                buf.resize(length as usize, 0);
            }
            let mut got: usize = 0;
            while (got as u64) < length {
                match file.read(&mut buf[got..length as usize]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) => return Err(e.to_string()),
                }
            }
            Ok(ReadOutcome::bytes(got))
        }))
    }
}

/// Disk length via IOCTL_DISK_GET_LENGTH_INFO (Windows, read-only).
pub fn windows_disk_size(disk_number: u32) -> Result<u64, String> {
    let path = physical_drive_path(disk_number)?;
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("物理盘坏道检测只支持 Windows 真机".into())
    }
    #[cfg(windows)]
    {
        #[allow(non_snake_case)]
        extern "system" {
            fn CreateFileW(
                lpFileName: *const u16,
                dwDesiredAccess: u32,
                dwShareMode: u32,
                lpSecurityAttributes: *mut std::ffi::c_void,
                dwCreationDisposition: u32,
                dwFlagsAndAttributes: u32,
                hTemplateFile: isize,
            ) -> isize;
            fn DeviceIoControl(
                hDevice: isize,
                dwIoControlCode: u32,
                lpInBuffer: *mut std::ffi::c_void,
                nInBufferSize: u32,
                lpOutBuffer: *mut std::ffi::c_void,
                nOutBufferSize: u32,
                lpBytesReturned: *mut u32,
                lpOverlapped: *mut std::ffi::c_void,
            ) -> i32;
            fn CloseHandle(hObject: isize) -> i32;
            fn GetLastError() -> u32;
        }
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        // GENERIC_READ, FILE_SHARE_READ|WRITE, OPEN_EXISTING.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x8000_0000,
                0x0000_0001 | 0x0000_0002,
                std::ptr::null_mut(),
                3,
                0,
                0,
            )
        };
        if handle == -1 || handle == 0 {
            let code = unsafe { GetLastError() };
            return Err(format!(
                "打不开 {}（错误码 {}）：通常需要以管理员身份运行 SharkDisk",
                path, code
            ));
        }
        let mut length: i64 = 0;
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                0x0007_405C, // IOCTL_DISK_GET_LENGTH_INFO
                std::ptr::null_mut(),
                0,
                &mut length as *mut i64 as *mut std::ffi::c_void,
                8,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        let code = unsafe { GetLastError() };
        unsafe { CloseHandle(handle) };
        if ok == 0 || length <= 0 {
            return Err(format!(
                "读不到磁盘 {} 的容量（错误码 {}）",
                disk_number, code
            ));
        }
        Ok(length as u64)
    }
}

pub type ReaderFactory =
    Arc<dyn Fn(u32) -> Result<SurfaceReader, String> + Send + Sync>;
pub type SizeProvider = Arc<dyn Fn(u32) -> Result<u64, String> + Send + Sync>;

struct SurfaceJob {
    job_id: String,
    disk_number: u32,
    mode: String,
    cancel: Arc<AtomicBool>,
    inner: Mutex<SurfaceJobInner>,
}

struct SurfaceJobInner {
    state: String,
    snapshot: Option<SurfaceSnapshot>,
    error: Option<String>,
}

/// One surface-scan job at a time, run on a background thread.
/// Mirror of Python SurfaceJobManager (injectable factories for tests).
pub struct SurfaceJobManager {
    job: Mutex<Option<Arc<SurfaceJob>>>,
    reader_factory: Option<ReaderFactory>,
    size_provider: Option<SizeProvider>,
}

impl Default for SurfaceJobManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SurfaceJobManager {
    pub fn new() -> Self {
        SurfaceJobManager {
            job: Mutex::new(None),
            reader_factory: None,
            size_provider: None,
        }
    }

    pub fn with_factories(
        reader_factory: ReaderFactory,
        size_provider: SizeProvider,
    ) -> Self {
        SurfaceJobManager {
            job: Mutex::new(None),
            reader_factory: Some(reader_factory),
            size_provider: Some(size_provider),
        }
    }

    pub fn start(&self, body: &Value) -> Value {
        if !body
            .get("confirm")
            .map(|v| v.is_true())
            .unwrap_or(false)
        {
            return err_value("未确认（confirm 必须为布尔 true），未开始检测");
        }
        let disk_number = match validate_disk_number(body.get("disk_number")) {
            Ok(n) => n,
            Err(e) => return err_value(&e),
        };
        let mode = match body.get("mode") {
            None => "quick",
            Some(Value::Str(s)) if s == "quick" || s == "full" => {
                if s == "quick" { "quick" } else { "full" }
            }
            _ => return err_value("mode 必须是 quick 或 full"),
        };
        let block_kb: i64 = match body.get("block_kb") {
            None => 1024,
            Some(Value::Int(i)) if (4..=65536).contains(i) && i % 4 == 0 => *i,
            _ => return err_value("block_kb 必须是 4 的倍数（4-65536）"),
        };
        let job = {
            let mut slot = self.job.lock().unwrap();
            if let Some(existing) = slot.as_ref() {
                if existing.inner.lock().unwrap().state == "running" {
                    return err_value("已有坏道检测在进行，等它完成或先取消");
                }
            }
            let job = Arc::new(SurfaceJob {
                job_id: new_job_id(),
                disk_number,
                mode: mode.to_string(),
                cancel: Arc::new(AtomicBool::new(false)),
                inner: Mutex::new(SurfaceJobInner {
                    state: "running".into(),
                    snapshot: None,
                    error: None,
                }),
            });
            *slot = Some(Arc::clone(&job));
            job
        };
        let reader_factory = self.reader_factory.clone();
        let size_provider = self.size_provider.clone();
        let thread_job = Arc::clone(&job);
        std::thread::spawn(move || {
            run_surface_job(
                &thread_job,
                (block_kb as u64) * 1024,
                reader_factory,
                size_provider,
            );
        });
        self.status(Some(&job.job_id))
    }

    pub fn status(&self, job_id: Option<&str>) -> Value {
        let job = {
            let slot = self.job.lock().unwrap();
            match slot.as_ref() {
                Some(j) if Some(j.job_id.as_str()) == job_id => Arc::clone(j),
                _ => return err_value("job 不存在（可能已过期或 id 不对）"),
            }
        };
        let inner = job.inner.lock().unwrap();
        let snap = inner.snapshot.clone();
        let state = inner.state.clone();
        let error = inner.error.clone();
        drop(inner);
        let base = SurfaceSnapshot {
            state: state.clone(),
            mode: job.mode.clone(),
            total_bytes: 0,
            scanned_bytes: 0,
            percent: 0.0,
            blocks_total: 0,
            blocks_done: 0,
            elapsed_s: 0.0,
            eta_s: None,
            speed_mbps: 0.0,
            current_offset: 0,
            histogram: Histogram::default(),
            bad_blocks: Vec::new(),
            slow_blocks: Vec::new(),
            verdict: state.clone(),
            error: error.clone(),
        };
        let mut snap = snap.unwrap_or(base);
        if error.is_some() {
            snap.error = error;
            snap.state = "error".into();
            snap.verdict = "error".into();
        }
        // Contract snapshot: job identity first, then scan fields.
        let mut pairs: Vec<(String, Value)> = vec![
            ("job_id".into(), Value::Str(job.job_id.clone())),
            ("state".into(), Value::Str(snap.state.clone())),
            ("disk_number".into(), Value::Int(job.disk_number as i64)),
            ("mode".into(), Value::Str(job.mode.clone())),
        ];
        if let Value::Obj(fields) = snap.to_json() {
            for (k, v) in fields {
                if k != "state" && k != "mode" {
                    pairs.push((k, v));
                }
            }
        }
        Value::Obj(pairs)
    }

    pub fn cancel(&self, job_id: Option<&str>) -> Value {
        let job = {
            let slot = self.job.lock().unwrap();
            match slot.as_ref() {
                Some(j) if Some(j.job_id.as_str()) == job_id => Arc::clone(j),
                _ => return err_value("job 不存在（可能已过期或 id 不对）"),
            }
        };
        job.cancel.store(true, Ordering::SeqCst);
        self.status(Some(&job.job_id))
    }
}

fn err_value(msg: &str) -> Value {
    Value::obj(vec![("error", Value::Str(msg.to_string()))])
}

fn new_job_id() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ ((std::process::id() as u64) << 32)
        ^ n.wrapping_mul(0x9e3779b97f4a7c15);
    let mut x = seed.max(1);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    format!("{:016x}", x)
}

fn run_surface_job(
    job: &SurfaceJob,
    block_bytes: u64,
    reader_factory: Option<ReaderFactory>,
    size_provider: Option<SizeProvider>,
) {
    let result = (|| -> Result<SurfaceSnapshot, String> {
        let size = match &size_provider {
            Some(f) => f(job.disk_number)?,
            None => windows_disk_size(job.disk_number)?,
        };
        let reader = match &reader_factory {
            Some(f) => f(job.disk_number)?,
            None => open_physical_drive_reader(job.disk_number)?,
        };
        let mut scanner =
            SurfaceScanner::new(size, block_bytes, &job.mode, reader)?;
        // Publish progress at most every 50ms (snapshot clones the
        // capped bad/slow lists); the final snapshot is always stored.
        let mut last_publish: Option<Instant> = None;
        let mut publish = |snap: &SurfaceSnapshot| {
            let now = Instant::now();
            let due = last_publish
                .map(|t| now.duration_since(t).as_millis() >= 50)
                .unwrap_or(true);
            if due {
                last_publish = Some(now);
                job.inner.lock().unwrap().snapshot = Some(snap.clone());
            }
        };
        Ok(scanner.run(&job.cancel, Some(&mut publish)))
    })();
    let mut inner = job.inner.lock().unwrap();
    match result {
        Ok(snap) => {
            inner.state = snap.state.clone();
            inner.snapshot = Some(snap);
        }
        Err(e) => {
            inner.state = "error".into();
            inner.error = Some(e);
            inner.snapshot = None;
        }
    }
}

/// Process-wide job manager used by the HTTP server (one job at a time).
pub fn surface_jobs() -> &'static SurfaceJobManager {
    static MANAGER: OnceLock<SurfaceJobManager> = OnceLock::new();
    MANAGER.get_or_init(SurfaceJobManager::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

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

    /// 512-byte blob with (id, value, worst, raw) data entries and
    /// (id, threshold) threshold entries.
    fn blobs(
        entries: &[(u8, u8, u8, u64)],
        thresholds: &[(u8, u8)],
    ) -> (Vec<u8>, Vec<u8>) {
        let mut data = vec![0u8; 512];
        let mut thr = vec![0u8; 512];
        data[0] = 0x10;
        thr[0] = 0x10;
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

    #[test]
    fn base64_roundtrip_and_rejects() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVs\nbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8").unwrap(), b"hello"); // unpadded
        assert_eq!(base64_decode("YQ==").unwrap(), b"a");
        assert_eq!(base64_decode("YWI=").unwrap(), b"ab");
        assert_eq!(base64_decode(""), None);
        assert_eq!(base64_decode("!!!"), None);
        assert_eq!(base64_decode("Y"), None); // len % 4 == 1
        assert_eq!(base64_decode("YQ="), None); // padded, not multiple of 4
        assert_eq!(base64_decode("YQ==="), None);
        assert_eq!(base64_decode("Y=Q="), None);
        let blob: Vec<u8> = (0..512u32).map(|i| (i * 37 % 256) as u8).collect();
        assert_eq!(base64_decode(&b64_encode(&blob)).unwrap(), blob);
    }

    #[test]
    fn smart_parse_layout_and_status() {
        let (data, thr) = blobs(
            &[
                (5, 100, 100, 3),   // reallocated raw>0 -> warning, critical
                (9, 99, 99, 12345), // power-on hours -> ok
                (194, 60, 55, 70),  // temperature raw 70 -> warning
                (231, 5, 5, 0),     // SSD life below threshold -> failed
                (253, 200, 200, 7), // vendor-specific, unknown id
            ],
            &[(5, 10), (231, 10), (194, 0)],
        );
        let attrs = parse_smart_attributes(&data, Some(&thr));
        assert_eq!(attrs.len(), 5);
        let a5 = &attrs[0];
        assert_eq!(a5.name_en, "Reallocated Sectors Count");
        assert!(a5.name_zh.contains("重映射"));
        assert_eq!((a5.value, a5.worst, a5.threshold, a5.raw), (100, 100, Some(10), 3));
        assert!(a5.critical);
        assert_eq!(a5.status, "warning");
        assert_eq!(attrs[1].raw, 12345);
        assert_eq!(attrs[1].threshold, None);
        assert_eq!(attrs[1].status, "ok");
        assert_eq!(attrs[2].status, "warning");
        assert!(!attrs[2].critical);
        assert_eq!(attrs[3].status, "failed");
        assert_eq!(attrs[4].name_en, "Vendor-specific attribute 253");
        assert!(!attrs[4].critical);
        // JSON shape: threshold null when unexposed, never faked.
        let j = attrs[1].to_json();
        assert_eq!(j.get("threshold"), Some(&Value::Null));
        assert_eq!(j.get("status").unwrap().as_str(), Some("ok"));
        // Short / garbage blobs yield nothing, never invented attrs.
        assert!(parse_smart_attributes(&[], None).is_empty());
        assert!(parse_smart_attributes(&[0u8; 512], None).is_empty());
        assert!(parse_smart_attributes(&data[..10], Some(&thr)).is_empty());
    }

    #[test]
    fn smart_status_rules() {
        assert_eq!(smart_status(5, Some(10), Some(10), Some(0)), "failed");
        assert_eq!(smart_status(5, Some(10), Some(0), Some(0)), "ok"); // thr 0 = none
        assert_eq!(smart_status(197, Some(200), Some(0), Some(1)), "warning");
        assert_eq!(smart_status(1, Some(15), Some(10), Some(999)), "warning"); // near thr
        assert_eq!(smart_status(1, Some(100), Some(10), Some(999)), "ok");
        assert_eq!(smart_status(194, Some(100), None, Some(65)), "warning");
        assert_eq!(smart_status(194, Some(100), None, Some(64)), "ok");
        assert_eq!(smart_status(233, Some(10), None, Some(0)), "warning");
        assert_eq!(smart_status(233, Some(11), None, Some(0)), "ok");
    }

    #[test]
    fn smart_section_honest_unsupported() {
        let s = smart_section(None, None, None, Some(NVME_NOTE.to_string()));
        assert_eq!(s.get("supported"), Some(&Value::Bool(false)));
        assert_eq!(s.get("source"), Some(&Value::Null));
        assert_eq!(s.get("predict_failure"), Some(&Value::Null));
        assert_eq!(s.get("attributes").unwrap().as_arr().unwrap().len(), 0);
        assert!(s.get("note").unwrap().as_str().unwrap().contains("NVMe"));
        // Garbage base64 -> unsupported, predict_failure still preserved.
        let s = smart_section(Some("!!!"), None, Some(true), None);
        assert_eq!(s.get("supported"), Some(&Value::Bool(false)));
        assert_eq!(s.get("predict_failure"), Some(&Value::Bool(true)));
        assert!(s.get("note").unwrap().as_str().unwrap().contains("未伪造"));
        // Real blob -> supported with attributes.
        let (data, thr) = blobs(&[(9, 99, 99, 100)], &[]);
        let s = smart_section(
            Some(&b64_encode(&data)),
            Some(&b64_encode(&thr)),
            Some(false),
            None,
        );
        assert_eq!(s.get("supported"), Some(&Value::Bool(true)));
        assert_eq!(s.get("source").unwrap().as_str(), Some(SMART_SOURCE));
        assert_eq!(s.get("attributes").unwrap().as_arr().unwrap().len(), 1);
        assert_eq!(s.get("note"), Some(&Value::Null));
    }

    #[test]
    fn event_disk_number_extraction() {
        let ev = |m: &str| parse(&format!(r#"{{"message":{}}}"#, crate::json::escape(m))).unwrap();
        assert_eq!(event_disk_number(&ev("The device, \\Device\\Harddisk1\\DR1, has a bad block")), Some(1));
        assert_eq!(event_disk_number(&ev("Disk 2 was surprise removed")), Some(2));
        assert_eq!(event_disk_number(&ev("disk0 error")), Some(0));
        assert_eq!(event_disk_number(&ev("磁盘 3 出现错误")), Some(3));
        assert_eq!(event_disk_number(&ev("硬盘1读取失败")), Some(1));
        assert_eq!(event_disk_number(&ev("ntfs volume error, no disk named")), None);
        assert_eq!(event_disk_number(&ev("diskette drive")), None);
        assert_eq!(event_disk_number(&parse(r#"{}"#).unwrap()), None);
    }

    #[test]
    fn summarise_and_assign_events() {
        let mk = |provider: &str, msg: &str| {
            parse(&format!(
                r#"{{"time":"2026-12-01 00:00:00","provider":"{}","id":7,"message":{}}}"#,
                provider,
                crate::json::escape(msg)
            ))
            .unwrap()
        };
        let events = vec![
            mk("disk", "Harddisk0 bad block"),
            mk("disk", "Harddisk1 bad block"),
            mk("ntfs", "volume dirty"),
            mk("stornvme", &"x".repeat(600)),
        ];
        let s = summarise_events(&events, 30, 2);
        assert_eq!(s.get("days"), Some(&Value::Int(30)));
        assert_eq!(s.get("count"), Some(&Value::Int(4)));
        assert_eq!(
            s.get("by_provider").unwrap().get("disk"),
            Some(&Value::Int(2))
        );
        assert_eq!(s.get("recent").unwrap().as_arr().unwrap().len(), 2);
        let s = summarise_events(&events, 30, 20);
        let last = &s.get("recent").unwrap().as_arr().unwrap()[3];
        assert_eq!(last.get("message").unwrap().as_str().unwrap().chars().count(), 500);
        // Explicit assignment wins; unnamed stay unassigned with 2 disks.
        let (per, un) = assign_events(&[Some(0), Some(1)], &events);
        assert_eq!(per[0].len(), 1);
        assert_eq!(per[1].len(), 1);
        assert_eq!(un.len(), 2);
        // Single disk gets everything, even explicitly other-numbered.
        let (per, un) = assign_events(&[Some(0)], &events);
        assert_eq!(per[0].len(), 4);
        assert!(un.is_empty());
        // Explicit number with no matching disk + multiple disks: unassigned.
        let (per, un) = assign_events(&[Some(5), Some(6)], &events[..1]);
        assert!(per.iter().all(|v| v.is_empty()));
        assert_eq!(un.len(), 1);
    }

    #[test]
    fn score_healthy_and_missing_counters() {
        let d = parse(
            r#"{"health_status":"Healthy","operational_status":"Online",
                "temperature_c":40,"temperature_max_c":80,"wear_percent":10,
                "power_on_hours":100,"read_errors_total":0,
                "write_errors_total":0}"#,
        )
        .unwrap();
        let (score, grade, deductions, recs) = score_disk(&d);
        assert_eq!((score, grade), (100, "A"));
        assert!(deductions.is_empty());
        assert_eq!(recs.len(), 1);
        // Missing counters deduct nothing (never treated as bad / as 0
        // errors with a penalty): bare healthy disk still scores 100.
        let d = parse(r#"{"health_status":"Healthy"}"#).unwrap();
        assert_eq!(score_disk(&d).0, 100);
        assert_eq!(grade_for(90), "A");
        assert_eq!(grade_for(89), "B");
        assert_eq!(grade_for(65), "C");
        assert_eq!(grade_for(50), "D");
        assert_eq!(grade_for(49), "F");
    }

    #[test]
    fn score_deductions_transparent() {
        let d = parse(
            r#"{"health_status":"Warning","operational_status":"Offline",
                "temperature_c":72,"wear_percent":85,
                "read_errors_uncorrected":2,"write_errors_total":3,
                "read_latency_max_ms":6000,"power_on_hours":50000,
                "smart":{"predict_failure":true,"attributes":[
                  {"id":231,"name_zh":"SSD 剩余寿命","raw":0,"critical":true,"status":"failed"},
                  {"id":5,"name_zh":"重映射扇区数","raw":3,"critical":true,"status":"warning"},
                  {"id":197,"name_zh":"待处理扇区数","raw":1,"critical":true,"status":"warning"},
                  {"id":194,"name_zh":"温度","raw":70,"critical":false,"status":"warning"}]},
                "event_errors":{"count":25}}"#,
        )
        .unwrap();
        let (score, grade, deductions, recs) = score_disk(&d);
        let points: Vec<i64> = deductions
            .iter()
            .map(|x| match x.get("points") {
                Some(Value::Int(p)) => *p,
                _ => -1,
            })
            .collect();
        // 25 health + 20 op + 50 predict + 20 failed + 16 warn-crit(2x8)
        // + 15 temp + 20 wear + 25 uncorrected + 5 total + 10 latency
        // + 15 events + 5 power-on = 226 -> clamped to 0.
        assert_eq!(points, vec![25, 20, 50, 20, 16, 15, 20, 25, 5, 10, 15, 5]);
        assert_eq!((score, grade), (0, "F"));
        assert!(deductions.iter().all(|x| x
            .get("reason")
            .and_then(|r| r.as_str())
            .map(|r| !r.is_empty())
            .unwrap_or(false)));
        assert!(recs.iter().any(|r| r.contains("SMART 已预测故障")));
        // Temperature near vendor max beats the generic tiers.
        let d = parse(r#"{"health_status":"Healthy","temperature_c":76,"temperature_max_c":80}"#).unwrap();
        let (_, _, deductions, _) = score_disk(&d);
        assert_eq!(deductions.len(), 1);
        assert_eq!(deductions[0].get("points"), Some(&Value::Int(20)));
        // Event tiers.
        for (count, want) in [(1, 3), (5, 8), (20, 15)] {
            let d = parse(&format!(
                r#"{{"health_status":"Healthy","event_errors":{{"count":{}}}}}"#,
                count
            ))
            .unwrap();
            assert_eq!(score_disk(&d).2[0].get("points"), Some(&Value::Int(want)));
        }
    }

    #[test]
    fn enrich_defaults_and_strips_private() {
        let mut pairs = match parse(
            r#"{"friendly_name":"X","health_status":"Healthy",
                "_smart_data_b64":"AAAA","_smart_predict_failure":true}"#,
        )
        .unwrap()
        {
            Value::Obj(p) => p,
            _ => unreachable!(),
        };
        enrich_disk(&mut pairs);
        let d = Value::Obj(pairs);
        assert!(d.get("_smart_data_b64").is_none());
        assert!(d.get("_smart_predict_failure").is_none());
        for k in [
            "disk_number",
            "partition_style",
            "is_boot",
            "is_system",
            "logical_sector_bytes",
            "physical_sector_bytes",
            "temperature_c",
            "wear_percent",
            "power_on_hours",
        ] {
            assert_eq!(d.get(k), Some(&Value::Null), "{}", k);
        }
        assert_eq!(
            d.get("smart").unwrap().get("supported"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            d.get("event_errors").unwrap().get("count"),
            Some(&Value::Int(0))
        );
        assert_eq!(d.get("score"), Some(&Value::Int(100)));
        assert_eq!(d.get("grade").unwrap().as_str(), Some("A"));
        assert!(d.get("score_deductions").unwrap().as_arr().unwrap().is_empty());
        assert!(!d.get("recommendations").unwrap().as_arr().unwrap().is_empty());
    }
}

// ------------------------------------------- NVMe SMART/Health log 02h --
// IOCTL_STORAGE_QUERY_PROPERTY + StorageAdapterProtocolSpecificProperty
// (49) / ProtocolTypeNvme / NVMeDataTypeLogPage. Verified on UMIS
// RPITJ512VME2OWD 2026-12-17. Read-only, honest error when refused.

pub fn parse_nvme_log(data: &[u8]) -> Option<Value> {
    if data.len() < 192 {
        return None;
    }
    let u128_at = |o: usize| -> u128 {
        let mut b = [0u8; 16];
        b.copy_from_slice(&data[o..o + 16]);
        u128::from_le_bytes(b)
    };
    let temp_k = u16::from_le_bytes([data[1], data[2]]) as i64;
    if !(200..=400).contains(&temp_k) || data[3] > 100 {
        return None;
    }
    let (read_units, written_units) = (u128_at(32), u128_at(48));
    let tb = |units: u128| -> f64 {
        ((units as f64 * 512000.0 / 1e12) * 100.0).round() / 100.0
    };
    let int = |v: u128| Value::Int(v.min(i64::MAX as u128) as i64);
    Some(Value::obj(vec![
        ("critical_warning", Value::Int(data[0] as i64)),
        ("temperature_c", Value::Int(temp_k - 273)),
        ("available_spare", Value::Int(data[3] as i64)),
        ("available_spare_threshold", Value::Int(data[4] as i64)),
        ("percentage_used", Value::Int(data[5] as i64)),
        ("data_units_read", int(read_units)),
        ("data_units_written", int(written_units)),
        ("data_read_tb", Value::Float(tb(read_units))),
        ("data_written_tb", Value::Float(tb(written_units))),
        ("host_read_commands", int(u128_at(64))),
        ("host_write_commands", int(u128_at(80))),
        ("controller_busy_minutes", int(u128_at(96))),
        ("power_cycles", int(u128_at(112))),
        ("power_on_hours", int(u128_at(128))),
        ("unsafe_shutdowns", int(u128_at(144))),
        ("media_errors", int(u128_at(160))),
        ("error_log_entries", int(u128_at(176))),
        ("source", Value::Str(
            "NVMe SMART/Health Log Page 02h (IOCTL_STORAGE_QUERY_PROPERTY)"
                .into())),
    ]))
}

#[cfg(not(windows))]
pub fn read_nvme_log_windows(_disk_number: i64)
    -> (Option<Value>, Option<String>) {
    (None, Some("NVMe 日志读取只支持 Windows".into()))
}

#[cfg(windows)]
pub fn read_nvme_log_windows(disk_number: i64)
    -> (Option<Value>, Option<String>) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    type Handle = isize;
    extern "system" {
        fn CreateFileW(name: *const u16, access: u32, share: u32,
                       sec: Handle, disposition: u32, flags: u32,
                       template: Handle) -> Handle;
        fn DeviceIoControl(dev: Handle, code: u32,
                           in_buf: *mut core::ffi::c_void, in_len: u32,
                           out_buf: *mut core::ffi::c_void, out_len: u32,
                           returned: *mut u32, overlapped: Handle) -> i32;
        fn CloseHandle(h: Handle) -> i32;
        fn GetLastError() -> u32;
    }
    if disk_number < 0 {
        return (None, Some("磁盘号不对".into()));
    }
    let path = format!("\\\\.\\PhysicalDrive{}", disk_number);
    let wide: Vec<u16> = OsStr::new(&path).encode_wide().chain([0]).collect();
    unsafe {
        let mut h = CreateFileW(wide.as_ptr(), 0xC000_0000, 3,
                                0, 3, 0,
                                0);
        if h as isize == -1 {
            let err = GetLastError();
            h = CreateFileW(wide.as_ptr(), 0, 3, 0,
                            3, 0, 0);
            if h as isize == -1 {
                return (None, Some(format!(
                    "打开 {} 失败 Win32 错误 {}（可能需管理员）", path, err)));
            }
        }
        let mut buf = vec![0u8; 8 + 40 + 4096];
        let put = |buf: &mut [u8], off: usize, v: u32| {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        put(&mut buf, 0, 49); // StorageAdapterProtocolSpecificProperty
        put(&mut buf, 4, 0); // PropertyStandardQuery
        // STORAGE_PROTOCOL_SPECIFIC_DATA: Nvme, LogPage, page 02h
        for (i, v) in [3u32, 2, 0x02, 0, 40, 4096, 0, 0, 0, 0]
            .iter().enumerate() {
            put(&mut buf, 8 + i * 4, *v);
        }
        let mut out = vec![0u8; 16384];
        let mut returned: u32 = 0;
        let ok = DeviceIoControl(h, 0x002D_1400, buf.as_ptr() as *mut core::ffi::c_void,
                                 buf.len() as u32, out.as_mut_ptr() as *mut core::ffi::c_void,
                                 out.len() as u32, &mut returned,
                                 0);
        let err = GetLastError();
        CloseHandle(h);
        if ok == 0 {
            return (None, Some(format!(
                "IOCTL_STORAGE_QUERY_PROPERTY 失败 Win32 错误 {}（驱动可能拦截，需管理员）",
                err)));
        }
        let data = &out[..(returned as usize).min(out.len())];
        for off in [48usize, 44, 40] {
            if data.len() > off {
                if let Some(parsed) =
                    parse_nvme_log(&data[off..(off + 512).min(data.len())]) {
                    return (Some(parsed), None);
                }
            }
        }
        (None, Some(format!("NVMe 日志返回 {} 字节但解析不通过", returned)))
    }
}

/// Fill missing counters from the NVMe log; never fake.
pub fn merge_nvme(pairs: &mut Vec<(String, Value)>) {
    let get = |pairs: &[(String, Value)], k: &str| -> Option<Value> {
        pairs.iter().rev().find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    let bus = get(pairs, "bus_type")
        .and_then(|v| v.as_str().map(|s| s.to_uppercase()))
        .unwrap_or_default();
    if bus != "NVME" {
        return;
    }
    let disk_number = match get(pairs, "disk_number") {
        Some(Value::Int(n)) => n,
        Some(Value::Float(f)) => f as i64,
        _ => -1,
    };
    let (nvme, err) = read_nvme_log_windows(disk_number);
    match nvme {
        None => {
            set_field(pairs, "nvme", Value::Null);
            set_field(pairs, "nvme_error",
                      Value::Str(err.unwrap_or_default()));
        }
        Some(nvme) => {
            let field = |k: &str| nvme.get(k).cloned().unwrap_or(Value::Null);
            set_field(pairs, "temperature_c", field("temperature_c"));
            set_field(pairs, "wear_percent", field("percentage_used"));
            set_field(pairs, "power_on_hours", field("power_on_hours"));
            set_field(pairs, "start_stop_cycles", field("power_cycles"));
            if matches!(get(pairs, "read_errors_uncorrected"),
                        None | Some(Value::Null)) {
                set_field(pairs, "read_errors_uncorrected",
                          field("media_errors"));
            }
            pairs.retain(|(k, _)| k != "nvme_error");
            set_field(pairs, "nvme", nvme);
        }
    }
}
