//! SharkDisk (Rust) — one exe, three faces:
//!   sharkdisk                 native window app (Windows; WebView2
//!                             embedded, no browser). Other OSes: page.
//!   sharkdisk --web           local web page on 127.0.0.1:8765 in browser
//!   sharkdisk --no-browser    page only, don't open a browser
//!   sharkdisk --mcp           MCP stdio server (for AI agents)
//!   sharkdisk scan [--mode quick|deep|full] [--out-dir DIR] ROOT...
//!   sharkdisk health [--out-dir DIR]
//!   sharkdisk vd <create|check|move|resize|split|merge|clone> ...
//!                                virtual-disk image engine (files only)

use sharkdisk::audit;
use sharkdisk::core;
use sharkdisk::engine::{Partition, VirtualDisk};
use sharkdisk::json::Value;
use sharkdisk::{mcp, native, pe_executor, server};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::exit;

const MB: u64 = 1024 * 1024;

fn usage() -> ! {
    eprintln!(
        "SharkDisk (Rust)\n\
         usage:\n  \
         sharkdisk                             native window app (Windows)\n  \
         sharkdisk --web [--no-browser] [--port N]  local web page (127.0.0.1)\n  \
         sharkdisk --mcp                       MCP stdio server\n  \
         sharkdisk scan [--mode quick|deep|full] [--deep-min-mb N] \\\n                    \
         [--health] --out-dir DIR ROOT...\n  \
         sharkdisk health [--out-dir DIR]\n  \
         sharkdisk vd create IMG SIZE_MB NAME:START_MB:SIZE_MB:USED_MB[,...]\n  \
         sharkdisk vd check IMG\n  \
         sharkdisk vd move IMG NAME NEW_START_MB\n  \
         sharkdisk vd resize IMG NAME NEW_SIZE_MB\n  \
         sharkdisk vd split IMG NAME AT_MB NEW_NAME\n  \
         sharkdisk vd merge IMG A B\n  \
         sharkdisk vd clone IMG DST\n  \
         sharkdisk pe-executor PLAN.json --target TARGET --journal PATH [...]  WinPE partition executor (dry-run by default)"
    );
    exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run(&args);
    exit(code);
}

fn run(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        None => {
            // Double-click = native window app on Windows (no browser
            // shell); elsewhere fall back to serving the page.
            #[cfg(windows)]
            {
                native_app()
            }
            #[cfg(not(windows))]
            {
                serve_page(args)
            }
        }
        Some("--native") => native_app(),
        Some("--web") => serve_page(&args[1..]),
        Some("--no-browser") | Some("--port") => serve_page(args),
        Some("--mcp") => {
            mcp::serve_stdio();
            0
        }
        Some("scan") => cmd_scan(&args[1..]),
        Some("health") => cmd_health(&args[1..]),
        Some("vd") => cmd_vd(&args[1..]),
        Some("pe-executor") => pe_executor::cli(&args[1..]),
        Some("--help") | Some("-h") | Some("help") => usage(),
        Some(other) => {
            eprintln!("unknown argument: {}", other);
            usage();
        }
    }
}

/// Native window mode: page server on a random loopback port in the
/// background, UI in an embedded WebView2 window. No browser opens.
fn native_app() -> i32 {
    let port = match server::serve_background(0) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let url = format!("http://127.0.0.1:{}/", port);
    match native::run_native_window(&url) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn serve_page(args: &[String]) -> i32 {
    let mut port = server::DEFAULT_PORT;
    let mut open = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--no-browser" => open = false,
            "--port" => {
                i += 1;
                port = args.get(i).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage());
            }
            _ => usage(),
        }
        i += 1;
    }
    if let Ok(p) = std::env::var("DM_PORT") {
        if let Ok(p) = p.parse() {
            port = p;
        }
    }
    match server::serve(port, open) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn opt_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn cmd_health(args: &[String]) -> i32 {
    let result = audit::health_check();
    if let Some(out) = opt_value(args, "--out-dir") {
        if let Err(e) = write_health(Path::new(&out), &result) {
            eprintln!("{}", e);
            return 1;
        }
    }
    println!("{}", result.to_string_compact());
    0
}

fn write_health(out: &Path, result: &Value) -> Result<(), String> {
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    std::fs::write(
        out.join("health.json"),
        result.to_string_compact(),
    )
    .map_err(|e| e.to_string())?;
    let mut lines = vec![
        "# 硬盘健康报告（专业版：评分 / SMART 属性 / 事件日志，只读）".to_string(),
        String::new(),
    ];
    if result.get("supported") == Some(&Value::Bool(false)) {
        lines.push(
            result
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("unsupported")
                .to_string(),
        );
    }
    if let Some(e) = result.get("error").and_then(|v| v.as_str()) {
        lines.push(format!("读取失败: {}", e));
    }
    if let Some(note) = result.get("event_log_note").and_then(|v| v.as_str()) {
        lines.push(note.to_string());
    }
    // Missing values are "未暴露", never faked as 0.
    fn fmt_val(v: Option<&Value>) -> String {
        match v {
            None | Some(Value::Null) => "未暴露".to_string(),
            Some(Value::Str(s)) => s.clone(),
            Some(other) => other.to_string_compact(),
        }
    }
    if let Some(disks) = result.get("disks").and_then(|v| v.as_arr()) {
        for d in disks {
            let get = |k: &str| -> String {
                match d.get(k) {
                    None | Some(Value::Null) => "未暴露".to_string(),
                    Some(Value::Str(s)) => s.clone(),
                    Some(v) => v.to_string_compact(),
                }
            };
            let size_gb = d.get("size_bytes").and_then(|v| v.as_f64()).unwrap_or(0.0)
                / (1024.0 * 1024.0 * 1024.0);
            lines.push(format!(
                "## {} [{}] 评分 {}/100（{}）",
                get("friendly_name"),
                get("verdict"),
                get("score"),
                get("grade")
            ));
            lines.push(String::new());
            lines.push(format!(
                "- 磁盘号: {}，分区表: {}，启动盘: {}，系统盘: {}",
                get("disk_number"),
                get("partition_style"),
                get("is_boot"),
                get("is_system")
            ));
            lines.push(format!(
                "- 类型: {} / {}，{:.1} GB，固件 {}",
                get("media_type"),
                get("bus_type"),
                size_gb,
                get("firmware_version")
            ));
            lines.push(format!(
                "- 扇区: 逻辑 {} B / 物理 {} B",
                get("logical_sector_bytes"),
                get("physical_sector_bytes")
            ));
            lines.push(format!(
                "- Windows 健康状态: {} / {}",
                get("health_status"),
                get("operational_status")
            ));
            lines.push(format!(
                "- 温度: {}°C（上限 {}°C）",
                get("temperature_c"),
                get("temperature_max_c")
            ));
            lines.push(format!("- 磨损: {}%", get("wear_percent")));
            lines.push(format!(
                "- 通电时间: {} 小时，启停次数: {}，磁头加载/卸载: {}",
                get("power_on_hours"),
                get("start_stop_cycles"),
                get("load_unload_cycles")
            ));
            lines.push(format!(
                "- 读错误: {}（不可纠正 {}），写错误: {}（不可纠正 {}）",
                get("read_errors_total"),
                get("read_errors_uncorrected"),
                get("write_errors_total"),
                get("write_errors_uncorrected")
            ));
            lines.push(format!(
                "- 最大延迟 ms: 读 {} / 写 {} / 刷盘 {}",
                get("read_latency_max_ms"),
                get("write_latency_max_ms"),
                get("flush_latency_max_ms")
            ));
            match d.get("score_deductions").and_then(|v| v.as_arr()) {
                Some(deductions) if !deductions.is_empty() => {
                    lines.push(String::new());
                    lines.push("### 评分扣分明细（透明扣分）".into());
                    lines.push(String::new());
                    for x in deductions {
                        lines.push(format!(
                            "- -{} 分：{}",
                            fmt_val(x.get("points")),
                            fmt_val(x.get("reason"))
                        ));
                    }
                }
                _ => {
                    lines.push(String::new());
                    lines.push("### 评分扣分明细".into());
                    lines.push(String::new());
                    lines.push("- 无扣分".into());
                }
            }
            let smart = d.get("smart");
            lines.push(String::new());
            lines.push("### SMART 属性".into());
            lines.push(String::new());
            let attrs = smart
                .and_then(|s| s.get("attributes"))
                .and_then(|a| a.as_arr());
            if smart
                .and_then(|s| s.get("supported"))
                .map(|v| v.is_true())
                .unwrap_or(false)
                && attrs.map(|a| !a.is_empty()).unwrap_or(false)
            {
                lines.push(format!(
                    "来源: {}，故障预测 PredictFailure: {}",
                    fmt_val(smart.and_then(|s| s.get("source"))),
                    fmt_val(smart.and_then(|s| s.get("predict_failure")))
                ));
                lines.push(String::new());
                lines.push(
                    "| ID | 属性 | 英文名 | 当前值 | 最差值 | 阈值 | 原始值 | 状态 |"
                        .into(),
                );
                lines.push("|---|---|---|---|---|---|---|---|".into());
                for a in attrs.unwrap_or(&[]) {
                    lines.push(format!(
                        "| {} | {} | {} | {} | {} | {} | {} | {}{} |",
                        fmt_val(a.get("id")),
                        fmt_val(a.get("name_zh")),
                        fmt_val(a.get("name_en")),
                        fmt_val(a.get("value")),
                        fmt_val(a.get("worst")),
                        fmt_val(a.get("threshold")),
                        fmt_val(a.get("raw")),
                        fmt_val(a.get("status")),
                        if a.get("critical").map(|v| v.is_true()).unwrap_or(false) {
                            "（关键）"
                        } else {
                            ""
                        }
                    ));
                }
            } else {
                lines.push(
                    smart
                        .and_then(|s| s.get("note"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("SMART 属性未暴露（未伪造）。")
                        .to_string(),
                );
                if let Some(p) = smart.and_then(|s| s.get("predict_failure")) {
                    if !matches!(p, Value::Null) {
                        lines.push(format!(
                            "故障预测 PredictFailure: {}",
                            fmt_val(Some(p))
                        ));
                    }
                }
            }
            let ev = d.get("event_errors");
            lines.push(String::new());
            lines.push(format!(
                "### 系统事件日志错误（近 {} 天，共 {} 条）",
                ev.and_then(|e| e.get("days"))
                    .map(|v| fmt_val(Some(v)))
                    .unwrap_or_else(|| "30".into()),
                ev.and_then(|e| e.get("count"))
                    .map(|v| fmt_val(Some(v)))
                    .unwrap_or_else(|| "0".into())
            ));
            lines.push(String::new());
            if let Some(Value::Obj(providers)) =
                ev.and_then(|e| e.get("by_provider"))
            {
                if !providers.is_empty() {
                    lines.push(format!(
                        "按来源: {}",
                        providers
                            .iter()
                            .map(|(k, n)| format!("{} {} 条", k, fmt_val(Some(n))))
                            .collect::<Vec<_>>()
                            .join("，")
                    ));
                }
            }
            if let Some(recent) = ev.and_then(|e| e.get("recent")).and_then(|r| r.as_arr()) {
                for e in recent {
                    lines.push(format!(
                        "- {} [{} #{}] {}",
                        fmt_val(e.get("time")),
                        fmt_val(e.get("provider")),
                        fmt_val(e.get("id")),
                        e.get("message").and_then(|v| v.as_str()).unwrap_or("")
                    ));
                }
            }
            let ev_count = ev
                .and_then(|e| e.get("count"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            if ev_count == 0.0 {
                lines.push("- 无磁盘相关错误事件".into());
            }
            lines.push(String::new());
            lines.push("### 建议".into());
            lines.push(String::new());
            if let Some(recs) = d.get("recommendations").and_then(|v| v.as_arr()) {
                for r in recs {
                    if let Some(r) = r.as_str() {
                        lines.push(format!("- {}", r));
                    }
                }
            }
            if let Some(notes) = d.get("notes").and_then(|v| v.as_arr()) {
                for n in notes {
                    if let Some(n) = n.as_str() {
                        lines.push(format!("- {}", n));
                    }
                }
            }
            lines.push(String::new());
        }
    }
    if let Some(un) = result.get("event_errors_unassigned") {
        lines.push(format!(
            "## 未能归属到具体磁盘的事件（{} 条）",
            fmt_val(un.get("count"))
        ));
        lines.push(String::new());
        if let Some(recent) = un.get("recent").and_then(|r| r.as_arr()) {
            for e in recent {
                lines.push(format!(
                    "- {} [{} #{}] {}",
                    fmt_val(e.get("time")),
                    fmt_val(e.get("provider")),
                    fmt_val(e.get("id")),
                    e.get("message").and_then(|v| v.as_str()).unwrap_or("")
                ));
            }
        }
    }
    std::fs::write(out.join("health.md"), lines.join("\n")).map_err(|e| e.to_string())
}

fn cmd_scan(args: &[String]) -> i32 {
    let mut mode = "quick".to_string();
    let mut deep_min_mb = 100.0f64;
    let mut out_dir: Option<PathBuf> = None;
    let mut health = false;
    let mut roots: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                mode = args.get(i).cloned().unwrap_or_else(|| usage());
            }
            "--deep-min-mb" => {
                i += 1;
                deep_min_mb = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--out-dir" => {
                i += 1;
                out_dir = args.get(i).map(PathBuf::from);
                if out_dir.is_none() {
                    usage();
                }
            }
            "--health" => health = true,
            other if other.starts_with("--") => {
                eprintln!("unknown flag {}", other);
                usage();
            }
            root => roots.push(root.to_string()),
        }
        i += 1;
    }
    let out = match out_dir {
        Some(o) => o,
        None => {
            eprintln!("--out-dir required (put this on D drive on node PC)");
            return 2;
        }
    };
    if health {
        let result = audit::health_check();
        if let Err(e) = write_health(&out, &result) {
            eprintln!("{}", e);
            return 1;
        }
        if roots.is_empty() {
            return 0;
        }
    }
    if roots.is_empty() {
        eprintln!("roots required unless --health is given");
        return 2;
    }
    if let Err(e) = std::fs::create_dir_all(&out) {
        eprintln!("{}", e);
        return 1;
    }
    let mut result = match audit::scan(&roots, &mode, deep_min_mb, None, &[out.clone()]) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    result.rows.sort_by(|a, b| b.size.cmp(&a.size));

    // files.csv (UTF-8 BOM like Python's utf-8-sig)
    let mut csv = String::from("\u{feff}path,size,age_days,verdict,reason,hash\n");
    for r in &result.rows {
        csv.push_str(&format!(
            "{},{},{:.1},{},{},{}\n",
            csv_field(&r.path),
            r.size,
            r.age_days,
            csv_field(&r.verdict),
            csv_field(&r.reason),
            r.hash
        ));
    }
    if let Err(e) = std::fs::write(out.join("files.csv"), csv) {
        eprintln!("{}", e);
        return 1;
    }

    let by_verdict: Vec<(String, Value)> = result
        .by_verdict
        .iter()
        .map(|(k, (count, bytes))| {
            (
                k.clone(),
                Value::obj(vec![
                    ("count", Value::Int(*count as i64)),
                    ("bytes", Value::Int(*bytes as i64)),
                ]),
            )
        })
        .collect();
    let dups: Vec<(String, Value)> = result
        .duplicate_groups
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                Value::Arr(v.iter().cloned().map(Value::Str).collect()),
            )
        })
        .collect();
    let summary = Value::obj(vec![
        ("mode", Value::Str(mode.clone())),
        (
            "roots",
            Value::Arr(roots.iter().cloned().map(Value::Str).collect()),
        ),
        ("file_count", Value::Int(result.file_count as i64)),
        ("total_bytes", Value::Int(result.total_bytes as i64)),
        ("by_verdict", Value::Obj(by_verdict)),
        ("duplicate_groups", Value::Obj(dups)),
        ("error_count", Value::Int(result.error_count as i64)),
        (
            "top_50",
            Value::Arr(result.rows.iter().take(50).map(|r| r.to_json()).collect()),
        ),
    ]);
    if let Err(e) = std::fs::write(out.join("summary.json"), summary.to_string_compact()) {
        eprintln!("{}", e);
        return 1;
    }

    let gb = |b: u64| b as f64 / (1024.0 * 1024.0 * 1024.0);
    let mut lines = vec![
        format!("# 扫盘报告（{}，只读，未删任何文件）", mode),
        String::new(),
        format!(
            "文件数 {}，总计 {:.2} GB，读取失败 {}",
            result.file_count,
            gb(result.total_bytes),
            result.error_count
        ),
        String::new(),
    ];
    for (k, (count, bytes)) in &result.by_verdict {
        lines.push(format!("- {}: {} 个，{:.2} GB", k, count, gb(*bytes)));
    }
    lines.push(String::new());
    lines.push("## 最大的 50 个文件".into());
    lines.push(String::new());
    for r in result.rows.iter().take(50) {
        lines.push(format!(
            "- {:.1} MB [{}] {} — {}",
            r.size as f64 / MB as f64,
            r.verdict,
            r.path,
            r.reason
        ));
    }
    if !result.duplicate_groups.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "## 重复文件组（{} 组）",
            result.duplicate_groups.len()
        ));
        lines.push(String::new());
        for v in result.duplicate_groups.values().take(50) {
            lines.push(format!("- {}", v.join(" | ")));
        }
    }
    if let Err(e) = std::fs::write(out.join("report.md"), lines.join("\n")) {
        eprintln!("{}", e);
        return 1;
    }
    println!(
        "done mode={} files={} out={}",
        mode,
        result.file_count,
        out.display()
    );
    let _ = core::MAX_ROWS; // (page bound; CLI keeps all rows like Python)
    0
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn parse_mb(s: &str) -> Result<u64, String> {
    s.parse::<f64>()
        .map(|v| (v * MB as f64) as u64)
        .map_err(|_| format!("not a number: {}", s))
}

fn cmd_vd(args: &[String]) -> i32 {
    let result: Result<Value, String> = (|| {
        match args.first().map(|s| s.as_str()) {
            Some("create") => {
                // vd create IMG SIZE_MB NAME:START_MB:SIZE_MB:USED_MB[,...]
                let img = args.get(1).ok_or("missing IMG")?;
                let size_mb: f64 = args
                    .get(2)
                    .and_then(|v| v.parse().ok())
                    .ok_or("missing/invalid SIZE_MB")?;
                let spec = args.get(3).ok_or("missing partition spec")?;
                let mut parts = Vec::new();
                for item in spec.split(',') {
                    let f: Vec<&str> = item.split(':').collect();
                    if f.len() != 4 {
                        return Err(format!("bad partition spec: {}", item));
                    }
                    parts.push(Partition::new(
                        f[0],
                        parse_mb(f[1])?,
                        parse_mb(f[2])?,
                        "NTFS",
                        parse_mb(f[3])?,
                    ));
                }
                let mut vd = VirtualDisk::new(img, size_mb)?;
                vd.create(parts)?;
                vd.check()
            }
            Some("check") => {
                let vd = VirtualDisk::open(args.get(1).ok_or("missing IMG")?)?;
                vd.check()
            }
            Some("move") => {
                let mut vd = VirtualDisk::open(args.get(1).ok_or("missing IMG")?)?;
                let name = args.get(2).ok_or("missing NAME")?;
                let at = parse_mb(args.get(3).ok_or("missing NEW_START_MB")?)?;
                vd.move_part(name, at)?;
                vd.check()
            }
            Some("resize") => {
                let mut vd = VirtualDisk::open(args.get(1).ok_or("missing IMG")?)?;
                let name = args.get(2).ok_or("missing NAME")?;
                let size = parse_mb(args.get(3).ok_or("missing NEW_SIZE_MB")?)?;
                vd.resize(name, size)?;
                vd.check()
            }
            Some("split") => {
                let mut vd = VirtualDisk::open(args.get(1).ok_or("missing IMG")?)?;
                let name = args.get(2).ok_or("missing NAME")?;
                let at = parse_mb(args.get(3).ok_or("missing AT_MB")?)?;
                let new_name = args.get(4).ok_or("missing NEW_NAME")?;
                vd.split(name, at, new_name)?;
                vd.check()
            }
            Some("merge") => {
                let mut vd = VirtualDisk::open(args.get(1).ok_or("missing IMG")?)?;
                vd.merge(
                    args.get(2).ok_or("missing A")?,
                    args.get(3).ok_or("missing B")?,
                )?;
                vd.check()
            }
            Some("clone") => {
                let vd = VirtualDisk::open(args.get(1).ok_or("missing IMG")?)?;
                let dst = vd.clone_to(args.get(2).ok_or("missing DST")?)?;
                Ok(Value::obj(vec![("cloned_to", Value::Str(dst))]))
            }
            _ => Err("usage: vd <create|check|move|resize|split|merge|clone> ...".into()),
        }
    })();
    match result {
        Ok(v) => {
            println!("{}", v.to_string_compact());
            0
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

// keep BTreeMap import used if summary ordering changes
#[allow(dead_code)]
fn _unused(_: BTreeMap<String, String>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_report_detailed_sections() {
        let result = sharkdisk::json::parse(
            r#"{"supported":true,"disks":[{
                "friendly_name":"Test SSD","verdict":"WARNING",
                "score":72,"grade":"C","disk_number":0,
                "partition_style":"GPT","is_boot":true,"is_system":true,
                "media_type":"SSD","bus_type":"SATA",
                "size_bytes":500107862016,"firmware_version":"1.0",
                "logical_sector_bytes":512,"physical_sector_bytes":4096,
                "health_status":"Healthy","operational_status":"Online",
                "temperature_c":45,"temperature_max_c":80,
                "wear_percent":20,"power_on_hours":12345,
                "start_stop_cycles":100,"load_unload_cycles":null,
                "read_errors_total":0,"read_errors_uncorrected":0,
                "write_errors_total":0,"write_errors_uncorrected":0,
                "read_latency_max_ms":10,"write_latency_max_ms":10,
                "flush_latency_max_ms":10,
                "score_deductions":[{"points":8,"reason":"关键 SMART 原始计数非零"}],
                "smart":{"supported":true,
                         "source":"WMI MSStorageDriver_FailurePredictData",
                         "predict_failure":false,
                         "attributes":[{"id":5,"name_en":"Reallocated Sectors Count",
                                        "name_zh":"重映射扇区数（坏道已替换）",
                                        "value":100,"worst":100,"threshold":10,
                                        "raw":3,"status":"warning",
                                        "critical":true}],
                         "note":null},
                "event_errors":{"days":30,"count":1,
                                "by_provider":{"disk":1},
                                "recent":[{"time":"2026-12-01 00:00:00",
                                           "provider":"disk","id":7,
                                           "message":"bad block"}]},
                "recommendations":["备份数据，跑一次只读坏道检测确认"],
                "notes":["温度 45°C 正常"]}],
               "event_errors_unassigned":{"days":30,"count":1,
                   "by_provider":{"Ntfs":1},
                   "recent":[{"time":"2026-12-02 00:00:00",
                              "provider":"Ntfs","id":55,
                              "message":"volume dirty"}]}}"#,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!(
            "sharkdisk-health-report-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_health(&dir, &result).unwrap();
        let md = std::fs::read_to_string(dir.join("health.md")).unwrap();
        for needle in [
            "专业版：评分 / SMART 属性 / 事件日志",
            "评分 72/100（C）",
            "磁盘号: 0",
            "扇区: 逻辑 512 B / 物理 4096 B",
            "评分扣分明细（透明扣分）",
            "- -8 分：关键 SMART 原始计数非零",
            "### SMART 属性",
            "重映射扇区数（坏道已替换）",
            "warning（关键）",
            "系统事件日志错误（近 30 天，共 1 条）",
            "按来源: disk 1 条",
            "### 建议",
            "备份数据，跑一次只读坏道检测确认",
            "未能归属到具体磁盘的事件（1 条）",
            "未暴露", // load_unload_cycles null stays honest
        ] {
            assert!(md.contains(needle), "missing {:?} in:\n{}", needle, md);
        }
        assert!(dir.join("health.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
