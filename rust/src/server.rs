//! Local web page server — Rust port of python/app.py's HTTP layer.
//! Embedded HTML (Claude-style warm cream / terracotta, three tabs:
//! 扫盘清理 / 健康检查 / 分区调整), bound to 127.0.0.1 only.
//!
//! Hardening (same as Python): every /api/ call needs the per-session
//! token embedded in the page (blocks cross-site POSTs / DNS-rebinding
//! pages from driving cleanup), plus Host/Origin checks and a body cap.
//! Hand-written HTTP/1.1 on std TcpListener — no crates.

use crate::audit;
use crate::core;
use crate::health_pro;
use crate::json::{self, Value};
use crate::software_icon;
use crate::super_cleanup;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

pub const DEFAULT_PORT: u16 = 8765;
const PAGE: &str = include_str!("page.html");
const ICON_PNG: &[u8] = include_bytes!("../icon.png");
const ICON_ICO: &[u8] = include_bytes!("../icon.ico");

pub fn session_token() -> String {
    // 32 random bytes, urlsafe-ish hex. /dev/urandom on Unix; on Windows
    // fall back to time+pid xorshift (std exposes no CSPRNG; the token's
    // job is blocking cross-site pages, and it never leaves 127.0.0.1).
    let mut bytes = [0u8; 32];
    #[cfg(unix)]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(&mut bytes);
        }
    }
    if bytes.iter().all(|b| *b == 0) {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ ((std::process::id() as u64) << 32)
            ^ 0x9e3779b97f4a7c15;
        let mut x = seed.max(1);
        for b in bytes.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 32) as u8;
        }
    }
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn host_ok(&self) -> bool {
        let host = self.header("Host").unwrap_or("").trim().to_lowercase();
        let name = host
            .rsplit(':')
            .next_back()
            .map(|_| {
                // strip :port (but keep bare ::1 intact-ish)
                if host.starts_with('[') {
                    host.trim_start_matches('[')
                        .split(']')
                        .next()
                        .unwrap_or("")
                        .to_string()
                } else if host.matches(':').count() == 1 {
                    host.rsplit(':').nth(1).unwrap_or("").to_string()
                } else {
                    host.clone()
                }
            })
            .unwrap_or_default();
        if !matches!(name.as_str(), "127.0.0.1" | "localhost" | "::1") {
            return false;
        }
        if let Some(origin) = self.header("Origin") {
            let o = origin.to_lowercase();
            if !(o.starts_with("http://127.0.0.1")
                || o.starts_with("http://localhost")
                || o.starts_with("http://[::1]"))
            {
                return false;
            }
        }
        true
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let content_length: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    // Read at most MAX_BODY+1 so an oversized body is rejected, not buffered.
    while body.len() < content_length.min(core::MAX_BODY + 1) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    Some(Request {
        method,
        path,
        headers,
        body,
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn respond(stream: &mut TcpStream, code: u16, ctype: &str, body: &[u8], extra: &[(&str, &str)]) {
    let status = match code {
        200 => "200 OK",
        400 => "400 Bad Request",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        413 => "413 Payload Too Large",
        415 => "415 Unsupported Media Type",
        500 => "500 Internal Server Error",
        _ => "200 OK",
    };
    let mut head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        status,
        ctype,
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn respond_json(stream: &mut TcpStream, code: u16, obj: &Value) {
    respond(
        stream,
        code,
        "application/json; charset=utf-8",
        obj.to_string_compact().as_bytes(),
        &[],
    );
}

fn err(msg: &str) -> Value {
    Value::obj(vec![("error", Value::Str(msg.to_string()))])
}

fn handle(stream: &mut TcpStream, token: &str) {
    let req = match read_request(stream) {
        Some(r) => r,
        None => return,
    };
    let token_ok = req
        .header("X-DM-Token")
        .map(|t| constant_time_eq(t, token))
        .unwrap_or(false);
    match req.method.as_str() {
        "GET" => {
            if !req.host_ok() {
                return respond_json(stream, 403, &err("bad host"));
            }
            if req.path == "/" || req.path == "/index.html" {
                let html = PAGE.replace("__DM_TOKEN__", token);
                respond(
                    stream,
                    200,
                    "text/html; charset=utf-8",
                    html.as_bytes(),
                    &[("Cache-Control", "no-store")],
                );
            } else if req.path == "/icon.png" || req.path == "/favicon.png" {
                respond(stream, 200, "image/png", ICON_PNG, &[]);
            } else if req.path == "/icon.ico" || req.path == "/favicon.ico" {
                respond(stream, 200, "image/x-icon", ICON_ICO, &[]);
            } else if req.path.starts_with("/api/software-icon?") {
                let q = req.path.split('?').nth(1).unwrap_or("");
                let param = |name: &str| -> String {
                    for pair in q.split('&') {
                        if let Some((k, v)) = pair.split_once('=') {
                            if k == name {
                                return url_decode(v);
                            }
                        }
                    }
                    String::new()
                };
                if !constant_time_eq(&param("token"), token) {
                    return respond_json(stream, 403, &err("missing session token"));
                }
                match software_icon::icon_png(&param("path"), 0) {
                    Some(png) => respond(stream, 200, "image/png", &png,
                                         &[("Cache-Control",
                                            "private, max-age=3600")]),
                    None => respond_json(stream, 404, &err("no icon")),
                }
            } else if req.path.starts_with("/api/") {
                if !token_ok {
                    return respond_json(stream, 403, &err("missing session token"));
                }
                match req.path.as_str() {
                    "/api/drives" => respond_json(
                        stream,
                        200,
                        &Value::obj(vec![("drives", Value::Arr(core::drives()))]),
                    ),
                    "/api/cleanup/options" => respond_json(stream, 200, &core::cleanup_options()),
                    "/api/health" => respond_json(stream, 200, &audit::health_check()),
                    "/api/partition/layout" => respond_json(stream, 200, &core::partition_layout()),
                    "/api/settings" => respond_json(stream, 200, &core::settings_get()),
                    "/api/logs" => respond_json(stream, 200, &core::logs_list()),
                    _ => respond_json(stream, 404, &err("not found")),
                }
            } else {
                respond_json(stream, 404, &err("not found"));
            }
        }
        "POST" => {
            if !req.host_ok() || !token_ok {
                return respond_json(stream, 403, &err("forbidden"));
            }
            let ctype = req.header("Content-Type").unwrap_or("").to_lowercase();
            if !ctype.starts_with("application/json") {
                return respond_json(stream, 415, &err("content-type must be json"));
            }
            let length: i64 = match req.header("Content-Length") {
                Some(v) => match v.trim().parse() {
                    Ok(n) => n,
                    Err(_) => return respond_json(stream, 400, &err("bad content-length")),
                },
                None => 0,
            };
            if length < 0 || length as usize > core::MAX_BODY {
                return respond_json(stream, 413, &err("body too large"));
            }
            let body_text = String::from_utf8_lossy(&req.body).into_owned();
            let body = if body_text.trim().is_empty() {
                Value::obj(vec![])
            } else {
                match json::parse(&body_text) {
                    Ok(v) => v,
                    Err(e) => return respond_json(stream, 400, &err(&e)),
                }
            };
            if !matches!(body, Value::Obj(_)) {
                return respond_json(stream, 400, &err("body must be an object"));
            }
            let out = match req.path.as_str() {
                "/api/scan" => core::do_scan(&body),
                "/api/cleanup" => core::do_cleanup(&body),
                "/api/system-cleanup" => core::do_system_cleanup(&body),
                "/api/partition/plan" => core::do_partition_plan(&body),
                "/api/partition/feature-plan" => core::do_partition_feature_plan(&body),
                "/api/partition/prepare-pe" => core::do_partition_prepare_pe(&body),
                "/api/super-cleanup" => super_cleanup::do_super_cleanup(&body),
                "/api/super-cleanup/plan" => {
                    super_cleanup::super_cleanup_plan(body.get("paths"), Some(&core::data_dir()))
                }
                "/api/super-cleanup/elevate" => super_cleanup::do_elevate(&body, None),
                "/api/rogue-scan" => super_cleanup::do_rogue_scan(&body),
                "/api/rogue-cleanup" => super_cleanup::do_rogue_cleanup(&body),
                "/api/installed-software" => super_cleanup::do_installed_software(&body),
                "/api/software-cleanup" => super_cleanup::do_software_cleanup(&body),
                // Professional health: read-only surface / bad-sector
                // scan. Only ever reads \\.\PhysicalDriveN built from a
                // validated integer disk_number; confirm must be strict
                // boolean true. One job at a time. Opening a physical
                // drive usually needs administrator rights; that
                // failure is reported honestly in the job.
                "/api/health/surface/start" => health_pro::surface_jobs().start(&body),
                "/api/health/surface/status" => health_pro::surface_jobs()
                    .status(body.get("job_id").and_then(|v| v.as_str())),
                "/api/health/surface/cancel" => health_pro::surface_jobs()
                    .cancel(body.get("job_id").and_then(|v| v.as_str())),
                "/api/settings" => core::settings_save(&body),
                _ => return respond_json(stream, 404, &err("not found")),
            };
            respond_json(stream, 200, &out);
        }
        _ => respond_json(stream, 404, &err("not found")),
    }
}

fn accept_loop(listener: TcpListener) {
    let token = Arc::new(session_token());
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                let token = Arc::clone(&token);
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(600)));
                    handle(&mut s, &token);
                });
            }
            Err(_) => continue,
        }
    }
}

/// Start the page server on a background thread (native window mode).
/// Port 0 picks a free port; returns the actual bound port. The server
/// lives as long as the process; closing the window exits the process.
pub fn serve_background(port: u16) -> Result<u16, String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("端口 {} 被占用或无法绑定: {}", port, e))?;
    let actual = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    std::thread::spawn(move || accept_loop(listener));
    Ok(actual)
}

/// Serve the page on 127.0.0.1:port until killed. Returns Err with a
/// human message if the port cannot be bound.
pub fn serve(port: u16, open_browser: bool) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("端口 {} 被占用或无法绑定: {}", port, e))?;
    let url = format!("http://127.0.0.1:{}/", port);
    println!("SharkDisk: {}", url);
    if open_browser {
        open_url(&url);
    }
    accept_loop(listener);
    Ok(())
}

fn open_url(url: &str) {
    #[cfg(windows)]
    {
        let _ = crate::hidden_process::command("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = crate::hidden_process::command("open").arg(url).stdin(std::process::Stdio::null()).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = crate::hidden_process::command("xdg-open").arg(url).stdin(std::process::Stdio::null()).spawn();
    }
}


fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |c: u8| -> Option<u8> {
                    match c {
                        b'0'..=b'9' => Some(c - b'0'),
                        b'a'..=b'f' => Some(c - b'a' + 10),
                        b'A'..=b'F' => Some(c - b'A' + 10),
                        _ => None,
                    }
                };
                match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    (Some(a), Some(b)) => {
                        out.push(a * 16 + b);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
