//! MCP server — Rust port of python/mcp_server.py. Same capabilities as
//! the clickable page, exposed as MCP tools over stdio (JSON-RPC 2.0,
//! MCP initialize / tools/list / tools/call). Std only.
//!
//! Confirm gates: cleanup_execute / partition_execute require confirm to
//! be boolean true; super_cleanup_execute / rogue_cleanup_execute use
//! the SUPER GATE (confirm + super_grant + second_confirm all boolean
//! true AND confirm_phrase exactly 超级清理, granted by the human).
//! be boolean true (strict — "true", 1, "yes" all refused); cleanup
//! re-classifies every path at delete time, SAFE_CACHE_CANDIDATE only;
//! partition execution is virtual-image only, real disk refused.

use crate::audit;
use crate::core;
use crate::super_cleanup;
use crate::json::{self, Value};
use std::io::{BufRead, Write};

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}
fn schema(props: Vec<(&str, Value)>, required: &[&str]) -> Value {
    let mut pairs = vec![
        ("type", s("object")),
        ("properties", Value::obj(props)),
    ];
    if !required.is_empty() {
        pairs.push((
            "required",
            Value::Arr(required.iter().map(|r| s(r)).collect()),
        ));
    }
    Value::obj(pairs)
}
fn str_arr() -> Value {
    Value::obj(vec![("type", s("array")), ("items", Value::obj(vec![("type", s("string"))]))])
}

pub fn tools() -> Vec<Value> {
    vec![
        Value::obj(vec![
            ("name", s("drives")),
            ("description", s("List disks/folders with total/used/free bytes. Read-only.")),
            ("inputSchema", schema(vec![], &[])),
        ]),
        Value::obj(vec![
            ("name", s("scan")),
            (
                "description",
                s("Fine-scan roots file by file and classify importance \
                   (KEEP_NEVER_TOUCH / KEEP / SYSTEM_RESERVED / REVIEW_* / \
                   SAFE_CACHE_CANDIDATE). Read-only, deletes nothing. \
                   Modes: quick (metadata), deep (hash large/uncertain), \
                   full (hash every non-sensitive file)."),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("roots", str_arr()),
                        (
                            "mode",
                            Value::obj(vec![
                                ("type", s("string")),
                                (
                                    "enum",
                                    Value::Arr(vec![s("quick"), s("deep"), s("full")]),
                                ),
                                ("default", s("quick")),
                            ]),
                        ),
                    ],
                    &["roots"],
                ),
            ),
        ]),
        Value::obj(vec![
            ("name", s("health")),
            (
                "description",
                s("Professional drive health: 0-100 score with transparent \
                   deductions, grade and recommendations, SMART attributes \
                   (ATA/SATA via WMI MSStorageDriver_FailurePredict*; NVMe \
                   honestly reports unsupported, never faked), disk number / \
                   partition style / boot+system / sector sizes, temperature, \
                   wear %, power-on hours, start/stop cycles, error counters, \
                   30 days of System event-log disk errors, and an \
                   OK/WARNING/CRITICAL verdict. Windows only; missing \
                   counters are reported as not exposed, never 0. Read-only."),
            ),
            ("inputSchema", schema(vec![], &[])),
        ]),
        Value::obj(vec![
            ("name", s("cleanup_plan")),
            (
                "description",
                s("Dry run: report which of the given paths would be \
                   deleted (only SAFE_CACHE_CANDIDATE) and which skipped. \
                   Deletes nothing."),
            ),
            (
                "inputSchema",
                schema(vec![("paths", str_arr())], &["paths"]),
            ),
        ]),
        Value::obj(vec![
            ("name", s("cleanup_execute")),
            (
                "description",
                s("Delete the given paths. CONFIRM GATE: confirm must be \
                   true (human approval). Every path is re-classified at \
                   delete time; only SAFE_CACHE_CANDIDATE is deleted, \
                   everything else is skipped and logged."),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("paths", str_arr()),
                        (
                            "confirm",
                            Value::obj(vec![
                                ("type", s("boolean")),
                                ("description", s("human confirmed")),
                            ]),
                        ),
                    ],
                    &["paths", "confirm"],
                ),
            ),
        ]),
        Value::obj(vec![
            ("name", s("system_cleanup_options")),
            (
                "description",
                s("List system-level cleanup items (update cache, WinSxS \
                   component cleanup, WinSxS ResetBase, temp, logs, error \
                   reports, recycle bin, old Windows, driver store...). \
                   Each item states its function, required permission, and \
                   consequence. Read-only; present these to the human to tick."),
            ),
            ("inputSchema", schema(vec![], &[])),
        ]),
        Value::obj(vec![
            ("name", s("system_cleanup_execute")),
            (
                "description",
                s("Run system-level cleanup via system mechanisms \
                   (DISM/cleanmgr/pnputil...), never hand-deleting. \
                   CONFIRM GATE: confirm must be true AND options must list \
                   exactly the items the human ticked; unticked items are \
                   skipped, never forced. dry_run=true returns commands."),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("options", str_arr()),
                        (
                            "confirm",
                            Value::obj(vec![
                                ("type", s("boolean")),
                                ("description", s("human ticked these items")),
                            ]),
                        ),
                        ("dry_run", Value::obj(vec![("type", s("boolean"))])),
                    ],
                    &["options", "confirm"],
                ),
            ),
        ]),
        Value::obj(vec![
            ("name", s("partition_plan")),
            (
                "description",
                s("One-click extend plan: shrink donor from the left, \
                   move partitions between, extend target. Plan only, \
                   touches no disk. parts left-to-right with size/used GB."),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        (
                            "parts",
                            Value::obj(vec![
                                ("type", s("array")),
                                (
                                    "items",
                                    schema(
                                        vec![
                                            ("name", Value::obj(vec![("type", s("string"))])),
                                            ("size_gb", Value::obj(vec![("type", s("number"))])),
                                            ("used_gb", Value::obj(vec![("type", s("number"))])),
                                        ],
                                        &["name", "size_gb", "used_gb"],
                                    ),
                                ),
                            ]),
                        ),
                        ("target", Value::obj(vec![("type", s("string"))])),
                        ("donor", Value::obj(vec![("type", s("string"))])),
                        ("amount_gb", Value::obj(vec![("type", s("number"))])),
                    ],
                    &["parts", "target", "donor", "amount_gb"],
                ),
            ),
        ]),
        Value::obj(vec![
            ("name", s("partition_execute")),
            (
                "description",
                s("Execute a partition plan. CONFIRM GATE: confirm must \
                   be true. Prototype scope: virtual disk image files \
                   only — real-disk execution is refused."),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("confirm", Value::obj(vec![("type", s("boolean"))])),
                        (
                            "image_path",
                            Value::obj(vec![
                                ("type", s("string")),
                                ("description", s("virtual disk image")),
                            ]),
                        ),
                    ],
                    &["confirm"],
                ),
            ),
        ]),
        Value::obj(vec![
            ("name", s("super_cleanup_plan")),
            (
                "description",
                s("Dry run super cleanup: which ticked paths (ANY \
                   classification incl. system/important) would be \
                   force-deleted, with warning levels. Deletes nothing."),
            ),
            (
                "inputSchema",
                schema(vec![("paths", str_arr())], &["paths"]),
            ),
        ]),
        Value::obj(vec![
            ("name", s("super_cleanup_execute")),
            (
                "description",
                s("🚨 SUPER CLEANUP: delete ANY ticked file incl. \
                   system/important, force-closing locking processes \
                   on the spot if force_kill_processes=true (critical \
                   OS processes refused). SUPER GATE: confirm, \
                   super_grant, second_confirm must all be boolean \
                   true AND confirm_phrase must be exactly 超级清理 — \
                   all granted by the human ticking/typing in the page; \
                   never invent them. Irreversible, fully logged."),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        ("paths", str_arr()),
                        ("confirm", Value::obj(vec![("type", s("boolean"))])),
                        (
                            "super_grant",
                            Value::obj(vec![
                                ("type", s("boolean")),
                                ("description", s("human granted highest permission")),
                            ]),
                        ),
                        ("second_confirm", Value::obj(vec![("type", s("boolean"))])),
                        (
                            "confirm_phrase",
                            Value::obj(vec![
                                ("type", s("string")),
                                ("description", s("human typed 超级清理")),
                            ]),
                        ),
                        (
                            "force_kill_processes",
                            Value::obj(vec![
                                ("type", s("boolean")),
                                (
                                    "description",
                                    s("human authorized killing locking processes"),
                                ),
                            ]),
                        ),
                        ("dry_run", Value::obj(vec![("type", s("boolean"))])),
                    ],
                    &["paths", "confirm", "super_grant", "second_confirm", "confirm_phrase"],
                ),
            ),
        ]),
        Value::obj(vec![
            ("name", s("rogue_scan")),
            (
                "description",
                s("Rogue-software deep scan: whole disk files (hidden/\
                   system included) + registry uninstall/run keys + \
                   services + drivers + scheduled tasks + startup, \
                   keyword matched (default 360/Qihoo set). Read-only; \
                   present items for the human to tick."),
            ),
            (
                "inputSchema",
                schema(
                    vec![("keywords", str_arr()), ("roots", str_arr())],
                    &[],
                ),
            ),
        ]),
        Value::obj(vec![
            ("name", s("rogue_cleanup_execute")),
            (
                "description",
                s("🚨 Force-uninstall ticked rogue-software items \
                   (e.g. 360 self-protection): stop/disable/delete \
                   services+drivers, kill processes, delete scheduled \
                   tasks/startup/registry residue, force-delete files. \
                   Same SUPER GATE as super_cleanup_execute; items \
                   must be exactly what the human ticked. Blocked \
                   items are reported, never faked. Fully logged."),
            ),
            (
                "inputSchema",
                schema(
                    vec![
                        (
                            "items",
                            Value::obj(vec![
                                ("type", s("array")),
                                (
                                    "items",
                                    Value::obj(vec![("type", s("object"))]),
                                ),
                            ]),
                        ),
                        ("confirm", Value::obj(vec![("type", s("boolean"))])),
                        ("super_grant", Value::obj(vec![("type", s("boolean"))])),
                        ("second_confirm", Value::obj(vec![("type", s("boolean"))])),
                        ("confirm_phrase", Value::obj(vec![("type", s("string"))])),
                        (
                            "force_kill_processes",
                            Value::obj(vec![("type", s("boolean"))]),
                        ),
                        ("dry_run", Value::obj(vec![("type", s("boolean"))])),
                    ],
                    &["items", "confirm", "super_grant", "second_confirm", "confirm_phrase"],
                ),
            ),
        ]),
    ]
}

fn err(msg: impl Into<String>) -> Value {
    Value::obj(vec![("error", Value::Str(msg.into()))])
}

/// Dry run using the exact same evaluation as delete time, so the plan
/// can never promise a deletion the executor would skip (or the reverse).
pub fn cleanup_plan(paths: Option<&Value>) -> Value {
    let arr = match paths {
        Some(Value::Arr(a)) => a,
        _ => return err("paths must be a list of strings"),
    };
    if arr.len() > core::MAX_PATHS {
        return err(format!("too many paths (max {})", core::MAX_PATHS));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let mut would: Vec<Value> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    let mut would_free: u64 = 0;
    let mut seen = std::collections::HashSet::new();
    for raw in arr {
        let raw_str = raw.as_str().unwrap_or("");
        if raw.as_str().is_some() && !seen.insert(raw_str.to_string()) {
            continue; // duplicate path: count once, executor deletes once
        }
        let (ok, why, size, _) = if raw.as_str().is_some() {
            core::evaluate_cleanup_path(raw_str, now)
        } else {
            (false, "路径格式不对".to_string(), 0, None)
        };
        if ok {
            would_free += size;
            would.push(Value::obj(vec![
                ("path", Value::Str(raw_str.to_string())),
                ("size", Value::Int(size as i64)),
            ]));
        } else {
            skipped.push(Value::obj(vec![
                ("path", raw.clone()),
                ("verdict", Value::Str(why.clone())),
                ("reason", Value::Str(why)),
            ]));
        }
    }
    Value::obj(vec![
        ("would_delete", Value::Arr(would)),
        ("would_free_bytes", Value::Int(would_free as i64)),
        ("skipped", Value::Arr(skipped)),
        ("dry_run", Value::Bool(true)),
    ])
}

pub fn call_tool(name: Option<&str>, args: &Value) -> Value {
    if !matches!(args, Value::Obj(_)) {
        return err("arguments must be an object");
    }
    match name {
        Some("drives") => Value::obj(vec![("drives", Value::Arr(core::drives()))]),
        Some("scan") => core::do_scan(args),
        Some("health") => audit::health_check(),
        Some("cleanup_plan") => cleanup_plan(args.get("paths")),
        Some("cleanup_execute") => {
            if !args.get("confirm").map(|v| v.is_true()).unwrap_or(false) {
                return err(
                    "confirm gate: human confirmation required \
                     (confirm=true); nothing deleted",
                );
            }
            if !matches!(args.get("paths"), Some(Value::Arr(_))) {
                return err("paths must be a list of strings");
            }
            core::do_cleanup(args)
        }
        Some("system_cleanup_options") => core::cleanup_options(),
        Some("system_cleanup_execute") => {
            if !args.get("confirm").map(|v| v.is_true()).unwrap_or(false) {
                return err(
                    "confirm gate: human must tick items and confirm \
                     (confirm=true); nothing executed",
                );
            }
            core::do_system_cleanup(args)
        }
        Some("partition_plan") => core::do_partition_plan_virtual(args),
        Some("partition_execute") => {
            if !args.get("confirm").map(|v| v.is_true()).unwrap_or(false) {
                return err(
                    "confirm gate: human confirmation required \
                     (confirm=true); nothing executed",
                );
            }
            err(
                "real-disk execution runs in WinPE via the PE \
                 package flow (page: 分区调整 → 准备 PE 执行); \
                 MCP only generates plans.",
            )
        }

        Some("super_cleanup_plan") => {
            super_cleanup::super_cleanup_plan(args.get("paths"), Some(&core::data_dir()))
        }
        Some("super_cleanup_execute") => {
            if let Some(gate) = super_cleanup::check_super_gates(args) {
                return err(format!("super gate: {}", gate));
            }
            super_cleanup::do_super_cleanup(args)
        }
        Some("rogue_scan") => super_cleanup::do_rogue_scan(args),
        Some("rogue_cleanup_execute") => {
            if let Some(gate) = super_cleanup::check_super_gates(args) {
                return err(format!("super gate: {}", gate));
            }
            super_cleanup::do_rogue_cleanup(args)
        }
        other => err(format!("unknown tool {}", other.unwrap_or(""))),
    }
}

pub fn handle(msg: &Value) -> Option<Value> {
    if !matches!(msg, Value::Obj(_)) {
        return Some(Value::obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", Value::Null),
            (
                "error",
                Value::obj(vec![
                    ("code", Value::Int(-32600)),
                    ("message", s("invalid request")),
                ]),
            ),
        ]));
    }
    let method = msg.get("method").and_then(|v| v.as_str());
    let mid = msg.get("id").cloned();
    if mid.is_none() {
        return None; // JSON-RPC notification: never reply
    }
    let mid = mid.unwrap();
    let result = match method {
        Some("initialize") => Value::obj(vec![
            ("protocolVersion", s("2024-11-05")),
            ("capabilities", Value::obj(vec![("tools", Value::obj(vec![]))])),
            (
                "serverInfo",
                Value::obj(vec![("name", s("sharkdisk")), ("version", s("0.1.0"))]),
            ),
        ]),
        Some("tools/list") => Value::obj(vec![("tools", Value::Arr(tools()))]),
        Some("tools/call") => {
            let params = msg.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(|v| v.as_str()).map(|x| x.to_string());
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| Value::obj(vec![]));
            let out = std::panic::catch_unwind(|| call_tool(name.as_deref(), &args));
            match out {
                Ok(out) => {
                    let is_error = out.get("error").is_some();
                    Value::obj(vec![
                        (
                            "content",
                            Value::Arr(vec![Value::obj(vec![
                                ("type", s("text")),
                                ("text", Value::Str(out.to_string_compact())),
                            ])]),
                        ),
                        ("isError", Value::Bool(is_error)),
                    ])
                }
                Err(_) => Value::obj(vec![
                    (
                        "content",
                        Value::Arr(vec![Value::obj(vec![
                            ("type", s("text")),
                            ("text", s("internal error")),
                        ])]),
                    ),
                    ("isError", Value::Bool(true)),
                ]),
            }
        }
        other => {
            return Some(Value::obj(vec![
                ("jsonrpc", s("2.0")),
                ("id", mid),
                (
                    "error",
                    Value::obj(vec![
                        ("code", Value::Int(-32601)),
                        (
                            "message",
                            Value::Str(format!("unknown {}", other.unwrap_or(""))),
                        ),
                    ]),
                ),
            ]));
        }
    };
    Some(Value::obj(vec![
        ("jsonrpc", s("2.0")),
        ("id", mid),
        ("result", result),
    ]))
}

pub fn serve_stdio() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.len() > 10 * 1024 * 1024 {
            let resp = Value::obj(vec![
                ("jsonrpc", s("2.0")),
                ("id", Value::Null),
                (
                    "error",
                    Value::obj(vec![
                        ("code", Value::Int(-32600)),
                        ("message", s("request too large")),
                    ]),
                ),
            ]);
            let _ = writeln!(stdout, "{}", resp.to_string_compact());
            let _ = stdout.flush();
            continue;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let resp = match json::parse(line) {
            Ok(msg) => handle(&msg),
            Err(e) => Some(Value::obj(vec![
                ("jsonrpc", s("2.0")),
                ("id", Value::Null),
                (
                    "error",
                    Value::obj(vec![
                        ("code", Value::Int(-32700)),
                        ("message", Value::Str(e)),
                    ]),
                ),
            ])),
        };
        if let Some(resp) = resp {
            let _ = writeln!(stdout, "{}", resp.to_string_compact());
            let _ = stdout.flush();
        }
    }
}
