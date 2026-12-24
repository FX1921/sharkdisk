#!/usr/bin/env python3
"""MCP server for SharkDisk — the AI-agent interface.

Same capabilities as the clickable page, exposed as MCP tools over stdio
(JSON-RPC 2.0, MCP initialize / tools/list / tools/call). Stdlib only.

Tools:
  drives            list disks with free space            (read-only)
  scan              fine scan + importance classification (read-only)
  health            drive health / SMART counters         (read-only)
  cleanup_plan      which ticked paths WOULD be deleted   (dry run)
  cleanup_execute   delete, CONFIRM GATE: requires confirm=true, and every
                    path is re-classified at delete time; only
                    SAFE_CACHE_CANDIDATE is ever deleted, all logged
  partition_plan    one-click extend operation plan       (plan only)
  system_cleanup_options  list system cleanup items with function /
                    permission / consequence per item   (read-only)
  system_cleanup_execute  run ONLY ticked system items (DISM ResetBase
                    etc.) via system mechanisms; CONFIRM GATE +
                    options list required, unticked items are skipped,
                    never forced
  partition_execute CONFIRM GATE + virtual image files only; real-disk
                    execution runs in WinPE via the PE package flow
  super_cleanup_plan   dry-run super cleanup (any ticked file, warnings)
  super_cleanup_execute SUPER GATE: confirm + super_grant +
                    second_confirm + typed phrase 超级清理, all from the
                    human; force_kill_processes additionally authorizes
                    killing locking processes. Deletes ANY ticked file
                    incl. system/important, on the spot, logged. The
                    agent must never invent these grants.
  rogue_scan        whole-disk + registry/services/drivers/tasks/startup
                    keyword scan (default 360/Qihoo set). Read-only.
  rogue_cleanup_execute force-uninstall ticked rogue items, same
                    SUPER GATE; stop/disable/delete services+drivers,
                    kill processes, delete tasks/startup/registry
                    residue, force-delete files, all logged.

Run: python mcp_server.py   (an MCP client launches it; humans use app.py)
"""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import app as core
import disk_audit
import super_cleanup

TOOLS = [
    {"name": "drives", "description": "List disks/folders with total/used/free bytes. Read-only.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "scan",
     "description": "Fine-scan roots file by file and classify importance "
                    "(KEEP_NEVER_TOUCH / KEEP / SYSTEM_RESERVED / REVIEW_* / "
                    "SAFE_CACHE_CANDIDATE). Read-only, deletes nothing. "
                    "Modes: quick (metadata), deep (hash large/uncertain), "
                    "full (hash every non-sensitive file).",
     "inputSchema": {"type": "object", "required": ["roots"], "properties": {
         "roots": {"type": "array", "items": {"type": "string"}},
         "mode": {"type": "string", "enum": ["quick", "deep", "full"],
                  "default": "quick"}}}},
    {"name": "health",
     "description": "Drive health: temperature, wear %, power-on hours, "
                    "start/stop cycles, error counters, OK/WARNING/CRITICAL "
                    "verdict. Windows only; missing counters are reported "
                    "as not exposed, never 0. Read-only.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "cleanup_plan",
     "description": "Dry run: report which of the given paths would be "
                    "deleted (only SAFE_CACHE_CANDIDATE) and which skipped. "
                    "Deletes nothing.",
     "inputSchema": {"type": "object", "required": ["paths"], "properties": {
         "paths": {"type": "array", "items": {"type": "string"}}}}},
    {"name": "cleanup_execute",
     "description": "Delete the given paths. CONFIRM GATE: confirm must be "
                    "true (human approval). Every path is re-classified at "
                    "delete time; only SAFE_CACHE_CANDIDATE is deleted, "
                    "everything else is skipped and logged.",
     "inputSchema": {"type": "object", "required": ["paths", "confirm"],
                     "properties": {
                         "paths": {"type": "array",
                                   "items": {"type": "string"}},
                         "confirm": {"type": "boolean",
                                     "description": "human confirmed"}}}},
    {"name": "system_cleanup_options",
     "description": "List system-level cleanup items (update cache, "
                    "WinSxS component cleanup, WinSxS ResetBase, temp, "
                    "logs, error reports, recycle bin, old Windows, "
                    "driver store...). Each item states its function, "
                    "required permission, and consequence. Read-only; "
                    "present these to the human to tick.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "system_cleanup_execute",
     "description": "Run system-level cleanup via system mechanisms "
                    "(DISM/cleanmgr/pnputil...), never hand-deleting. "
                    "CONFIRM GATE: confirm must be true AND options must "
                    "list exactly the items the human ticked; unticked "
                    "items are skipped, never forced. dry_run=true "
                    "returns commands without running.",
     "inputSchema": {"type": "object", "required": ["options", "confirm"],
                     "properties": {
                         "options": {"type": "array",
                                     "items": {"type": "string"}},
                         "confirm": {"type": "boolean",
                                     "description": "human ticked these items"},
                         "dry_run": {"type": "boolean"}}}},
    {"name": "partition_plan",
     "description": "One-click extend plan: shrink donor from the left, "
                    "move partitions between, extend target. Plan only, "
                    "touches no disk. parts left-to-right with size/used GB.",
     "inputSchema": {"type": "object",
                     "required": ["parts", "target", "donor", "amount_gb"],
                     "properties": {
                         "parts": {"type": "array", "items": {
                             "type": "object",
                             "required": ["name", "size_gb", "used_gb"],
                             "properties": {
                                 "name": {"type": "string"},
                                 "size_gb": {"type": "number"},
                                 "used_gb": {"type": "number"}}}},
                         "target": {"type": "string"},
                         "donor": {"type": "string"},
                         "amount_gb": {"type": "number"}}}},
    {"name": "partition_execute",
     "description": "Execute a partition plan. CONFIRM GATE: confirm must "
                    "be true. Prototype scope: virtual disk image files "
                    "only — real-disk execution is refused.",
     "inputSchema": {"type": "object", "required": ["confirm"],
                     "properties": {
                         "confirm": {"type": "boolean"},
                         "image_path": {"type": "string",
                                        "description": "virtual disk image"}}}},
    {"name": "super_cleanup_plan",
     "description": "Dry run super cleanup: which ticked paths (ANY "
                    "classification incl. system/important) would be "
                    "force-deleted, with warning levels. Deletes nothing.",
     "inputSchema": {"type": "object", "required": ["paths"], "properties": {
         "paths": {"type": "array", "items": {"type": "string"}}}}},
    {"name": "super_cleanup_execute",
     "description": "🚨 SUPER CLEANUP: delete ANY ticked file incl. "
                    "system/important, force-closing locking processes "
                    "on the spot if force_kill_processes=true (critical "
                    "OS processes refused). SUPER GATE: confirm, "
                    "super_grant, second_confirm must all be boolean "
                    "true AND confirm_phrase must be exactly 超级清理 — "
                    "all granted by the human ticking/typing in the page; "
                    "never invent them. Irreversible, fully logged.",
     "inputSchema": {"type": "object",
                     "required": ["paths", "confirm", "super_grant",
                                  "second_confirm", "confirm_phrase"],
                     "properties": {
                         "paths": {"type": "array",
                                   "items": {"type": "string"}},
                         "confirm": {"type": "boolean"},
                         "super_grant": {"type": "boolean",
                             "description": "human granted highest permission"},
                         "second_confirm": {"type": "boolean"},
                         "confirm_phrase": {"type": "string",
                             "description": "human typed 超级清理"},
                         "force_kill_processes": {"type": "boolean",
                             "description": "human authorized killing "
                                            "locking processes"},
                         "dry_run": {"type": "boolean"}}}},
    {"name": "rogue_scan",
     "description": "Rogue-software deep scan: whole disk files (hidden/"
                    "system included) + registry uninstall/run keys + "
                    "services + drivers + scheduled tasks + startup, "
                    "keyword matched (default 360/Qihoo set). Read-only; "
                    "present items for the human to tick.",
     "inputSchema": {"type": "object", "properties": {
         "keywords": {"type": "array", "items": {"type": "string"}},
         "roots": {"type": "array", "items": {"type": "string"}}}}},
    {"name": "rogue_cleanup_execute",
     "description": "🚨 Force-uninstall ticked rogue-software items "
                    "(e.g. 360 self-protection): stop/disable/delete "
                    "services+drivers, kill processes, delete scheduled "
                    "tasks/startup/registry residue, force-delete files. "
                    "Same SUPER GATE as super_cleanup_execute; items "
                    "must be exactly what the human ticked. Blocked "
                    "items are reported, never faked. Fully logged.",
     "inputSchema": {"type": "object",
                     "required": ["items", "confirm", "super_grant",
                                  "second_confirm", "confirm_phrase"],
                     "properties": {
                         "items": {"type": "array", "items": {
                             "type": "object"}},
                         "confirm": {"type": "boolean"},
                         "super_grant": {"type": "boolean"},
                         "second_confirm": {"type": "boolean"},
                         "confirm_phrase": {"type": "string"},
                         "force_kill_processes": {"type": "boolean"},
                         "dry_run": {"type": "boolean"}}}},
]


def cleanup_plan(paths):
    """Dry run using the exact same evaluation as delete time, so the
    plan can never promise a deletion the executor would skip (or the
    reverse)."""
    if isinstance(paths, (str, bytes)) or not isinstance(paths, list):
        return {"error": "paths must be a list of strings"}
    if len(paths) > core.MAX_PATHS:
        return {"error": f"too many paths (max {core.MAX_PATHS})"}
    would, skipped = [], []
    for raw in paths:
        ok, why, size, _ = core.evaluate_cleanup_path(raw)
        if ok:
            would.append({"path": raw, "size": size})
        else:
            skipped.append({"path": raw, "verdict": why, "reason": why})
    return {"would_delete": would,
            "would_free_bytes": sum(w["size"] for w in would),
            "skipped": skipped, "dry_run": True}


def call_tool(name, args):
    if not isinstance(args, dict):
        return {"error": "arguments must be an object"}
    if name == "drives":
        return {"drives": core.drives()}
    if name == "scan":
        return core.do_scan(args)
    if name == "health":
        return disk_audit.health_check()
    if name == "cleanup_plan":
        return cleanup_plan(args.get("paths"))
    if name == "cleanup_execute":
        if args.get("confirm") is not True:
            return {"error": "confirm gate: human confirmation required "
                             "(confirm=true); nothing deleted"}
        if isinstance(args.get("paths"), (str, bytes)) or \
                not isinstance(args.get("paths"), list):
            return {"error": "paths must be a list of strings"}
        return core.do_cleanup(args)
    if name == "system_cleanup_options":
        return core.cleanup_options()
    if name == "system_cleanup_execute":
        if args.get("confirm") is not True:
            return {"error": "confirm gate: human must tick items and "
                             "confirm (confirm=true); nothing executed"}
        return core.do_system_cleanup(args)
    if name == "super_cleanup_plan":
        return super_cleanup.super_cleanup_plan(args.get("paths"),
                                                core.DATA)
    if name == "super_cleanup_execute":
        gate = super_cleanup.check_super_gates(args)
        if gate:
            return {"error": "super gate: " + gate}
        return core.do_super_cleanup(args)
    if name == "rogue_scan":
        return core.do_rogue_scan(args)
    if name == "rogue_cleanup_execute":
        gate = super_cleanup.check_super_gates(args)
        if gate:
            return {"error": "super gate: " + gate}
        return core.do_rogue_cleanup(args)
    if name == "partition_plan":
        return core.do_partition_plan_virtual(args)
    if name == "partition_execute":
        if args.get("confirm") is not True:
            return {"error": "confirm gate: human confirmation required "
                             "(confirm=true); nothing executed"}
        return {"error": "real-disk execution runs in WinPE via the PE "
                         "package flow (page: 分区调整 → 准备 PE 执行); "
                         "MCP only generates plans."}
    return {"error": f"unknown tool {name}"}


def handle(msg):
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "invalid request"}}
    method, mid = msg.get("method"), msg.get("id")
    if "id" not in msg:  # JSON-RPC notification: never reply
        return None
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "sharkdisk", "version": "0.1.0"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        p = msg.get("params") or {}
        if not isinstance(p, dict):
            p = {}
        try:
            out = call_tool(p.get("name"), p.get("arguments") or {})
            result = {"content": [{"type": "text", "text": json.dumps(
                out, ensure_ascii=False)}],
                "isError": bool(isinstance(out, dict) and out.get("error"))}
        except Exception as e:
            result = {"content": [{"type": "text", "text": str(e)}],
                      "isError": True}
    else:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": f"unknown {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main():
    for line in sys.stdin:
        if len(line) > 10 * 1024 * 1024:
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "request too large"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        line = line.strip()
        if not line:
            continue
        try:
            resp = handle(json.loads(line))
        except Exception as e:
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": str(e)}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
