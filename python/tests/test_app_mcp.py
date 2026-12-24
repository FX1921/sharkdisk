"""Smoke tests: clickable-app API + MCP tools + confirm gates. Temp files only."""
import json, os, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import app as core
import mcp_server as mcp

with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    cache = d / "cache"; cache.mkdir()
    junk = cache / "old.tmp"; junk.write_bytes(b"x" * 2048)
    old = time.time() - 30 * 86400
    os.utime(junk, (old, old))
    doc = d / "Documents"; doc.mkdir()
    keep = doc / "secret.txt"; keep.write_text("keep me")

    # scan: junk auto-classified safe, Documents never-touch
    r = core.do_scan({"roots": [str(d)], "mode": "quick"})
    by_path = {row["path"]: row["verdict"] for row in r["rows"]}
    assert by_path[str(junk)] == "SAFE_CACHE_CANDIDATE", by_path
    assert by_path[str(keep)] == "KEEP_NEVER_TOUCH", by_path
    print("scan classify OK", r["by_verdict"])

    # cleanup plan is a dry run
    plan = mcp.cleanup_plan([str(junk), str(keep)])
    assert [w["path"] for w in plan["would_delete"]] == [str(junk)], plan
    assert junk.exists() and keep.exists()
    print("cleanup_plan dry-run OK")

    # confirm gate: no confirm -> nothing deleted
    out = mcp.call_tool("cleanup_execute", {"paths": [str(junk)]})
    assert out.get("error") and junk.exists(), out
    print("cleanup confirm gate OK")

    # confirmed cleanup deletes only the safe file, skips Documents
    out = mcp.call_tool("cleanup_execute",
                        {"paths": [str(junk), str(keep)], "confirm": True})
    assert out["deleted"] == 1 and not junk.exists() and keep.exists(), out
    assert len(out["skipped"]) == 1
    print("cleanup_execute OK", out["freed_bytes"], "bytes freed")

    # partition plan + execute gate / real-disk refusal
    parts = [{"name": "C", "size_gb": 100, "used_gb": 90},
             {"name": "Recovery", "size_gb": 1, "used_gb": 1},
             {"name": "D", "size_gb": 300, "used_gb": 200}]
    plan = mcp.call_tool("partition_plan", {"parts": parts, "target": "C",
                                            "donor": "D", "amount_gb": 50})
    assert [o["op"] for o in plan["ops"]] == [
        "shrink_left", "move_right", "extend_right"], plan
    assert mcp.call_tool("partition_execute", {}).get("error")
    assert "WinPE" in mcp.call_tool(
        "partition_execute", {"confirm": True})["error"]
    print("partition plan + gates OK")

    # MCP wire protocol over stdio
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "health", "arguments": {}}},
    ]
    p = subprocess.run([sys.executable, str(ROOT / "mcp_server.py")],
                       input="\n".join(json.dumps(m) for m in msgs),
                       capture_output=True, text=True, timeout=60)
    lines = [json.loads(x) for x in p.stdout.strip().splitlines()]
    assert lines[0]["result"]["serverInfo"]["name"] == "sharkdisk"
    names = [t["name"] for t in lines[1]["result"]["tools"]]
    assert names == ["drives", "scan", "health", "cleanup_plan",
                     "cleanup_execute", "system_cleanup_options",
                     "system_cleanup_execute", "partition_plan",
                     "partition_execute", "super_cleanup_plan",
                     "super_cleanup_execute", "rogue_scan",
                     "rogue_cleanup_execute"], names
    assert "supported" in lines[2]["result"]["content"][0]["text"]
    print("MCP stdio OK", names)

    # page + API served
    import threading, urllib.request
    from http.server import ThreadingHTTPServer
    srv = ThreadingHTTPServer(("127.0.0.1", 0), core.H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    page = urllib.request.urlopen(base + "/").read().decode()
    assert "扫盘清理" in page and "健康检查" in page and "分区调整" in page
    import re
    token = re.search(r"TOKEN='([^']+)'", page).group(1)
    req = urllib.request.Request(base + "/api/drives",
                                 headers={"X-DM-Token": token})
    drives = json.loads(urllib.request.urlopen(req).read())
    assert drives["drives"], drives
    srv.shutdown()
    print("page + API OK")

print("ALL PASS")
