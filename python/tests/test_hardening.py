"""Hardening regression tests (2026-12-16): delete-path safety, confirm
gate strictness, HTTP token/host checks, partition-plan validation,
engine pre-validation/rollback, scan dedupe and false-duplicate guard.
Temp files only; never touches real disks."""
import json, math, os, sys, tempfile, threading, time, urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import app as core
import disk_audit
import mcp_server as mcp
from engine import Partition, VirtualDisk, auto_extend_plan

MB = 1024 * 1024
OLD = time.time() - 30 * 86400


def old_file(p, data=b"x" * 1024):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    os.utime(p, (OLD, OLD))
    return p


with tempfile.TemporaryDirectory() as d:
    d = Path(d).resolve()

    # --- confirm gate is strict boolean true, not truthy ---
    junk = old_file(d / "cache" / "a.tmp")
    for bad in ("true", 1, "yes", None):
        out = core.do_cleanup({"paths": [str(junk)], "confirm": bad})
        assert out.get("error") and junk.exists(), (bad, out)
    print("strict confirm OK")

    # --- relative path / directory / missing file never deleted ---
    out = core.do_cleanup({"paths": ["cache/a.tmp", str(d / "cache"),
                                     str(d / "nope.tmp")], "confirm": True})
    assert out["deleted"] == 0 and junk.exists(), out
    print("relative/dir/missing OK")

    # --- paths as a bare string is rejected, not iterated by character ---
    assert core.do_cleanup({"paths": str(junk),
                            "confirm": True}).get("error")
    assert mcp.cleanup_plan(str(junk)).get("error")
    assert mcp.call_tool("cleanup_execute",
                         {"paths": str(junk), "confirm": True}).get("error")
    assert junk.exists()
    print("type confusion OK")

    # --- symlink-ancestor escape into Documents is blocked ---
    secret = old_file(d / "Documents" / "cache" / "secret.tmp")
    link = d / "linkdir"
    try:
        link.symlink_to(d / "Documents", target_is_directory=True)
        via_link = link / "cache" / "secret.tmp"
        ok, why, _, _ = core.evaluate_cleanup_path(str(via_link))
        assert not ok, (ok, why)
        out = core.do_cleanup({"paths": [str(via_link)], "confirm": True})
        assert out["deleted"] == 0 and secret.exists(), out
        print("link-ancestor escape blocked OK:", why)
    except OSError:
        print("symlink unavailable, skipped link test")

    # --- symlink file itself never deleted ---
    try:
        sl = d / "cache" / "link.tmp"
        sl.symlink_to(junk)
        os.utime(sl, (OLD, OLD), follow_symlinks=False)
        out = core.do_cleanup({"paths": [str(sl)], "confirm": True})
        assert out["deleted"] == 0 and junk.exists(), out
        print("symlink file OK")
    except OSError:
        print("symlink unavailable, skipped")

    # --- old .log outside a cache dir is NOT safe ---
    log = old_file(d / "project" / "audit.log")
    ok, why, _, _ = core.evaluate_cleanup_path(str(log))
    assert not ok, why
    print("log-outside-cache OK:", why)

    # --- scan: overlapping roots deduped, file root rejected ---
    rows, dups, errors, ec, stats = disk_audit.scan(
        [str(d), str(d / "cache")], "quick", 100)
    paths = [r["path"] for r in rows]
    assert len(paths) == len(set(paths)), paths
    try:
        disk_audit.scan([str(junk)], "quick", 100)
        raise AssertionError("file root accepted")
    except ValueError:
        pass
    try:
        disk_audit.scan(str(d), "quick", 100)
        raise AssertionError("string roots accepted")
    except ValueError:
        pass
    print("scan roots OK", stats["file_count"], "files")

    # --- deep mode: same head/tail, different middle != duplicate ---
    big = d / "deep"
    big.mkdir()
    head, tail = b"H" * MB, b"T" * MB
    f1 = big / "f1.bin"; f1.write_bytes(head + b"A" * MB + tail)
    f2 = big / "f2.bin"; f2.write_bytes(head + b"B" * MB + tail)
    f3 = big / "f3.bin"; f3.write_bytes(head + b"A" * MB + tail)
    rows, dups, errors, ec, stats = disk_audit.scan(
        [str(big)], "deep", 1)
    flat = [p for v in dups.values() for p in v]
    assert str(f1) in flat and str(f3) in flat and str(f2) not in flat, dups
    print("deep false-duplicate guard OK", dups)

    # --- FIFO does not hang the scan (POSIX) ---
    if hasattr(os, "mkfifo"):
        os.mkfifo(d / "cache" / "pipe.tmp")
        rows, *_ = disk_audit.scan([str(d / "cache")], "full", 100)
        assert all("pipe" not in r["path"] for r in rows)
        print("fifo skipped OK")

    # --- partition plan validation ---
    parts = [{"name": "C", "size_gb": 100, "used_gb": 90},
             {"name": "D", "size_gb": 300, "used_gb": 200}]
    for bad_amount in (float("nan"), float("inf"), -5, 0, "50", True):
        out = core.do_partition_plan({"parts": parts, "target": "C",
                                      "donor": "D",
                                      "amount_gb": bad_amount})
        assert out.get("error"), (bad_amount, out)
    assert core.do_partition_plan({"parts": parts, "target": "C",
                                   "donor": "C",
                                   "amount_gb": 10}).get("error")
    assert core.do_partition_plan({"parts": parts, "target": "D",
                                   "donor": "C",
                                   "amount_gb": 10}).get("error")
    dup = parts + [{"name": "C", "size_gb": 1, "used_gb": 0}]
    assert core.do_partition_plan({"parts": dup, "target": "C",
                                   "donor": "D",
                                   "amount_gb": 10}).get("error")
    print("partition plan validation OK")

    # --- multi-blocker plan moves right-to-left ---
    plan = auto_extend_plan(
        [{"name": n} for n in ("C", "R1", "R2", "D")], "C", "D", 10)
    assert [o["name"] for o in plan] == ["D", "R2", "R1", "C"], plan
    print("multi-blocker order OK")

    # --- HTTP: token + host gates ---
    srv = ThreadingHTTPServer(("127.0.0.1", 0), core.H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def post(path, body, headers=None):
        req = urllib.request.Request(
            base + path, data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", **(headers or {})},
            method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    # cross-site style POST without token: refused, nothing deleted
    code, _ = post("/api/cleanup", {"confirm": True, "paths": [str(junk)]})
    assert code == 403 and junk.exists(), code
    # evil Host (DNS rebinding): refused even with token
    code, _ = post("/api/cleanup", {"confirm": True, "paths": [str(junk)]},
                   {"X-DM-Token": core.SESSION_TOKEN, "Host": "evil.example"})
    assert code == 403 and junk.exists(), code
    # legitimate page call works
    code, out = post("/api/cleanup", {"confirm": True, "paths": [str(junk)]},
                     {"X-DM-Token": core.SESSION_TOKEN})
    assert code == 200 and out["deleted"] == 1 and not junk.exists(), out
    srv.shutdown()
    print("HTTP token/host gates OK")

# --- engine pre-validation / rollback / refusals ---
with tempfile.TemporaryDirectory() as d:
    img = os.path.join(d, "disk.img")
    vd = VirtualDisk(img, 128).create([
        Partition("C", 1 * MB, 40 * MB, used=25 * MB),
        Partition("Recovery", 41 * MB, 5 * MB, used=2 * MB),
        Partition("D", 46 * MB, 80 * MB, used=40 * MB)])
    h0 = {p.name: vd.payload_hash(p) for p in vd.parts}

    # overlapping move refused BEFORE writing: payloads untouched
    try:
        vd.move("D", 10 * MB)
        raise AssertionError("overlapping move accepted")
    except ValueError:
        pass
    assert all(vd.payload_hash(p) == h0[p.name] for p in vd.parts)
    assert vd._get("D").start == 46 * MB
    print("engine move pre-validation OK")

    # shrink below used refused, state unchanged
    try:
        vd.resize("C", 10 * MB)
        raise AssertionError("shrink below used accepted")
    except ValueError:
        pass
    assert vd._get("C").size == 40 * MB
    print("engine resize guard OK")

    # create refuses overwrite; clone refuses overwrite; device refused
    try:
        VirtualDisk(img, 128).create([Partition("X", 0, MB, used=0)])
        raise AssertionError("overwrite accepted")
    except ValueError:
        pass
    vd.clone_to(os.path.join(d, "clone.img"))
    try:
        vd.clone_to(os.path.join(d, "clone.img"))
        raise AssertionError("clone overwrite accepted")
    except ValueError:
        pass
    try:
        VirtualDisk("/dev/sda", 128)
        raise AssertionError("device path accepted")
    except ValueError:
        pass
    print("engine overwrite/device refusals OK")

    # truncated image: payload_hash raises instead of hanging
    trunc = os.path.join(d, "trunc.img")
    with open(img, "rb") as f, open(trunc, "wb") as g:
        g.write(f.read(10 * MB))
    vd2 = VirtualDisk(trunc, 128)
    vd2.parts = [Partition("C", 1 * MB, 40 * MB, used=25 * MB)]
    try:
        vd2.payload_hash(vd2.parts[0])
        raise AssertionError("truncated hash accepted")
    except OSError:
        pass
    print("engine truncated-image OK")

    # Path objects accepted
    vd3 = VirtualDisk(Path(d) / "p.img", 16).create(
        [Partition("C", 0, 8 * MB, used=MB)])
    assert vd3.check()["ok"]
    print("engine Path support OK")

print("ALL PASS")
