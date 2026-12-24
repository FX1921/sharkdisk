#!/usr/bin/env python3
"""Super cleanup + rogue deep cleanup (user 2026-12-16).

Virtual environment only: temp dirs + injected runner/deleter/killer/
locker providers + virtual_snapshot. Never touches a real machine,
real registry, or real processes (except one spawned sleeper we own).
"""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import app
import mcp_server
import super_cleanup as sc

GATES = {"confirm": True, "super_grant": True, "second_confirm": True,
         "confirm_phrase": "超级清理", "force_kill_processes": True}


def _mk(d, name, data=b"x" * 100):
    p = Path(d) / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return str(p)


def test_gates_strict():
    with tempfile.TemporaryDirectory() as d:
        f = _mk(d, "important.dat")
        for bad in ({}, {"confirm": True},
                    {**GATES, "confirm": "true"},
                    {**GATES, "super_grant": 1},
                    {**GATES, "second_confirm": "yes"},
                    {**GATES, "confirm_phrase": "super"},
                    {**GATES, "confirm_phrase": "超级清理 "}):
            out = sc.do_super_cleanup({**bad, "paths": [f]},
                                      data_dir=d)
            assert "error" in out, bad
            assert Path(f).exists()
        # duplicate / empty / non-list refused
        assert "error" in sc.do_super_cleanup(
            {**GATES, "paths": [f, f]}, data_dir=d)
        assert "error" in sc.do_super_cleanup(
            {**GATES, "paths": []}, data_dir=d)
        assert "error" in sc.do_super_cleanup(
            {**GATES, "paths": f}, data_dir=d)


def test_plan_and_delete_any_classification():
    with tempfile.TemporaryDirectory() as d:
        # A "system-looking" + a documents-looking file: normal cleanup
        # refuses both; super cleanup plan allows, execute deletes.
        f1 = _mk(d, "Windows/System32/fake.dll")
        f2 = _mk(d, "Documents/secret.key")
        plan = sc.super_cleanup_plan([f1, f2, "relative.txt", d], Path(d)/"data")
        assert len(plan["would_delete"]) == 2
        assert len(plan["refused"]) == 2  # relative + directory
        assert all(i["warning"] in ("critical", "high", "normal")
                   for i in plan["would_delete"])
        out = sc.do_super_cleanup({**GATES, "paths": [f1, f2]},
                                  data_dir=Path(d) / "data")
        assert out["deleted"] == 2 and out["freed_bytes"] == 200
        assert not Path(f1).exists() and not Path(f2).exists()
        log = Path(out["log"]).read_text(encoding="utf-8")
        assert "SUPER_BEGIN" in log and "SUPER_DEL" in log


def test_occupied_force_delete_on_spot():
    """Occupied file: deleter fails until locker killed -> deleted now,
    never scheduled for reboot."""
    with tempfile.TemporaryDirectory() as d:
        f = _mk(d, "locked360.dat")
        state = {"killed": False}

        def deleter(path):
            if not state["killed"]:
                raise PermissionError("in use by 360tray")
            os.unlink(path)

        def killer(pid, name):
            state["killed"] = True
            return True, "taskkill /F /T"

        out = sc.do_super_cleanup(
            {**GATES, "paths": [f]}, data_dir=Path(d) / "data",
            deleter=deleter, killer=killer,
            locker_finder=lambda p, plat: [{"pid": 4242,
                                            "name": "360tray.exe"}],
            platform_name="nt", admin_check=lambda: True)
        assert out["deleted"] == 1 and not Path(f).exists()
        assert out["killed_processes"][0]["killed"] is True
        # Without force_kill grant: not killed, honest failure.
        f2 = _mk(d, "locked2.dat")
        state["killed"] = False
        out = sc.do_super_cleanup(
            {**GATES, "force_kill_processes": False, "paths": [f2]},
            data_dir=Path(d) / "data", deleter=deleter, killer=killer,
            locker_finder=lambda p, plat: [{"pid": 4242,
                                            "name": "360tray.exe"}],
            platform_name="posix", admin_check=lambda: True)
        assert out["deleted"] == 0 and Path(f2).exists()
        assert "强删失败" in out["skipped"][0]["why"]


def test_critical_process_refused_and_real_kill():
    ok, why = sc.kill_process(1234, "lsass.exe", platform_name="nt")
    assert not ok and "关键系统进程" in why
    ok, why = sc.kill_process(os.getpid(), "python")
    assert not ok
    # Real: spawn our own sleeper, kill it via the real path.
    proc = subprocess.Popen([sys.executable, "-c",
                             "import time; time.sleep(60)"])
    try:
        ok, why = sc.kill_process(proc.pid, "sleeper")
        assert ok, why
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()


def test_trustedinstaller_takeover_path():
    with tempfile.TemporaryDirectory() as d:
        f = _mk(d, "protected.dll")
        cmds = []

        class R:
            returncode = 0

        def runner(cmd):
            cmds.append(cmd)
            return R()

        calls = {"n": 0}

        def deleter(path):
            calls["n"] += 1
            if calls["n"] < 2:
                raise PermissionError("TrustedInstaller")
            os.unlink(path)

        out = sc.do_super_cleanup(
            {**GATES, "paths": [f]}, data_dir=Path(d) / "data",
            runner=runner, deleter=deleter,
            locker_finder=lambda p, plat: [],
            platform_name="nt", admin_check=lambda: True)
        assert out["deleted"] == 1
        assert any(c[0] == "takeown" for c in cmds)
        assert any(c[0] == "icacls" for c in cmds)
        # Not admin -> needs_elevation, file kept, elevation offered.
        f2 = _mk(d, "protected2.dll")
        calls["n"] = 0
        out = sc.do_super_cleanup(
            {**GATES, "paths": [f2]}, data_dir=Path(d) / "data",
            runner=runner, deleter=deleter,
            locker_finder=lambda p, plat: [],
            platform_name="nt", admin_check=lambda: False)
        assert out["deleted"] == 0 and out["needs_elevation"] is True
        assert Path(f2).exists() and out["elevation_command"]


def test_rogue_scan_virtual_and_cleanup():
    with tempfile.TemporaryDirectory() as d:
        _mk(d, "Program Files/360/360Safe/360tray.exe")
        _mk(d, "Windows/System32/drivers/360Safe.sys")
        _mk(d, "Users/x/.hidden360cache.tmp")
        _mk(d, "keep/normal.txt")
        snap = [
            {"kind": "service", "name": "Q360AMPPL",
             "detail": "360 service"},
            {"kind": "driver", "name": "360Safe",
             "detail": "360 driver"},
            {"kind": "task", "name": "\\360Update",
             "detail": "360tray.exe"},
            {"kind": "startup", "key": r"HKLM\SOFTWARE\Microsoft"
             r"\Windows\CurrentVersion\Run", "name": "360Safetray",
             "detail": "360tray.exe"},
            {"kind": "registry", "key": r"HKLM\SOFTWARE\Microsoft"
             r"\Windows\CurrentVersion\Uninstall\360Safe",
             "name": "360安全卫士", "detail": "Qihoo"},
        ]
        # A supplied virtual snapshot is the complete external-system
        # fixture. The planner must not also enumerate this host's live
        # registry/services and make test results environment-dependent.
        with mock.patch.object(
                sc, "scan_rogue_windows",
                side_effect=AssertionError("live system scan in virtual mode")):
            out = sc.do_rogue_scan({"roots": [d],
                                    "virtual_snapshot": snap})
        kinds = out["by_kind"]
        assert kinds["file"] == 3, out["items"]
        for k in ("service", "driver", "task", "startup", "registry"):
            assert kinds[k] == 1
        assert out["file_count"] == 3 and out["total_bytes"] == 300
        # Dry run: commands listed, nothing executed/deleted.
        plan = sc.do_rogue_cleanup(
            {**GATES, "dry_run": True, "items": out["items"]},
            data_dir=Path(d) / "data", platform_name="nt")
        flat = [c for p in plan["plan"] for c in p["commands"]]
        assert ["sc", "delete", "Q360AMPPL"] in flat
        assert any(c[0] == "schtasks" for c in flat)
        assert any(c[0] == "reg" for c in flat)
        # Execute in virtual env: injected runner records commands.
        cmds = []

        class R:
            returncode = 0

        out2 = sc.do_rogue_cleanup(
            {**GATES, "items": out["items"]},
            runner=lambda c: (cmds.append(c), R())[1],
            data_dir=Path(d) / "data", platform_name="nt",
            admin_check=lambda: True,
            locker_finder=lambda p, plat: [])
        assert len(out2["done"]) == len(out["items"]), out2
        assert not out2["failed"]
        assert not list(Path(d).rglob("*360*.*"))
        assert Path(d, "keep/normal.txt").exists()
        log = Path(out2["log"]).read_text(encoding="utf-8")
        assert "ROGUE_BEGIN" in log and "ROGUE_END" in log
        # Gate: no phrase -> nothing executed.
        out3 = sc.do_rogue_cleanup(
            {**GATES, "confirm_phrase": "x", "items": snap},
            runner=lambda c: R(), data_dir=Path(d) / "data",
            platform_name="nt")
        assert "error" in out3


def test_mcp_and_page_and_routes():
    names = [t["name"] for t in mcp_server.TOOLS]
    for n in ("super_cleanup_plan", "super_cleanup_execute",
              "rogue_scan", "rogue_cleanup_execute"):
        assert n in names
    out = mcp_server.call_tool("super_cleanup_execute",
                               {"paths": ["/tmp/x"]})
    assert "error" in out  # super gate, nothing deleted
    out = mcp_server.call_tool("rogue_cleanup_execute",
                               {"items": [{"kind": "service",
                                           "name": "x"}]})
    assert "error" in out
    with tempfile.TemporaryDirectory() as d:
        f = _mk(d, "360residue.dat")
        out = mcp_server.call_tool("rogue_scan", {"roots": [d]})
        assert out["file_count"] == 1
        out = mcp_server.call_tool("super_cleanup_plan",
                                   {"paths": [f]})
        assert len(out["would_delete"]) == 1 and Path(f).exists()
    page = (HERE / "index.html").read_text(encoding="utf-8")
    rust_page = (HERE.parent / "rust/src/page.html").read_text(
        encoding="utf-8")
    assert page == rust_page  # editions byte-identical
    for needle in ("tab-super", "超级清理", "授予最高权限",
                   "强制关闭占用进程", "二次确认", "superPhrase",
                   "软件深度清理（全部已装软件）", "swScan", "swExec",
                   "/api/installed-software", "/api/software-cleanup",
                   "rogueScan", "rogueExec",
                   "/api/super-cleanup", "/api/rogue-scan",
                   "/api/rogue-cleanup", "background:#ffffff"):
        assert needle in page, needle
    # warn modal outside scan section (usable from super tab)
    assert page.index('id="warnBg"') > page.index('id="tab-part"')
    # routes wired in app.py
    src = (HERE / "app.py").read_text(encoding="utf-8")
    for r in ("/api/super-cleanup", "/api/super-cleanup/plan",
              "/api/super-cleanup/elevate", "/api/rogue-scan",
              "/api/rogue-cleanup",
              "/api/installed-software", "/api/software-cleanup"):
        assert r in src, r


def test_installed_software_tick_cleanup():
    r = sc.do_installed_software({"virtual_snapshot": [
        {"name": "Foo App", "publisher": "FooCorp"}, {"name": "Bar"}]})
    assert r["count"] == 2
    assert sc.safe_install_dir(r"C:\Program Files") == ""
    assert sc.safe_install_dir(r"C:\Program Files\FooApp")
    body = {"confirm": True, "super_grant": True,
            "second_confirm": True, "confirm_phrase": "超级清理",
            "dry_run": True,
            "software": [{"name": "Foo App", "publisher": "FooCorp",
                          "install_location": r"C:\Program Files\FooApp",
                          "registry_key": r"HKLM\SOFTWARE\Uninstall\Foo"}],
            "virtual_snapshot": [
                {"kind": "service", "name": "FooSvc",
                 "detail": "FooCorp service"},
                {"kind": "registry", "key": r"HKLM\Uninstall\Other",
                 "name": "Other Foo"}]}
    r = sc.do_software_cleanup(body)
    assert r.get("dry_run"), r
    kinds = [p["item"]["kind"] for p in r["plan"]]
    assert "service" in kinds and kinds.count("registry") == 1, kinds
    assert "error" in sc.do_software_cleanup({"software": [{"name": "x"}]})
    assert "error" in sc.do_software_cleanup({**body, "software": []})


if __name__ == "__main__":
    test_gates_strict()
    test_plan_and_delete_any_classification()
    test_occupied_force_delete_on_spot()
    test_critical_process_refused_and_real_kill()
    test_trustedinstaller_takeover_path()
    test_rogue_scan_virtual_and_cleanup()
    test_mcp_and_page_and_routes()
    test_installed_software_tick_cleanup()
    print("test_super_cleanup: ALL PASS")
