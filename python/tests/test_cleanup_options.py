#!/usr/bin/env python3
"""System cleanup tick-options: catalog + confirm gate + page wiring.

User 2026-12-16: not a modal — system items sit in the scan cleanup
list with tick boxes stating function / permission / consequence;
ticked items clean, unticked are skipped, never forced.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import app
import mcp_server


def test_catalog_complete():
    opts = app.cleanup_options()["options"]
    ids = [o["id"] for o in opts]
    assert "winsxs_resetbase" in ids and "winsxs_cleanup" in ids
    assert "update_cache" in ids and "safe_cache" in ids
    for o in opts:  # every item states function/permission/consequence
        assert o["function"] and o["permission"] and o["consequence"]
        assert o["title"] and o["method"]
    rb = next(o for o in opts if o["id"] == "winsxs_resetbase")
    assert "回滚" in rb["consequence"] and rb["admin"] is True


def test_gate():
    assert "error" in app.do_system_cleanup({"options": ["winsxs_cleanup"]})
    assert "error" in app.do_system_cleanup(
        {"confirm": "true", "options": ["winsxs_cleanup"]})
    assert "error" in app.do_system_cleanup({"confirm": True, "options": []})
    assert "error" in app.do_system_cleanup(
        {"confirm": True, "options": ["nope"]})
    assert "error" in app.do_system_cleanup(
        {"confirm": True, "options": ["safe_cache"]})
    assert "error" in app.do_system_cleanup(
        {"confirm": True, "options": ["system_temp", "system_temp"]})


def test_dry_run_only_ticked():
    out = app.do_system_cleanup({"confirm": True, "dry_run": True,
                                 "options": ["winsxs_resetbase"]})
    assert [r["id"] for r in out["results"]] == ["winsxs_resetbase"]
    assert out["results"][0]["command"][-1] == "/ResetBase"


def test_mcp_sync():
    names = [t["name"] for t in mcp_server.TOOLS]
    assert "system_cleanup_options" in names
    assert "system_cleanup_execute" in names
    out = mcp_server.call_tool("system_cleanup_options", {})
    assert any(o["id"] == "winsxs_resetbase" for o in out["options"])
    out = mcp_server.call_tool("system_cleanup_execute",
                               {"options": ["system_temp"]})
    assert "error" in out  # no confirm -> nothing executed
    out = mcp_server.call_tool("system_cleanup_execute",
                               {"confirm": True, "dry_run": True,
                                "options": ["system_temp"]})
    assert out["results"][0]["id"] == "system_temp"


def test_page_list_tick_not_modal():
    for page in (HERE / "index.html",
                 HERE.parent / "rust" / "src" / "page.html"):
        html = page.read_text(encoding="utf-8")
        assert "sysopt" in html and "系统级清理（勾选才清，没勾跳过）" in html
        assert "功能：" in html and "权限：" in html and "后果：" in html
        assert "/api/system-cleanup" in html
        assert "没勾的系统项已跳过（不强清）" in html
        assert "confirm(`确定清理" not in html  # no modal/confirm popup


if __name__ == "__main__":
    for fn in (test_catalog_complete, test_gate, test_dry_run_only_ticked,
               test_mcp_sync, test_page_list_tick_not_modal):
        fn()
        print("PASS", fn.__name__)
    print("ALL PASS")
