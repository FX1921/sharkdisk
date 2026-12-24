#!/usr/bin/env python3
"""Fine-scan detail page (user 2026-12-16):
1) scan lists concrete files to tick for deletion, with category
   filter + path search;
2) ticking an important / undecided file pops a warning stating what
   the file is and the consequence, tells the user not to tick it,
   and auto-unticks (backend still refuses to delete it);
3) ticking WinSxS backup cleanup (ResetBase) = authorizing it, with
   its own confirm modal; it is excluded from select-all.
Both editions share the identical page.
"""
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import app


def test_page_detail_and_warning():
    pages = [(HERE / "index.html").read_text(encoding="utf-8"),
             (HERE.parent / "rust" / "src" / "page.html").read_text(
                 encoding="utf-8")]
    assert pages[0] == pages[1]  # two editions, identical page
    html = pages[0]
    # 1) concrete file list + filter/search
    for s in ("细扫结果：逐个文件勾选要删的", "catFilter", "pathSearch",
              "renderRows", "catSummary", "重要·不要删", "待确认"):
        assert s in html, s
    # 2) important tick -> warning popup, consequence, auto-untick
    for s in ("warnImportant", "这个文件重要，不要勾选", "删了的后果",
              "已自动取消勾选", "知道了，不勾它", "consequence(x)"):
        assert s in html, s
    assert "disabled" not in html.split("function renderRows")[1].split(
        "async function scan")[0]  # rows tickable so the warning can fire
    # flow: auto-tick unimportant, user adjusts, terms below
    for s in ("软件已自动识别并勾选不重要的文件，你可以自己增减勾选",
              "勾到特别重要的文件会弹窗警告，请谨慎处理",
              "特别重要，谨慎处理，不要勾选",
              "4. 系统级清理（勾选才清，没勾跳过）",
              "像注册条款一样逐项看", "本次扫描未发现",
              "需${esc(o.permission)}"):
        assert s in html, s
    assert html.index('id="rows"') < html.index('id="sysOpts"')  # terms below list
    # permission gate: file tick never auto-grants, grant is separate
    for s in ("pendingPerms", "没勾权限不清",
              "必须在这里勾选授予对应权限才能清理",
              "全选只勾不重要文件，不授予任何系统权限",
              "未授予权限，未清理", "确认授予权限，勾选清理"):
        assert s in html, s
    assert "syncSys" not in html and "syncRows" not in html
    # 3) WinSxS tick = authorization; ResetBase modal + not in select-all
    for s in ("勾选 = 授予权限并授权清理这一项", "授权清理 WinSxS 旧组件备份",
              "确认授予权限，勾选清理", "取消勾选",
              "授予 ResetBase 权限并授权清理 WinSxS 旧组件备份"):
        assert s in html, s


def test_scan_rows_are_concrete_files():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "cache").mkdir()
        (root / "cache" / "old.tmp").write_bytes(b"x" * 10)
        (root / "keep.docx").write_bytes(b"y" * 20)
        out = app.do_scan({"roots": [td], "mode": "quick"})
        assert "error" not in out, out
        paths = {r["path"] for r in out["rows"]}
        assert str(root / "keep.docx") in paths
        for r in out["rows"]:  # every listed item is a concrete file
            assert r["path"] and r["verdict"] and r["reason"]
            assert isinstance(r["size"], int)
        assert out["by_verdict"]  # category summary source


def test_backend_still_refuses_important():
    with tempfile.TemporaryDirectory() as td:
        doc = Path(td) / "important.docx"
        doc.write_bytes(b"data")
        out = app.do_cleanup({"confirm": True, "paths": [str(doc)]})
        assert out["deleted"] == 0 and doc.exists()
        assert out["skipped"] and "不删" in out["skipped"][0]["why"]


if __name__ == "__main__":
    for fn in (test_page_detail_and_warning,
               test_scan_rows_are_concrete_files,
               test_backend_still_refuses_important):
        fn()
        print("PASS", fn.__name__)
    print("ALL PASS")
