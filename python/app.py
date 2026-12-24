#!/usr/bin/env python3
"""SharkDisk — one clickable page for scan / cleanup / health / partition.

Double-click (or `python app.py`) and a browser page opens. No command line
needed for any feature. Stdlib only.

Safety (hardened 2026-12-16):
  - Scan is read-only; importance classification comes from disk_audit.py.
  - Cleanup deletes ONLY files that pass evaluate_cleanup_path() at delete
    time: absolute path, regular file, not a symlink/junction, real target
    identical to the given path (no link-ancestor escape into Documents),
    and re-classified SAFE_CACHE_CANDIDATE. confirm must be boolean true.
    Every deletion/skip/failure is logged with a timestamp.
  - KEEP / KEEP_NEVER_TOUCH / SYSTEM_RESERVED can never be deleted by
    normal cleanup. Super cleanup (super_cleanup.py) can delete ANY
    ticked file, but only with tick + super_grant + second_confirm +
    typed phrase; occupied files are force-deleted on the spot by
    killing locking processes (critical OS processes refused), never
    scheduled for reboot. Rogue deep cleanup scans disk+registry+
    services/drivers/tasks/startup and force-uninstalls ticked items.
  - Partition section reads the real layout, generates byte-exact
    plans with safety gates, and writes a PE execution package;
    execution itself runs in WinPE after an explicit user restart.
  - Binds 127.0.0.1 only, and every /api/ call needs the per-session token
    embedded in the page (blocks cross-site POSTs / DNS-rebinding pages
    from driving cleanup), plus Host/Origin checks and a body size cap.
  - One scan/cleanup at a time (lock); concurrent calls get a busy error
    instead of racing deletions.
"""
import hmac, json, math, os, secrets, shutil, stat, string, subprocess, sys
import threading, time, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import disk_audit
import health_pro
import partition_real
import software_icon
import super_cleanup
from engine import auto_extend_plan
from hidden_process import run_hidden

DATA = HERE / "sharkdisk-data"
PORT = 8765
MAX_ROWS = 1000
MAX_PATHS = 10000
MAX_BODY = 5 * 1024 * 1024
LOG_MAX_BYTES = 5 * 1024 * 1024
SESSION_TOKEN = secrets.token_urlsafe(32)
_OP_LOCK = threading.Lock()
_SURFACE_JOBS = health_pro.SurfaceJobManager()



# --- Settings (persisted) + operation log viewer ---
DEFAULT_SETTINGS = {
    "default_scan_mode": "quick",       # quick|deep|full
    "default_expand_gb": 50,            # 1..1000
    "auto_health": False,               # run health check when tab opens
    "show_system_components": True,     # super list shows system components
    "confirm_cleanup": True,            # ask before normal cleanup
    "log_tail_lines": 200,              # 20..2000
}

def _validate_settings(raw):
    if not isinstance(raw, dict):
        raise ValueError("settings must be an object")
    out = dict(DEFAULT_SETTINGS)
    mode = raw.get("default_scan_mode", out["default_scan_mode"])
    if mode not in ("quick", "deep", "full"):
        raise ValueError("default_scan_mode 不对")
    out["default_scan_mode"] = mode
    gb = raw.get("default_expand_gb", out["default_expand_gb"])
    if isinstance(gb, bool) or not isinstance(gb, (int, float)) or not (1 <= gb <= 1000):
        raise ValueError("default_expand_gb 须在 1-1000")
    out["default_expand_gb"] = int(gb)
    for k in ("auto_health", "show_system_components", "confirm_cleanup"):
        v = raw.get(k, out[k])
        if not isinstance(v, bool):
            raise ValueError(k + " 须为 true/false")
        out[k] = v
    n = raw.get("log_tail_lines", out["log_tail_lines"])
    if isinstance(n, bool) or not isinstance(n, (int, float)) or not (20 <= n <= 2000):
        raise ValueError("log_tail_lines 须在 20-2000")
    out["log_tail_lines"] = int(n)
    return out

def load_settings():
    try:
        raw = json.loads((DATA / "settings.json").read_text(encoding="utf-8"))
        return _validate_settings(raw)
    except Exception:
        return dict(DEFAULT_SETTINGS)

def do_settings_get():
    return {"settings": load_settings(), "path": str(DATA / "settings.json")}

def do_settings_save(body):
    try:
        settings = _validate_settings(body.get("settings"))
    except (ValueError, AttributeError) as e:
        return {"error": str(e)}
    DATA.mkdir(parents=True, exist_ok=True)
    tmp = DATA / "settings.json.tmp"
    tmp.write_text(json.dumps(settings, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(DATA / "settings.json")
    return {"ok": True, "settings": settings, "path": str(DATA / "settings.json")}

LOG_FILES = ("cleanup.log", "super-cleanup.log", "rogue-cleanup.log",
             "operation.log", "cleanup.log.1", "super-cleanup.log.1",
             "rogue-cleanup.log.1")

def do_logs():
    tail = load_settings()["log_tail_lines"]
    files = []
    for name in LOG_FILES:
        f = DATA / name
        if not f.is_file():
            continue
        try:
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
            st = f.stat()
            files.append({"name": name, "path": str(f), "bytes": st.st_size,
                          "modified": int(st.st_mtime), "total_lines": len(lines),
                          "lines": lines[-tail:]})
        except OSError as e:
            files.append({"name": name, "path": str(f), "error": str(e), "lines": []})
    return {"files": files, "data_dir": str(DATA), "tail_lines": tail}

def drives():
    out = []
    if os.name == "nt":
        roots = [f"{c}:\\" for c in string.ascii_uppercase
                 if Path(f"{c}:\\").exists()]
    else:
        roots = ["/", str(Path.home())]
    for r in roots:
        try:
            u = shutil.disk_usage(r)
            out.append({"root": r, "total": u.total, "used": u.used,
                        "free": u.free})
        except OSError:
            pass
    return out


def _str_list(value, field, max_items=MAX_PATHS):
    if isinstance(value, (str, bytes)) or not isinstance(value, list):
        raise ValueError(f"{field} must be a list of strings")
    if len(value) > max_items:
        raise ValueError(f"{field} has too many items (max {max_items})")
    for v in value:
        if not isinstance(v, str) or not v:
            raise ValueError(f"{field} must contain non-empty strings")
    return value


def do_scan(body):
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    try:
        roots = _str_list(body.get("roots", []), "roots", 64)
    except ValueError as e:
        return {"error": str(e)}
    if not roots:
        return {"error": "请选择要扫描的磁盘或文件夹"}
    mode = body.get("mode", "quick")
    if mode not in ("quick", "deep", "full"):
        return {"error": "扫描方式不对"}
    if not _OP_LOCK.acquire(blocking=False):
        return {"error": "已有扫描/清理在进行，等它完成再试"}
    try:
        rows, dups, errors, error_count, stats = disk_audit.scan(
            roots, mode, 100, row_limit=MAX_ROWS, exclude_dirs=[DATA])
    except ValueError as e:
        return {"error": str(e)}
    finally:
        _OP_LOCK.release()
    rows.sort(key=lambda r: (r["verdict"] != "SAFE_CACHE_CANDIDATE",
                             -r["size"]))
    listed = rows[:MAX_ROWS]
    by = stats["by_verdict"]
    safe = by.get("SAFE_CACHE_CANDIDATE", [0, 0])
    return {
        "mode": mode, "roots": roots, "file_count": stats["file_count"],
        "total_bytes": stats["total_bytes"], "error_count": error_count,
        "by_verdict": {k: {"count": v[0], "bytes": v[1]}
                       for k, v in sorted(by.items())},
        "duplicate_groups": len(dups),
        "rows": listed, "listed": len(listed),
        "safe_count": safe[0], "safe_bytes": safe[1],
    }


def evaluate_cleanup_path(raw, now=None):
    """Single source of truth for 'may this path be deleted / would it be'.
    Returns (ok, verdict_or_reason, size, mtime_ns)."""
    now = time.time() if now is None else now
    if not isinstance(raw, str) or not raw:
        return False, "路径格式不对", 0, 0
    p = Path(raw)
    if not p.is_absolute():
        return False, "只接受绝对路径", 0, 0
    try:
        st = p.lstat()
    except OSError as e:
        return False, f"读不到文件: {e}", 0, 0
    if disk_audit.is_reparse(p) or stat.S_ISLNK(st.st_mode):
        return False, "链接/junction，不删", 0, 0
    if not stat.S_ISREG(st.st_mode):
        return False, "不是普通文件（目录/设备/管道），不删", 0, 0
    # Link-ancestor escape: C:\link\cache\old.tmp where link -> Documents
    # classifies SAFE by its alias but deletes inside Documents. Require
    # the real target to be the path itself (case-insensitive on Windows).
    try:
        resolved = p.resolve()
    except OSError as e:
        return False, f"路径解析失败: {e}", 0, 0
    if os.path.normcase(str(resolved)) != os.path.normcase(
            os.path.normpath(raw)):
        return False, "路径经过链接/junction 跳转，不删", 0, 0
    age = (now - st.st_mtime) / 86400
    verdict, _ = disk_audit.classify(resolved, st.st_size, age)
    if verdict != "SAFE_CACHE_CANDIDATE":
        return False, f"分类 {verdict}，不删", st.st_size, st.st_mtime_ns
    return True, verdict, st.st_size, st.st_mtime_ns


def _rotate_log(log):
    try:
        if log.exists() and log.stat().st_size > LOG_MAX_BYTES:
            log.replace(log.with_suffix(".log.1"))
    except OSError:
        pass


def do_cleanup(body):
    """Delete only ticked files that still pass every safety check."""
    if not isinstance(body, dict) or body.get("confirm") is not True:
        return {"error": "未确认（confirm 必须为 true），未删除任何文件"}
    try:
        paths = _str_list(body.get("paths", []), "paths")
    except ValueError as e:
        return {"error": str(e)}
    if not _OP_LOCK.acquire(blocking=False):
        return {"error": "已有扫描/清理在进行，等它完成再试"}
    try:
        DATA.mkdir(exist_ok=True)
        log = DATA / "cleanup.log"
        _rotate_log(log)
        deleted, freed, skipped = 0, 0, []
        now = time.time()
        with log.open("a", encoding="utf-8", errors="replace") as lf:
            def note(kind, detail, raw):
                # JSON-escape the path: newlines in filenames cannot forge
                # extra log lines.
                lf.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {kind} "
                         f"{detail} {json.dumps(raw, ensure_ascii=False)}\n")
            for raw in paths:
                ok, why, size, mtime_ns = evaluate_cleanup_path(raw, now)
                if not ok:
                    skipped.append({"path": raw, "why": why})
                    note("SKIP", why, raw)
                    continue
                p = Path(raw)
                try:
                    # Re-stat immediately before unlink: if the file was
                    # swapped/changed since evaluation, skip it (TOCTOU).
                    st = p.lstat()
                    if st.st_size != size or st.st_mtime_ns != mtime_ns \
                            or disk_audit.is_reparse(p):
                        skipped.append({"path": raw,
                                        "why": "文件刚被改动/替换，跳过"})
                        note("SKIP", "changed-before-unlink", raw)
                        continue
                    p.unlink()
                    deleted += 1
                    freed += size
                    note("DEL", size, raw)
                except OSError as e:
                    # Locked/in-use files land here: skip, never force.
                    skipped.append({"path": raw, "why": str(e)})
                    note("FAIL", e, raw)
            lf.flush()
            os.fsync(lf.fileno())
        return {"deleted": deleted, "freed_bytes": freed,
                "skipped": skipped, "log": str(log)}
    finally:
        _OP_LOCK.release()


# --- System cleanup options (user 2026-12-16) ---------------------------
# Every cleanup the page/MCP can trigger is an explicit option the user
# ticks in a modal that states, per item: what it does (function), what
# permission it needs, and what the consequence is. Nothing runs unless
# its id is ticked AND confirm is boolean true. System junk is cleaned
# only through system mechanisms, never by hand-deleting files.
CLEANUP_OPTIONS = [
 {"id":"safe_cache","title":"不重要缓存文件（勾选的）","verdicts":["SAFE_CACHE_CANDIDATE"],
  "function":"删除扫描后勾选的不重要缓存/日志/临时文件，删前逐个复核分类",
  "permission":"普通用户权限（删自己目录下的文件）",
  "consequence":"缓存类文件删了程序会重建/重下，不影响文档和账号数据；不可恢复",
  "method":"逐文件删除（仅 SAFE_CACHE_CANDIDATE）","admin":False,"command":None},
 {"id":"update_cache","title":"Windows 更新下载缓存","verdicts":["SYSTEM_JUNK_UPDATE_CACHE"],
  "function":"清 Windows 更新已下载的安装包缓存和传递优化缓存",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"已装更新不受影响；未装完的更新可能要重新下载",
  "method":"磁盘清理 / Delete-DeliveryOptimizationCache","admin":True,
  "command":["powershell","-WindowStyle","Hidden","-NoProfile","-NonInteractive","-Command","Delete-DeliveryOptimizationCache -Force"]},
 {"id":"winsxs_cleanup","title":"WinSxS 组件清理","verdicts":["SYSTEM_JUNK_WINSXS_DISM_ONLY"],
  "function":"DISM 清理已被新版本取代的旧系统组件",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"保留最近更新的卸载回滚能力；清理后旧组件不可恢复",
  "method":"DISM /Online /Cleanup-Image /StartComponentCleanup","admin":True,
  "command":["DISM","/Online","/Cleanup-Image","/StartComponentCleanup"]},
 {"id":"winsxs_resetbase","title":"WinSxS 深度清理 ResetBase","verdicts":["SYSTEM_JUNK_WINSXS_DISM_ONLY"],
  "function":"DISM ResetBase：删全部旧组件备份，腾空间最多",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"⚠️ 失去已装更新的卸载/回滚能力，更新出问题只能重装或等新更新；不可恢复",
  "method":"DISM /Online /Cleanup-Image /StartComponentCleanup /ResetBase","admin":True,
  "command":["DISM","/Online","/Cleanup-Image","/StartComponentCleanup","/ResetBase"]},
 {"id":"system_temp","title":"Windows 临时文件","verdicts":["SYSTEM_JUNK_TEMP"],
  "function":"清 C:\\Windows\\Temp 等系统临时文件",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"正在运行的安装程序可能受影响，建议关掉安装程序再清；不可恢复",
  "method":"磁盘清理 / 存储感知","admin":True,
  "command":["cleanmgr","/verylowdisk"]},
 {"id":"system_logs","title":"系统日志","verdicts":["SYSTEM_JUNK_LOG"],
  "function":"清系统更新/安装/事件日志",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"失去排障用的历史日志记录；不影响系统运行；不可恢复",
  "method":"磁盘清理 / 事件查看器清理","admin":True,
  "command":["cleanmgr","/verylowdisk"]},
 {"id":"error_reports","title":"错误报告与崩溃转储","verdicts":["SYSTEM_JUNK_ERROR_REPORT"],
  "function":"清 WER 错误报告、minidump 崩溃转储",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"失去崩溃排障材料；不影响系统运行；不可恢复",
  "method":"磁盘清理「Windows 错误报告」","admin":True,
  "command":["cleanmgr","/verylowdisk"]},
 {"id":"defender_history","title":"Defender 扫描历史","verdicts":["SYSTEM_JUNK_DEFENDER_HISTORY"],
  "function":"清 Defender 历史扫描记录",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"失去历史威胁/扫描记录；防护本身不受影响",
  "method":"磁盘清理 / Defender 设置","admin":True,
  "command":["cleanmgr","/verylowdisk"]},
 {"id":"prefetch","title":"预读缓存 Prefetch","verdicts":["SYSTEM_JUNK_PREFETCH"],
  "function":"清程序启动预读缓存",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"常用程序下次启动稍慢，之后自动重建",
  "method":"磁盘清理","admin":True,"command":["cleanmgr","/verylowdisk"]},
 {"id":"recycle_bin","title":"清空回收站","verdicts":["SYSTEM_JUNK_RECYCLE_BIN"],
  "function":"永久删除回收站里全部文件",
  "permission":"普通用户权限",
  "consequence":"⚠️ 回收站文件彻底删除，不可恢复",
  "method":"Clear-RecycleBin","admin":False,
  "command":["powershell","-WindowStyle","Hidden","-NoProfile","-NonInteractive","-Command","Clear-RecycleBin -Force -ErrorAction SilentlyContinue"]},
 {"id":"old_windows","title":"旧系统/升级残留","verdicts":["SYSTEM_JUNK_OLD_WINDOWS"],
  "function":"删 Windows.old 等升级残留和旧系统备份",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"⚠️ 不能再回退到升级前的旧系统版本；不可恢复",
  "method":"磁盘清理「以前的 Windows 安装」","admin":True,
  "command":["cleanmgr","/verylowdisk"]},
 {"id":"driver_store","title":"旧驱动包（驱动库）","verdicts":["SYSTEM_JUNK_DRIVER_STORE"],
  "function":"用 pnputil 列出驱动库旧驱动包（只列不自动删，删哪个要人工定）",
  "permission":"管理员权限（UAC 提权）",
  "consequence":"删错驱动包可能导致设备无驱动；本项只生成清单不删除",
  "method":"pnputil /enum-drivers（只读清单）","admin":True,
  "command":["pnputil","/enum-drivers"]},
]
_OPTIONS_BY_ID = {o["id"]: o for o in CLEANUP_OPTIONS}

def cleanup_options():
    """Catalog for the modal / MCP: function, permission, consequence."""
    return {"options": [{k: o[k] for k in
            ("id","title","function","permission","consequence","method","admin","verdicts")}
            for o in CLEANUP_OPTIONS]}

def do_system_cleanup(body, runner=None):
    """Run ONLY ticked system-cleanup options, via system mechanisms.
    Gate: confirm boolean true + options = non-empty list of known ids
    (safe_cache excluded: that path is do_cleanup with ticked paths).
    dry_run=true returns the exact commands without running them."""
    if not isinstance(body, dict) or body.get("confirm") is not True:
        return {"error": "未确认（confirm 必须为 true），未执行任何清理"}
    try:
        ids = _str_list(body.get("options", []), "options", 32)
    except ValueError as e:
        return {"error": str(e)}
    if not ids:
        return {"error": "没勾选任何清理项，未执行"}
    unknown = [i for i in ids if i not in _OPTIONS_BY_ID or i == "safe_cache"]
    if unknown:
        return {"error": f"未知清理项 {unknown}，未执行"}
    if len(set(ids)) != len(ids):
        return {"error": "清理项重复，未执行"}
    dry = body.get("dry_run") is True
    if not _OP_LOCK.acquire(blocking=False):
        return {"error": "已有扫描/清理在进行，等它完成再试"}
    try:
        results = []
        for i in ids:
            o = _OPTIONS_BY_ID[i]
            if dry:
                results.append({"id": i, "title": o["title"], "dry_run": True,
                                "command": o["command"], "admin": o["admin"]})
                continue
            if os.name != "nt":
                results.append({"id": i, "title": o["title"], "ok": False,
                                "why": "系统级清理只支持 Windows，未执行"})
                continue
            run = runner or (lambda cmd: run_hidden(
                cmd, capture_output=True, text=True, timeout=3600))
            try:
                r = run(o["command"])
                results.append({"id": i, "title": o["title"],
                                "ok": r.returncode == 0,
                                "returncode": r.returncode,
                                "output": (r.stdout or "")[-2000:]})
            except Exception as e:
                results.append({"id": i, "title": o["title"], "ok": False,
                                "why": str(e)})
        return {"results": results, "dry_run": dry}
    finally:
        _OP_LOCK.release()


def do_super_cleanup(body):
    return super_cleanup.do_super_cleanup(body, data_dir=DATA,
                                          lock=_OP_LOCK)


def do_super_plan(body):
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    return super_cleanup.super_cleanup_plan(body.get("paths"), DATA)


def do_elevate(body):
    return super_cleanup.do_elevate(body)


def do_rogue_scan(body):
    return super_cleanup.do_rogue_scan(body)


def do_rogue_cleanup(body):
    return super_cleanup.do_rogue_cleanup(body, data_dir=DATA,
                                          lock=_OP_LOCK)


def do_installed_software(body):
    return super_cleanup.do_installed_software(body)


def do_software_cleanup(body):
    return super_cleanup.do_software_cleanup(body, data_dir=DATA,
                                             lock=_OP_LOCK)



def do_partition_plan_virtual(body):
    """MCP/agent plan against a supplied layout (no disk touched)."""
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    parts = body.get("parts")
    if not isinstance(parts, list) or not (2 <= len(parts) <= 32):
        return {"error": "分区列表不对（至少 2 个）"}
    names = []
    for p in parts:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) \
                or not p["name"]:
            return {"error": "分区名称不对"}
        for k in ("size_gb", "used_gb"):
            v = p.get(k)
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(v) or v < 0:
                return {"error": f"{p['name']} 的 {k} 不对"}
        if p["used_gb"] > p["size_gb"]:
            return {"error": f"{p['name']} 已用大于总大小"}
        names.append(p["name"])
    if len(set(names)) != len(names):
        return {"error": "分区名称重复"}
    target, donor = body.get("target"), body.get("donor")
    if target not in names or donor not in names:
        return {"error": "目标/供体分区不存在"}
    if target == donor:
        return {"error": "目标和供体不能是同一个分区"}
    if names.index(donor) < names.index(target):
        return {"error": "供体要在目标右边"}
    amount = body.get("amount_gb")
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) \
            or not math.isfinite(amount) or amount <= 0:
        return {"error": "扩容大小要大于 0"}
    donor_p = parts[names.index(donor)]
    if donor_p["size_gb"] - donor_p["used_gb"] - 1 < amount:
        return {"error": f"{donor} 空闲不够（需留 1GB 余量）"}
    try:
        ops = auto_extend_plan([{"name": n} for n in names],
                               target, donor, amount)
    except ValueError as e:
        return {"error": str(e)}
    return {"ops": [{"op": o["op"], "name": o["name"],
                     "amount_gb": o["amount"]} for o in ops]}


def _layout_dict(disk):
    d = disk.to_dict()
    for part in d["partitions"]:
        part["ref"] = next((q.ref for q in disk.partitions
                            if q.number == part["number"]), "")
        part["size_gb"] = round(part["size"] / 1e9, 2)
        part["used_gb"] = (round(part["used_bytes"] / 1e9, 2)
                           if part.get("used_bytes") is not None else None)
    return d


_LAYOUT_CACHE = {"at": 0.0, "disks": None}


def _cached_layout():
    if _LAYOUT_CACHE["disks"] is not None and \
            time.time() - _LAYOUT_CACHE["at"] < 60:
        return _LAYOUT_CACHE["disks"]
    disks = partition_real.read_real_layout()
    _LAYOUT_CACHE.update(at=time.time(), disks=disks)
    return disks


def do_partition_layout():
    """Real machine layout (read-only PowerShell inventory)."""
    if os.name != "nt":
        return {"error": "分区布局读取只支持 Windows 真机", "disks": []}
    try:
        disks = _cached_layout()
    except Exception as e:
        return {"error": f"读真机分区布局失败：{e}", "disks": []}
    return {"disks": [_layout_dict(d) for d in disks]}


def _real_plan(body):
    """Byte-exact extend plan against the real disk, with gate list."""
    disks = _cached_layout()
    num = body.get("disk_number")
    disk = next((d for d in disks if d.number == num), None)
    if disk is None:
        raise partition_real.PlanError("磁盘不存在，刷新布局再试")
    amount = body.get("amount_gb")
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) \
            or not math.isfinite(amount) or amount <= 0:
        raise partition_real.PlanError("扩容大小要大于 0")
    plan = partition_real.plan_extend(
        disk, body.get("target"), body.get("donor"),
        int(amount * 1000 ** 3))
    gates = partition_real.check_gates(
        plan, disk, confirm=body.get("confirm") is True,
        backup_verified=body.get("backup_verified") is True,
        clean_shutdown_confirmed=body.get("clean_shutdown") is True)
    return disk, plan, gates


def do_partition_plan(body):
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    if os.name != "nt":
        return {"error": "分区计划只支持 Windows 真机"}
    try:
        disk, plan, gates = _real_plan(body)
    except Exception as e:
        return {"error": str(e)}
    op_cn = {"shrink_left": "缩小并右移", "move": "移动",
             "extend_right": "扩容", "shrink_right": "缩小",
             "extend_left": "向左扩容"}
    return {
        "plan_id": plan["plan_id"], "disk_number": disk.number,
        "ops": [{"op": op_cn.get(o["op"], o["op"]), "name": o["ref"],
                 "amount_gb": round(abs(o["to_size"] - o["from_size"]) / 1e9, 2)
                 if o["op"] != "move" else round(o["to_size"] / 1e9, 2)}
                for o in plan["ops"]],
        "warnings": plan.get("warnings", []),
        "gate_failures": gates,
        "note": "计划已按真机布局生成并校验。确认备份后点「准备 PE 执行」，"
                "重启进入 PE 自动执行（断电可续跑、可回滚）。",
    }


def do_partition_prepare_pe(body):
    """Write the PE execution package after all gates pass.

    Writes plan.json + diskpart script + BCD boot commands + steps into
    sharkdisk-data/pe-package/. It does NOT reboot or edit BCD itself:
    the final restart is the user's explicit click in Windows, so a
    misclick here can never move partitions on its own.
    """
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    if body.get("confirm_phrase") != "执行分区":
        return {"error": "确认短语不对：必须亲手输入「执行分区」"}
    if os.name != "nt":
        return {"error": "PE 执行包只支持 Windows 真机"}
    try:
        disk, plan, gates = _real_plan({**body, "confirm": True})
    except Exception as e:
        return {"error": str(e)}
    if gates:
        return {"error": "安全门未通过：" + "；".join(gates),
                "gate_failures": gates}
    pkg = DATA / "pe-package"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "plan.json").write_text(
        json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    (pkg / "diskpart-fs.txt").write_text(
        partition_real.diskpart_fs_script(plan, disk.number),
        encoding="utf-8")
    boot = partition_real.prepare_pe_boot()
    (pkg / "pe-boot-commands.json").write_text(
        json.dumps(boot, ensure_ascii=False, indent=2), encoding="utf-8")
    (pkg / "README.txt").write_text(
        "SharkDisk PE 执行包\n"
        f"计划 {plan['plan_id']}：把 {plan['donor']} 的 "
        f"{plan['amount'] / 1e9:.1f} GB 扩给 {plan['target']}\n"
        "1. 确认重要数据已备份，关闭快速启动，完全关机再开机。\n"
        "2. 用制作好的 SharkDisk PE 启动盘/U盘启动（或按 "
        "pe-boot-commands.json 设置一次性 PE 启动）。\n"
        "3. PE 里运行 pe_executor.py execute --plan plan.json，"
        "执行器会再验磁盘身份/备份门，断电重启后自动续跑。\n"
        "4. 完成后正常重启回 Windows，检查分区大小。\n",
        encoding="utf-8")
    return {"ok": True, "package": str(pkg), "plan_id": plan["plan_id"],
            "note": "PE 执行包已生成。重启进入 PE 后自动按计划执行；"
                    "执行前会再验磁盘身份，断电可续跑。"}


# --- Partition feature dialogs: plan-only endpoint (never executes) ---
_FEATURE_PLANS = {
 "adjust": ("调整/移动分区", "按所选操作生成字节级计划，执行走 PE 执行器并复验磁盘身份"),
 "split": ("切割分区", "在目标分区尾部拆出新分区，先缩文件系统再建新分区表项"),
 "merge": ("合并分区", "相邻分区合并：先备份被并分区数据，再扩目标文件系统"),
 "clone": ("克隆磁盘", "逐块复制并校验哈希，目标盘原数据会被覆盖"),
 "migrate": ("迁移系统", "系统分区+ESP 一并迁移并重建 BCD 启动项"),
 "free": ("释放空间", "压缩文件系统释放未分配空间，不移动分区起点"),
 "check": ("检测分区", "只读检查不改磁盘；修复模式需重启由 Windows 执行"),
 "quick": ("快速分区", "初始化分区表并按模板创建分区，原数据全部清除"),
 "allocate": ("分配空闲空间", "供体缩小、中间分区移动、目标扩容（同扩盘计划）"),
 "hide": ("隐藏分区", "改分区属性/盘符，不动数据区"),
 "dup": ("重复文件查找", "大小→头尾采样→全 SHA-256 三段哈希，只列清单不删"),
 "ssd": ("SSD 安全擦除", "整盘擦除不可恢复，系统盘/USB 桥接/冻结状态拒绝"),
 "wintogo": ("WinToGo", "在移动盘建 ESP+系统分区并写入 Windows 镜像"),
 "ntfsfat": ("NTFS 转 FAT32", "重建式转换：新建 FAT32 卷拷数据校验后才替换，>4GB 文件拦截"),
 "pe": ("制作 PE 启动盘", "格式化 U 盘为 FAT32 并写入 PE 启动文件"),
 "expand": ("一键调整空间", "供体缩小、中间分区移动、目标扩容"),
}


def do_partition_feature_plan(body):
    """Plan-only for the 16 partition feature dialogs.

    Validates parameters and returns steps/script preview/gates.
    NEVER writes to any disk; execution stays behind the existing
    PE + confirmation gates.
    """
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    feature = body.get("feature")
    if feature not in _FEATURE_PLANS:
        return {"error": "未知分区功能"}
    title, how = _FEATURE_PLANS[feature]
    target = str(body.get("target_name") or body.get("target") or "").strip()
    donor = str(body.get("donor_name") or body.get("donor") or "").strip()
    option = str(body.get("option") or "").strip()
    text = str(body.get("text") or "").strip()
    amount = body.get("amount_gb")
    if amount is not None:
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) \
                or not math.isfinite(amount) or amount <= 0:
            return {"error": "大小/个数要大于 0"}
    if feature in ("merge", "allocate", "expand"):
        if not donor:
            return {"error": "先选供体/相邻分区"}
        if body.get("target") and body.get("target") == body.get("donor"):
            return {"error": "目标和供体不能是同一个分区"}
    if feature in ("split", "free", "allocate", "expand") and amount is None:
        return {"error": "先填大小（GB）"}
    if feature in ("clone", "migrate", "dup", "wintogo", "pe") and not text:
        return {"error": "先填目标/路径"}
    steps = [f"目标：{target or '（未选分区）'}"
             + (f"；供体/相邻：{donor}" if donor else "")
             + (f"；操作：{option}" if option else "")
             + (f"；大小：{amount} GB" if amount is not None else "")
             + (f"；目标/路径：{text}" if text else ""),
             how,
             "校验：分区不重叠、不低于已用空间、4K 对齐、磁盘身份绑定、BitLocker 状态确认",
             "执行方式：生成 PE 执行包，重启进 PE 后由执行器复验安全门再执行（断电可续跑、可回滚）"]
    script = []
    if feature == "check":
        letter = (target[:1] if target[:2].endswith(":") else "C")
        script = [f"chkdsk {letter}:"] if "只读" in option else [f"chkdsk {letter}: /f"]
    elif feature == "hide":
        script = ["diskpart", "list volume", "rem 选中目标卷后 remove/assign letter"]
    elif feature == "adjust" and option in ("改卷标", "改盘符"):
        script = ["diskpart", "list volume", "rem 选中目标卷后 label/assign"]
    gates = []
    if body.get("backup_verified") is not True:
        gates.append("重要数据未确认备份")
    if body.get("clean_shutdown") is not True:
        gates.append("未确认关闭快速启动并完全关机过")
    gates.append("执行前需亲手输入确认短语「执行分区」")
    return {"ok": True, "dry_run": True, "feature": feature, "title": title,
            "steps": steps, "script": script, "gate_failures": gates,
            "note": "这只是计划预览，没有执行、没有动磁盘。确认无误后走 PE 执行流程。"}



# --- Professional health: read-only surface / bad-sector scan ----------
# Async job API. The scan only ever reads \\\\.\\PhysicalDriveN (built from a
# validated integer disk_number); it never writes. confirm must be strict
# boolean true. One job at a time. Opening a physical drive usually needs
# administrator rights; that failure is reported honestly in the job.
def do_health_surface_start(body):
    return _SURFACE_JOBS.start(body)


def do_health_surface_status(body):
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    return _SURFACE_JOBS.status(body.get("job_id"))


def do_health_surface_cancel(body):
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    return _SURFACE_JOBS.cancel(body.get("job_id"))


class H(BaseHTTPRequestHandler):
    server_version = "SharkDisk/0.2"

    def _json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode(
            "utf-8", errors="replace")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        name = host.rsplit(":", 1)[0].strip("[]") if host else ""
        if name not in ("127.0.0.1", "localhost", "::1"):
            return False
        origin = self.headers.get("Origin")
        if origin:
            o = origin.lower()
            if not (o.startswith("http://127.0.0.1")
                    or o.startswith("http://localhost")
                    or o.startswith("http://[::1]")):
                return False
        return True

    def _token_ok(self):
        got = self.headers.get("X-DM-Token") or ""
        return hmac.compare_digest(got, SESSION_TOKEN)

    def do_GET(self):
        try:
            if not self._host_ok():
                return self._json({"error": "bad host"}, 403)
            if self.path in ("/", "/index.html"):
                html = (HERE / "index.html").read_text(encoding="utf-8")
                b = html.replace("__DM_TOKEN__", SESSION_TOKEN).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(b)
            elif self.path in ("/icon.png", "/favicon.png", "/icon.ico", "/favicon.ico"):
                name = "icon.ico" if self.path.endswith(".ico") else "icon.png"
                b = (HERE / name).read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "image/x-icon" if name.endswith(".ico") else "image/png")
                self.send_header("Content-Length", str(len(b)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(b)
            elif self.path.startswith("/api/software-icon?"):
                from urllib.parse import urlparse, parse_qs, unquote
                q = parse_qs(urlparse(self.path).query)
                if not hmac.compare_digest((q.get("token") or [""])[0],
                                           SESSION_TOKEN):
                    return self._json({"error": "missing session token"}, 403)
                icon_path = unquote((q.get("path") or [""])[0])
                png = software_icon.icon_png(icon_path, 0)
                if not png:
                    return self._json({"error": "no icon"}, 404)
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(png)))
                self.send_header("Cache-Control", "private, max-age=3600")
                self.end_headers()
                self.wfile.write(png)
            elif self.path.startswith("/api/"):
                if not self._token_ok():
                    return self._json({"error": "missing session token"}, 403)
                if self.path == "/api/drives":
                    self._json({"drives": drives()})
                elif self.path == "/api/cleanup/options":
                    self._json(cleanup_options())
                elif self.path == "/api/health":
                    self._json(disk_audit.health_check())
                elif self.path == "/api/partition/layout":
                    self._json(do_partition_layout())
                elif self.path == "/api/settings":
                    self._json(do_settings_get())
                elif self.path == "/api/logs":
                    self._json(do_logs())
                else:
                    self._json({"error": "not found"}, 404)
            else:
                self._json({"error": "not found"}, 404)
        except Exception as e:
            self._json({"error": str(e)}, 500)

    def do_POST(self):
        try:
            if not self._host_ok() or not self._token_ok():
                return self._json({"error": "forbidden"}, 403)
            ctype = (self.headers.get("Content-Type") or "").lower()
            if not ctype.startswith("application/json"):
                return self._json({"error": "content-type must be json"}, 415)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._json({"error": "bad content-length"}, 400)
            if length < 0 or length > MAX_BODY:
                return self._json({"error": "body too large"}, 413)
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                return self._json({"error": "body must be an object"}, 400)
            fn = {"/api/scan": do_scan, "/api/cleanup": do_cleanup,
                  "/api/system-cleanup": do_system_cleanup,
                  "/api/super-cleanup": do_super_cleanup,
                  "/api/super-cleanup/plan": do_super_plan,
                  "/api/super-cleanup/elevate": do_elevate,
                  "/api/rogue-scan": do_rogue_scan,
                  "/api/rogue-cleanup": do_rogue_cleanup,
                  "/api/installed-software": do_installed_software,
                  "/api/software-cleanup": do_software_cleanup,
                  "/api/partition/plan": do_partition_plan,
                  "/api/partition/feature-plan": do_partition_feature_plan,
                  "/api/partition/prepare-pe": do_partition_prepare_pe,
                  "/api/health/surface/start": do_health_surface_start,
                  "/api/health/surface/status": do_health_surface_status,
                  "/api/health/surface/cancel": do_health_surface_cancel,
                  "/api/settings": do_settings_save}.get(self.path)
            if fn is None:
                return self._json({"error": "not found"}, 404)
            self._json(fn(body))
        except Exception as e:  # page shows it, never crash silently
            self._json({"error": str(e)}, 400)

    def log_message(self, *a):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    try:
        srv = Server(("127.0.0.1", PORT), H)
    except OSError as e:
        print(f"端口 {PORT} 被占用或无法绑定: {e}")
        sys.exit(1)
    url = f"http://127.0.0.1:{PORT}/"
    print(f"SharkDisk: {url}")
    if "--no-browser" not in sys.argv:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
