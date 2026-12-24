#!/usr/bin/env python3
"""Super cleanup + rogue-software deep cleanup (user 2026-12-16).

Super cleanup: even system/important files can be deleted when the user
ticks them AND grants highest permission AND second-confirms AND types
the phrase 超级清理. Occupied files are force-deleted on the spot:
locking processes are identified (Windows Restart Manager / lsof),
force-closed/killed (SeDebugPrivilege elevation path), services stopped,
TrustedInstaller-owned files taken over (takeown/icacls), then deleted
immediately — never scheduled for reboot deletion. Critical OS
processes (smss/csrss/wininit/lsass/...) are refused and reported;
everything is logged.

Rogue-software deep cleanup (e.g. 360 with self-protection): scan the
whole disk + registry + services + drivers + scheduled tasks + startup
items for keyword matches (360/Qihoo/... by default, hidden and
system-level files included), list everything, and force-uninstall the
ticked items: stop/disable/delete services and drivers, kill processes,
delete tasks/startup/registry residue, force-delete files. Kernel
self-protection that still blocks is reported honestly with a
safe-mode/PE script option — never claimed deleted when it is not.

All executors accept injected runner/deleter/killer/locker providers so
tests run in a virtual environment and never touch a real machine.
"""
import json, os, signal, stat, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import disk_audit
from hidden_process import run_hidden

SUPER_PHRASE = "超级清理"
MAX_PATHS = 10000
LOG_MAX_BYTES = 5 * 1024 * 1024
# Killing these crashes Windows instantly; refuse and report instead.
CRITICAL_PROCESSES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
    "fontdrvhost.exe", "dwm.exe", "memory compression",
    "secure system", "idle",
}
DEFAULT_ROGUE_KEYWORDS = [
    "360", "qihoo", "qihu", "360safe", "360sd", "360se", "360chrome",
    "360doctor", "360huabao", "zhudongfangyu", "safemon", "360tray",
    "360rp", "qhsafe", "qhactive",
]


def _is_admin():
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _str_list(value, field, max_items=MAX_PATHS):
    if isinstance(value, (str, bytes)) or not isinstance(value, list):
        raise ValueError(f"{field} must be a list of strings")
    if len(value) > max_items:
        raise ValueError(f"{field} has too many items (max {max_items})")
    for v in value:
        if not isinstance(v, str) or not v:
            raise ValueError(f"{field} must contain non-empty strings")
    return value


def check_super_gates(body):
    """Triple gate + typed phrase. Returns error string or None."""
    if not isinstance(body, dict):
        return "请求格式不对"
    if body.get("confirm") is not True:
        return "未确认（confirm 必须为 true），未删除任何文件"
    if body.get("super_grant") is not True:
        return "未授予最高权限（super_grant 必须为 true），未删除任何文件"
    if body.get("second_confirm") is not True:
        return "未二次确认（second_confirm 必须为 true），未删除任何文件"
    if body.get("confirm_phrase") != SUPER_PHRASE:
        return f"确认短语不对（必须输入「{SUPER_PHRASE}」），未删除任何文件"
    return None


def trustedinstaller_commands(path):
    """Take over a TrustedInstaller-owned file so it can be deleted."""
    return [["attrib", "-R", "-S", "-H", path],
            ["takeown", "/f", path, "/a"],
            ["icacls", path, "/grant", "Administrators:F"],
            ["icacls", path, "/grant", r"NT AUTHORITY\SYSTEM:F"]]


def elevation_command():
    """Relaunch this app elevated (UAC)."""
    exe = sys.executable.replace("'", "''")
    app = str(HERE / "app.py").replace("'", "''")
    return ["powershell", "-WindowStyle", "Hidden", "-NoProfile",
            "-NonInteractive", "-Command",
            f"Start-Process -Verb RunAs -FilePath '{exe}' "
            f"-ArgumentList '{app}'"]


def warning_level(verdict):
    if verdict in ("KEEP_NEVER_TOUCH", "SYSTEM_RESERVED") or \
            verdict.startswith("KEEP_SYSTEM"):
        return "critical"
    if verdict.startswith("KEEP") or verdict.startswith("REVIEW") or \
            verdict.startswith("SYSTEM_JUNK"):
        return "high"
    return "normal"


def evaluate_super_path(raw, data_dir=None, now=None):
    """May this ticked path be super-deleted? Any classification is
    allowed (that is the point); structural refusals remain: relative,
    device/UNC, drive root, directory, link-ancestor escape, own log."""
    now = time.time() if now is None else now
    out = {"path": raw, "ok": False, "verdict": "", "reason": "",
           "size": 0, "mtime_ns": 0, "warning": "high"}
    if not isinstance(raw, str) or not raw:
        out["reason"] = "路径格式不对"
        return out
    if raw.startswith("\\\\"):
        out["reason"] = "设备/UNC 路径，不删"
        return out
    p = Path(raw)
    if not p.is_absolute():
        out["reason"] = "只接受绝对路径"
        return out
    if p.parent == p:
        out["reason"] = "盘根目录，不删"
        return out
    if data_dir is not None:
        try:
            if os.path.normcase(str(p.resolve())).startswith(
                    os.path.normcase(str(Path(data_dir).resolve()))):
                out["reason"] = "本工具自己的日志目录，不删"
                return out
        except OSError:
            pass
    try:
        st = p.lstat()
    except OSError as e:
        out["reason"] = f"读不到文件: {e}"
        return out
    is_link = stat.S_ISLNK(st.st_mode) or disk_audit.is_reparse(p)
    if stat.S_ISDIR(st.st_mode) and not is_link:
        out["reason"] = "是目录（超级清理只删勾选的文件），不删"
        return out
    if not (stat.S_ISREG(st.st_mode) or is_link):
        out["reason"] = "不是普通文件（设备/管道），不删"
        return out
    # Ancestor must not be a junction escape: the real parent must be
    # the given parent, so the ticked path is the file really deleted.
    try:
        parent_real = p.parent.resolve()
    except OSError as e:
        out["reason"] = f"路径解析失败: {e}"
        return out
    if os.path.normcase(str(parent_real)) != os.path.normcase(
            os.path.normpath(str(p.parent))):
        out["reason"] = "路径经过链接/junction 跳转，不删（勾真实路径）"
        return out
    age = (now - st.st_mtime) / 86400
    verdict, reason = disk_audit.classify(
        p if is_link else p.resolve(), st.st_size, age)
    out.update(ok=True, verdict=verdict, reason=reason, size=st.st_size,
               mtime_ns=st.st_mtime_ns, warning=warning_level(verdict),
               is_link=is_link)
    return out


def super_cleanup_plan(paths, data_dir=None):
    if isinstance(paths, (str, bytes)) or not isinstance(paths, list):
        return {"error": "paths must be a list of strings"}
    if len(paths) > MAX_PATHS:
        return {"error": f"too many paths (max {MAX_PATHS})"}
    items = [evaluate_super_path(p, data_dir) for p in paths]
    return {"would_delete": [i for i in items if i["ok"]],
            "refused": [i for i in items if not i["ok"]],
            "would_free_bytes": sum(i["size"] for i in items if i["ok"]),
            "admin": _is_admin(), "dry_run": True,
            "warning": "🚨 超级清理：勾选的任何文件（含系统重要文件）"
                       "都会被强删，占用进程会被强制关闭，不可恢复"}


# --- locking-process identification & force kill ------------------------

def find_lockers_windows(path):
    """Restart Manager: which processes hold this file open."""
    import ctypes
    from ctypes import wintypes
    rm = ctypes.windll.rstrtmgr
    session = wintypes.DWORD()
    key = ctypes.create_unicode_buffer(64)
    if rm.RmStartSession(ctypes.byref(session), 0, key) != 0:
        return []
    try:
        files = (ctypes.c_wchar_p * 1)(path)
        if rm.RmRegisterResources(session, 1, files, 0, None, 0,
                                  None) != 0:
            return []

        class FILETIME(ctypes.Structure):
            _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

        class UNIQUE(ctypes.Structure):
            _fields_ = [("pid", wintypes.DWORD), ("start", FILETIME)]

        class INFO(ctypes.Structure):
            _fields_ = [("proc", UNIQUE),
                        ("app", ctypes.c_wchar * 256),
                        ("svc", ctypes.c_wchar * 64),
                        ("apptype", ctypes.c_int),
                        ("status", ctypes.c_ulong),
                        ("session", wintypes.DWORD),
                        ("restartable", wintypes.BOOL)]

        needed, count, reasons = (wintypes.DWORD(), wintypes.DWORD(),
                                  wintypes.DWORD())
        rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count),
                     None, ctypes.byref(reasons))
        if needed.value == 0:
            return []
        arr = (INFO * needed.value)()
        count.value = needed.value
        if rm.RmGetList(session, ctypes.byref(needed),
                        ctypes.byref(count), arr,
                        ctypes.byref(reasons)) != 0:
            return []
        return [{"pid": arr[i].proc.pid, "name": arr[i].app,
                 "service": arr[i].svc} for i in range(count.value)]
    finally:
        rm.RmEndSession(session)


def find_lockers(path, platform_name=None):
    platform_name = platform_name or os.name
    if platform_name == "nt":
        try:
            return find_lockers_windows(path)
        except Exception:
            return []
    for cmd in (["lsof", "-t", "--", path], ["fuser", path]):
        try:
            r = run_hidden(cmd, capture_output=True, text=True,
                               timeout=30)
            pids = [int(x) for x in r.stdout.replace(":", " ").split()
                    if x.isdigit()]
            if pids:
                return [{"pid": pid, "name": _proc_name(pid)}
                        for pid in sorted(set(pids))]
        except Exception:
            continue
    return []


def _proc_name(pid):
    try:
        return Path(f"/proc/{pid}/comm").read_text().strip()
    except OSError:
        return ""


def _enable_debug_privilege():
    """SeDebugPrivilege: kill processes owned by SYSTEM/others."""
    import ctypes
    from ctypes import wintypes
    adv = ctypes.windll.advapi32
    token = wintypes.HANDLE()
    if not adv.OpenProcessToken(ctypes.windll.kernel32.GetCurrentProcess(),
                                0x28, ctypes.byref(token)):  # ADJUST|QUERY
        return False

    class LUID(ctypes.Structure):
        _fields_ = [("lo", wintypes.DWORD), ("hi", ctypes.c_long)]

    class PRIV(ctypes.Structure):
        _fields_ = [("count", wintypes.DWORD), ("luid", LUID),
                    ("attrs", wintypes.DWORD)]

    luid = LUID()
    ok = adv.LookupPrivilegeValueW(None, "SeDebugPrivilege",
                                   ctypes.byref(luid))
    if ok:
        priv = PRIV(1, luid, 0x2)  # SE_PRIVILEGE_ENABLED
        ok = adv.AdjustTokenPrivileges(token, False, ctypes.byref(priv),
                                       0, None, None)
    ctypes.windll.kernel32.CloseHandle(token)
    return bool(ok)


def kill_process(pid, name="", runner=None, platform_name=None):
    """Force-kill one process. Returns (ok, why). Critical OS processes
    and our own process are refused, never killed."""
    platform_name = platform_name or os.name
    lname = (name or "").strip().lower()
    if pid == os.getpid():
        return False, "是本工具自己的进程，不杀"
    if lname in CRITICAL_PROCESSES or pid in (0, 4):
        return False, f"关键系统进程 {name or pid}，拒绝杀（杀了系统立刻崩）"
    if platform_name == "nt":
        _enable_debug_privilege()
        run = runner or (lambda cmd: run_hidden(
            cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL))
        try:
            r = run(["taskkill", "/PID", str(pid), "/F", "/T"])
            if r.returncode == 0:
                return True, "taskkill /F /T"
        except Exception:
            pass
        try:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
            if h:
                ok = k.TerminateProcess(h, 1)
                k.CloseHandle(h)
                if ok:
                    return True, "TerminateProcess (SeDebugPrivilege)"
        except Exception as e:
            return False, f"杀进程失败: {e}"
        return False, "杀进程失败（自保护/权限不足，需管理员提权后重试）"
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(20):
            time.sleep(0.05)
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True, "SIGTERM"
        os.kill(pid, signal.SIGKILL)
        return True, "SIGKILL"
    except ProcessLookupError:
        return True, "进程已退出"
    except PermissionError:
        return False, "杀进程权限不足，需提权"
    except OSError as e:
        return False, f"杀进程失败: {e}"


def _rotate_log(log):
    try:
        if log.exists() and log.stat().st_size > LOG_MAX_BYTES:
            log.replace(log.with_suffix(".log.1"))
    except OSError:
        pass


def _force_delete_one(raw, info, *, force_kill, runner, deleter, killer,
                      locker_finder, admin, platform_name, note):
    """Delete now, forcing through locks/self-protection. No reboot
    scheduling: success, or an honest failure with the blockers named.
    Returns (status, why, killed_list)."""
    p = Path(raw)
    killed = []

    def attempt():
        if deleter is not None:
            deleter(raw)
            return
        try:
            os.chmod(raw, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        p.unlink()

    try:
        attempt()
        return "deleted", "", killed
    except OSError as first:
        last = first
    # Occupied / protected: identify lockers, kill them, retry on spot.
    if force_kill:
        lockers = locker_finder(raw, platform_name) \
            if locker_finder else find_lockers(raw, platform_name)
        if lockers:
            note("LOCKERS", json.dumps(lockers, ensure_ascii=False), raw)
        for lk in lockers:
            ok, why = killer(lk["pid"], lk.get("name", "")) if killer \
                else kill_process(lk["pid"], lk.get("name", ""),
                                  runner, platform_name)
            note("KILL" if ok else "KILL_FAIL",
                 f"pid={lk['pid']} name={lk.get('name','')} {why}", raw)
            killed.append({**lk, "killed": ok, "why": why})
        if lockers:
            time.sleep(0.2)
            try:
                attempt()
                return "deleted", "强关占用进程后删除", killed
            except OSError as e:
                last = e
    # TrustedInstaller / ACL self-protection takeover, then retry.
    if platform_name == "nt":
        if not admin:
            return ("needs_elevation",
                    "权限不足/自保护：需管理员提权（UAC）后重试", killed)
        run = runner or (lambda cmd: run_hidden(
            cmd, capture_output=True, text=True, encoding='utf-8',
        errors='replace', timeout=120, stdin=subprocess.DEVNULL))
        for cmd in trustedinstaller_commands(raw):
            try:
                r = run(cmd)
                note("TAKEOVER", f"{' '.join(cmd[:2])} rc={r.returncode}",
                     raw)
            except Exception as e:
                note("TAKEOVER_FAIL", str(e), raw)
        if force_kill:  # lockers may have respawned (watchdog)
            for lk in (locker_finder(raw, platform_name)
                       if locker_finder
                       else find_lockers(raw, platform_name)):
                ok, why = killer(lk["pid"], lk.get("name", "")) \
                    if killer else kill_process(
                        lk["pid"], lk.get("name", ""), runner,
                        platform_name)
                note("KILL" if ok else "KILL_FAIL",
                     f"pid={lk['pid']} {why}", raw)
                killed.append({**lk, "killed": ok, "why": why})
        try:
            attempt()
            return "deleted", "接管权限后删除", killed
        except OSError as e:
            last = e
    return "failed", f"强删失败: {last}", killed


def do_super_cleanup(body, runner=None, deleter=None, killer=None,
                     locker_finder=None, data_dir=None, admin_check=None,
                     platform_name=None, lock=None):
    """Super-delete ticked paths. Gates: confirm + super_grant +
    second_confirm (strict boolean) + typed phrase. force_kill_processes
    (strict boolean) additionally authorizes killing locking processes."""
    gate = check_super_gates(body)
    if gate:
        return {"error": gate}
    try:
        paths = _str_list(body.get("paths", []), "paths")
    except ValueError as e:
        return {"error": str(e)}
    if not paths:
        return {"error": "没勾选任何文件，未删除"}
    if len(set(paths)) != len(paths):
        return {"error": "路径重复，未删除"}
    force_kill = body.get("force_kill_processes") is True
    platform_name = platform_name or os.name
    admin = (admin_check() if admin_check else _is_admin())
    data = Path(data_dir) if data_dir else HERE / "sharkdisk-data"
    if body.get("dry_run") is True:
        plan = super_cleanup_plan(paths, data)
        plan.update(admin=admin, force_kill_processes=force_kill,
                    elevation_needed=platform_name == "nt" and not admin,
                    elevation_command=elevation_command()
                    if platform_name == "nt" else None)
        return plan
    if lock is not None and not lock.acquire(blocking=False):
        return {"error": "已有扫描/清理在进行，等它完成再试"}
    try:
        data.mkdir(parents=True, exist_ok=True)
        log = data / "super-cleanup.log"
        _rotate_log(log)
        deleted, freed, skipped, killed_all = 0, 0, [], []
        needs_elevation = False
        with log.open("a", encoding="utf-8", errors="replace") as lf:
            def note(kind, detail, raw):
                lf.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {kind} "
                         f"{detail} {json.dumps(raw, ensure_ascii=False)}\n")
                lf.flush()
            note("SUPER_BEGIN",
                 f"paths={len(paths)} force_kill={force_kill} "
                 f"admin={admin}", "")
            for raw in paths:
                info = evaluate_super_path(raw, data)
                if not info["ok"]:
                    skipped.append({"path": raw, "why": info["reason"],
                                    "verdict": info["verdict"]})
                    note("SKIP", info["reason"], raw)
                    continue
                # TOCTOU re-stat right before force delete.
                try:
                    st = Path(raw).lstat()
                    if st.st_size != info["size"] or \
                            st.st_mtime_ns != info["mtime_ns"]:
                        skipped.append({"path": raw,
                                        "why": "文件刚被改动/替换，跳过"})
                        note("SKIP", "changed-before-delete", raw)
                        continue
                except OSError as e:
                    skipped.append({"path": raw, "why": str(e)})
                    note("SKIP", str(e), raw)
                    continue
                note("SUPER_DEL_TRY",
                     f"verdict={info['verdict']} warning={info['warning']} "
                     f"size={info['size']}", raw)
                status, why, killed = _force_delete_one(
                    raw, info, force_kill=force_kill, runner=runner,
                    deleter=deleter, killer=killer,
                    locker_finder=locker_finder, admin=admin,
                    platform_name=platform_name, note=note)
                killed_all.extend(killed)
                if status == "deleted":
                    deleted += 1
                    freed += info["size"]
                    note("SUPER_DEL", f"{info['size']} {why}", raw)
                else:
                    if status == "needs_elevation":
                        needs_elevation = True
                    skipped.append({"path": raw, "why": why,
                                    "verdict": info["verdict"],
                                    "lockers": killed})
                    note("SUPER_FAIL", why, raw)
            note("SUPER_END", f"deleted={deleted} freed={freed}", "")
            os.fsync(lf.fileno())
        return {"deleted": deleted, "freed_bytes": freed,
                "skipped": skipped, "killed_processes": killed_all,
                "needs_elevation": needs_elevation,
                "elevation_command": elevation_command()
                if needs_elevation else None,
                "log": str(log)}
    finally:
        if lock is not None:
            lock.release()


def do_elevate(body, runner=None, admin_check=None, platform_name=None):
    """Relaunch elevated (UAC) so super cleanup gets highest permission."""
    if not isinstance(body, dict) or body.get("confirm") is not True \
            or body.get("super_grant") is not True:
        return {"error": "未确认授予最高权限，未提权"}
    platform_name = platform_name or os.name
    if platform_name != "nt":
        return {"error": "提权只支持 Windows（UAC）"}
    if (admin_check() if admin_check else _is_admin()):
        return {"ok": True, "already_admin": True}
    cmd = elevation_command()
    if body.get("dry_run") is True:
        return {"ok": True, "dry_run": True, "command": cmd}
    run = runner or (lambda c: run_hidden(
        c, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL))
    try:
        r = run(cmd)
        return {"ok": r.returncode == 0, "returncode": r.returncode,
                "command": cmd,
                "note": "已弹出 UAC 提权窗口，确认后新窗口即管理员版"}
    except Exception as e:
        return {"ok": False, "why": str(e), "command": cmd}


# --- Rogue-software deep scan / force uninstall ------------------------

def _match(text, keywords):
    low = str(text).lower()
    return [k for k in keywords if k and k.lower() in low]


def scan_rogue_files(roots, keywords, row_limit=5000):
    """Whole-disk keyword file scan: hidden/system files included,
    junctions recorded not followed. Matches on any path component."""
    items, scanned, errors = [], 0, 0
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            # Do not follow junction/symlink dirs (double-count/escape).
            keep = []
            for d in dirnames:
                full = os.path.join(dirpath, d)
                if disk_audit.is_reparse(Path(full)):
                    if _match(full, keywords):
                        items.append({"kind": "file", "path": full,
                                      "size": 0, "verdict": "REVIEW",
                                      "reason": "链接/junction 目录"
                                                "（只列不跟随）",
                                      "matched": _match(full, keywords)})
                    continue
                keep.append(d)
            dirnames[:] = keep
            for name in filenames:
                scanned += 1
                full = os.path.join(dirpath, name)
                hits = _match(full, keywords)
                if not hits:
                    continue
                try:
                    st = os.lstat(full)
                    size = st.st_size
                    age = (time.time() - st.st_mtime) / 86400
                    verdict, reason = disk_audit.classify(
                        Path(full), size, age)
                except OSError:
                    errors += 1
                    size, verdict, reason = 0, "REVIEW", "读不到"
                items.append({"kind": "file", "path": full, "size": size,
                              "verdict": verdict, "reason": reason,
                              "matched": hits,
                              "hidden_or_system": name.startswith(".")
                              or verdict.startswith("KEEP_SYSTEM")
                              or verdict == "SYSTEM_RESERVED"})
                if len(items) >= row_limit:
                    return items, scanned, errors
    return items, scanned, errors


def scan_rogue_windows(keywords, runner=None):
    """Registry / services / drivers / tasks / startup on Windows.
    Returns item dicts; empty on non-Windows or query failure."""
    if os.name != "nt":
        return []
    run = runner or (lambda cmd: run_hidden(
        cmd, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL))
    items = []
    # One PowerShell sweep returning JSON: uninstall, Run, services,
    # drivers (service Type 1/2), scheduled tasks, startup folders.
    kw = "|".join(keywords)
    ps = r"""
$kw='__KW__'; $out=@()
$roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
foreach($r in $roots){Get-ItemProperty $r -ErrorAction SilentlyContinue|
 Where-Object{"$($_.DisplayName) $($_.Publisher) $($_.InstallLocation) $($_.PSChildName)" -match $kw}|
 ForEach-Object{$out+=@{kind='registry';key=$_.PSPath -replace '^Microsoft.PowerShell.Core\\Registry::','';
  name=$_.DisplayName;detail="$($_.Publisher) $($_.InstallLocation) $($_.UninstallString)"}}}
foreach($r in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')){
 $p=Get-ItemProperty $r -ErrorAction SilentlyContinue
 if($p){$p.PSObject.Properties|Where-Object{$_.Name -notmatch '^PS' -and
  "$($_.Name) $($_.Value)" -match $kw}|ForEach-Object{
  $out+=@{kind='startup';key=$r -replace '^Microsoft.PowerShell.Core\\Registry::','';
   name=$_.Name;detail=[string]$_.Value}}}}
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue|
 Where-Object{"$($_.Name) $($_.DisplayName) $($_.PathName)" -match $kw}|
 ForEach-Object{$out+=@{kind='service';name=$_.Name;detail="$($_.DisplayName) $($_.PathName) state=$($_.State)"}}
Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue|
 Where-Object{"$($_.Name) $($_.DisplayName) $($_.PathName)" -match $kw}|
 ForEach-Object{$out+=@{kind='driver';name=$_.Name;detail="$($_.DisplayName) $($_.PathName) state=$($_.State)"}}
Get-ScheduledTask -ErrorAction SilentlyContinue|
 Where-Object{"$($_.TaskName) $($_.TaskPath) $($_.Actions.Execute) $($_.Actions.Arguments)" -match $kw}|
 ForEach-Object{$out+=@{kind='task';name=$_.TaskPath+$_.TaskName;
  detail="$($_.Actions.Execute) $($_.Actions.Arguments)"}}
$out|ConvertTo-Json -Depth 4
""".replace("__KW__", kw.replace("'", "''"))
    try:
        r = run(["powershell", "-WindowStyle", "Hidden", "-NoProfile",
                 "-NonInteractive",
                 "-Command", ps])
        data = json.loads(r.stdout or "[]")
        if isinstance(data, dict):
            data = [data]
        for d in data:
            if isinstance(d, dict) and d.get("kind"):
                d.setdefault("matched", _match(
                    f"{d.get('name','')} {d.get('detail','')} "
                    f"{d.get('key','')}", keywords))
                items.append(d)
    except Exception:
        pass
    # Startup folders (files).
    for var in ("APPDATA", "ProgramData"):
        base = os.environ.get(var)
        if not base:
            continue
        folder = Path(base) / "Microsoft/Windows/Start Menu/Programs/Startup"
        try:
            for f in folder.iterdir():
                if _match(str(f), keywords):
                    items.append({"kind": "file", "path": str(f),
                                  "size": f.lstat().st_size,
                                  "verdict": "REVIEW",
                                  "reason": "启动文件夹残留",
                                  "matched": _match(str(f), keywords)})
        except OSError:
            pass
    return items


def do_rogue_scan(body, runner=None):
    """Scan whole disk + registry/services/drivers/tasks/startup.
    body: keywords (default 360 set), roots (default all drives),
    virtual_snapshot (test/virtual env: pre-collected non-file items)."""
    if not isinstance(body, dict):
        return {"error": "请求格式不对"}
    try:
        keywords = _str_list(body.get("keywords")
                             or DEFAULT_ROGUE_KEYWORDS, "keywords", 64)
        roots = _str_list(body.get("roots") or [], "roots", 64)
    except ValueError as e:
        return {"error": str(e)}
    if not roots:
        if os.name == "nt":
            import string
            roots = [f"{c}:\\" for c in string.ascii_uppercase
                     if Path(f"{c}:\\").exists()]
        else:
            roots = ["/"]
    files, scanned, errors = scan_rogue_files(roots, keywords)
    if "virtual_snapshot" in body:
        snap = body["virtual_snapshot"]
        if not isinstance(snap, list):
            return {"error": "virtual_snapshot 必须是列表"}
        # A supplied snapshot is the complete external-system fixture.
        # Do not mix deterministic test data with live host enumeration.
        others = [s for s in snap
                  if isinstance(s, dict) and s.get("kind")]
    else:
        others = scan_rogue_windows(keywords, runner)
    by_kind = {}
    for i in files + others:
        by_kind[i["kind"]] = by_kind.get(i["kind"], 0) + 1
    return {"keywords": keywords, "roots": roots, "items": files + others,
            "by_kind": by_kind, "file_count": len(files),
            "total_bytes": sum(i.get("size", 0) for i in files),
            "scanned_files": scanned, "error_count": errors,
            "warning": "🚨 流氓软件深度清理：勾选授权后将杀进程、关服务/"
                       "驱动、删计划任务/启动项/注册表残留并强删文件，"
                       "不可恢复"}


def rogue_cleanup_commands(item):
    """System commands to neutralize one non-file item (in order)."""
    kind, name, key = item.get("kind"), item.get("name", ""), \
        item.get("key", "")
    if kind in ("service", "driver"):
        return [["sc", "stop", name],
                ["sc", "config", name, "start=", "disabled"],
                ["sc", "delete", name]]
    if kind == "task":
        return [["schtasks", "/End", "/TN", name],
                ["schtasks", "/Delete", "/TN", name, "/F"]]
    if kind == "registry" and key:
        return [["reg", "delete", key, "/f"]]
    if kind == "startup" and key and name:
        return [["reg", "delete", key, "/v", name, "/f"]]
    return []


def do_rogue_cleanup(body, runner=None, deleter=None, killer=None,
                     locker_finder=None, data_dir=None, admin_check=None,
                     platform_name=None, lock=None):
    """Force-uninstall ticked rogue items. Same triple gate + phrase.
    Order: services/drivers stop+disable+delete -> tasks -> startup/
    registry residue -> files force-deleted (kill lockers). Failures
    (kernel self-protection) are reported, never faked."""
    gate = check_super_gates(body)
    if gate:
        return {"error": gate}
    items = body.get("items")
    if not isinstance(items, list) or not items:
        return {"error": "没勾选任何流氓软件项，未执行"}
    if len(items) > MAX_PATHS:
        return {"error": "勾选项太多"}
    for i in items:
        if not isinstance(i, dict) or i.get("kind") not in (
                "file", "registry", "service", "driver", "task",
                "startup", "process"):
            return {"error": f"未知勾选项 {i!r}，未执行"}
    force_kill = body.get("force_kill_processes") is True
    platform_name = platform_name or os.name
    admin = (admin_check() if admin_check else _is_admin())
    data = Path(data_dir) if data_dir else HERE / "sharkdisk-data"
    order = {"service": 0, "driver": 0, "process": 1, "task": 2,
             "startup": 3, "registry": 4, "file": 5}
    items = sorted(items, key=lambda i: order[i["kind"]])
    if body.get("dry_run") is True:
        plan = []
        for i in items:
            plan.append({"item": i,
                         "commands": rogue_cleanup_commands(i)
                         if i["kind"] != "file" else
                         trustedinstaller_commands(i.get("path", ""))
                         if platform_name == "nt" else []})
        return {"plan": plan, "dry_run": True, "admin": admin,
                "force_kill_processes": force_kill,
                "warning": "🚨 强卸流氓软件：杀进程/关服务驱动/删注册表"
                           "残留/强删文件，不可恢复"}
    if lock is not None and not lock.acquire(blocking=False):
        return {"error": "已有扫描/清理在进行，等它完成再试"}
    try:
        data.mkdir(parents=True, exist_ok=True)
        log = data / "rogue-cleanup.log"
        _rotate_log(log)
        done, failed, killed_all = [], [], []
        run = runner or (lambda cmd: run_hidden(
            cmd, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL))
        with log.open("a", encoding="utf-8", errors="replace") as lf:
            def note(kind, detail, raw):
                lf.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {kind} "
                         f"{detail} {json.dumps(raw, ensure_ascii=False)}\n")
                lf.flush()
            note("ROGUE_BEGIN",
                 f"items={len(items)} force_kill={force_kill} "
                 f"admin={admin}", "")
            for item in items:
                kind = item["kind"]
                label = item.get("path") or item.get("name") or \
                    item.get("key", "")
                if kind == "process":
                    if not force_kill:
                        failed.append({"item": item,
                                       "why": "未勾选强制关闭占用进程"})
                        note("SKIP", "force_kill not granted", label)
                        continue
                    ok, why = killer(item.get("pid", 0),
                                     item.get("name", "")) if killer \
                        else kill_process(item.get("pid", 0),
                                          item.get("name", ""), runner,
                                          platform_name)
                    killed_all.append({"pid": item.get("pid"),
                                       "name": item.get("name"),
                                       "killed": ok, "why": why})
                    (done if ok else failed).append(
                        {"item": item, "why": why})
                    note("KILL" if ok else "KILL_FAIL", why, label)
                    continue
                if kind == "file":
                    sub = do_super_cleanup(
                        {"confirm": True, "super_grant": True,
                         "second_confirm": True,
                         "confirm_phrase": SUPER_PHRASE,
                         "force_kill_processes": force_kill,
                         "paths": [item.get("path", "")]},
                        runner=runner, deleter=deleter, killer=killer,
                        locker_finder=locker_finder, data_dir=data,
                        admin_check=lambda: admin,
                        platform_name=platform_name, lock=None)
                    killed_all.extend(sub.get("killed_processes", []))
                    if sub.get("deleted"):
                        done.append({"item": item, "why": "文件已强删"})
                        note("ROGUE_FILE_DEL", "", label)
                    else:
                        why = (sub.get("skipped") or
                               [{"why": sub.get("error", "失败")}])[0]["why"]
                        failed.append({"item": item, "why": why})
                        note("ROGUE_FILE_FAIL", why, label)
                    continue
                # service/driver/task/startup/registry via commands
                if platform_name != "nt" and runner is None:
                    failed.append({"item": item,
                                   "why": "非 Windows 环境未执行"})
                    note("SKIP", "non-windows", label)
                    continue
                item_ok, whys = True, []
                for cmd in rogue_cleanup_commands(item):
                    try:
                        r = run(cmd)
                        note("CMD", f"{' '.join(cmd)} rc={r.returncode}",
                             label)
                        # sc stop/delete of already-gone service is fine
                        if r.returncode != 0 and cmd[1:2] not in (
                                ["stop"], ["End"]):
                            item_ok = False
                            whys.append(f"{' '.join(cmd)} "
                                        f"rc={r.returncode}")
                    except Exception as e:
                        item_ok = False
                        whys.append(str(e))
                        note("CMD_FAIL", str(e), label)
                (done if item_ok else failed).append(
                    {"item": item, "why": "; ".join(whys) or "已清理"})
            note("ROGUE_END", f"done={len(done)} failed={len(failed)}", "")
            os.fsync(lf.fileno())
        result = {"done": done, "failed": failed,
                  "killed_processes": killed_all, "log": str(log),
                  "admin": admin}
        if failed:
            result["hint"] = ("有项被自保护挡住（如 360 内核驱动）："
                              "先管理员提权重试；仍不行用安全模式/PE "
                              "清理脚本（生成后重启进安全模式执行），"
                              "本工具不会假报已删")
        return result
    finally:
        if lock is not None:
            lock.release()


# ---- Installed-software list + tick-to-deep-clean (user 2026-12-17) ----
# Super cleanup must list ALL installed software with checkboxes, not
# just a hardcoded 360 keyword. User ticks any software, one click
# deep-cleans it: registry uninstall key + install-dir files +
# services/drivers/tasks/startup residue matching its name/publisher.

SHARED_INSTALL_DIRS = {
    "c:\\", "c:\\windows", "c:\\windows\\system32", "c:\\program files",
    "c:\\program files (x86)", "c:\\programdata", "c:\\users",
    "c:\\users\\public",
}

def _norm_dir(p):
    return str(p or "").strip().strip('"').rstrip("\\/").lower()

def safe_install_dir(p):
    """Install dir we may walk/delete files under: absolute, at least
    two levels deep, never a shared/system root."""
    raw = str(p or "").strip().strip('"').rstrip("\\/")
    if len(raw) < 4 or raw[1:3] not in (":\\", ":/"):
        return ""
    if _norm_dir(raw) in SHARED_INSTALL_DIRS:
        return ""
    parts = [x for x in raw.replace("/", "\\").split("\\") if x]
    if len(parts) < 3:  # drive + at least two folders
        return ""
    return raw

def software_keywords(sw):
    """Residue-match keywords from one installed-software entry."""
    import re
    kws = []
    loc = safe_install_dir(sw.get("install_location"))
    if loc:
        base = loc.replace("/", "\\").rstrip("\\").split("\\")[-1]
        if len(base) >= 3:
            kws.append(base)
    for field in ("name", "publisher"):
        for tok in re.split(r"[^0-9A-Za-z\u4e00-\u9fff]+",
                            str(sw.get(field) or "")):
            if len(tok) >= 3 and tok.lower() not in (
                    "the", "for", "and", "inc", "ltd", "llc", "corp",
                    "version", "microsoft", "windows"):
                kws.append(tok)
    seen, out = set(), []
    for k in kws:
        if k.lower() not in seen:
            seen.add(k.lower()); out.append(k)
    return out[:8]

def list_installed_software(runner=None, virtual_snapshot=None):
    """All installed software from uninstall registry (64/32-bit +
    per-user). Non-Windows: structured empty. virtual_snapshot is the
    test fixture (complete list, no host enumeration mixed in)."""
    if virtual_snapshot is not None:
        items = [s for s in virtual_snapshot if isinstance(s, dict)
                 and s.get("name")]
        return {"software": items, "count": len(items),
                "supported": True}
    if os.name != "nt":
        return {"software": [], "count": 0, "supported": False,
                "reason": "已装软件清单目前只支持 Windows 注册表"}
    run = runner or (lambda cmd: run_hidden(
        cmd, capture_output=True, text=True, encoding='utf-8',
        errors='replace', timeout=120,
        stdin=subprocess.DEVNULL))
    ps = r"""
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;$OutputEncoding=[System.Text.Encoding]::UTF8
$out=@()
$roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
foreach($r in $roots){Get-ItemProperty $r -ErrorAction SilentlyContinue|
 Where-Object{$_.DisplayName}|
 ForEach-Object{$out+=@{name=[string]$_.DisplayName;
  publisher=[string]$_.Publisher;version=[string]$_.DisplayVersion;
  size_kb=[int64]($_.EstimatedSize);install_date=[string]$_.InstallDate;
  install_location=[string]$_.InstallLocation;
  uninstall_string=[string]$_.UninstallString;
  display_icon=[string]$_.DisplayIcon;
  registry_key=($_.PSPath -replace '^Microsoft.PowerShell.Core\\Registry::','');
  system_component=[bool]($_.SystemComponent -eq 1)}}}
$out|Sort-Object name|ConvertTo-Json -Depth 3
"""
    ps_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                          r"System32\WindowsPowerShell\v1.0\powershell.exe")
    try:
        r = run([ps_exe, "-WindowStyle", "Hidden", "-NoProfile",
                 "-NonInteractive", "-Command", ps])
        data = json.loads((r.stdout or "[]").lstrip("\ufeff"))
        if isinstance(data, dict):
            data = [data]
    except Exception as e:
        return {"software": [], "count": 0, "supported": True,
                "error": f"读取已装软件失败：{e}"}
    items, seen = [], set()
    for d in data:
        if not isinstance(d, dict) or not d.get("name"):
            continue
        key = (d["name"].lower(), str(d.get("version", "")),
               str(d.get("install_location", "")).lower())
        if key in seen:
            continue
        seen.add(key)
        try:
            import software_icon as _si
            d["icon_path"], d["icon_index"] = _si.parse_icon_ref(
                d.get("display_icon"), d.get("install_location"),
                d.get("uninstall_string"))
        except Exception:
            d["icon_path"], d["icon_index"] = "", 0
        items.append(d)
    return {"software": items, "count": len(items), "supported": True}

def do_installed_software(body, runner=None):
    if not isinstance(body, dict):
        body = {}
    return list_installed_software(
        runner=runner, virtual_snapshot=body.get("virtual_snapshot"))

def software_cleanup_items(sw_list, runner=None, virtual_snapshot=None):
    """Build deep-clean items for ticked software: uninstall registry
    key + every file under a safe install dir + residue (services/
    drivers/tasks/startup/registry) matching name/publisher keywords."""
    items, seen = [], set()
    def add(item):
        k = (item["kind"], item.get("path") or item.get("key") or
             item.get("name") or "")
        if k not in seen:
            seen.add(k); items.append(item)
    for sw in sw_list:
        if sw.get("registry_key"):
            add({"kind": "registry", "key": sw["registry_key"],
                 "name": sw.get("name", ""),
                 "detail": "卸载注册表项"})
        loc = safe_install_dir(sw.get("install_location"))
        if loc and os.path.isdir(loc):
            for dirpath, dirnames, filenames in os.walk(loc):
                dirnames[:] = [d for d in dirnames
                               if not disk_audit.is_reparse(
                                   Path(dirpath) / d)]
                for name in filenames:
                    full = os.path.join(dirpath, name)
                    try:
                        size = os.lstat(full).st_size
                    except OSError:
                        size = 0
                    add({"kind": "file", "path": full, "size": size,
                         "verdict": "REVIEW",
                         "reason": f"安装目录文件（{sw.get('name','')}）"})
                    if len(items) >= MAX_PATHS:
                        return items
        kws = software_keywords(sw)
        if kws:
            if virtual_snapshot is not None:
                others = [s for s in virtual_snapshot
                          if isinstance(s, dict) and s.get("kind")
                          and _match(f"{s.get('name','')} "
                                     f"{s.get('detail','')} "
                                     f"{s.get('key','')}", kws)]
            else:
                others = scan_rogue_windows(kws, runner)
            for o in others:
                # Never sweep another program's uninstall key by a
                # loose keyword; only the ticked one (added above).
                if o.get("kind") == "registry" and \
                        o.get("key") != sw.get("registry_key"):
                    continue
                add(o)
    return items

def do_software_cleanup(body, runner=None, deleter=None, killer=None,
                        locker_finder=None, data_dir=None,
                        admin_check=None, platform_name=None, lock=None):
    """Deep-clean ticked installed software. Same triple gate +
    phrase as super cleanup. dry_run returns the item plan."""
    gate = check_super_gates(body)
    if gate:
        return {"error": gate}
    sw_list = body.get("software")
    if not isinstance(sw_list, list) or not sw_list:
        return {"error": "没勾选任何软件，未执行"}
    if len(sw_list) > 200 or not all(
            isinstance(s, dict) and s.get("name") for s in sw_list):
        return {"error": "勾选软件列表不对，未执行"}
    items = software_cleanup_items(
        sw_list, runner=runner,
        virtual_snapshot=body.get("virtual_snapshot"))
    if not items:
        return {"error": "没找到可清理项（无注册表项/安装目录/残留），"
                         "未执行", "software": [s["name"] for s in sw_list]}
    sub = dict(body)
    sub["items"] = items
    result = do_rogue_cleanup(
        sub, runner=runner, deleter=deleter, killer=killer,
        locker_finder=locker_finder, data_dir=data_dir,
        admin_check=admin_check, platform_name=platform_name, lock=lock)
    result["software"] = [s["name"] for s in sw_list]
    result["item_count"] = len(items)
    return result
