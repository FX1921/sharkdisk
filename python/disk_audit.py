#!/usr/bin/env python3
"""Read-only disk audit. NEVER deletes, moves, or modifies scanned files.

Modes (user-specified 2026-12-15):
  quick : metadata only (size/type/age) + importance first-pass. Minutes.
  deep  : quick + content sniff/hash only for large or uncertain files.
  full  : hash every non-sensitive file for duplicates; slowest.

Safety invariants:
  - Sensitive paths (keys, credentials, Documents, .ssh, wallets) are
    classified KEEP_NEVER_TOUCH and their contents are never read,
    even in full mode.
  - Symlinks / Windows junctions (reparse points) are recorded, not followed,
    so junctioned-to-D folders are not double-counted on C.
  - Output is a report only. Deletion requires a separate, user-approved step.
"""
import argparse, csv, hashlib, heapq, json, math, os, platform, stat
import subprocess, sys, time
from collections import defaultdict
from pathlib import Path

try:
    import health_pro
    from hidden_process import powershell_exe, run_hidden
except ImportError:  # run as a loose script from another cwd
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import health_pro
    from hidden_process import powershell_exe, run_hidden

SENSITIVE_HINTS = ("credential", "private-key", "private_key", ".ssh", "wallet",
                   "keystore", ".pem", ".key", "id_rsa", "id_ed25519", "password",
                   "private-credentials", ".gnupg", ".aws")
# Codex review 2026-12-16: cache matching must be whole path components,
# never substrings ("catalog"/"dialog"/"login" must not hit "log").
# NOTE: "tmp"/"temp" deliberately excluded (hardening): a user folder
# named tmp often holds staging files that matter. Real temp dirs still
# get cleaned via .tmp/.cache extensions and named cache components.
CACHE_COMPONENTS = {"cache", "caches", "crashdumps", "shadercache",
                    "gpucache", "code cache", "npm-cache", "__pycache__",
                    "cache_data", "codecache"}
SYSTEM_FILES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys", "memory.dmp"}
CREATIVE_APP_COMPONENTS = {"douyinar"}  # 像塑: drafts/assets may live under Cache
# Extensions that are disposable by themselves. .log/.dmp/.etl are NOT in
# this set: an old log outside a cache directory may be an audit trail, so
# those are only safe inside a whitelisted cache component (hardening).
CACHE_EXTS = {".tmp", ".cache"}
LOG_EXTS = {".log", ".dmp", ".etl"}
MODEL_EXTS = {".gguf", ".safetensors", ".bin", ".pt", ".pth", ".onnx"}
CODE_EXTS = {".py", ".js", ".ts", ".rs", ".go", ".md", ".json", ".toml", ".yaml", ".yml"}
MEDIA_EXTS = {".jpg", ".jpeg", ".png", ".mp4", ".mov", ".mp3", ".wav", ".webp"}
ARCHIVE_EXTS = {".zip", ".7z", ".rar", ".tar", ".gz", ".iso", ".img"}


def is_reparse(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
        st = p.lstat()
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except OSError:
        return False


def classify_system_junk(parts, name, ext):
    """Windows system-junk recognition (user feedback 2026-12-16: the
    generic rules missed junk inside C:\\Windows / C:\\ProgramData).

    Anchored at the drive root only, so a backup folder that merely
    contains a "windows" component is never misjudged. Every verdict
    here is deliberately NOT SAFE_CACHE_CANDIDATE: system junk is
    cleaned only through system mechanisms (Disk Cleanup / Storage
    Sense / DISM / Delete-DeliveryOptimizationCache / pnputil), never
    by hand-deleting files, so the cleanup executor refuses them.
    Returns (verdict, reason) or None when no system rule matches.
    """
    rel = list(parts)
    if rel and (rel[0] == "/" or (len(rel[0]) == 2 and rel[0].endswith(":"))):
        rel = rel[1:]
    if not rel:
        return None
    seq = lambda *xs: rel[:len(xs)] == list(xs)
    if rel[0] in ("windows.old", "$windows.~bt", "$windows.~ws", "$winreagent"):
        return ("SYSTEM_JUNK_OLD_WINDOWS",
                "旧系统/升级残留，走磁盘清理「以前的 Windows 安装」，不手删")
    if rel[0] == "$recycle.bin":
        return ("SYSTEM_JUNK_RECYCLE_BIN", "回收站，走清空回收站，不手删")
    if seq("deliveryoptimization", "cache"):
        return ("SYSTEM_JUNK_UPDATE_CACHE",
                "传递优化缓存，走 Delete-DeliveryOptimizationCache/磁盘清理，不手删")
    if rel[0] == "programdata":
        if seq("programdata", "microsoft", "windows", "wer") or \
                seq("programdata", "microsoft", "windows", "windows error reporting"):
            return ("SYSTEM_JUNK_ERROR_REPORT",
                    "错误报告(WER)，走磁盘清理「Windows 错误报告」，不手删")
        if seq("programdata", "microsoft", "windows", "deliveryoptimization"):
            return ("SYSTEM_JUNK_UPDATE_CACHE",
                    "传递优化缓存，走 Delete-DeliveryOptimizationCache/磁盘清理，不手删")
        if seq("programdata", "microsoft", "windows defender", "scans", "history"):
            return ("SYSTEM_JUNK_DEFENDER_HISTORY",
                    "Defender 扫描历史，走磁盘清理/Defender 设置，不手删")
        if seq("programdata", "usoshared", "logs") or \
                seq("programdata", "microsoft", "windows", "setup"):
            return ("SYSTEM_JUNK_LOG", "系统更新/安装日志，走磁盘清理，不手删")
        if seq("programdata", "package cache"):
            return ("REVIEW_SYSTEM_PACKAGE_CACHE",
                    "安装包缓存，修复/卸载可能要用，人工判，不手删")
        if seq("programdata", "microsoft", "search"):
            return ("REVIEW_SYSTEM_SEARCH_INDEX",
                    "搜索索引，删了要重建索引，人工判，不手删")
        if seq("programdata", "microsoft", "windows"):
            return ("REVIEW_SYSTEM_APP_DATA",
                    "ProgramData 系统应用数据，未命中垃圾规则，人工判")
        return None
    if rel[0] != "windows":
        return None
    sub = rel[1] if len(rel) > 1 else ""
    if sub == "winsxs" or seq("windows", "servicing", "lcu"):
        return ("SYSTEM_JUNK_WINSXS_DISM_ONLY",
                "WinSxS 组件存储，只许 DISM 组件清理(AnalyzeComponentStore/"
                "StartComponentCleanup)，绝不手删")
    if seq("windows", "softwaredistribution", "download") or \
            seq("windows", "softwaredistribution", "deliveryoptimization") or \
            sub == "deliveryoptimization":
        return ("SYSTEM_JUNK_UPDATE_CACHE",
                "Windows 更新下载缓存，走磁盘清理「Windows 更新清理」，不手删")
    if sub == "softwaredistribution":
        return ("REVIEW_SYSTEM_UPDATE_STORE",
                "更新数据库/状态，停服务后由系统清理，人工判，不手删")
    if sub == "temp":
        return ("SYSTEM_JUNK_TEMP", "Windows 临时文件，走磁盘清理/存储感知，不手删")
    if sub in ("minidump", "livekernelreports") or \
            seq("windows", "system32", "wer"):
        return ("SYSTEM_JUNK_ERROR_REPORT",
                "崩溃转储/错误报告，走磁盘清理，不手删")
    if sub in ("logs", "panther", "debug", "tracing") or \
            seq("windows", "system32", "winevt", "logs") or \
            (sub == "inf" and name.startswith("setupapi") and ext == ".log"):
        return ("SYSTEM_JUNK_LOG", "系统日志，走磁盘清理/事件查看器清理，不手删")
    if seq("windows", "system32", "driverstore"):
        return ("SYSTEM_JUNK_DRIVER_STORE",
                "驱动库，旧驱动只许 pnputil/DISM 删驱动包，绝不手删文件")
    if sub == "prefetch":
        return ("SYSTEM_JUNK_PREFETCH", "预读缓存，走磁盘清理，不手删")
    if sub == "installer":
        return ("KEEP_SYSTEM_INSTALLER",
                "Windows Installer 缓存，卸载/修复要用，永不手删")
    if sub == "downloaded program files":
        return ("REVIEW_SYSTEM_DOWNLOADED_PROGRAMS",
                "已下载的程序控件缓存，人工判，不手删")
    return ("KEEP_SYSTEM_FILE",
            "Windows 系统文件，未命中系统垃圾规则，永不手删")


def _classification_parts(path):
    """Split Windows and POSIX paths independently of the host OS.

    Path.parts on a Windows host retains the drive-root component (for
    example ``C:\\``), while the system-junk rules expect a path anchored
    directly at that drive's root. Canonical extended paths (``\\\\?\\C:``)
    must classify the same way as ordinary drive paths.
    """
    raw = str(path).replace("\\", "/").lower()
    if raw.startswith("//?/unc/"):
        raw = "//" + raw[len("//?/unc/"):]
    elif raw.startswith("//?/"):
        raw = raw[4:]
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
        raw = raw[2:]
    return [part for part in raw.split("/") if part not in ("", ".")]


def classify(path: Path, size: int, age_days: float):
    low = str(path).lower().replace("\\", "/")
    parts = _classification_parts(path)
    partset = set(parts)
    # Derive name/ext from the normalised path so Windows paths classify
    # identically when scanned/tested on non-Windows hosts.
    name = low.rstrip("/").rsplit("/", 1)[-1]
    ext = "." + name.rsplit(".", 1)[-1] if "." in name[1:] else ""
    # Priority per Codex review: sensitive > system > protected trees
    # (.codex/.git/browser profile/creative apps) > models > code/session
    # > archive/media > whitelisted cache > big > review.
    if any(h in low for h in SENSITIVE_HINTS) or "documents" in partset:
        return "KEEP_NEVER_TOUCH", "密钥/凭据/文档路径，内容不读、永不自动清"
    if name in SYSTEM_FILES:
        return "SYSTEM_RESERVED", "系统保留文件，只统计大小，不读内容"
    system = classify_system_junk(parts, name, ext)
    if system:
        return system
    if ".codex" in partset:
        sub = next((x for x in ("sessions", "archived_sessions", "history",
                                "log", "logs", "cache", "skills", "prompts")
                    if x in partset), "other")
        return "REVIEW_CODEX_" + sub.upper(), ".codex 整树保护，逐项标注，不默认删"
    if ".git" in partset:
        return "KEEP", "代码仓库内部文件"
    if partset & CREATIVE_APP_COMPONENTS:
        return "REVIEW_CREATIVE_APP", "创作应用数据（像塑），草稿素材可能在缓存目录，整树人工判"
    if ("user data" in partset or "profiles" in partset) and \
            partset & {"chrome", "edge", "firefox", "brave", "chromium"}:
        return "REVIEW_BROWSER_PROFILE", "浏览器 profile，登录态/扩展/离线数据，不默认清"
    model_ctx = bool(partset & {"models", "model", ".ollama", "ollama",
                                "huggingface", "hub", "blobs", "gguf"})
    if (ext in MODEL_EXTS and size > 100 * 1024**2) or \
            (model_ctx and size > 100 * 1024**2 and ext in MODEL_EXTS | {""}):
        return "REVIEW_BIG_MODEL", "大模型文件/分片，是否保留由用户拍板"
    if ext in CODE_EXTS:
        return "REVIEW_CODE_OR_SESSION", "代码/会话记录，逐个标清再判，不默认删"
    if ext in ARCHIVE_EXTS and size > 200 * 1024**2:
        return "REVIEW_BIG_ARCHIVE", "大压缩包/镜像，可能可删或移D盘"
    if ext in MEDIA_EXTS and size > 100 * 1024**2:
        return "REVIEW_BIG_MEDIA", "大媒体文件，深扫看内容再判"
    if (partset & CACHE_COMPONENTS) or ext in CACHE_EXTS:
        if isinstance(age_days, (int, float)) and math.isfinite(age_days) \
                and age_days > 7:
            return "SAFE_CACHE_CANDIDATE", "白名单缓存目录/临时文件且超过7天未动"
        return "REVIEW_CACHE_RECENT", "缓存/临时/日志但最近在用"
    if ext in LOG_EXTS:
        return "REVIEW", "日志/转储文件不在缓存目录，可能是审计记录，人工判"
    if size > 1024**3:
        return "REVIEW_OVER_1GB", "单文件超过1GB，必须人工看"
    if "appdata" in partset:
        return "REVIEW_APP_DATA", "AppData 应用数据，人工判"
    return "REVIEW", "未分类，汇总后人工判"


def sha256_head(p: Path, full: bool) -> str:
    """Hash a regular file. Returns "" on any read failure (caller counts
    it as a scan error). Never opens non-regular files (FIFO/device/socket
    would block forever)."""
    h = hashlib.sha256()
    try:
        if not stat.S_ISREG(p.lstat().st_mode):
            return ""
        with p.open("rb") as f:
            if full:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            else:  # head+tail sample for deep mode (candidate filter only)
                h.update(f.read(1024 * 1024))
                f.seek(0, os.SEEK_END)
                if f.tell() > 1024 * 1024:
                    f.seek(-1024 * 1024, os.SEEK_END)
                    h.update(f.read(1024 * 1024))
    except OSError:
        return ""
    return h.hexdigest()


MAX_STORED_ERRORS = 1000
MAX_DUP_PATHS = 10


def _normalise_roots(roots):
    """Resolve roots, require existing directories, drop duplicates and
    roots contained in another root (no double counting). Resolving also
    means classification sees the real target path, not a junction alias."""
    if isinstance(roots, (str, bytes)) or not isinstance(roots, (list, tuple)):
        raise ValueError("roots must be a list of directory paths")
    resolved = []
    for r in roots:
        if not isinstance(r, str) or not r:
            raise ValueError(f"invalid scan root: {r!r}")
        rp = Path(r).resolve()
        if not rp.is_dir():
            raise ValueError(f"scan root is not an existing directory: {r}")
        resolved.append(rp)
    resolved = sorted(set(resolved), key=lambda x: len(x.parts))
    kept = []
    for rp in resolved:
        if any(rp == k or k in rp.parents for k in kept):
            continue
        kept.append(rp)
    if not kept:
        raise ValueError("no scan roots given")
    return kept


def scan(roots, mode, deep_min_mb, row_limit=None, exclude_dirs=()):
    """Returns (rows, duplicate_groups, errors, error_count, stats).

    row_limit bounds memory for the web page: only the largest row_limit
    SAFE rows and largest row_limit other rows are kept; stats always
    covers every scanned file. errors is capped, error_count is exact."""
    if mode not in ("quick", "deep", "full"):
        raise ValueError(f"unknown scan mode: {mode!r}")
    try:
        deep_min_mb = float(deep_min_mb)
    except (TypeError, ValueError):
        raise ValueError("deep_min_mb must be a number")
    if not math.isfinite(deep_min_mb) or deep_min_mb < 0:
        raise ValueError("deep_min_mb must be finite and >= 0")
    roots = _normalise_roots(roots)
    excluded = {Path(e).resolve() for e in exclude_dirs}
    now = time.time()
    rows, errors, error_count = [], [], 0
    safe_heap, other_heap = [], []  # bounded mode: (size, seq, row)
    seq = 0
    stats = {"file_count": 0, "total_bytes": 0, "by_verdict": {}}

    def note_error(path, msg):
        nonlocal error_count
        error_count += 1
        if len(errors) < MAX_STORED_ERRORS:
            errors.append({"path": str(path), "error": str(msg)})

    def keep(row):
        nonlocal seq
        seq += 1
        stats["file_count"] += 1
        stats["total_bytes"] += row["size"]
        v = stats["by_verdict"].setdefault(row["verdict"], [0, 0])
        v[0] += 1
        v[1] += row["size"]
        if row_limit is None:
            rows.append(row)
            return
        heap = safe_heap if row["verdict"] == "SAFE_CACHE_CANDIDATE" else other_heap
        item = (row["size"], seq, row)
        if len(heap) < row_limit:
            heapq.heappush(heap, item)
        elif row_limit and row["size"] > heap[0][0]:
            heapq.heapreplace(heap, item)

    hash_index = defaultdict(list)  # (size, hash) -> [paths capped]
    hash_counts = defaultdict(int)
    for root in roots:
        def _onerr(e):
            note_error(getattr(e, "filename", "?") or "?", "walk: " + str(e))
        for dirpath, dirnames, filenames in os.walk(
                root, followlinks=False, onerror=_onerr):
            d = Path(dirpath)
            # Do not descend into junctions/symlinks or excluded dirs
            dirnames[:] = [x for x in dirnames
                           if not is_reparse(d / x)
                           and (d / x).resolve() not in excluded]
            for name in filenames:
                p = d / name
                try:
                    if is_reparse(p):
                        continue
                    st = p.lstat()
                except OSError as e:
                    note_error(p, e)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue  # FIFO/device/socket: never open, would hang
                age = (now - st.st_mtime) / 86400
                verdict, reason = classify(p, st.st_size, age)
                digest = ""
                if verdict not in ("KEEP_NEVER_TOUCH", "SYSTEM_RESERVED",
                                   "KEEP") \
                        and not verdict.startswith("REVIEW_CODEX"):
                    want = mode == "full" or (
                        mode == "deep"
                        and st.st_size >= deep_min_mb * 1024**2)
                    if want:
                        digest = sha256_head(p, full=(mode == "full"))
                        if not digest:
                            note_error(p, "hash read failed (locked/changed?)")
                row = {"path": str(p), "size": st.st_size,
                       "age_days": round(age, 1), "verdict": verdict,
                       "reason": reason, "hash": digest}
                keep(row)
                if digest:
                    key = (st.st_size, digest)
                    hash_counts[key] += 1
                    if len(hash_index[key]) < MAX_DUP_PATHS:
                        hash_index[key].append(str(p))
    # Duplicate groups. Deep-mode head+tail samples only nominate
    # candidates; confirm with a full hash so same-head/tail files with
    # different middles are not reported as duplicates.
    dups = {}
    for (size, digest), paths in hash_index.items():
        if hash_counts[(size, digest)] < 2:
            continue
        if mode == "deep":
            confirmed = defaultdict(list)
            for path in paths:
                full = sha256_head(Path(path), full=True)
                if full:
                    confirmed[full].append(path)
                else:
                    note_error(path, "duplicate-confirm hash failed")
            for full, ps in confirmed.items():
                if len(ps) > 1:
                    dups[f"{size}:{full[:12]}"] = ps
        else:
            dups[f"{size}:{digest[:12]}"] = paths
    if row_limit is not None:
        rows = [r for _, _, r in safe_heap] + [r for _, _, r in other_heap]
    return rows, dups, errors, error_count, stats


HEALTH_PS = r"""
$smartError = $null
function Get-WmiSmart($class) {
  try {
    return @(Get-CimInstance -Namespace root\wmi -ClassName $class `
      -ErrorAction Stop)
  } catch {
    if (-not $script:smartError) {
      $script:smartError = [string]$_.Exception.Message
    }
    return @()
  }
}
$gdDisks = @(try { Get-Disk -ErrorAction Stop } catch { @() })
$smartData = Get-WmiSmart 'MSStorageDriver_FailurePredictData'
$smartThr = Get-WmiSmart 'MSStorageDriver_FailurePredictThresholds'
$smartStatus = Get-WmiSmart 'MSStorageDriver_FailurePredictStatus'
$eventError = $null
$events = @(try {
  Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = @(1, 2, 3);
    StartTime = (Get-Date).AddDays(-30) } -MaxEvents 2000 `
    -ErrorAction Stop |
  Where-Object { $_.ProviderName -match 'disk|storahci|stornvme|ntfs|storport' } |
  Select-Object -First 200 | ForEach-Object {
    $msg = [string]$_.Message
    if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) }
    [ordered]@{
      time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
      provider = [string]$_.ProviderName
      id = [int]$_.Id
      message = $msg
    }
  }
} catch { $eventError = [string]$_.Exception.Message; @() })
$pds = @(Get-PhysicalDisk)
function Match-Disk($pd) {
  foreach ($g in $gdDisks) {
    if ($pd.UniqueId -and $g.UniqueId -and
        [string]$pd.UniqueId -eq [string]$g.UniqueId) { return $g }
  }
  foreach ($g in $gdDisks) {
    if ([string]$g.Number -eq [string]$pd.DeviceId) { return $g }
  }
  return $null
}
function Match-Smart($pd, $list) {
  if (-not $list -or $list.Count -eq 0) { return $null }
  if ($list.Count -eq 1 -and $pds.Count -eq 1) { return $list[0] }
  $tokens = @([string]$pd.FriendlyName -split '[^A-Za-z0-9]+' |
    Where-Object { $_.Length -ge 3 })
  $best = $null; $bestScore = 0; $tie = $false
  foreach ($item in $list) {
    $score = 0
    foreach ($t in $tokens) {
      if ([string]$item.InstanceName -like "*$t*") { $score++ }
    }
    if ($score -gt $bestScore) {
      $best = $item; $bestScore = $score; $tie = $false
    } elseif ($score -eq $bestScore -and $score -gt 0) { $tie = $true }
  }
  if ($bestScore -gt 0 -and -not $tie) { return $best }
  return $null
}
function Smart-ByInstance($list, $instance) {
  if ($instance) {
    foreach ($item in $list) {
      if ([string]$item.InstanceName -eq [string]$instance) { return $item }
    }
  }
  return $null
}
function To-B64($bytes) {
  if ($null -eq $bytes) { return $null }
  try { return [Convert]::ToBase64String([byte[]]$bytes) } catch { return $null }
}
$disks = @($pds | ForEach-Object {
  $pd = $_
  $rc = $null
  try { $rc = $pd | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
  $g = Match-Disk $pd
  $sd = Match-Smart $pd $smartData
  $inst = if ($sd) { [string]$sd.InstanceName } else { $null }
  $ss = Smart-ByInstance $smartStatus $inst
  if (-not $ss) { $ss = Match-Smart $pd $smartStatus }
  $st = Smart-ByInstance $smartThr $inst
  if (-not $st) { $st = Match-Smart $pd $smartThr }
  [ordered]@{
    friendly_name = $pd.FriendlyName
    media_type = [string]$pd.MediaType
    bus_type = [string]$pd.BusType
    health_status = [string]$pd.HealthStatus
    operational_status = [string]$pd.OperationalStatus
    size_bytes = [int64]$pd.Size
    firmware_version = $pd.FirmwareVersion
    disk_number = if ($g) { [int]$g.Number } else { $null }
    partition_style = if ($g) { [string]$g.PartitionStyle } else { $null }
    is_boot = if ($g) { [bool]$g.IsBoot } else { $null }
    is_system = if ($g) { [bool]$g.IsSystem } else { $null }
    logical_sector_bytes = if ($g) { [int]$g.LogicalSectorSize } else { $null }
    physical_sector_bytes = if ($g) { [int]$g.PhysicalSectorSize } else { $null }
    temperature_c = if ($rc) { $rc.Temperature } else { $null }
    temperature_max_c = if ($rc) { $rc.TemperatureMax } else { $null }
    wear_percent = if ($rc) { $rc.Wear } else { $null }
    power_on_hours = if ($rc) { $rc.PowerOnHours } else { $null }
    start_stop_cycles = if ($rc) { $rc.StartStopCycleCount } else { $null }
    load_unload_cycles = if ($rc) { $rc.LoadUnloadCycleCount } else { $null }
    read_errors_total = if ($rc) { $rc.ReadErrorsTotal } else { $null }
    read_errors_uncorrected = if ($rc) { $rc.ReadErrorsUncorrected } else { $null }
    write_errors_total = if ($rc) { $rc.WriteErrorsTotal } else { $null }
    write_errors_uncorrected = if ($rc) { $rc.WriteErrorsUncorrected } else { $null }
    read_latency_max_ms = if ($rc) { $rc.ReadLatencyMax } else { $null }
    write_latency_max_ms = if ($rc) { $rc.WriteLatencyMax } else { $null }
    flush_latency_max_ms = if ($rc) { $rc.FlushLatencyMax } else { $null }
    manufacture_date = if ($rc) { [string]$rc.ManufactureDate } else { $null }
    _smart_data_b64 = if ($sd) { To-B64 $sd.VendorSpecific } else { $null }
    _smart_thresholds_b64 = if ($st) { To-B64 $st.VendorSpecific } else { $null }
    _smart_predict_failure = if ($ss) { [bool]$ss.PredictFailure } else { $null }
  }
})
[ordered]@{
  disks = $disks
  events = $events
  event_error = $eventError
  smart_error = $smartError
} | ConvertTo-Json -Depth 6
"""


def assess_health(d):
    """Plain-language verdict. Missing counters are 'not exposed', never 0."""
    notes, level = [], "OK"
    hs = (d.get("health_status") or "").lower()
    if hs and hs != "healthy":
        level = "WARNING" if hs == "warning" else "CRITICAL"
        notes.append(f"Windows HealthStatus = {d.get('health_status')}")
    def _num(v):
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) \
            and math.isfinite(v) else None
    temp, tmax = _num(d.get("temperature_c")), _num(d.get("temperature_max_c"))
    if temp is not None:
        if tmax and temp >= tmax - 5:
            level = "CRITICAL"; notes.append(f"温度 {temp}°C 接近上限 {tmax}°C")
        elif temp >= 70:
            level = max(level, "WARNING", key=["OK", "WARNING", "CRITICAL"].index)
            notes.append(f"温度偏高 {temp}°C")
        else:
            notes.append(f"温度 {temp}°C 正常")
    wear = _num(d.get("wear_percent"))
    if wear is not None:
        if wear >= 90:
            level = "CRITICAL"; notes.append(f"磨损 {wear}%，寿命将尽，尽快备份换盘")
        elif wear >= 70:
            level = max(level, "WARNING", key=["OK", "WARNING", "CRITICAL"].index)
            notes.append(f"磨损 {wear}%，注意备份")
        else:
            notes.append(f"磨损 {wear}%，寿命充足")
    for k, label in (("read_errors_uncorrected", "读不可纠正错误"),
                     ("write_errors_uncorrected", "写不可纠正错误")):
        if d.get(k):
            level = "CRITICAL"; notes.append(f"{label} {d[k]} 次")
    smart = d.get("smart") or {}
    if smart.get("predict_failure") is True:
        level = "CRITICAL"
        notes.append("SMART 预测此盘即将故障（PredictFailure），立即备份换盘")
    for a in smart.get("attributes") or []:
        if a.get("status") == "failed":
            level = "CRITICAL"
            notes.append(f"SMART {a.get('id')} {a.get('name_zh')} 已跌破阈值"
                         f"（值 {a.get('value')} ≤ 阈值 {a.get('threshold')}）")
        elif a.get("status") == "warning" and a.get("critical"):
            level = max(level, "WARNING",
                        key=["OK", "WARNING", "CRITICAL"].index)
            notes.append(f"SMART {a.get('id')} {a.get('name_zh')} 原始值 "
                         f"{a.get('raw')}（非零，需留意）")
    ev_count = (d.get("event_errors") or {}).get("count")
    if ev_count:
        notes.append(f"近 30 天系统日志磁盘相关错误 {ev_count} 条")
    missing = [k for k in ("power_on_hours", "start_stop_cycles",
                           "read_errors_total", "write_errors_total")
               if d.get(k) is None]
    if missing:
        notes.append("Windows 接口未暴露: " + ", ".join(missing) +
                     "（接口未暴露，未伪造）")
    return level, notes


def _elevated_health_stdout(ps):
    """UAC-elevated retry for reliability counters; None if declined."""
    import tempfile
    try:
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "health.ps1"
            out_file = Path(td) / "health.json"
            script.write_text(
                HEALTH_PS + f" | Out-File -Encoding utf8 '{out_file}'\n",
                encoding="utf-8")
            launch = (
                f"Start-Process -FilePath '{ps}' -Verb RunAs -Wait "
                f"-WindowStyle Hidden -ArgumentList '-WindowStyle','Hidden',"
                f"'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',"
                f"'-File','{script}'")
            r = run_hidden(
                [ps, "-Command", launch],
                capture_output=True, text=True, timeout=120)
            if r.returncode == 0 and out_file.exists():
                return out_file.read_text(encoding="utf-8-sig")
    except Exception:
        pass
    return None


def health_check():
    """Read-only professional drive health. Windows: Get-PhysicalDisk +
    Get-Disk (disk number, partition style, boot/system, sector sizes) +
    Get-StorageReliabilityCounter (temperature, wear, power-on hours,
    start/stop cycles, error counters, max latencies) + WMI root\\wmi
    MSStorageDriver_FailurePredict* raw SMART attributes (ATA/SATA; NVMe
    honestly reports unsupported) + 30 days of System event-log disk
    errors. Each disk gets a transparent 0-100 score with listed
    deductions and recommendations. Serial numbers are deliberately not
    collected. Other OSes: report unsupported. Never raises."""
    if platform.system() != "Windows":
        return {"supported": False,
                "reason": "health check currently Windows-only "
                          "(Get-PhysicalDisk); use smartctl on Linux/macOS",
                "disks": []}
    try:
        # Hidden child: CREATE_NO_WINDOW + SW_HIDE + null stdin +
        # absolute powershell.exe path (no blank PowerShell popup,
        # no os error 50 from the GUI's invalid stdin).
        ps = powershell_exe()
        p = run_hidden(
            [ps, "-Command", HEALTH_PS],
            capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return {"supported": True,
                "error": "health query timed out after 120s", "disks": []}
    except OSError as e:
        return {"supported": True,
                "error": f"cannot run PowerShell: {e}", "disks": []}
    if p.returncode != 0:
        return {"supported": True, "error": (p.stderr or "").strip()[-500:],
                "disks": []}
    # Temperature/wear null = unelevated reliability counter; retry
    # elevated (UAC) once, keep original if declined.
    # NVMe disks get temperature/wear/power from the NVMe health log
    # (merge_nvme) without elevation, so no UAC retry for them.
    if ('"temperature_c": null' in (p.stdout or "") or
            '"temperature_c":null' in (p.stdout or "")) and \
            '"NVMe"' not in (p.stdout or ""):
        elev = _elevated_health_stdout(ps)
        if elev and '"temperature_c": null' not in elev:
            p_stdout = elev
        else:
            p_stdout = p.stdout
    else:
        p_stdout = p.stdout
    try:
        payload = json.loads((p_stdout or "[]").lstrip("\ufeff"))
    except ValueError as e:
        return {"supported": True,
                "error": f"unparsable health output: {e}", "disks": []}
    events, event_error, smart_error = [], None, None
    if isinstance(payload, dict) and "disks" in payload:
        disks = payload.get("disks") or []
        events = payload.get("events") or []
        event_error = payload.get("event_error")
        smart_error = payload.get("smart_error")
    elif isinstance(payload, dict):
        disks = [payload]
    elif isinstance(payload, list):
        disks = payload
    else:
        return {"supported": True, "error": "unexpected health output",
                "disks": []}
    if isinstance(disks, dict):
        disks = [disks]
    if isinstance(events, dict):
        events = [events]
    disks = [d for d in disks if isinstance(d, dict)]
    events = [e for e in events if isinstance(e, dict)]
    # Distribute event-log errors: explicit disk reference wins; with a
    # single disk every disk error belongs to it; otherwise unassigned
    # events are reported at top level, never guessed onto a disk.
    unassigned = []
    per_disk = {id(d): [] for d in disks}
    for e in events:
        num = health_pro.event_disk_number(e)
        target = next((d for d in disks
                       if d.get("disk_number") == num), None) \
            if num is not None else None
        if target is not None:
            per_disk[id(target)].append(e)
        elif len(disks) == 1:
            per_disk[id(disks[0])].append(e)
        else:
            unassigned.append(e)
    for d in disks:
        data_b64 = d.pop("_smart_data_b64", None)
        thr_b64 = d.pop("_smart_thresholds_b64", None)
        predict = d.pop("_smart_predict_failure", None)
        note = None
        if not data_b64:
            if str(d.get("bus_type") or "").upper() == "NVME":
                note = ("NVMe 盘不通过 Windows WMI 暴露 ATA SMART 属性；"
                        "温度/磨损/通电/累计读写量来自 NVMe SMART/健康"
                        "日志页 02h（见详细报告）。未伪造属性。")
            elif smart_error:
                note = (f"WMI SMART 读取失败：{smart_error}"
                        "（可能需要管理员权限）；未伪造任何属性。")
        d["smart"] = health_pro.smart_section(
            data_b64, thr_b64, predict_failure=predict, note=note)
        d["event_errors"] = health_pro.summarise_events(per_disk[id(d)])
        health_pro.merge_nvme(d)
        health_pro.enrich_disk(d)
        d["verdict"], d["notes"] = assess_health(d)
        if d["score"] < 50:
            d["verdict"] = "CRITICAL"
        elif d["score"] < 80 and d["verdict"] == "OK":
            d["verdict"] = "WARNING"
    result = {"supported": True,
              "source": "Get-PhysicalDisk + Get-Disk + "
                        "Get-StorageReliabilityCounter + WMI SMART "
                        "(MSStorageDriver_FailurePredict*) + System "
                        "event log (30d)",
              "disks": disks}
    if unassigned:
        result["event_errors_unassigned"] = \
            health_pro.summarise_events(unassigned)
    if event_error and not events:
        result["event_log_note"] = \
            f"系统事件日志读取失败（已降级，不影响其它指标）：{event_error}"
    return result


def write_health(out: Path):
    result = health_check()
    out.mkdir(parents=True, exist_ok=True)
    (out / "health.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# 硬盘健康报告（专业版：评分 / SMART 属性 / 事件日志，只读）", ""]
    if not result.get("supported"):
        lines.append(result.get("reason", "unsupported"))
    if result.get("error"):
        lines.append("读取失败: " + result["error"])
    if result.get("event_log_note"):
        lines.append(result["event_log_note"])

    def v(x):
        return "未暴露" if x is None else x

    for d in result.get("disks", []):
        size_gb = (d.get("size_bytes") or 0) / 1024**3
        lines += [f"## {d.get('friendly_name')} [{d.get('verdict')}] "
                  f"评分 {v(d.get('score'))}/100（{v(d.get('grade'))}）", "",
                  f"- 磁盘号: {v(d.get('disk_number'))}，分区表: "
                  f"{v(d.get('partition_style'))}，启动盘: {v(d.get('is_boot'))}"
                  f"，系统盘: {v(d.get('is_system'))}",
                  f"- 类型: {v(d.get('media_type'))} / {v(d.get('bus_type'))}，"
                  f"{size_gb:.1f} GB，固件 {v(d.get('firmware_version'))}",
                  f"- 扇区: 逻辑 {v(d.get('logical_sector_bytes'))} B / "
                  f"物理 {v(d.get('physical_sector_bytes'))} B",
                  f"- Windows 健康状态: {v(d.get('health_status'))} / "
                  f"{v(d.get('operational_status'))}",
                  f"- 温度: {v(d.get('temperature_c'))}°C"
                  f"（上限 {v(d.get('temperature_max_c'))}°C）",
                  f"- 磨损: {v(d.get('wear_percent'))}%",
                  f"- 通电时间: {v(d.get('power_on_hours'))} 小时，"
                  f"启停次数: {v(d.get('start_stop_cycles'))}，"
                  f"磁头加载/卸载: {v(d.get('load_unload_cycles'))}",
                  f"- 读错误: {v(d.get('read_errors_total'))}（不可纠正 "
                  f"{v(d.get('read_errors_uncorrected'))}），写错误: "
                  f"{v(d.get('write_errors_total'))}（不可纠正 "
                  f"{v(d.get('write_errors_uncorrected'))}）",
                  f"- 最大延迟 ms: 读 {v(d.get('read_latency_max_ms'))} / "
                  f"写 {v(d.get('write_latency_max_ms'))} / "
                  f"刷盘 {v(d.get('flush_latency_max_ms'))}"]
        if d.get("score_deductions"):
            lines += ["", "### 评分扣分明细（透明扣分）", ""]
            lines += [f"- -{x['points']} 分：{x['reason']}"
                      for x in d["score_deductions"]]
        else:
            lines += ["", "### 评分扣分明细", "", "- 无扣分"]
        smart = d.get("smart") or {}
        lines += ["", "### SMART 属性", ""]
        if smart.get("supported") and smart.get("attributes"):
            lines += [f"来源: {v(smart.get('source'))}，故障预测 "
                      f"PredictFailure: {v(smart.get('predict_failure'))}", "",
                      "| ID | 属性 | 英文名 | 当前值 | 最差值 | 阈值 | 原始值 | 状态 |",
                      "|---|---|---|---|---|---|---|---|"]
            for a in smart["attributes"]:
                lines.append(
                    f"| {a.get('id')} | {a.get('name_zh')} | "
                    f"{a.get('name_en')} | {v(a.get('value'))} | "
                    f"{v(a.get('worst'))} | {v(a.get('threshold'))} | "
                    f"{v(a.get('raw'))} | {a.get('status')}"
                    f"{'（关键）' if a.get('critical') else ''} |")
        else:
            lines.append(smart.get("note") or "SMART 属性未暴露（未伪造）。")
            if smart.get("predict_failure") is not None:
                lines.append(f"故障预测 PredictFailure: "
                             f"{smart['predict_failure']}")
        ev = d.get("event_errors") or {}
        lines += ["", f"### 系统事件日志错误（近 {ev.get('days', 30)} 天，"
                  f"共 {ev.get('count', 0)} 条）", ""]
        if ev.get("by_provider"):
            lines.append("按来源: " + "，".join(
                f"{k} {n} 条" for k, n in ev["by_provider"].items()))
        for e in ev.get("recent") or []:
            lines.append(f"- {v(e.get('time'))} [{v(e.get('provider'))} "
                         f"#{v(e.get('id'))}] {e.get('message') or ''}")
        if not ev.get("count"):
            lines.append("- 无磁盘相关错误事件")
        lines += ["", "### 建议", ""]
        lines += [f"- {r}" for r in d.get("recommendations") or []]
        lines += [f"- {n}" for n in d.get("notes", [])] + [""]
    un = result.get("event_errors_unassigned")
    if un:
        lines += [f"## 未能归属到具体磁盘的事件（{un.get('count')} 条）", ""]
        lines += [f"- {v(e.get('time'))} [{v(e.get('provider'))} "
                  f"#{v(e.get('id'))}] {e.get('message') or ''}"
                  for e in un.get("recent") or []]
    (out / "health.md").write_text("\n".join(lines), encoding="utf-8",
                                   errors="replace")
    for d in result.get("disks", []):
        print(f"health {d.get('friendly_name')}: {d.get('verdict')} "
              f"score={d.get('score')} temp={d.get('temperature_c')}C "
              f"wear={d.get('wear_percent')}% "
              f"status={d.get('health_status')}")
    if not result.get("disks"):
        print("health: no disks reported", result.get("reason") or
              result.get("error") or "")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="*")
    ap.add_argument("--mode", choices=["quick", "deep", "full"], default="quick")
    ap.add_argument("--deep-min-mb", type=int, default=100)
    ap.add_argument("--health", action="store_true",
                    help="also (or only, if no roots) read drive health/SMART")
    ap.add_argument("--out-dir", required=True, help="Put this on D drive on node PC")
    a = ap.parse_args()
    if a.health:
        write_health(Path(a.out_dir))
        if not a.roots:
            return 0
    if not a.roots:
        ap.error("roots required unless --health is given")
    out = Path(a.out_dir); out.mkdir(parents=True, exist_ok=True)
    try:
        rows, dups, errors, error_count, stats = scan(
            a.roots, a.mode, a.deep_min_mb, exclude_dirs=[out])
    except ValueError as e:
        ap.error(str(e))
    rows.sort(key=lambda r: -r["size"])
    with (out / "files.csv").open("w", newline="", encoding="utf-8-sig", errors="replace") as f:
        w = csv.DictWriter(f, fieldnames=["path", "size", "age_days", "verdict", "reason", "hash"])
        w.writeheader(); w.writerows(rows)
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        by[r["verdict"]][0] += 1; by[r["verdict"]][1] += r["size"]
    summary = {"mode": a.mode, "roots": a.roots,
               "file_count": stats["file_count"],
               "total_bytes": stats["total_bytes"],
               "by_verdict": {k: {"count": v[0], "bytes": v[1]} for k, v in sorted(by.items())},
               "duplicate_groups": dups, "error_count": error_count,
               "top_50": rows[:50]}
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8", errors="replace")
    lines = [f"# 扫盘报告（{a.mode}，只读，未删任何文件）", "",
             f"文件数 {stats['file_count']}，总计 {summary['total_bytes']/1024**3:.2f} GB，读取失败 {error_count}", ""]
    for k, v in summary["by_verdict"].items():
        lines.append(f"- {k}: {v['count']} 个，{v['bytes']/1024**3:.2f} GB")
    lines += ["", "## 最大的 50 个文件", ""]
    for r in rows[:50]:
        lines.append(f"- {r['size']/1024**2:.1f} MB [{r['verdict']}] {r['path']} — {r['reason']}")
    if dups:
        lines += ["", f"## 重复文件组（{len(dups)} 组）", ""]
        for v in list(dups.values())[:50]:
            lines.append("- " + " | ".join(v))
    (out / "report.md").write_text("\n".join(lines), encoding="utf-8", errors="replace")
    print(f"done mode={a.mode} files={stats['file_count']} out={out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
