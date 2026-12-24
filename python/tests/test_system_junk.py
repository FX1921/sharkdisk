"""Windows system-junk classification tests (2026-12-16).

System junk inside C:\\Windows / C:\\ProgramData must be recognised,
but must NEVER land in SAFE_CACHE_CANDIDATE: it is cleaned only via
system mechanisms (Disk Cleanup / DISM / pnputil), never hand-deleted.
Pure classification on synthetic paths; touches no real disk.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import disk_audit

CASES = [
    # update cache / delivery optimization
    (r"C:\Windows\SoftwareDistribution\Download\abc\update.cab",
     "SYSTEM_JUNK_UPDATE_CACHE"),
    (r"\\?\C:\Windows\SoftwareDistribution\Download\abc\update.cab",
     "SYSTEM_JUNK_UPDATE_CACHE"),
    (r"C:\ProgramData\Microsoft\Windows\DeliveryOptimization\Cache\f.bin",
     "SYSTEM_JUNK_UPDATE_CACHE"),
    (r"D:\DeliveryOptimization\Cache\f.bin", "SYSTEM_JUNK_UPDATE_CACHE"),
    (r"C:\Windows\SoftwareDistribution\DataStore\DataStore.edb",
     "REVIEW_SYSTEM_UPDATE_STORE"),
    # WinSxS: DISM only
    (r"C:\Windows\WinSxS\amd64_component\file.dll",
     "SYSTEM_JUNK_WINSXS_DISM_ONLY"),
    (r"C:\Windows\servicing\LCU\package.mum",
     "SYSTEM_JUNK_WINSXS_DISM_ONLY"),
    # temp / logs / prefetch
    (r"C:\Windows\Temp\old.tmp", "SYSTEM_JUNK_TEMP"),
    (r"C:\Windows\Logs\CBS\CBS.log", "SYSTEM_JUNK_LOG"),
    (r"C:\Windows\Panther\setupact.log", "SYSTEM_JUNK_LOG"),
    (r"C:\Windows\System32\winevt\Logs\System.evtx", "SYSTEM_JUNK_LOG"),
    (r"C:\Windows\INF\setupapi.dev.log", "SYSTEM_JUNK_LOG"),
    (r"C:\ProgramData\USOShared\Logs\uso.log", "SYSTEM_JUNK_LOG"),
    (r"C:\Windows\Prefetch\APP.EXE-1234.pf", "SYSTEM_JUNK_PREFETCH"),
    # error reports / crash dumps
    (r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\r\Report.wer",
     "SYSTEM_JUNK_ERROR_REPORT"),
    (r"C:\Windows\Minidump\121626-1.dmp", "SYSTEM_JUNK_ERROR_REPORT"),
    (r"C:\Windows\LiveKernelReports\watchdog.dmp",
     "SYSTEM_JUNK_ERROR_REPORT"),
    (r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Results\x",
     "SYSTEM_JUNK_DEFENDER_HISTORY"),
    # old drivers: pnputil only
    (r"C:\Windows\System32\DriverStore\FileRepository\nv_disp.inf_amd64\a.sys",
     "SYSTEM_JUNK_DRIVER_STORE"),
    # old Windows / recycle bin
    (r"C:\Windows.old\Windows\System32\old.dll", "SYSTEM_JUNK_OLD_WINDOWS"),
    (r"C:\$Recycle.Bin\S-1-5-21\$RABC123.tmp", "SYSTEM_JUNK_RECYCLE_BIN"),
    # protected system trees: recognised, never hand-deleted
    (r"C:\Windows\Installer\abc.msi", "KEEP_SYSTEM_INSTALLER"),
    (r"C:\Windows\System32\kernel32.dll", "KEEP_SYSTEM_FILE"),
    (r"C:\Windows\Fonts\msyh.ttc", "KEEP_SYSTEM_FILE"),
    (r"C:\Windows\INF\oem1.inf", "KEEP_SYSTEM_FILE"),
    (r"C:\ProgramData\Package Cache\{guid}\setup.msi",
     "REVIEW_SYSTEM_PACKAGE_CACHE"),
    (r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
     "REVIEW_SYSTEM_SEARCH_INDEX"),
    # traps: not anchored at drive root -> generic rules, not system junk
    (r"D:\backup\Windows\Temp\keep.tmp", "SAFE_CACHE_CANDIDATE"),
    (r"D:\backup\Windows\System32\notes.md", "REVIEW_CODE_OR_SESSION"),
    (r"C:\Users\u\Downloads\windows-update.log", "REVIEW"),
    # generic rules still work
    (r"C:\Users\u\cache\old.tmp", "SAFE_CACHE_CANDIDATE"),
    (r"C:\pagefile.sys", "SYSTEM_RESERVED"),
]

for path, want in CASES:
    got, reason = disk_audit.classify(Path(path), 10, 30.0)
    assert got == want, (path, got, want)
    # the core safety invariant: system junk is never hand-deletable
    if want.startswith(("SYSTEM_JUNK", "KEEP_SYSTEM", "REVIEW_SYSTEM")):
        assert got != "SAFE_CACHE_CANDIDATE", path
        assert "不手删" in reason or "永不手删" in reason or \
            "绝不手删" in reason, (path, reason)
print("system junk classify OK", len(CASES), "cases")
