# AOMEI feature matrix — Python edition

Generated from `aomei_features.FEATURES` (single source of truth;
regenerate rather than editing by hand). Status vocabulary:
`implemented` / `implemented_virtual` (verified on virtual images;
real-disk execution gated in pe_executor, not yet validated on real
Windows/WinPE hardware) / `implemented_plan` (validated plan +
generated script) / `research` (refused, reason documented).

| Feature | Status | Where | Test |
|---|---|---|---|
| 调整/移动分区 Resize/Move | implemented_virtual | engine.VirtualDisk.move/resize; pe_executor journaled raw relocation + GPT transition on image | tests/test_engine.py, tests/test_partition_real.py |
| 一键调整空间 One-click extend | implemented_virtual | engine.auto_extend_plan; partition_real.plan_extend (byte-exact, simulation, gates) | tests/test_engine.py, tests/test_partition_real.py |
| 切割分区 Split | implemented_virtual | engine.VirtualDisk.split; aomei_features.plan_split | tests/test_engine.py, tests/test_aomei_features.py |
| 合并分区 Merge | implemented_virtual | engine.VirtualDisk.merge (adjacent, empty target); aomei_features.plan_merge | tests/test_engine.py, tests/test_aomei_features.py |
| 克隆磁盘 Clone disk | implemented_virtual | engine.clone_to; aomei_features.plan_clone + execute_clone_virtual (journaled copy, GUID regeneration) | tests/test_aomei_features.py |
| 迁移系统 Migrate OS to SSD/HDD | implemented_virtual | aomei_features.plan_migrate_os (validate ESP/MSR/Windows/Recovery, target layout, bcdboot script) + execute_migrate_virtual on images. Real-hardware BCD/driver validation remains research (see PE-DESIGN.md) | tests/test_aomei_features.py |
| 释放空间 Free up space | implemented | disk_audit scan + classification + tick-to-clean in app.py | tests/test_app_mcp.py, tests/test_hardening.py |
| 检测分区 Check partition | implemented | engine.check (payload hashes); gpt_table.check_gpt (CRC/agreement/protective MBR); chkdsk command generation | tests/test_aomei_features.py |
| 修复 Repair | implemented_virtual | aomei_features.repair_gpt (restore bad copy from good copy, refuse ambiguous disagreement); fs repair = generated chkdsk /f (external step) | tests/test_aomei_features.py |
| 分区恢复 Partition recovery | implemented_virtual | aomei_features.scan_image_for_partitions (NTFS/FAT32/exFAT boot-sector signatures) + GPT backup restore | tests/test_aomei_features.py |
| 创建/删除/格式化 Create/Delete/Format | implemented_virtual | aomei_features.create/delete/format_partition on virtual disk; diskpart script generation for real layout | tests/test_aomei_features.py |
| 擦除分区/磁盘 Wipe | implemented_virtual | aomei_features.wipe_partition (overwrite + verify) | tests/test_aomei_features.py |
| 卷标/盘符 Label & drive letter | implemented_virtual | virtual metadata + diskpart assign/label script generation | tests/test_aomei_features.py |
| 4K/1MiB 对齐 Align partition | implemented_virtual | aomei_features.plan_align + pe_executor move | tests/test_aomei_features.py |
| MBR/GPT 互转 Convert MBR<->GPT | implemented_virtual | aomei_features.convert_mbr_to_gpt / convert_gpt_to_mbr on image files; real-disk conversion plan-only (boot mode BIOS/UEFI must match) | tests/test_aomei_features.py |
| 重建 MBR Rebuild MBR | implemented_virtual | protective/boot MBR rewrite on image preserving table + signature; bootsect command generation for real Windows | tests/test_aomei_features.py |
| 坏道检测 Surface test | implemented | health_pro.SurfaceScanner + app.py async job API (/api/health/surface/start|status|cancel): read-only quick-sampled/full scan of \\.\PhysicalDriveN, latency histogram, slow/bad blocks with LBA, speed/ETA, cancel; aomei_features.surface_scan remains the virtual-image variant. Real-Windows run not yet validated on hardware | tests/test_health_pro.py, tests/test_aomei_features.py |
| 专业健康检查 Professional health | implemented | disk_audit.health_check + health_pro: 0-100 transparent score/grade/recommendations, Get-Disk identity/sector sizes, WMI MSStorageDriver_FailurePredict* SMART attribute table (NVMe honestly unsupported), 30-day System event-log disk errors, detailed health.md report | tests/test_health_pro.py |
| 碎片整理/优化 Defrag/Optimize | implemented_plan | Optimize-Volume command generation (Windows does the work; never defrag SSDs — ReTrim instead) | tests/test_aomei_features.py |
| 分配空闲空间 Allocate free space | implemented_virtual | aomei_features.plan_allocate (both directions: donor right reuses partition_real.plan_extend ops; donor left generates shrink_right/move/extend_left) + simulation + execute_allocate_virtual on VirtualDisk. Real execution: right-donor ops are pe_executor-compatible; left-donor real execution is plan-only until pe_executor learns shrink_right/extend_left | tests/test_p0_features.py |
| 隐藏分区 Hide partition | implemented_virtual | aomei_features.plan_hide + execute_hide_virtual (GPT hidden/no-drive-letter attributes; MBR hidden type bit) on image files, dry-run default + confirm gate; diskpart script generated for real layout | tests/test_p0_features.py |
| 设活动分区 Set active partition | implemented_virtual | aomei_features.plan_set_active + execute_set_active_virtual (MBR boot flag, exactly one active) on image files; GPT refused with reason (UEFI boots via ESP, there is no active flag) | tests/test_p0_features.py |
| 改分区类型 ID Change partition type ID | implemented_virtual | aomei_features.plan_set_type_id + execute_set_type_id_virtual (MBR type byte / GPT type GUID, alias+hex+GUID parsing, protective/extended/zero refused) on image files; diskpart set id script generated | tests/test_p0_features.py |
| 分区属性 Partition/disk properties | implemented | aomei_features.partition_properties / disk_properties (read-only, real-layout model) + image_properties (GPT/MBR image files) | tests/test_p0_features.py |
| 快速分区 Quick partition | implemented_virtual | aomei_features.plan_quick_partition (templates + custom fixed/percent/rest specs, layout math, diskpart script) + execute_quick_partition_virtual (table + boot-sector stub on image, overwrite/confirm gates; real formatting is the generated diskpart step) | tests/test_p0_features.py |
| 初始化磁盘 Initialize disk | implemented_virtual | aomei_features.plan_init_disk + execute_init_disk_virtual (empty GPT/MBR table on image, stale GPT headers zeroed, system/boot disk refused in plan, overwrite/confirm gates); diskpart clean+convert script generated | tests/test_p0_features.py |
| 制作启动 PE 盘 Create bootable PE disk | implemented_plan | aomei_features.plan_pe_boot_disk (UEFI GPT-ESP or UEFI+BIOS MBR-active FAT32 layout, PE file manifest validation incl. FAT32 4GiB limit, diskpart/copy/bcdedit scripts) + execute_pe_boot_disk_virtual (table + FAT32 boot-sector stub on image, verified by re-parse). Boundary: no Microsoft PE binaries shipped, no real FAT32 file placement, not boot-tested on hardware | tests/test_p0_features.py |
| 操作日志 Operation log | implemented | aomei_features.read_operation_log / operation_log_sources (structured read of cleanup / super-cleanup / rogue-cleanup logs incl. rotation, plus pe_executor/engine journals; filter/limit/summary) | tests/test_p0_features.py |
| 动态磁盘 Dynamic disk / LDM | research | refused: LDM metadata is not a plain partition table; raw moves would corrupt it | refusal covered in tests/test_partition_real.py |
| 存储空间/RAID Storage Spaces/RAID | research | refused: pooled/virtualized topology; use vendor/Windows storage management | refusal covered in tests/test_partition_real.py |
| BitLocker 卷移动 Encrypted volume move | research | refused by default: decrypt fully first (suspension is not decryption); see PE-DESIGN.md | gate covered in tests/test_partition_real.py |
| 重复文件查找 Duplicate file finder | implemented | aomei_features.find_duplicates (size -> sample hash -> full SHA-256 confirm, symlink-safe) + plan/execute_duplicate_cleanup (one copy always survives, re-hash before delete); Rust p1::find_duplicates parity | tests/test_p1_features.py, rust/tests/p1_parity.rs |
| SSD 安全擦除 SSD secure erase | implemented_plan | aomei_features.plan_secure_erase (NVMe sanitize / ATA secure erase / overwrite fallback, system/USB/frozen blockers, typed-phrase+ack gates, generated commands; real execution is a reviewed manual step) + execute_secure_erase_virtual (zero+verify on image); Rust p1 parity | tests/test_p1_features.py, rust/tests/p1_parity.rs |
| Windows To Go | implemented_plan | aomei_features.plan_wintogo (GPT ESP+MSR+NTFS or MBR active, diskpart+DISM+bcdboot scripts) + execute_wintogo_virtual (table+stubs verified by re-parse; no Windows image shipped, not boot-tested); Rust p1 plan parity | tests/test_p1_features.py, rust/tests/p1_parity.rs |
| NTFS 转 FAT32 NTFS->FAT32 (rebuild) | implemented_plan | aomei_features.plan_convert_ntfs_to_fat32 (rebuild only, >4GiB/illegal-name manifest check, metadata-loss warnings, old volume retained) + execute_convert_virtual (payload hash preserved); Rust p1 parity | tests/test_p1_features.py, rust/tests/p1_parity.rs |
| 簇大小/文件系统转换 Cluster size, NTFS<->FAT32 | implemented_plan | NTFS->FAT32 rebuild-style above; in-place cluster-size change refused (no lossless in-place conversion exists) | tests/test_p1_features.py |

See PE-DESIGN.md for execution safety boundaries and honest limits.
Author: FX1921. GPL-3.0 + non-commercial term.
