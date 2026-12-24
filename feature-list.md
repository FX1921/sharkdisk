# AOMEI Partition Assistant 功能观察（黑盒）

日期：2026-12-16。对象：node `D:\AOMEI Partition Assistant\`，PartAssist.exe 版本 11.0.0.0（文件版本信息）。
方法边界：只看安装目录文件名、帮助文档主题文件名、版本信息；未反编译、未提取字符串、未破解、未抄代码/界面素材。以下功能名由模块/帮助主题名推断，属行为层参考，SharkDisk 全部自研实现。

## 观察到的功能面（按模块/帮助主题）

分区核心：resize/move、extend、allocate（分配空闲空间）、split、merge、create、delete、format、label、letter、hide、active、typeid（改分区类型 ID）、partalign、quick-partition（快速分区）、initdisk、properties、check、surface（坏道）、wipepart/wipedisk、partrecovery、rebuildmbr、gptmbr 互转、convert、ddc（动态磁盘转换，DyndiskConverter）、n2f（NTFS→FAT32）、copydisk/copypart 及向导、migrate（迁移系统）、bootcd（制作启动盘）、Integrate to Recovery Env（集成到恢复环境）、rebootmode（重启模式执行）、cmd（命令行 pacmd）、prilog（操作日志）、password（程序密码）、serial。
独立工具模块：DupFiles（重复文件查找）、Defrager（碎片整理）、DiskInfo（磁盘信息/SMART）、WinToGo、PAMakePE（制作 PE）、SSDSecurityErase（SSD 安全擦除）、PaBackup/Backup（备份）、UninstallFB（软件卸载）、sysClear（系统清理）、regClear（注册表清理）、scanMFT、ScanPartition、RestSID（重置 SID）、Encrypt、SnapshotMgr、VhdMgr、WimMgr、BitlockerTool（x64 目录）、win11chk（Win11 兼容检测）、autoupdate、panotify（通知）。

## 与 SharkDisk 现状对照（FEATURES.md 22 项 + 扫盘/超级清理/健康/MCP）

已有对应：调整移动、一键扩容、切割、合并、克隆、迁移、释放空间、检测、修复、分区恢复、创建删除格式化、擦除、盘符卷标、对齐、MBR/GPT 互转、重建 MBR、坏道、碎片整理(plan)、健康检测、系统清理/超级清理/强卸（超出其 sysClear/UninstallFB 定位）。

缺口（AOMEI 有、SharkDisk 未列）：
1. 分配空闲空间 allocate（从一分区直接分给另一分区）——可由现有 move/resize 编排成向导，低成本。
2. 快速分区 quick-partition（一键按模板分新盘）、初始化磁盘 initdisk。
3. 隐藏分区 hide、设活动分区 active、改类型 ID typeid、分区属性 properties 页。
4. 制作启动 PE 盘 bootcd/PAMakePE、集成到 WinRE——与我们 WinPE 验证直接相关，高价值。
5. WinToGo（Windows 装 U 盘）。
6. SSD 安全擦除（ATA Secure Erase/NVMe Format）——危险功能，需强门禁。
7. 重复文件查找 DupFiles——我们 deep scan 已有哈希查重，可产品化成独立页。
8. NTFS→FAT32 转换 n2f、动态磁盘转换 ddc——已在 hard-features-design 路线内（重建式/转 basic 子集）。
9. 备份 PaBackup、VHD/WIM 管理、重置 SID、程序密码、操作日志页、命令行版 pacmd（我们有 MCP+子命令，可补 CLI 对等面）。
10. Win11 兼容检测——低价值，可选。

## 补齐优先级建议
P0（与验证主线合流）：allocate 向导、hide/active/typeid/properties、quick-partition/initdisk、制作启动 PE 盘、操作日志页。
P1：重复文件页、SSD 安全擦除（强门禁）、WinToGo、NTFS→FAT32 重建式、动态转 basic 子集。
P2：备份、VHD/WIM 管理、重置 SID、程序密码、Win11 检测。

注：界面只借鉴功能组织（左功能树+分区条+待执行操作队列+Apply），视觉保持 SharkDisk 白底橙点缀自有设计，不抄素材。

## 补齐状态（2026-12-16 更新）

P0 已补齐（Python + Rust 双版，虚拟镜像验证）：allocate 分配空闲空间、hide 隐藏、active 设活动、typeid 改类型 ID、properties 属性、quick-partition 快速分区、initdisk 初始化、制作启动 PE 盘（计划+脚本+虚拟表验证，未真机启动验证）、操作日志。
P1 已补齐（Python + Rust 双版）：重复文件查找（全哈希确认）、SSD 安全擦除（强门禁计划+生成命令，真机执行为人工复核步骤）、WinToGo（计划+DISM/bcdboot 脚本+虚拟表）、NTFS→FAT32 重建式转换（清单检查、旧卷保留）。
仍未做（P2/研究）：备份、VHD/WIM 管理、重置 SID、程序密码、Win11 检测、动态磁盘转换、集成 WinRE。
