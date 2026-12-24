# SharkDisk — Rust 版

Python 版（`../python/`）的等功能 Rust 重构。**零第三方依赖**（std only）：
JSON、HTTP/1.1、SHA-256 全部手写，`cargo build` 不需要 crates.io / 网络，
产物是单个自包含 exe（页面 HTML 用 `include_str!` 内嵌）。

## 构建

```sh
cargo build --release        # target/release/sharkdisk(.exe)
cargo test --release         # 单元 + 对照 Python 用例的集成测试
```

Windows：装好 Rust 后在 Windows 上 `cargo build --release` 直接出
`sharkdisk.exe`，双击打开**原生窗口**（Win32 窗口 + 内嵌 WebView2，
不开浏览器；页面服务在后台随机端口，关窗即退出。WebView2Loader.dll
内嵌在 exe 里、首次运行释放到 exe 旁 `sharkdisk-data/`，用户数据也
在那里，不往 C 盘写。需要系统装有 Edge WebView2 运行时，Win10/11
一般自带）。exe 带鲨鱼图标资源（build.rs 纯 std 生成 .rsrc）。
交叉编译
`cargo build --release --target x86_64-pc-windows-gnu` 需要 mingw-w64
链接器（`x86_64-w64-mingw32-gcc`）；无链接器时可用
`cargo check --target x86_64-pc-windows-gnu --all-targets` 至少验证
Windows cfg 代码能编译（本版已验证 check 通过，exe 链接未验证，见下）。

## 用法（单 exe 三个面）

```sh
sharkdisk                          # Windows: 原生窗口 app（无浏览器）；其他系统: 本地页面
sharkdisk --web                    # 本地页面 http://127.0.0.1:8765/（自动开浏览器）
sharkdisk --no-browser [--port N]  # 只起页面服务
sharkdisk --mcp                    # MCP stdio 服务（给 AI agent）
sharkdisk scan [--mode quick|deep|full] [--deep-min-mb N] [--health] --out-dir DIR ROOT...
sharkdisk health [--out-dir DIR]   # 健康检查（Windows PowerShell；非 Windows 结构化未支持）
sharkdisk vd create IMG SIZE_MB NAME:START_MB:SIZE_MB:USED_MB[,...]
sharkdisk vd check|move|resize|split|merge|clone ...   # 虚拟盘镜像引擎
```

环境变量：`DM_PORT`（页面端口）、`DM_DATA_DIR`（cleanup.log 目录，
默认 exe 旁 `sharkdisk-data/`）。

## 功能矩阵（与 Python 版逐项对照）

| 功能 | Python | Rust | 说明 |
|---|---|---|---|
| 扫盘 quick/deep/full | disk_audit.scan | audit::scan | 同模式、同深扫首尾采样+全哈希确认防假重复 |
| 重要性分类 | classify | audit::classify | 分类名/优先级/理由文案逐字对齐：SAFE_CACHE_CANDIDATE / KEEP / KEEP_NEVER_TOUCH / SYSTEM_RESERVED / REVIEW*（含 REVIEW_CODEX_*、REVIEW_BROWSER_PROFILE、REVIEW_CREATIVE_APP、REVIEW_BIG_MODEL 等） |
| 敏感路径不读内容 | ✅ | ✅ | KEEP_NEVER_TOUCH/SYSTEM_RESERVED/KEEP/REVIEW_CODEX_* 不哈希 |
| junction/symlink 不跟随 | is_reparse | audit::is_reparse | Windows 查 FILE_ATTRIBUTE_REPARSE_POINT |
| 扫盘报告 files.csv/summary.json/report.md | disk_audit main | `scan` 子命令 | 同文件、同字段 |
| 专业健康检查 Get-PhysicalDisk + Get-Disk + Get-StorageReliabilityCounter + WMI SMART + 事件日志 | health_check + health_pro | audit::health_check + health_pro | 同 PowerShell 脚本：磁盘号/分区表/启动+系统盘/扇区大小、可靠性计数器、root\wmi MSStorageDriver_FailurePredict* 原始 SMART 属性（512B VendorSpecific 解析，含中英文名/阈值/关键属性状态；NVMe 无此接口时诚实 `smart.supported:false` 不伪造）、近 30 天 System 日志 disk/storahci/stornvme/ntfs/storport 错误（按盘号归属，未能归属的单独报告）；每盘 0-100 透明扣分评分+等级+建议；缺失计数器为 null「未暴露」绝不假 0；不采集序列号；非 Windows 返回 `{supported:false,...}`；超时 120s 结构化错误，UAC 提权重试行为同 Python |
| 只读坏道检测（表面扫描） | health_pro.SurfaceScanner + SurfaceJobManager | health_pro::SurfaceScanner + SurfaceJobManager | 快速抽检（全盘均匀抽样、含首尾块）/完整检测（逐块）只读扫描：延迟直方图 lt3/ms3_10/ms10_50/ms50_150/ms150_500/gt500/error、坏块（offset/LBA/长度/错误）与慢块清单、速度/ETA/百分比、可取消；真实目标只由校验过的整数 disk_number 拼 `\\.\PhysicalDriveN`、对齐块读取、通常需管理员权限（打不开如实报错）；异步 job API `POST /api/health/surface/start|status|cancel`（confirm 严格布尔 true，一次只跑一个 job） |
| 健康报告 health.json/health.md | write_health | `health --out-dir` | 同格式：评分/扣分明细/SMART 属性表/事件日志/建议 |
| 清理：只删 SAFE、删前复核、confirm 严格布尔、日志 | app.do_cleanup | core::do_cleanup | 含链接父目录逃逸拦截、TOCTOU 复查、日志轮转、路径 JSON 转义 |
| 分区计划 auto_extend_plan | engine + app 校验 | engine + core | 供体在右、留 1GB、多阻挡右到左移动 |
| 虚拟盘引擎 move/resize/split/merge/clone/check | engine.VirtualDisk | engine::VirtualDisk + `vd` CLI | 预校验、journal、原子元数据、哈希校验、拒绝设备路径/覆盖；Rust 额外有 open() 读回元数据（Python 状态只在进程内） |
| MCP stdio 十三工具 | mcp_server | mcp::serve_stdio | drives/scan/health/cleanup_plan/cleanup_execute/system_cleanup_options/system_cleanup_execute/partition_plan/partition_execute/super_cleanup_plan/super_cleanup_execute/rogue_scan/rogue_cleanup_execute，confirm=true 严格布尔门，通知不回复，10MB 行上限 |
| 超级清理（勾选+授最高权限清任何文件、占用强删当时删） | super_cleanup.py | super_cleanup.rs | 四重门：confirm+super_grant+second_confirm 严格布尔+亲手输入「超级清理」；占用进程识别（Win PowerShell 模块扫描/Unix lsof）后强关当时删，不重启再删；关键系统进程拒绝杀；TrustedInstaller 接管 takeown/icacls；UAC 提权；全程日志 |
| 流氓软件深度清理（如 360） | super_cleanup.do_rogue_* | super_cleanup::do_rogue_* | 全盘（隐藏/系统级）+注册表卸载/启动项+服务+驱动+计划任务+启动文件夹关键词深扫列清单，勾选授权后强卸：杀进程、停/禁用/删服务驱动、删任务/启动项/注册表残留、强删文件；自保护挡住如实报告不假报 |
| 本地页面四板块 | app.py + index.html | server + 内嵌 page.html | 同页面逐字节一致（黑白干净排版、扫盘清理/健康检查/分区调整/超级清理页签、真机布局+一键扩盘），127.0.0.1、会话 token、Host/Origin 检查、5MB body 上限 |
| 真机分区执行 | PE 执行包流程 | PE 执行包流程（同） | 真机布局读取+字节级计划+安全门+PE 执行包，重启进 PE 执行；MCP partition_execute 只生成计划 |
| 依赖 | stdlib only | std only，零 crates | 手写 JSON/HTTP/SHA-256 |

### 已知差异（有意为之，均不改变安全语义）

- cleanup.log 时间戳为 UTC（带 `Z`），Python 为本地时间；内容/顺序一致。
- drives 容量：Unix 调 `df -kP`、Windows 调 PowerShell `Get-PSDrive`
  （std 无 statvfs/GetDiskFreeSpaceEx）；失败的盘跳过，同 Python。
- 会话 token：Unix 读 `/dev/urandom`；Windows 用时间+pid xorshift
  （std 无 CSPRNG），token 只在 127.0.0.1 页面内流转。
- Codex 审查后 Rust 版额外加固（Python 版尚无）：move 失败整盘回滚、
  open 校验镜像实际长度与元数据一致、元数据缺 parts 拒绝、
  create/clone 失败清理残留、cleanup_plan 路径去重、
  日志写入失败停止清理并报告、健康检查管道并发排空防死锁、
  `\\?\` 前缀两侧一致处理。

## 测试

`cargo test --release`：7 个单元测试（含系统垃圾分类）（JSON/SHA-256 向量/分类/健康判定）
+ 24 个集成测试，逐项对照 `python/tests/` 三个文件
（含 test_super_cleanup 对照：超级清理四重门/占用强删/关键进程拒绝/流氓深扫强卸/MCP 与页面；test_app_mcp / test_engine / test_hardening：分类、确认门严格布尔、
链接逃逸、FIFO、假重复、分区计划校验、引擎预校验/拒绝、MCP 协议、
HTTP token/Host 门），外加 Codex 审查回归用例。
另与 Python 版同 fixture 实测：分类与哈希逐项一致。

## 未验证边界（诚实标注）

- Windows exe 链接：本机无 mingw 链接器，只验证了
  `cargo check --target x86_64-pc-windows-gnu --all-targets` 通过；
  exe 需在 Windows 或装 mingw 后构建实测。
- Windows 健康检查 PowerShell 实机输出（Get-Disk 匹配、WMI SMART
  InstanceName 匹配、Get-WinEvent 事件归属）、坏道检测真实
  `\\.\PhysicalDriveN` 读取与 IOCTL 容量查询（管理员权限行为）、
  junction 实机行为、Get-PSDrive 容量：代码与 Python 同源逻辑，
  SMART 解析/评分/扫描引擎有假 reader/假时钟单元与集成测试，
  但未在 Windows 实机跑过。
- 真机分区执行：PE 执行包已生成流程打通，物理盘模式 WinPE 验证
  完成前不自动重启执行，见 `../python/PE-DESIGN.md`。
