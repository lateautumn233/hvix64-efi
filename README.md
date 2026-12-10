# hvix64 Runtime Patcher（UEFI 驱动）

在启用 Hyper-V 的 Intel 主机上，于 Windows 启动过程中修改 `hvix64.exe` 内存映像中的静态 MSR 策略表，使 MSR `0x150`（Intel OC Mailbox）及 `0x1ae` / `0x650` / `0x651` 对 Root 分区完整放行读写（`0x801B`），供 HWiNFO 查询与 Intel XTU 访问。补丁只作用于本次启动的内存映像，不修改磁盘上的 `hvix64.exe`，也不需要每次开机重新生成补丁文件。技术原理与旧版失效分析见 [docs/msr-0x150-analysis.md](docs/msr-0x150-analysis.md)。

## 适用环境

- Windows Server 2025 / Windows 11 24H2（`hvix64.exe` 增补版本无需重编；已分析 10.0.26100.1 / 26100.4648 / 26100.6901 / 26100.9818 / 26100.9974 / 26100.10068，旧版 26100.6905 同样兼容）
- Windows 11 23H2（22631 最新补丁，`hvix64.exe` 10.0.22621.7699 已验证）
- Windows 11 22H2：`bootmgfw.efi` / `winload.efi` 已验证兼容；`hvix64.exe` 的早期版本（22621.1）使用旧的分派结构，驱动会安全跳过（见“限制”）
- Intel CPU，Hyper-V 已启用
- Secure Boot 已关闭（本工具不包含 Secure Boot 绕过）
- 制作启动 U 盘或添加 UEFI 启动项时需要管理员权限

## 包内文件

| 文件 | 说明 |
|---|---|
| `boot/EFI/Boot/BOOTx64.EFI` | UEFI loader，启动时先加载驱动，再链式启动 Windows |
| `boot/EFI/Boot/hvix64loader.efi` | 同一 loader 的原始文件名，安装到 ESP 时使用 |
| `boot/EFI/Boot/hvix64patch.efi` | UEFI DXE 驱动，负责在内存中 patch `hvix64.exe` |
| `out/hvix64loader.efi` | 与 `BOOTx64.EFI` 相同的 loader 原始文件名 |
| `out/hvix64patch.efi` | 与 `hvix64patch.efi` 相同的驱动原始文件名 |
| `src/` | 驱动与 loader 源码 |
| `build.sh` | 在 Linux 上用 clang/lld 重新构建 |
| `tests/` | QEMU/OVMF 验证用测试程序源码，日常使用不需要 |

## 使用方法

### 方式一：启动 U 盘（推荐，不改本机启动项）

1. 准备一个 FAT32 格式的 U 盘。
2. 把本目录下的 `boot\EFI` 整个文件夹复制到 U 盘根目录，最终路径为：
   - `U:\EFI\Boot\BOOTx64.EFI`
   - `U:\EFI\Boot\hvix64patch.efi`
3. 目标机开机时按 F12 / F11 / F8（按主板提示）选择 U 盘启动。
4. 启动画面应依次出现：
   - `[hvix64loader] loading hvix64patch.efi`
   - `[hvix64patch] driver active (runtime hvix64 patcher)`
   - `[hvix64patch] hooked bootmgfw!ImgArchStartBootApplication`
   - 随后 Windows 正常启动。
5. 进入 Windows 后即可在 HWiNFO 中正常查询电压偏移（`WRMSR/RDMSR 0x150` 已透传）；若还需在 Intel XTU / ThrottleStop 中写入负电压偏移（降压），请同时确保主板 BIOS 中的 **Undervolt Protection** 与 **Overclocking Lock** 已关闭。
6. 也可查看本次启动结果：优先在 Windows ESP 根目录的 `hvix64patch.log`（通常是 `E:\hvix64patch.log`）；如果 ESP 上没有驱动文件，则日志在 U 盘根目录。正常应包含 `hvix64.exe MSR policy table patched (4 MSRs)` 及各 MSR 的 `pol=...->0x...801B` 记录；若是 `unsupported build`，说明该 `hvix64.exe` 版本的结构不受支持。

### 方式二：安装到本机 ESP（可选）

1. 以管理员身份打开命令提示符，挂载 EFI 系统分区：
   ```
   mountvol X: /S
   ```
2. 把 `boot\EFI\Boot\BOOTx64.EFI` 和 `boot\EFI\Boot\hvix64patch.efi` 复制到 `X:\EFI\Boot\`。
3. 用 UEFI Shell 添加启动项（先把 `fs0:` 换成 ESP 对应的卷，`map` 命令可查看）：
   ```
   bcfg boot add 0 fs0:\EFI\Boot\hvix64loader.efi "hvix64 patch"
   ```
   注意：`BOOTx64.EFI` 是给 U 盘自动启动用的名字；安装到 ESP 时请使用 `hvix64loader.efi` 这个文件名，避免覆盖系统原有的 `BOOTx64.EFI`。
4. 重启后在固件启动菜单选择 `hvix64 patch`。

## 原理

1. UEFI loader 先加载 `hvix64patch.efi` 驱动，再加载 Windows 的 `bootmgfw.efi`。
2. 驱动 hook `gBS->LoadImage`；检测到 `bootmgfw.efi` 后，定位其 `ImgArchStartBootApplication` 函数并安装 inline hook。识别只依赖文件路径和函数特征，不再要求固定的 `SizeOfImage`；若同一签名出现多次，则按“保存 rcx/rdx/r8d 到 shadow space”的函数序言选择正确匹配。
3. `bootmgfw` 启动 `winload.efi` 时，hook 在 `winload!BlLdrLoadImage` 入口安装第二个 inline hook。该函数的参数个数随版本变化（26100.6905 为 9 个，26100.9974 为 17 个），因此 hook 统一按 20 个 64 位参数原样透传，不改动调用方压入的任何栈参数，也兼容以后继续增加参数；第 9 个参数始终是加载结果的输出指针，原函数返回后从它解引用得到 `KLDR_DATA_TABLE_ENTRY`。完成后立即对 `BlLdrLoadImage` 卸钩。
4. `winload` 加载 `hvix64.exe` 后，驱动从 `KLDR_DATA_TABLE_ENTRY` 取得 `DllBase`，在 `.text` 中定位 `mov ecx,0x150`（前邻出现 `0x801b`，且后随 `0x1ae` / `0x650` / `0x651` 调用同一目标函数 `HvSetMsrPolicy`）并解析出 `HvSetMsrPolicy` 的 RVA；随后从 `HvSetMsrPolicy` 指令流动态提取 `.rdata` 范围表、`.data` 策略表与 CPU 掩码表，二分查找 `0x150` / `0x1ae` / `0x650` / `0x651` 对应表项，直接在内存中将策略改为 `0x801B`（Root 读写全透传）、掩码置入 `0x6`（适用全部 Intel CPU），不再依赖固件 `IA32_OVERCLOCKING_STATUS` (`0x195`) 的 UVP 检测分支（详见 [docs/msr-0x150-analysis.md](docs/msr-0x150-analysis.md)）。驱动在 `GetMemoryMap` 阶段（生成 `MapKey` 前的固件上下文）将精简日志（`< 2 KB`）写入 ESP 根目录的 `\hvix64patch.log`，在 `ExitBootServices` 中不再执行任何磁盘 I/O。
5. 补丁发生在镜像加载和签名校验之后，因此不会破坏 `hvix64.exe` 的 PE 签名校验；磁盘文件保持不变。

## 校验值

```
hvix64patch.efi   SHA256: 9d7d258be6785c8eff0d16eed78337b937c8aaf7f90c8e8a4542217aba1298b5
hvix64loader.efi  SHA256: fada995a3a6c7785b622b4462b65d70ce8dfa6f36428c05b1f1d4897f5ce91bc
```
`BOOTx64.EFI` 与 `hvix64loader.efi` 内容相同。构建使用 `/Brepro`，相同源码可复现相同哈希。

驱动会在驱动所在卷的根目录写 `\hvix64patch.log`：如果内置 ESP（同时含 `\EFI\Microsoft\Boot\BCD` 和驱动文件）存在，优先写到内置 ESP（通常是 `E:\hvix64patch.log`）；否则写到 U 盘根目录。日志记录本次启动的 hook 和 `hvix64.exe` patch 结果，每次启动覆盖上一次的日志。

## 卸载

- 使用 U 盘启动：直接拔出 U 盘，或把固件启动顺序改回 Windows Boot Manager，不需要改动系统。
- 安装到 ESP：删除 `X:\EFI\Boot\hvix64loader.efi` 和 `X:\EFI\Boot\hvix64patch.efi`，再用 `bcfg boot rm <编号>` 删除对应启动项即可。`hvix64.exe` 磁盘文件从未被修改。

## 已验证范围

本次改动后完成的验证：

- 用与驱动完全相同的扫描代码（`src/msr_scan.h`）对 6 个真实 `hvix64.exe` 版本运行，均准确找到 MSR `0x150` 调用：
  - 10.0.26100.1（UUP Required ESD + Hyper-V FOD）：RVA `0x33C60A`
  - 10.0.26100.4648（UUP 增量重建）：RVA `0x33DBE2`
  - 10.0.26100.6901（UUP 增量重建；旧版 6905 同为 `0x33E512`）：RVA `0x33E512`
  - 10.0.26100.9818：RVA `0x33FB7A`
  - 10.0.26100.9974（本机 / `tests/testfile/hvix64.exe`）：RVA `0x33FB66`
  - 10.0.26100.10068：RVA `0x33FB66`
- 对 `winload.efi`、`bootmgfw.efi`、`ntoskrnl.exe`、`ci.dll`、`hvax64.exe` 运行同一扫描，均未误报。
- `winload.efi` 在 4 个版本上验证：`BlLdrLoadImage` 均可由导出表直接定位（26100.1 → `0x1865D4`，4648 → `0x18DD4C`，6901 → `0x1981FC`，9974 → `0x1A0ED8`），且都从入口栈读取第 5～17 个参数；两个调用点（`OslLoadImage` / `BlLdrLoadDll`）的栈参数布局一致。驱动的 20 参数透传覆盖了 9 参（6905）和 17 参（26100 系列）两种 ABI。
- `bootmgfw.efi` 在 3 个版本上验证签名与序言选择：26100.1（`SizeOfImage=0x2E7000` → `0x1A4990`）、6901（`0x2FE000` → `0x1AAF08`）、9974（`0x33A000` → `0x1CEFFC`）；三个版本均用微软符号服务器 PDB 确认所选函数正是 `ImgArchStartBootApplication`。
- 22H2 / 23H2 `bootmgfw.efi`：22621.1（`SizeOfImage=0x2BA000` → `0x18CA1C`）、22621.7699（`0x1F7000` → `0xC3B90`），两者均用 PDB 确认所选函数正是 `ImgArchStartBootApplication`。
- 22H2 / 23H2 `winload.efi`：`BlLdrLoadImage` 在 22621.1 为 `0x17034C`、22621.7699 为 `0xB6D04`，都从入口读取第 5～17 个参数（17 参 ABI），第 9 参为 `OutEntry`；驱动的 20 参透传同样适用。
- 23H2 `hvix64.exe`（10.0.22621.7699，UUP 增量重建，版本资源与目标版本一致）：扫描到完整调用组，RVA `0x34721A`，结构与 24H2 相同（`mov ecx,0x150` + `0x1ae/0x650/0x651` 同目标调用）；`SizeOfImage=0x402000`，导出 `HvImageInfo` / `VmxBootInfo`。
- 22H2 RTM `hvix64.exe`（10.0.22621.1）：`SizeOfImage=0x402000`，同样导出 `HvImageInfo` / `VmxBootInfo`，但 MSR `0x150` 使用 `mov ecx,0x150; jmp <共享处理>` 的旧分派，没有 `0x1ae/0x650/0x651` 调用组；驱动按设计跳过，不修改。
- UUP 增量重建方法：以 26100.1 的 Required ESD / Hyper-V FOD 为基线，取出 LCU 中的 PSFX（`PA31`）前向差分，使用 `UpdateCompression.dll!ApplyDeltaB` 应用（`msdelta.dll` 不支持 PA31），并用差分内嵌的目标 SHA256 校验输出。
- `src/` 与 `tests/` 均可由 clang 19 + lld-link 编译链接。

- 已在 QEMU + OVMF（WHPX，Windows 11 26300）虚拟机上完成多配置回归测试，并修复了实机在 `hooked winload!BlLdrLoadImage` 后卡死的风险：
  - 构建加入 `-mno-mmx -mno-sse -mno-sse2 -mno-avx -mgeneral-regs-only`，反汇编确认零 SSE/XMM 指令生成；
  - 对 COM1 (`0x3FD`/`0x3F8`) 增加 16550A 寄存器严格探测与超时即停机制，防止无真实串口的机器死等 LPC/eSPI 端口 I/O；
  - `BlLdrLoadImage` 按路径过滤非 `hvix64.exe` 映像并在完成 `hvix64.exe` patch 后立即卸钩，PE/导出表解析均做边界校验；
  - 将精简日志（`< 2 KB`）提前至 `gBS->GetMemoryMap` 阶段（`MapKey` 生成前）落盘，并还原全部 `gBS` hook 与刷新 CRC32，`ExitBootServices` 零磁盘 I/O；
  - 完成 15 轮 WHPX 多配置压力启动（4G/8G/16G、EHCI/xHCI、有/无串口、可写/只读 ESP）以及 2 轮基于真实 FAT16 磁盘镜像的端到端启动至 Windows 11 锁屏界面验证，日志均完整记录 4 个 MSR (`0x150`/`0x1AE`/`0x650`/`0x651`) 策略表修补为 `0x801B`。

尚未在 DC 上实际重启验证 Windows 启动和 XTU 读数，因为该主机承担生产用途且不能重启。首次在 DC 上使用时，请安排在维护窗口，并准备从 U 盘启动或在固件启动菜单选择原 Windows 启动项回退。

## 构建

需要 clang 19+ 与 lld-link：

```
./build.sh
```

输出在 `out/`。这个构建只依赖 clang/lld，不需要 EDK2。

## 限制

- 通过特征扫描定位 MSR `0x150` 策略调用及静态策略表，可跟随同一调用结构的不同增补版本，不再绑定单个 RVA。若微软改变了这段代码结构（MSR 常量、调用组形态或 `HvSetMsrPolicy` 访表指令变化），驱动会打印 `hvix64 MSR 0x150 policy call not found (unsupported build)` 或 `hvix64 MSR policy tables not found (unsupported build)` 并跳过，不会误改其它调用或数据。
- 22H2 RTM/早期 `hvix64.exe` 的 MSR `0x150` 使用旧的共享分派（`mov ecx,0x150; jmp <公共处理>`），不是 24H2/23H2 的独立 `call` 组；当前驱动会安全跳过。如需 22H2 RTM 支持，需要为旧结构单独实现并在真机验证。
- 识别 `bootmgfw!ImgArchStartBootApplication` 仍依赖一个字节特征；该特征消失时会打印 `bootmgfw signature not found` 并跳过。
- Secure Boot 必须关闭；驱动和 loader 未签名。
- 本工具不修改磁盘上的 `hvix64.exe`，每次启动都需要通过 loader 进入；如果直接从 Windows Boot Manager 启动，补丁不会生效。
