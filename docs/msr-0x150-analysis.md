# MSR `0x150`（Intel OC Mailbox）拦截机制与补丁失效根因分析

## 1. 问题现象

依据开机日志 `E:\hvix64patch.log`，驱动在启动时成功完成加载、Hook 与扫描定位：

- `hvix64 image base 0xFFFFF80760047000`（`size=0x415000`）
- `hvix64.exe patched at RVA 0x000000000033FB66`
- `ExitBootServices flushing log`

但在以下实机环境中，进入 Windows 后使用 HWiNFO 查询 MSR `0x150`（Voltage Offsets）仍然无法显示：

- **OS**：Windows 11 Pro for Workstations（`10.0.26300`），`HypervisorPresent = True`，`VirtualizationBasedSecurityStatus = 2`
- **CPU**：13th Gen Intel(R) Core(TM) i7-13650HX（`ProcessorId: BFEBFBFF000B0671`，CPUID Model `0xB7`）
- **Hyper-V 映像**：`C:\Windows\System32\hvix64.exe`（`10.0.26100.9974`，SHA256 `5CAF06940996356025C60E91AC2BF62BEBA052F6DE39A09D92325BF13BA78DFF`，与仓库内 [tests/testfile/hvix64.exe](../tests/testfile/hvix64.exe) 完全一致）

---

## 2. 逆向分析（`hvix64.exe` `10.0.26100.9974`，`ImageBase = 0xFFFFF80000000000`）

### 2.1 三张静态 MSR 策略表

`hvix64.exe` 通过以下三张平行数组管理 MSR 访问策略（共 `0x2B5` 项，下标 `0 .. 0x2B4`）：

| 表名 | 所在节与 RVA | 元素类型 | 说明 |
|---|---|---|---|
| **范围表** (`RangeTable`) | `.rdata` `0xEF30` | `struct { uint32_t start, end; }[0x2B5]` | 按 MSR 编号严格单调递增，供二分查找 |
| **策略表** (`PolicyTable`) | `.data` `0x2A5C0` | `uint16_t[0x2B5]` | 每项对应一个 16 位 MSR 访问策略字 |
| **CPU 掩码表** (`CpuMaskTable`) | `.data` `0x29010` | `uint64_t[0x2B5]` | 适用 CPU 掩码；`bit 1`（`0x2`）置位表示适用于全部 Intel CPU |

本问题涉及的 4 个超频/电源管理相关 MSR 在静态表中的初始值如下：

| 下标 | MSR 范围 | 初始 `Policy` | `CpuMask` | 含义 |
|---:|---|---:|---:|---|
| `57` (`0x39`) | `[0x0150 .. 0x0150]` (`IA32_OC_MAILBOX`) | **`0x800B`** | `0x6` | Root `RDMSR=3` 透传、**`WRMSR=1` 拦截并注入 `#GP`** |
| `83` (`0x53`) | `[0x01AE .. 0x01AE]` | **`0x800B`** | `0x2` | Root `RDMSR=3` 透传、**`WRMSR=1` 拦截并注入 `#GP`** |
| `198` (`0xC6`) | `[0x0650 .. 0x0651]` | **`0x848B`** | `0x2` | Root `RDMSR=3` 透传、**`WRMSR=1` 拦截并注入 `#GP`** |

> 注：`0x650` 与 `0x651` 在静态范围表中合并为同一条范围 `[0x650 .. 0x651]`。

### 2.2 16 位策略字编码与执行路径

结合策略查询/解码函数（`HvLookupMsrPolicy` @ `0x3264F8`、`HvDecodeMsrPolicy` @ `0x3269B8`）、Bitmap 构建函数（`BuildMsrBitmap` @ `0x326C70`、`SetMsrBitmapBit` @ `0x3419B0`）以及 VM-Exit 读写处理函数（`HandleRdmsrPolicy` @ `0x326A54`、`HandleWrmsrPolicy` @ `0x327260`）：

- **Bits `[2:0]`**：Root 分区 `RDMSR` 策略
- **Bits `[5:3]`**：Root 分区 `WRMSR` 策略
- **Bits `[8:6]` / `[11:9]`**：非 Root 分区（Guest）`RDMSR` / `WRMSR` 策略

策略字段数值含义：
- **`3`（`011b`）— 直接放行（Pass-Through）**：
  - `BuildMsrBitmap`（`0x326CF8 .. 0x326D19`）分别检测 `pol & 0x7 == 3`（读）和 `(pol & 0x38) == 0x18`（写），满足时传参数 `1` 给 `SetMsrBitmapBit`（`0x3419B0`），用 `and ~mask` **清除** Root MSR Bitmap 中对应的拦截位（此前 `0x340704 .. 0x340719` 已将 Bitmap 初始化为 `0xFF` 全拦截）。
  - 即便触发 VM-Exit，`HandleRdmsrPolicy` / `HandleWrmsrPolicy` 对策略 `>= 3` 也会调用 `0x23D6D4` / `0x23D904` 执行真实硬件 `rdmsr` / `wrmsr`。
- **`1`（`001b`）— 拦截并注入 `#GP`**：
  - `BuildMsrBitmap` 传参数 `2` 给 `SetMsrBitmapBit`，保持 MSR Bitmap 拦截位为 `1`。
  - 触发 VM-Exit 后，`HandleRdmsrPolicy` / `HandleWrmsrPolicy` 对策略 `1` 直接返回 `0x80`（向分区注入 `#GP`）。

同表中其他常见 MSR 的初值可直接印证该编码：

| MSR | 初始 `Policy` | `RootR` | `RootW` | 默认行为 |
|---|---|---:|---:|---|
| `0x610` (`PKG_PWR_LIM`) / `0x1AD` (`TURBO_RATIO`) / `0x774` (`HWP_REQ`) | `0x801B` | `3` | `3` | Root 读写均透传 |
| `0x611` (`PKG_ENERGY`) / `0x194` (`FLEX_RATIO`) / `0x195` (`OC_STATUS`) | `0x800B` | `3` | `1` | Root 可读、写拦截 |
| **`0x0150` (`OC_MAILBOX`)** | **`0x800B`** | **`3`** | **`1`** | **Root 可读、写拦截（`#GP`）** |

此外，在 `WRMSR` VM-Exit 分派入口（`0x341750` -> `0x341832`）中，`hvix64.exe` 仅对 Skylake-X（Family `6`, Model `0x55`）的特定命令字（`0x1E`/`0x1F`）做了特例；本机 `i7-13650HX`（Model `0xB7`）会直接跳至 `0x34198B -> HandleWrmsrPolicy (0x327260)` 按策略表执行。

### 2.3 RVA `0x33FB34 .. 0x33FB90` 的真实逻辑（Plundervolt 与 Undervolt Protection）

在启动初始化函数（`0x33F6C8 .. 0x33FE0B`）中，先执行 `0x33FB34 .. 0x33FB90`，之后才在 `0x33FCCA` 调用 `0x34063C -> BuildMsrBitmap (0x326C70)` 生成 Root MSR Bitmap：

```asm
0x33FB34: call 0x340BD4          ; 检查 CPUID.07H:EDX[29] 与 IA32_ARCH_CAPABILITIES (0x10A) bit 23 (OVERCLOCKING_STATUS)
                                 ; 若支持 MSR 0x195，则置位全局变量 [0xAF150] bit 20 (0x14)
0x33FB39: mov  ebx, [0xAF150]
0x33FB3F: bt   ebx, 0x14         ; CPU 支持 IA32_OVERCLOCKING_STATUS (MSR 0x195)？
0x33FB43: jae  0x33FB95          ; 不支持 -> 跳过，保持 0x800B（写拦截）
0x33FB45: mov  ecx, 0x195        ; 读取 MSR 0x195 (IA32_OVERCLOCKING_STATUS)
0x33FB4A: rdmsr
0x33FB53: test al, 0x2           ; 检查 Bit 1：BIOS 是否开启了 Intel Undervolt Protection (UVP)？
0x33FB55: je   0x33FB95          ; 若 UVP == 0（未开启保护）-> 跳过！保持 0x800B 防范 Plundervolt
0x33FB57: mov  r13d, 0x801B      ; 若 UVP == 1（硬件自身已拦截降压）-> 将 0x800B 升级为 0x801B（放行写）
0x33FB5D: mov  ecx, 0x150
0x33FB62: movzx edx, r13w
0x33FB66: call 0x326930          ; HvSetMsrPolicy(0x150, 0x801B)  <-- 旧版补丁把这 5 字节 NOP 掉了
; 随后 0x33FB6B..0x33FB90 依次对 0x1AE, 0x650, 0x651 调用 HvSetMsrPolicy(..., 0x801B)
```

其中 `HvSetMsrPolicy`（`0x326930`）会二分查找 `RangeTable`（`0xEF30`），然后更新：
- `PolicyTable[idx] = (uint16_t)edx`（即 `0x801B`）
- `CpuMaskTable[idx] = 6`

---

## 3. 原补丁失效根因与 HWiNFO 查询失败原因

1. **旧版补丁将解锁逻辑搞反了**：
   旧版 [src/hvix64patch.c](../src/hvix64patch.c) 与 [src/msr_scan.h](../src/msr_scan.h) 把 RVA `0x33FB66` 处的 `call HvSetMsrPolicy` 改成了 5 个 `0x90`（`NOP`），误以为该调用是在“设置拦截”，实际上：
   - **当 BIOS 关闭 Undervolt Protection（`MSR 0x195 bit 1 == 0`）**：`0x33FB55` 的 `je 0x33FB95` 本来就会直接跳过 `0x33FB66`，`0x150` 始终保持静态初始策略 `0x800B`（写拦截），NOP 掉 `0x33FB66` 没有任何效果。
   - **当 BIOS 开启 Undervolt Protection（`MSR 0x195 bit 1 == 1`）**：Hyper-V 本来会调用 `0x33FB66` 把 `0x150` 从 `0x800B` 解锁成 `0x801B`；旧版补丁把它 NOP 掉后，反而阻止了 Hyper-V 解锁 `WRMSR 0x150`。
   因此无论 BIOS 如何设置，旧版补丁执行后 `MSR 0x150` 的写策略都会停留在 `0x800B`（拦截 `#GP`）。

2. **为什么 HWiNFO 只是“读取/查询”电压偏移也会失败**：
   Intel OC Mailbox（MSR `0x150`）是一个**命令/响应邮箱寄存器**（Mailbox Interface），而非普通只读寄存器。HWiNFO 在读取 Core / Ring / GT / SA 等电压域偏移时，必须**先执行 `WRMSR 0x150` 写入查询命令**（例如 `0x80000010` + Domain ID），再执行 `RDMSR 0x150` 读回结果。只要 `hvix64.exe` 拦截 `WRMSR 0x150` 并注入 `#GP`，即使 `RDMSR 0x150` 被放行，HWiNFO 也无法发送查询命令，因而无法显示电压偏移。

---

## 4. 修复方案（直接修改内存中的静态 MSR 策略表）

采用**方案 1**：不再 `NOP` `.text` 中的 `call HvSetMsrPolicy`，而是保留指令完整，由驱动在内存中动态解析并修改 `.data` 静态表：

1. 继续通过 [src/msr_scan.h](../src/msr_scan.h) 中的 `HvFindMsr150Call` 定位 `mov ecx, 0x150` 后的 `call HvSetMsrPolicy`，解析出 `HvSetMsrPolicy` 的 RVA。
2. 在 `HvSetMsrPolicy` 函数体（边界由 `.pdata` 提供，缺失时限制扫描上限）内自动提取三张表的 RVA 与条目数：
   - `RangeTableRva`（`0xEF30`）与 `EntryCount`（`0x2B5`）
   - `PolicyTableRva`（`0x2A5C0`）
   - `CpuMaskTableRva`（`0x29010`）
3. 对 **4 个目标 MSR（`0x150`、`0x1AE`、`0x650`、`0x651`）** 执行二分查找定位各自表项，直接在 `hvix64.exe` 内存映像中改写：
   - `PolicyTable[idx] = 0x801B`（`RootR = 3, RootW = 3`，Root 读写全部透传）
   - `CpuMaskTable[idx] |= 0x6ULL`（保证适用于全部 Intel CPU）
4. 由于修改的是 `BuildMsrBitmap` 之前读取的 `.data` 静态基准表，无论 `MSR 0x195`（UVP）为 `0` 还是 `1`，最终生成的 Root MSR Bitmap 都会对上述 4 个 MSR 清零读写拦截位；且多次执行完全幂等。

> **注意事项**：解除 Hyper-V 对 `WRMSR 0x150` 的拦截后，HWiNFO 即可正常查询电压偏移；若还需要在 Windows 下通过 XTU / ThrottleStop **写入负电压偏移（降压）**，仍需确保主板 BIOS 中的 **Undervolt Protection** 与 **Overclocking Lock** 处于关闭状态，否则 CPU 硬件自身会拒绝写入负偏移。
