# 调试全记录：26.1 越狱变体从「补丁失败」到「成功启动」

> 目标固件：iPhone17,3 26.1_23B85 + cloudOS 26.1-23B85，**越狱（JB）变体**
> 最终结果：✅ iBSS/iBEC 正常加载、restore 完整刷机、CFW+JB 安装完成、越狱 iOS 成功启动
> 本文用通俗的方式把整个排查过程从头讲清楚。

---

## 0. 一句话总结

一开始 `make fw_patch_jb` 直接报错跑不完；排查后发现是**两个独立的 bug 叠加**：

1. **iBSS 的 nonce 补丁**在 26.1 上匹配不到（指令模式变了）。
2. **iBEC 的 boot-args 补丁**把字符串放错了位置，触发 iBoot 的内存安全机制（firebloom）崩溃；而且补丁器**不是幂等的**，我们反复重跑把固件越打越坏。

两个都修好、把固件重置干净、重新打一次补丁后，整条刷机链路全部跑通。

---

## 1. 起点：我们卡在哪

检查进度时发现：
- ✅ IPSW 已下载、vphone-cli 已编译、Python venv 已就绪
- ❌ `make fw_patch_jb` 跑到 iBSS 就报错退出
- ❌ 后面的 restore / ramdisk / cfw 全都没做，`Disk.img` 是空的（0 字节）

报错信息：
```
[-] iBSS JB: generate_nonce branch pattern not found
Error: Patch site not found: iBSS: no patches found
```

---

## 2. 第一个 bug：iBSS nonce 补丁匹配失败

### 这个补丁是干嘛的
越狱流程需要「跳过 nonce 生成」，让 DFU restore 用确定的 nonce（否则每次随机，刷机对不上）。做法是把一条 `tbz`（条件分支）改成无条件 `b`，从而**永远跳过** nonce 生成那段代码。

### 为什么失败
补丁器（`IBootJBPatcher.swift`）找到了 `boot-nonce` 字符串引用，然后要求后面紧跟着这样**三条指令**才肯下手：
```
tbz w0, #0, <目标>
mov w0, #0          ← 要求有这条
bl  <任意>          ← 要求有这条
```
但 26.1 的实际代码是：
```
tbz w0, #0, 0xb848
bl  0x5311c          ← 不是 mov w0,#0
cbz x0, 0xb848
```
中间那条 `mov w0,#0` 在 26.1 里没了，所以三条指令的严格匹配失败。

### 怎么修
我对照研究文档 `iboot_patches.md` 确认：参考固件里这个补丁点本来就是「前面一个检查用的 `bl`、`tbz w0,#0`、后面一个 `bl generate_nonce`」的语义结构。我找到的 `0xB818` 正好符合（前面 `bl 0x3359c`、后面 `bl 0x5311c`），所以**放宽匹配**——只要在 `boot-nonce` 引用附近找到第一条 `tbz w0, #0` 就认定是 gate，不再死抠后面两条指令。

> 改动文件：`sources/FirmwarePatcher/IBoot/IBootJBPatcher.swift`
> 验证：iBSS 正确打上 `tbz w0,#0,… → b …`。

---

## 3. 第二个 bug：iBEC firebloom panic（核心难点）

修好 nonce 后，`fw_patch_jb` 跑完了，于是 `make boot_dfu` + `make restore`。结果 restore 卡死，串口出现：
```
iBoot Panic: __firebloom_panic: [panic-0x28948] ptr_oob
```
`firebloom` 是 iBoot 的「内存边界安全」机制，`ptr_oob` = 指针越界。

### 3.1 定位：panic 发生在哪
panic 调用栈是一堆 iBoot 虚拟地址（`0x700a…`）。研究文档里有一条已知映射（文件偏移 `0xB7B8` ↔ 虚拟地址 `0x700777B8`），由此推出 **iBoot 加载基址 = 0x7006C000**，把调用栈地址换算回文件偏移：

| 现象 | 结论 |
|---|---|
| 栈顶 `0x01EFB8` | firebloom/panic 处理函数 |
| 栈中 `0x423E8 / 0x410F4 / 0x43F70…` | **boot-args 解析函数**（0x42000 区域） |
| 栈中 `0x3A3C0 / 0x3AA88…` | 它调用的 printf 格式化函数 |

也就是说，崩溃就发生在**解析 boot-args 字符串**的地方。

### 3.2 多 agent 并行诊断
因为这步涉及反汇编 + firebloom 语义 + 多个补丁交互，开了一个 4-agent 的 workflow 并行查：

- **A：原始字符串 & 边界** —— 提取未打补丁的 iBEC，确认原始 boot-args 格式串位置和长度。
- **B：消费端机制** —— 反汇编 printf（`0x3a438`），看 firebloom 边界怎么来、怎么检查。
- **C：修复方案** —— 评估几种修法并给出代码改动。
- **D：综合** —— 把前三者合成确切修复。

### 3.3 根因（其实是两件事叠加）

**根因一：boot-args 字符串被放到了 firebloom 边界之外。**

iBEC 的 boot-args 补丁逻辑（`patchBootArgs`）要把新的 boot-args 字符串
`"serial=3 -v debug=0x2014e %s"` 写进固件，然后把指向它的指针（`adrp x2; add x2`）改到新位置。

- 原始格式串在 `__cstring` 段，约 `0x85000` 一带（具体 `0x8586a`）。
- firebloom 给这个指针带了一个**边界**，来自原始字面量所在的段。printf 读字符串前会检查：`cmp x1,x2 ; ccmp x1,x3,#2,hs ; b.hs panic`。
- 但 `findStringSlot` 写新字符串时**从 `0x14000` 开始找空位**，结果放到了 `~0x24070`——**完全在那个段的边界之外**。
- 于是 printf 一读这个指针 → 越界 → `ptr_oob` panic。

**根因二：补丁器不是幂等的，反复重跑把固件打坏了。**

排查时我们跑了 5+ 次 `make fw_patch_jb`。补丁器是**原地**读改写同一文件（读 `vm/` 的文件 → 打补丁 → 写回**同一个文件**）。后果：
- boot-args 补丁每次会找「下一个还没被改的 `adrp x2 → 格式串`」站点去打。
- 反复跑之后，iEC 文件偏移 `0x42280` 处一条 `b.ne 0x423f4`（控制流分支）被**覆盖**成了第二个 boot-args 补丁（`adrp x2,#0x24000`）——一个被破坏的分支本身就足以崩溃。

> 用 Python+capstone 确认：被污染的 iBEC 里有**两处** `adrp x2,#0x24000`（`0x122d4` 和 `0x42280`），而 `0x42280` 原本是 `b.ne`。这就是「双重补丁」的铁证。

### 3.4 修复

**代码修复**（`sources/FirmwarePatcher/IBoot/IBootPatcher.swift`）：
让 boot-args 字符串优先写进**原始字面量所在的同一个 cstring 段内**（搜索窗口 `[fmtOff & ~0xFFF, fmtOff + 0x10000]`），找不到才回退旧逻辑。这样指针就留在 firebloom 边界内，不会越界。

26.1 上验证：新字符串落到 `0x88940`（`adrp x2,#0x88000; add #0x940`），在边界内 ✅。

**操作修复**（应对非幂等）：
重新打补丁前，必须先把 `vm/` 固件**重置成干净状态**：
```
make fw_prepare   # 从已缓存的 IPSW 重新克隆 + 重新合并 cloudOS 组件（不会重新下载）
make fw_patch_jb  # 用修复后的补丁器，只打一次
```

### 3.5 重新打补丁后的静态验证
- ✅ 只有一处 boot-args 补丁（`0x122d4`），无 `0x24000` 残留
- ✅ `0x42280` 完好（还是 `b.ne`，分支没被破坏）
- ✅ 字符串在 `0x88940`，落在 cstring firebloom 边界区段内
- ✅ iBSS nonce 补丁正确（`b #0xb7ec`）

---

## 4. 端到端验证：restore 跑通

`make boot_dfu`（伪终端跑，强制行缓冲才能实时看串口）+ `make restore`：

串口关键行：
- `Loaded iBSS` → `Loaded iBEC` —— **iBEC 全程无 firebloom panic** 🎉
- APFS 挂载 System / Preboot 卷 —— **restore 完整写入文件系统**
- `make restore` 退出码 **0**

> 小插曲：监控脚本一度误报 "FIREBLOOM PANIC"，其实匹配的是内核正常日志里的 feature 名 `security.mac.image4.kmod.test_firebloom`，不是崩溃。

---

## 5. 下一阶段：libSystem panic（预期，不是回归）

restore 完成后设备自动重启进入刚恢复的 OS，串口出现：
```
Library not loaded: /usr/lib/libSystem.B.dylib (no such file, no dyld cache)
panic: initproc failed to start
```
launchd 找不到 libSystem，也没有 dyld 共享缓存。

**这是「还没装 CFW」的预期状态**：restore 只铺好卷结构，真正可启动的 userland / dyld cache 是后面 `cfw_install` 这步注入的。所以这不是 firebloom 修复的回归，而是流程里本来就该继续往下走。

---

## 6. 安装 CFW + JB

### 6.1 缺失依赖：ipsw CLI
`make cfw_install_jb` 报 `'ipsw' not found`。这个工具（blacktop 的 ipsw）确实没装（之前 fw_prepare 走的是 aria2 + python 路径，没用到它）。
```
brew install blacktop/tap/ipsw     # 装好 v3.1.691
```

### 6.2 ramdisk 流程（需要 sudo）
```
sudo make ramdisk_build   # 构建 SSH ramdisk（需要 Mac 密码，因为 hdiutil 挂载）
make ramdisk_send         # 发送 ramdisk，设备进入 ramdisk SSH 环境
.venv/bin/python3 -m pymobiledevice3 usbmux forward 2222 22   # 隧道（注意要用 venv 的 python！）
```
> 踩坑：直接 `python3 -m pymobiledevice3` 用的是系统 python，没装这个包 → 必须用 `.venv/bin/python3`。
> ramdisk_build 里也用上了修复后的 iBEC 补丁：`boot-args -> ... at 0x88940` ✅。

### 6.3 cfw_install_jb
脚本里有 3 处 `sudo hdiutil attach`（挂载解密后的 SystemOS DMG），需要交互输入 Mac 密码，所以这步在你自己的终端里跑。

安装内容（全部成功）：
- **CFW 部分**：Cryptex（SystemOS+AppOS）、seputil 补丁、GPU 驱动、iosbinpack64、launchd_cache_loader、mobileactivationd、LaunchDaemons
- **JB 部分**：launchd jetsam 绕过 + hook 注入、procursus bootstrap、BaseBin hooks（launchdhook/libellekit/systemhook）、TweakLoader、首启设置脚本

结尾：`[+] CFW + JB installation complete!`，设备干净关机。

---

## 7. 最终启动成功 ✅

`make boot` 后串口显示：
- APFS 挂载 **User 数据卷**（加密）、AppleSEPKeyStore 解锁 keybag、`usermanagerd` 启动、`enhanced apfs is enabled`
- **没有 libSystem panic，没有 initproc 失败**

设备成功启动进越狱 iOS userspace。首次启动会自动跑 JB 配置（Sileo / TrollStore / apt），通过 `/cores/vphone_jb_setup.sh` 的 LaunchDaemon，日志在 `/var/log/vphone_jb_setup.log`。

---

## 8. 关键经验 / 踩坑清单

| # | 坑 | 教训 |
|---|---|---|
| 1 | 补丁器原地改写、**非幂等** | 重打补丁前**永远先 `make fw_prepare`** 重置 `vm/` 固件；否则会双重打补丁、破坏控制流。 |
| 2 | firebloom 边界检查 | iBoot 26.x 下，重定位字符串指针必须留在**原字面量所在的段内**，否则 `ptr_oob` panic。 |
| 3 | 补丁匹配过严 | 跨版本时指令序列会变；匹配应抓**语义锚点**（字符串 xref + 控制流），别死抠精确指令序列。 |
| 4 | restore 后 libSystem panic | 是「未装 CFW」的**预期状态**，不是 bug；继续走 ramdisk + cfw_install。 |
| 5 | `ipsw` / `pymobiledevice3` | `ipsw` 要 `brew install blacktop/tap/ipsw`；`pymobiledevice3` 在 **venv** 里，用 `.venv/bin/python3`。 |
| 6 | 串口被块缓冲 | 后台跑 VM 看不到串口输出时，用 `script -q <log> <cmd>` 给它一个伪终端强制行缓冲。 |
| 7 | 监控关键词误报 | 内核正常日志里有 `test_firebloom` 这种 feature 名，grep "firebloom" 会误报，要看完整上下文。 |

---

## 9. 涉及的代码改动（未提交）

1. `sources/FirmwarePatcher/IBoot/IBootPatcher.swift`
   - `patchBootArgs` / `findStringSlot`：boot-args 字符串优先在原始 cstring 段内重定位（firebloom-safe），加 `searchEnd` 搜索窗口参数。
2. `sources/FirmwarePatcher/IBoot/IBootJBPatcher.swift`
   - `patchSkipGenerateNonce`：放宽匹配，只认 `boot-nonce` 引用附近第一条 `tbz w0,#0`，适配 26.1。

> 建议后续（可选）：给 `patchBootArgs` 加幂等防护（检测到已重定位就跳过），从根上避免重复跑 `fw_patch` 把固件打坏。
