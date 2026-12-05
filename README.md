<p align="center">
  <img src="assets/kernbox-icon.png" width="96" height="96" alt="KernBox" />
</p>

<h1 align="center">KernBox</h1>

<p align="center">
  <strong>一台已 Root 的安卓主力机，隔出两个互不干扰的纯净世界</strong><br/>
  内核级 Fail-Closed TProxy 隔离 · 物理零网络栈可审计守护 · Zero-STL / 16 KiB ELF 极简隐身 · AI Agent 开箱即装
</p>

<p align="center">
  <a href="https://github.com/Touka404x/KernBox/actions/workflows/ci.yml"><img src="https://github.com/Touka404x/KernBox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Touka404x/KernBox/releases/latest"><img src="https://img.shields.io/github/v/release/Touka404x/KernBox?color=B8704F&label=Release&style=flat-square" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-2F7A58.svg?style=flat-square" alt="License" /></a>
  <img src="https://img.shields.io/badge/Android-12%2B_ARM64_16KiB-2F7A58.svg?style=flat-square" alt="Android 12+ ARM64 16KiB" />
  <img src="https://img.shields.io/badge/Zero_Net_Stack-CI_Enforced-1C2026.svg?style=flat-square" alt="Zero Net Stack CI Enforced" />
</p>

<p align="center">
  <strong>简体中文</strong> ·
  <a href="README_EN.md">English</a> ·
  <a href="https://github.com/Touka404x/KernBox/releases/latest">下载发布包</a> ·
  <a href="AGENTS.md">AGENTS.md</a> ·
  <a href="ARCHITECTURE.md">架构原理</a> ·
  <a href="docs/COEXISTENCE_AND_MIGRATION.md">共存与迁移</a> ·
  <a href="docs/TPROXY_INTEGRATION.md">TProxy 对接</a> ·
  <a href="docs/FAQ.md">常见问题</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/kernbox-showcase-zh-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/kernbox-showcase-zh-light.png" />
    <img src="assets/kernbox-showcase-zh-light.png" width="100%" alt="KernBox 内核级 Work Profile 隔离架构与极简控制端主视觉" />
  </picture>
</p>

---

## 为什么是 KernBox？

如果你用一台已 Root 的日常主力机，同时需要运行**海外服务、独立 Google 生态、跨区账号或高隐私应用**，传统方案往往让你在「多带一台备用机」与「双开 / VPN 漏流掉电」之间妥协。

**KernBox 在 Android 原生 Work Profile（如 User 10）边界实施内核级强隔离**，让一台手机同时拥有 **User 0 日常主空间** 与 **User 10 独立洁净工作空间**，且具备三项硬核工程保障：

- **物理零网络栈可审计保障**：CI 门禁强制禁止 `sandbox_guard` 链接 `net/http`、`crypto/tls`、`crypto/x509`、`vendor/golang.org/x/net`、`regexp`、`encoding/asn1`、`math/big`，配合纯静态 C11 `sandbox_broker`、Zero-STL C++17 Zygisk 与 **SLSA 构建溯源证明**——守护进程从二进制物理层面就**无法发起任意外网请求**，装机总占仅 **~4.58 MiB**。
- **原生 AI-Agent 交付（零手工复制 Prompt）**：仓库内置 [`AGENTS.md`](AGENTS.md)、[`CLAUDE.md`](CLAUDE.md) 与便携技能 [`skills/kernbox-operator/SKILL.md`](skills/kernbox-operator/SKILL.md)。克隆仓库连上 ADB，直接告诉你的 AI Coding Agent（Claude Code / Codex / Cursor / Antigravity / Gemini CLI）「帮我装 KernBox」，它会自动完成冲突体检、30 变体精准选包、校验、Work Profile/DPC 适配、`bootstrap-pin`、无损 TProxy 对接与 12 项验收。
- **不破坏你现有的 Root 生态**：默认 `table 2027` / `pref 2025` / `fwmark 0x1a` / `:1537` 与 `box4root`（`table 2024` / `:1536`）完全正交；支持已有 Shelter/Insular 通过 `--admin` 无损接管；自动同步 TrickyStore `target.txt` 与安全补丁级别（详见 [`docs/COEXISTENCE_AND_MIGRATION.md`](docs/COEXISTENCE_AND_MIGRATION.md)）。

---

## 先测再装：`KernBoxVerify.apk` 独立 12 项体检（无需先装 KernBox）

不确定你当前的 **Shelter / Insular + VPN / 私密空间** 到底有没有暴露痕迹？从 [GitHub Releases](https://github.com/Touka404x/KernBox/releases/latest) 单独下载非特权探针 [`KernBoxVerify.apk`](verify/)，直接装进你现有的工作资料跑一次 12 项评分卡：

```bash
adb install -r --user 10 KernBoxVerify.apk
adb shell am instrument --user 10 -w com.sandbox.verify/com.sandbox.verify.NetworkProbe
# 测完立刻卸载：
adb uninstall --user 10 com.sandbox.verify
```

它会从普通 App 视角实测 `work_profile_hidden`、`vpn_footprint_clean`、`ipv6_leak_blocked`、`proc_mounts_clean`、`proc_maps_clean`、`su_paths_hidden`、`isolated_proc_clean`、`boot_props_locked`、`usb_debugging_off`、`accessibility_risk_clean`、`keymint_rot_locked` 与 `carrier_and_geo_configured`——看到真实短板后，再决定是否切到 KernBox。

---

## KernBox vs Android 15/16 私密空间 vs 传统方案

| 对比维度 | Android 15/16 私密空间 (Private Space) | 传统双开 + 全局 `VpnService` | **KernBox** |
| :--- | :--- | :--- | :--- |
| **网络防漏流（开机/休眠/切核）** | 无 Fail-Closed 内核防火墙，直连出网 | 断连、锁屏杀后台或切节点瞬间直连/IPv6 泄漏 | **Fail-Closed `SBW_RAW_OUTPUT` + `upgrade-begin` 围栏**，原子 `iptables-restore --noflush` + `ip6tables` 阻断 |
| **`TRANSPORT_VPN` / `tun0` 暴露** | 依赖普通 VPN 客户端，直接暴露 | 暴露 `TRANSPORT_VPN` 与虚拟网卡 | **原生 `AF_NETLINK` TProxy（TCP+UDP `:1537`）**，主路径零 `TRANSPORT_VPN` 特征 |
| **Work/Private Profile 与地区一致性** | 完整暴露 Profile API，Locale/时区/运营商跟随主空间 | 易出现代理在海外但系统语言/时区/运营商仍是本地的矛盾 | **Zero-STL Zygisk + `memfd` `/proc/*/maps` + 双重 JNI Locale 锁 + Binder Proxy**，主进程与 `isolatedProcess` 严格一致 |
| **与主空间代理共存 & 后台续航** | 仅锁屏收起容器，无 cgroup 主动内存回收 | 后台全家桶频繁唤醒掉电，主/副空间代理常冲突 | **`table 2027` 与 `box4root` `table 2024` 零冲突共存**；cgroup v2 微秒级热冻结 + 4-worker `process_madvise(MADV_PAGEOUT)` + `uclamp=80` 瞬启 |

> [!NOTE]
> **能力边界声明（不吹牛、讲真话）**  
> KernBox 专注 **OS / 内核网络隔离、Work Profile 隐身语义与低功耗热冻结**。  
> - **硬件 KeyMint TEE 与内核挂载隐藏**：属于 KernelSU umount / SuSFS / Shamiko / TrickyStore / PlayIntegrityFix 的职责；检测到 TrickyStore 时 KernBox 会自动同步工作区 `target.txt` 与安全补丁级别，绝不捆绑闭源 TEE Blob。  
> - **服务端长期账号历史与 IP 信誉**：KernBox 故意**不伪造**互相矛盾的 IMEI/机型；稳定性依靠「一沙盒固定匹配一个区域预设、避免高频切区、优先热冻结而非反复重装」。

---

## 30 秒原生 AI Agent 安装（推荐）

确保手机已 Root（`KernelSU` / `Magisk` / `APatch`，ARM64 Android 12+）并开启 **USB 调试（ADB）** 连上电脑。克隆仓库后，在目录中打开 **Claude Code、Codex、Cursor、Antigravity 或 Gemini CLI**——它们会自动识别 [`AGENTS.md`](AGENTS.md) / [`CLAUDE.md`](CLAUDE.md) / [`skills/kernbox-operator/SKILL.md`](skills/kernbox-operator/SKILL.md)，只需说一句：

```text
请按本仓库 AGENTS.md 和 skills/kernbox-operator/SKILL.md，为我当前 ADB 连接的手机执行 KernBox 安装、冲突体检、bootstrap-pin 绑定、TProxy 无损对接与 12 项验收；涉及刷入、修改宿主机代理或重启前先停下让我确认，严禁回显我的序列号、IP 或订阅。
```

（如使用不自动加载 `AGENTS.md` 的终端工具，直接复制 [`agent-prompts/INSTALL_CN.md`](agent-prompts/INSTALL_CN.md) 与 [`agent-prompts/WIRE_TPROXY.md`](agent-prompts/WIRE_TPROXY.md)。）

```mermaid
flowchart LR
    A["只读冲突体检<br/>probe_device"] --> B["30 变体精准选包<br/>select_variant.py"]
    B --> C["SHA-256 / SLSA 校验<br/>Work Profile &amp; DPC"]
    C --> D["刷入专版 + bootstrap-pin<br/>无损对接 TProxy"]
    D --> E["ctl start-sandbox<br/>12/12 Verify 后清理"]
```

---

## 真机实测体积与性能（`v1.3.0` 实测基线）

以下数据均在 `v1.3.0` 已 Root 的 ARM64 Android（Linux 5.10, KernelSU + TProxy）真机实测获得：

| 组件 / 指标 | 实测结果 | 核心工程手段 |
| :--- | :--- | :--- |
| **`KernBoxVerify` 12 项体检** | **`12 / 12 PASS`**（`0 WARN` · `0 FAIL`） | 含 `exit_geo_match=match`，主进程与 `isolatedProcess` 双锁一致 |
| **`sandbox_guard` 体积 & 内存** | **`4.06 MiB`** · 运行期 **`~6.2–6.6 MiB` PSS** | 物理零 `net/http`·`crypto/tls`·`crypto/x509`·`regexp`·`encoding/asn1`·`math/big`；`GOMEMLIMIT=2 MiB` |
| **`sandbox_broker` 体积 & 内存** | **`~253 KB`** · **`~184–280 KB` PSS** | 唯一生产 Broker：纯静态 C11 单线程 `epoll`（零 `<stdio.h>` · 零 `PT_INTERP` · 零 `TEXTREL` · 16 KiB 对齐） |
| **`zygisk/arm64-v8a.so` 模块** | **`~119 KB`**（`122,160 B`） | `-nostdlib++` 零 STL + `-fno-threadsafe-statics` + LTO/ICF + 16 KiB `PT_LOAD` 对齐（含 67 KB 内存 DEX） |
| **真机模块+守护磁盘总占用** | **`~4.58 MiB`**（`4,694 KB`） | 全链路编译期裁剪，无冗余副本 |
| **控制端 & 守护体感响应** | 冷启首帧 **`279 ms`** · 状态缓存 **`36 ms`** · 策略同步 **`618 ms`** | 首帧 SWR 缓存直出 + 弹窗懒加载 + 600ms 快照缓存 + 4-worker 并发池 + 1-RPC 快捷磁贴 |

---

## 30 专机变体矩阵与 Per-Variant OTA

每次发布同步产出 `5 大系统阵营 × 2 档内核能力 × 3 类 Root 管理器 = 30 个 ARM64 模块包`（`KernBox-<oem>-<kernel>-<root>-arm64.zip`）、各自独立的 `update-<oem>-<kernel>-<root>.json` OTA 清单，以及 [`KernBox.apk`](controller/) 与 [`KernBoxVerify.apk`](verify/)：

| 维度 | 覆盖范围 | 编译期特化裁剪 |
| :--- | :--- | :--- |
| **手机系统（5 大阵营）** | `hyperos`（小米/Redmi/POCO）、`aosp`（Pixel/LineageOS/类原生）、`oplus`（一加/OPPO/realme）、`oneui`（三星）、`generic`（兜底） | Go `-tags oem_<oem>` 与 C++ `-DOEM_<OEM>` 精准裁剪隐藏应用、克隆用户排除与属性槽位；刷入类原生 ROM 自动命中 `aosp`。 |
| **内核档位（2 档）** | `k510`（Linux 5.10+ 且支持 cgroup v2 freeze）、`k419`（Linux 4.14–5.9 或无 cgroup v2） | `k510` 启用 `openat2`、`pidfd`、`process_madvise` 与 cgroup v2 热冻结；`k419`（`-tags kernel_compat`）切换安全路径与 cgroup v1 兼容路径。 |
| **Root 管理器** | `ksu`、`ksu_legacy`（KSU `< 0.9` / `k419`）、`magisk`、`apatch` | 注入对应管理器专用 `sepolicy.rule`、专属 `updateJson` OTA 与官方 CLI 刷入对接。 |

---

## 完整文档、AI 剧本与治理导航

| 文档 | 说明 |
| :--- | :--- |
| [**`AGENTS.md` / `CLAUDE.md` / `SKILL.md`**](AGENTS.md) | [仓库工程宪法 (AGENTS.md)](AGENTS.md) · [Claude Code 入口 (CLAUDE.md)](CLAUDE.md) · [便携运维技能 (SKILL.md)](skills/kernbox-operator/SKILL.md) |
| [**生态共存与迁移指南**](docs/COEXISTENCE_AND_MIGRATION.md) | 从 Shelter / Insular + VPN + HMA 迁移（`--admin`），与 `box4root`（`BOX_LOCAL`）、`mihomo`、`sing-box`、Zygisk、TrickyStore、SuSFS、Shamiko 零冲突共存 |
| [**TProxy 外部代理核对接指南**](docs/TPROXY_INTEGRATION.md) | `bootstrap-pin` 原子锚定、TCP+UDP `:1537` 探活、`sandbox_ack.v1.json` 握手、升级围栏与 [`adapters/`](adapters/) 参考模板（[`box4root`](adapters/box4root/) · [`mihomo`](adapters/mihomo/) · [`sing-box`](adapters/sing-box/)） |
| [**架构设计与信任边界**](ARCHITECTURE.md) | 冻结 v1 契约 ID、User 0 vs User 10 零冲突拓扑、单一静态 C11 Broker、16 KiB ELF 对齐、Zero-STL 两层隐身与双 JNI Locale 锁 |
| [**常见问题排查 (FAQ)**](docs/FAQ.md) | 私密空间对比、Work Profile 与 `bootstrap-pin`、独立运行 `KernBoxVerify`、`neutral` 预设、12 项体检 `warn` 与熔断恢复 |
| [**AI 运维剧本集 (`agent-prompts/`)**](agent-prompts/INSTALL_CN.md) | [中文安装](agent-prompts/INSTALL_CN.md) · [English Install](agent-prompts/INSTALL_EN.md) · [无损对接 TProxy](agent-prompts/WIRE_TPROXY.md) · [脱敏诊断](agent-prompts/DIAGNOSE.md) · [升级与回滚](agent-prompts/UPGRADE_AND_ROLLBACK.md) |
| [**变体矩阵与社区治理**](VARIANT_MATRIX.md) | [30 变体矩阵](VARIANT_MATRIX.md) · [安全政策](SECURITY.md) · [贡献规范与校验](CONTRIBUTING.md) · [行为准则](CODE_OF_CONDUCT.md) · [更新日志](CHANGELOG.md) |

---

## 仓库目录速览 & 从源码构建

| 目录 | 职责说明 |
| :--- | :--- |
| [`guard/`](guard/) | Root 守护进程 `sandbox_guard`（物理零网络栈门禁）、原生 `AF_NETLINK` TProxy 路由、防火墙状态机、热冻结加速与 `-race` 单测 |
| [`broker/`](broker/) | 唯一生产权限代理 `sandbox_broker`：纯静态 C11 单线程 `epoll`（`~253 KB`，零 `<stdio.h>`，零动态库依赖）与 ASan/UBSan 宿主机单测 |
| [`stealth/`](stealth/) | Zero-STL C++17 Zygisk PLT/`memfd`/JNI 双重 Locale Hook + 内存 DEX Binder 动态代理与 5-OEM 宿主机单测 |
| [`controller/`](controller/) | 纯 SDK 120Hz 极简控制端源码与构建器（`KernBox.apk`，`com.sandbox.controller`） |
| [`verify/`](verify/) | 独立非特权 12 项真机隔离验证探针源码与构建器（`KernBoxVerify.apk`，`com.sandbox.verify`） |
| [`packaging/`](packaging/) | 4 类 Root 管理器 `sepolicy.rule`、Per-Variant `updateJson` 模板与严格 UNIX LF 打包器 |
| [`presets/`](presets/) | 6 套区域/运营商运行期热切换预设 JSON（`neutral` / `jp-docomo` / `us-tmobile` / `uk-ee` / `sg-singtel` / `de-telekom`） |
| [`skills/`](skills/) / [`agent-prompts/`](agent-prompts/) | 便携 `kernbox-operator` Agent Skill 与全套中英双语安装、TProxy 对接、诊断与回滚剧本 |
| [`adapters/`](adapters/) | 非侵入式外部代理核参考适配模板（[`box4root`](adapters/box4root/) · [`mihomo`](adapters/mihomo/) · [`sing-box`](adapters/sing-box/) · [`write_sandbox_ack.sh`](adapters/common/write_sandbox_ack.sh)） |
| [`tools/`](tools/) | 冲突只读探测脚本、确定性选包器、全 30 变体+双 APK 构建矩阵、[`check_elf_16k.py`](tools/check_elf_16k.py) 16 KiB ELF 校验、[`render_showcase.py`](tools/render_showcase.py) 与隐私泄漏门禁 |

配置好 `go`（匹配 [`guard/go.mod`](guard/go.mod)）、`JAVA_HOME`（JDK 21）、`ANDROID_SDK_ROOT`（`android-35` + `build-tools;35.0.0`）、`ANDROID_NDK_HOME` 与 Python 3.10+ 后执行（版本号自动读取根目录 [`VERSION`](VERSION)，当前 `1.4.0`；本地一键验证见 [`Makefile`](Makefile)）：

```bash
python ./tools/build_matrix.py
# 本地全链路质量门禁（隐私 / Python / Go 6-Profile + 16KiB ELF / C11 & C++17 ASan+UBSan）：
make test
```

全部产出写入 `./dist/`（已 gitignore）：30 个 `KernBox-*-arm64.zip`、30 个 `update-*.json`、`KernBox.apk`、`KernBoxVerify.apk`、`SHA256SUMS.txt` 与 `variants-manifest.json`。所有源码均强制通过 [`tools/verify_privacy_leak.py`](tools/verify_privacy_leak.py) 门禁校验，不含任何遥测、硬件序列号、私有 IP 或预置密钥，基于 [Apache License 2.0](LICENSE) 开源。
