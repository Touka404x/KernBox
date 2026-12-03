<p align="center">
  <img src="assets/kernbox-icon.png" width="96" height="96" alt="KernBox" />
</p>

<h1 align="center">KernBox</h1>

<p align="center">
  <strong>让一台日常 Root 安卓手机，拥有一个「零漏流、隐身干净、丝滑不掉电」的独立隔离工作空间</strong><br/>
  编译期裁剪 30 个专机精简版 · Zero-STL / 零膨胀依赖极简内核 · 120Hz 瞬时控制端 APK · AI Agent 一键联动部署
</p>

<p align="center">
  <a href="https://github.com/Touka404x/KernBox/actions/workflows/ci.yml"><img src="https://github.com/Touka404x/KernBox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Touka404x/KernBox/releases/latest"><img src="https://img.shields.io/github/v/release/Touka404x/KernBox?color=B8704F&label=Release&style=flat-square" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-2F7A58.svg?style=flat-square" alt="License" /></a>
  <img src="https://img.shields.io/badge/Android-12%2B_ARM64-2F7A58.svg?style=flat-square" alt="Android 12+ ARM64" />
  <img src="https://img.shields.io/badge/Builds-30_Lean_Variants-1C2026.svg?style=flat-square" alt="30 Lean Variants" />
</p>

<p align="center">
  <strong>简体中文</strong> ·
  <a href="README_EN.md">English</a> ·
  <a href="https://github.com/Touka404x/KernBox/releases/latest">下载发布包</a> ·
  <a href="ARCHITECTURE.md">架构原理</a> ·
  <a href="docs/TPROXY_INTEGRATION.md">TProxy 对接</a> ·
  <a href="docs/FAQ.md">常见问题</a> ·
  <a href="agent-prompts/INSTALL_CN.md">AI 安装剧本</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/kernbox-showcase-zh-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/kernbox-showcase-zh-light.png" />
    <img src="assets/kernbox-showcase-zh-light.png" width="100%" alt="KernBox 内核级 Work Profile 隔离架构与极简控制端主视觉" />
  </picture>
</p>

---

## KernBox 到底解决什么问题？

很多人为了兼顾**日常主力手机**与**海外服务 / 隐私隔离账号（如独立 Google 生态、AI 服务、跨区应用）**，不得不多带一台备用机，或者直接在主力机上用「普通双开 App + 全局 VPN」。在真实风控和隐私对抗场景下，这两种土办法往往很快翻车。

**KernBox 的目标非常聚焦：让你只带一台已 Root 的安卓手机，在 Android Work Profile（工作资料，如 User 10）里隔出一个行为接近「独立真实干净设备」的工作空间，同时极致轻量化、不拖累主空间续航。**

### 传统方案痛点 vs KernBox 方案

| 核心痛点 | 传统双开 / 普通 VPN 为什么翻车？ | KernBox 如何从内核与系统层解决？ |
| :--- | :--- | :--- |
| **1. 瞬断漏流与 IPv6 泄漏** | 开机未连代理、锁屏杀后台、切换节点或升级代理核的瞬间，工作区 App 直接走真实宽带/IPv6 直连暴露。 | **Fail-Closed 原子防火墙 + 升级围栏**：通过 `iptables-restore --noflush` 与原生 `AF_NETLINK` 策略路由维护 `SBW_RAW_OUTPUT` / `SBW_TPROXY_*`，默认主路径 **零 `TRANSPORT_VPN` 特征**，未收到代理核确认前确定性阻断。 |
| **2. 工作空间与区域环境矛盾** | 目标 App（含 `isolatedProcess`）可读取 Work Profile 管理状态、`su` 挂载与 `/proc/*/maps` 痕迹，或出现代理在日本但系统 Locale/时区/运营商仍是本地的矛盾。 | **Zero-STL Zygisk + 双重 JNI Locale 锁**：14 库 Native PLT + 6 网络库 `getifaddrs` + `memfd` `/proc/*/maps` 洁净化，叠加 `AssetManager.nativeSetConfiguration` 与无死锁 `LocaleNative.setDefaultNative` JNI Hook，主进程与隔离进程 Locale/时区/运营商完全一致。 |
| **3. 全家桶后台唤醒狂掉电** | 工作空间常驻的 GMS 与海外应用在息屏后频繁唤醒，导致主力机发热掉电。 | **微秒级 cgroup v2 热冻结 & 并发内存回收**：暂停时原生写入 `cgroup.freeze`（`k419` 回退 cgroup v1）并 4-worker 并发触发 `process_madvise(MADV_PAGEOUT)`，用完即冻、打开配合 `cpu.uclamp.min=80` 瞬间拉起。 |
| **4. 通用模块臃肿、控制端迟滞** | 单体模块硬塞大量死代码和臃肿依赖，SELinux 过宽；控制端冷启动白屏、磁贴切换多轮往返。 | **30 个编译期特化精简版 + 120Hz 瞬时控制端**：剔除 Go `net/http` / `crypto/x509` / `regexp` / `encoding/asn1` / `math/big` 与 C++ STL，装机总占仅 **~4.58 MiB**；[`KernBox.apk`](controller/) 支持首帧 Stale-While-Revalidate 直出、懒加载弹窗、1-RPC 快捷磁贴与原生细腻触觉反馈，并支持 **TrickyStore 目标与安全补丁自动同步**。 |

> [!NOTE]
> **能力边界声明（不吹牛、讲真话）**  
> KernBox 专注解决 **OS / 内核网络隔离、Work Profile 隐身语义与低功耗热冻结**，并通过 [`KernBoxVerify.apk`](verify/) 生成 12 项体检评分卡。  
> - **硬件 KeyMint TEE 与根挂载隐藏**（如已解锁 Bootloader 下的强完整性校验、无痕 `/proc/self/mountinfo`）：属于 Root 与 TEE 伴侣模块的职责。当本机安装了 TrickyStore 时，KernBox 会自动同步工作区 `target.txt` 与安全补丁级别，并如实探测上报状态；仍建议搭配 KernelSU umount / TrickyStore / PlayIntegrityFix 使用。  
> - **服务端长期账号历史与 IP 信誉**：KernBox 故意**不伪造**互相矛盾的 IMEI/机型信息；稳定性依靠「一沙盒固定匹配一个区域预设、避免高频切区、优先热冻结而非反复重装」。

---

## `v1.3.0` 真机实测性能与极简体积

以下数据均在已 Root 的 ARM64 Android（Linux 5.10, KernelSU + TProxy）真机实测获得：

| 组件 / 指标 | 优化结果 | 核心技术手段 |
| :--- | :--- | :--- |
| **`KernBoxVerify` 12 项体检** | **`12 / 12 PASS`**（`0 WARN` · `0 FAIL`） | 含 `exit_geo_match=match`，主进程与 `isolatedProcess` Locale/Timezone 双锁一致 |
| **`sandbox_guard` 体积 & 内存** | **`4.06 MiB`** · 运行期 **`~6.2–6.6 MiB` PSS** | 零 `net/http`·零 `crypto/x509`·零 `regexp`·零 `encoding/asn1`；`GOMEMLIMIT=2 MiB` + `FreeOSMemory()` |
| **`sandbox_broker` 体积 & 内存** | **`~253 KB`** · **`~184–280 KB` PSS** | 纯静态 C11 单线程 `epoll`（零 `<stdio.h>` · 零 `PT_INTERP` · 零 `TEXTREL`） |
| **`zygisk/arm64-v8a.so` 模块** | **`~119 KB`**（`122,160 B`） | `-nostdlib++` 零 STL + `-fno-threadsafe-statics` + LTO/ICF（内嵌 67 KB 内存 DEX） |
| **真机模块+守护磁盘总占用** | **`~4.58 MiB`**（`4,694 KB`） | 无冗余副本复制 + 全链路编译期裁剪 |
| **控制端 & 守护体感响应** | 冷启首帧 **`279 ms`** · 状态缓存 **`36 ms`** · 策略同步 **`618 ms`** | 首帧缓存直出 + 弹窗懒加载 + 600ms 状态快照缓存 + 4-worker 并发策略池 + 1-RPC 快捷磁贴 |

---

## 30 秒上手：手机 + 电脑 AI Agent 联动安装（推荐）

不用背命令，也不用自己判断内核档位和 cgroup 版本。确保手机已 Root（`KernelSU` / `Magisk` / `APatch`）并开启 **USB 调试（ADB）** 连上电脑后，在仓库目录打开任意终端 AI Agent（Antigravity、Claude Code、Codex、Cursor、Gemini CLI 等），发送下面这段话：

```text
请阅读 agent-prompts/INSTALL_CN.md，严格按其中顺序为我当前连接的安卓手机执行安装：先运行只读匿名探测脚本与 tools/select_variant.py 匹配唯一最优的 KernBox 变体包，核对 SHA256SUMS.txt 校验和，刷入模块、重启前与安装探针前都先停下来让我确认。全程禁止回显我的硬件序列号、IMEI、MAC 或 IP。
```

```mermaid
flowchart LR
    A["只读匿名体检<br/>probe_device"] --> B["唯一变体匹配<br/>select_variant.py"]
    B --> C["SHA-256 强制校验<br/>SHA256SUMS.txt"]
    C --> D["刷入专版 &amp; 伴侣 APK<br/>ksud / magisk / apd"]
    D --> E["重启应用区域预设<br/>12 项 Verify 体检后清理"]
```

---

## 30 专机变体覆盖矩阵

每次发布同步产出 `5 大系统阵营 × 2 档内核能力 × 3 类 Root 管理器 = 30 个 ARM64 模块包`（`KernBox-<oem>-<kernel>-<root>-arm64.zip`）与两个共享统一自适应图标的纯 SDK APK（[`KernBox.apk`](controller/) 与 [`KernBoxVerify.apk`](verify/)）：

| 维度 | 覆盖范围 | 编译期特化裁剪 |
| :--- | :--- | :--- |
| **手机系统（5 大阵营）** | `hyperos`（小米/Redmi/POCO）、`aosp`（Pixel/LineageOS/类原生）、`oplus`（一加/OPPO/realme）、`oneui`（三星）、`generic`（其他品牌兜底） | Go `-tags oem_<oem>` 与 C++ `-DOEM_<OEM>` 精准裁剪隐藏应用、克隆用户排除与属性槽位；小米等设备刷入类原生 ROM 会自动命中 `aosp`。 |
| **内核档位（2 档）** | `k510`（Linux 5.10+ 且支持 cgroup v2 freeze）、`k419`（Linux 4.14–5.9 或无 cgroup v2） | `k510` 启用 `openat2`、`pidfd`、`process_madvise` 与 cgroup v2 热冻结；`k419`（`-tags kernel_compat`）切换安全路径防符号链接与 cgroup v1 兼容路径。 |
| **Root 管理器** | `ksu`、`ksu_legacy`（KSU `< 0.9` / `k419`）、`magisk`、`apatch` | 注入对应管理器专用 `sepolicy.rule`、工具链查找与官方 CLI 刷入对接。 |

---

## 完整文档与治理导航

| 文档 | 说明 |
| :--- | :--- |
| [**架构设计与信任边界**](ARCHITECTURE.md) | 状态机、UDS Broker 权限分离、Zero-STL 两层隐身与双 JNI Locale 锁、内核两档能力矩阵 |
| [**TProxy 外部代理核对接指南**](docs/TPROXY_INTEGRATION.md) | 外部代理核（Mihomo / Sing-box）如何配置 `policy.json`、`sandbox_ack.v1.json` 握手与无漏流升级围栏 |
| [**常见问题排查 (FAQ)**](docs/FAQ.md) | Work Profile 准备、签名绑定、`neutral` 与切区注意事项、TrickyStore 自动同步、12 项体检 `warn` 与熔断恢复 |
| [**30 变体矩阵清单**](VARIANT_MATRIX.md) | 全部 30 个发布包名与 Go / C++ 编译期标志对照表 |
| [**AI 安装 / 诊断 / 回滚剧本**](agent-prompts/INSTALL_CN.md) | [中文安装](agent-prompts/INSTALL_CN.md) · [English Install](agent-prompts/INSTALL_EN.md) · [脱敏诊断](agent-prompts/DIAGNOSE.md) · [无感升级与回滚](agent-prompts/UPGRADE_AND_ROLLBACK.md) |
| [**安全 / 贡献 / 行为准则 / 日志**](SECURITY.md) | [安全政策](SECURITY.md) · [贡献规范与校验](CONTRIBUTING.md) · [行为准则](CODE_OF_CONDUCT.md) · [版本更新日志](CHANGELOG.md) |

---

## 仓库目录速览 & 从源码一键构建

| 目录 | 职责说明 |
| :--- | :--- |
| [`guard/`](guard/) | Root 守护进程 `sandbox_guard`（零膨胀依赖门禁）、原生 `AF_NETLINK` TProxy 路由、防火墙状态机、热启动加速与 `-race` 单测 |
| [`broker/`](broker/) | 纯 C11 静态零 GC / 无 `<stdio.h>` 单线程 `epoll` 权限隔离代理 `sandbox_broker`（`~253 KB`，零动态库依赖）与宿主机单测 |
| [`stealth/`](stealth/) | Zero-STL C++17 Zygisk PLT/`memfd`/JNI 双重 Locale Hook + 内存 DEX Binder 动态代理与 5-OEM 宿主机单测 |
| [`controller/`](controller/) | 纯 SDK 120Hz 极简控制端源码与构建器（[`KernBox.apk`](controller/)，`com.sandbox.controller`） |
| [`verify/`](verify/) | 独立非特权 12 项真机隔离验证探针源码与构建器（[`KernBoxVerify.apk`](verify/)，`com.sandbox.verify`） |
| [`packaging/`](packaging/) | 4 类 Root 管理器 `sepolicy.rule`、启动脚本模板与严格 UNIX LF 打包器 |
| [`presets/`](presets/) | 6 套区域/运营商运行期热切换预设 JSON（`neutral` / `jp-docomo` / `us-tmobile` / `uk-ee` / `sg-singtel` / `de-telekom`） |
| [`tools/`](tools/) | 设备只读探测脚本、确定性选包器、全 30 变体+双 APK 构建矩阵与隐私泄漏门禁 |

配置好 `go`（匹配 [`guard/go.mod`](guard/go.mod)）、`JAVA_HOME`（JDK 21）、`ANDROID_SDK_ROOT`（`android-35` + `build-tools;35.0.0`）、`ANDROID_NDK_HOME` 与 Python 3.10+ 后执行：

```bash
python ./tools/build_matrix.py --version 1.3.0
```

全部产出写入 `./dist/`（已 gitignore）：30 个 `KernBox-*-arm64.zip`、`KernBox.apk`、`KernBoxVerify.apk`、`SHA256SUMS.txt` 与 `variants-manifest.json`。所有源码均强制通过 [`tools/verify_privacy_leak.py`](tools/verify_privacy_leak.py) 门禁校验，不含任何遥测、硬件序列号、私有 IP 或预置密钥，基于 [Apache License 2.0](LICENSE) 开源。
