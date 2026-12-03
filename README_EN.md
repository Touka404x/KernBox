<p align="center">
  <img src="assets/kernbox-icon.png" width="96" height="96" alt="KernBox" />
</p>

<h1 align="center">KernBox</h1>

<p align="center">
  <strong>Give a single rooted Android phone a leak-proof, stealth-clean, low-drain isolated workspace</strong><br/>
  30 compile-time ARM64 builds · Zero-STL / zero-bloat core · Instant 120Hz controller APK · AI-Agent co-install
</p>

<p align="center">
  <a href="https://github.com/Touka404x/KernBox/actions/workflows/ci.yml"><img src="https://github.com/Touka404x/KernBox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Touka404x/KernBox/releases/latest"><img src="https://img.shields.io/github/v/release/Touka404x/KernBox?color=B8704F&label=Release&style=flat-square" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-2F7A58.svg?style=flat-square" alt="License" /></a>
  <img src="https://img.shields.io/badge/Android-12%2B_ARM64-2F7A58.svg?style=flat-square" alt="Android 12+ ARM64" />
  <img src="https://img.shields.io/badge/Builds-30_Lean_Variants-1C2026.svg?style=flat-square" alt="30 Lean Variants" />
</p>

<p align="center">
  <a href="README.md">简体中文</a> ·
  <strong>English</strong> ·
  <a href="https://github.com/Touka404x/KernBox/releases/latest">Download Latest</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/TPROXY_INTEGRATION_EN.md">TProxy Guide</a> ·
  <a href="docs/FAQ_EN.md">FAQ</a> ·
  <a href="agent-prompts/INSTALL_EN.md">AI Install Playbook</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/kernbox-showcase-en-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/kernbox-showcase-en-light.png" />
    <img src="assets/kernbox-showcase-en-light.png" width="100%" alt="KernBox Kernel-Level Work Profile Boundary & Minimalist Controller Hero Showcase" />
  </picture>
</p>

---

## What Problem Does KernBox Solve?

Keeping privacy-sensitive or region-locked ecosystems (isolated Google services, international accounts, AI clients) separate from your daily driver usually forces two compromised choices: carrying a spare phone, or running app-cloners alongside a global VPN where leaks, `TRANSPORT_VPN` flags, timezone/locale mismatches, and constant background wakeups quickly defeat the setup.

**KernBox solves this on a single rooted Android device**: it carves out an Android Work Profile (e.g., User 10) enforced at the kernel/Netfilter/Binder boundary so sandboxed apps see a clean, coherent environment with minimal footprint and near-zero standby drain.

### Traditional Workarounds vs. KernBox

| Pain Point | Why Common Setups Fail | How KernBox Solves It |
| :--- | :--- | :--- |
| **1. Transient & IPv6 Leaks** | Apps leak direct IPv4/IPv6 traffic during boot, screen-off kills, proxy switches, or proxy-core upgrades. | **Fail-Closed Netfilter & Upgrade Fence**: Atomic `iptables-restore --noflush` rules (`SBW_RAW_OUTPUT` / `SBW_TPROXY_*`) paired with native `AF_NETLINK` policy routing — zero `TRANSPORT_VPN` footprint on the default TProxy path. |
| **2. Work Profile & Locale Contradictions** | Sandboxed apps (and `isolatedProcess`) inspect Work Profile APIs, `/proc/*/maps`, or notice Java `Locale` / timezone / carrier contradictions. | **Zero-STL Zygisk + Dual JNI Locale Lock**: 14-lib native PLT + 6-lib `getifaddrs` + `memfd` `/proc/*/maps` sanitization paired with `AssetManager.nativeSetConfiguration` & deadlock-free `LocaleNative.setDefaultNative` JNI hooks, aligning both main and `isolatedProcess` locales. |
| **3. Heavy Idle Battery Drain** | Isolated GMS and background services keep waking the CPU even when unused. | **Microsecond Hot-Freeze & Parallel Reclaim**: Native cgroup v2 `cgroup.freeze` (`k419` cgroup v1 fallback) + 4-worker parallel `process_madvise(MADV_PAGEOUT)`, resuming instantly with `cpu.uclamp.min=80` EAS boost. |
| **4. Bloated Modules & Sluggish UI** | Universal ZIPs carry dead OEM hacks, heavy stdlib deps, and sluggish cold starts. | **30 Lean Variants + Instant 120Hz Controller**: Compile-time specialization eliminating `net/http`, `crypto/x509`, `regexp`, `encoding/asn1`, `math/big`, and C++ STL (**~4.58 MiB** on-device total); [`KernBox.apk`](controller/) features Stale-While-Revalidate Frame-1 render, lazy sheets, haptics, 1-RPC QS tile, and **automatic TrickyStore target/patch sync**. |

> [!NOTE]
> **Honest Threat-Model Boundary**  
> KernBox strictly owns **OS/kernel network isolation, Work Profile masking, consistent region/locale semantics, and low-drain hot-freeze**, verified by the 12-item [`KernBoxVerify.apk`](verify/) scorecard.  
> - **Hardware KeyMint TEE & Root Mount Hiding**: Pair with KernelSU umount / TrickyStore / PlayIntegrityFix when running an unlocked bootloader. When TrickyStore is detected on the device, KernBox automatically keeps its `target.txt` and `security_patch.txt` synchronized and surfaces readiness status transparently without bundling third-party TEE blobs.  
> - **Server-Side History & IP Reputation**: KernBox intentionally avoids fabricating contradictory hardware IMEIs/models; long-term stability relies on pinning one matching region preset per sandbox and preferring hot-freeze over repeated reinstalls.

---

## `v1.3.0` Real-Device Performance & Footprint Benchmarks

Measured on a rooted ARM64 Android device (Linux 5.10, KernelSU + TProxy):

| Component / Metric | Measured Result | Engineering Driver |
| :--- | :--- | :--- |
| **`KernBoxVerify` 12-Item Scorecard** | **`12 / 12 PASS`** (`0 WARN` · `0 FAIL`) | Includes `exit_geo_match=match` and aligned main + `isolatedProcess` locale/timezone |
| **`sandbox_guard` Size & PSS** | **`4.06 MiB`** · **`~6.2–6.6 MiB` PSS** | Zero `net/http`, `crypto/x509`, `regexp`, `encoding/asn1`, `math/big`; `GOMEMLIMIT=2 MiB` + `FreeOSMemory()` |
| **`sandbox_broker` Size & PSS** | **`~253 KB`** · **`~184–280 KB` PSS** | Static C11 single-thread `epoll` (zero `<stdio.h>`, zero `PT_INTERP`, zero `TEXTREL`) |
| **`zygisk/arm64-v8a.so`** | **`~119 KB`** (`122,160 B`) | `-nostdlib++` Zero-STL + `-fno-threadsafe-statics` + LTO/ICF (includes embedded 67 KB DEX) |
| **Total On-Device Footprint** | **`~4.58 MiB`** (`4,694 KB` combined disk) | Zero duplicate module copies + compile-time OEM/kernel trimming |
| **UX & Control-Plane Latency** | **`279 ms`** cold Frame-1 · **`36 ms`** cached status · **`618 ms`** cached policy sync | Stale-While-Revalidate Frame-1 + lazy sheets + 600ms status cache + 4-worker sync pool + 1-RPC QS tile |

---

## 30-Second Quick Start with an AI Agent (Recommended)

Plug your rooted **ARM64 Android 12+ (`KernelSU` / `Magisk` / `APatch`)** phone into your PC with **USB Debugging (ADB)** enabled and send this prompt to your terminal AI coding agent:

```text
Read agent-prompts/INSTALL_EN.md and follow its workflow strictly in order for my connected Android phone: run the read-only anonymized device prober, match the exact KernBox variant via tools/select_variant.py, verify the artifact SHA-256 against SHA256SUMS.txt, and pause for my confirmation before flashing, rebooting, or running post-boot checks. Never print my hardware serial, IMEI, MAC, or IP.
```

```mermaid
flowchart LR
    A["Read-Only Prober<br/>probe_device"] --> B["Deterministic Match<br/>select_variant.py"]
    B --> C["SHA-256 Verify<br/>SHA256SUMS.txt"]
    C --> D["Flash ZIP &amp; Controller APK<br/>ksud / magisk / apd"]
    D --> E["Reboot, Apply Preset<br/>&amp; 12-Item Verify Audit"]
```

---

## 30-Variant Device Matrix

Every release ships `5 OEMs × 2 Kernel Tiers × 3 Root Managers per tier = 30 ARM64 ZIPs` (`KernBox-<oem>-<kernel>-<root>-arm64.zip`) plus two APKs sharing the official adaptive icon ([`KernBox.apk`](controller/) and [`KernBoxVerify.apk`](verify/)):

| Axis | Coverage | Specialization Notes |
| :--- | :--- | :--- |
| **OEM Profiles (5)** | `hyperos`, `aosp`, `oplus`, `oneui`, `generic` | Go `-tags oem_<oem>` & C++ `-DOEM_<OEM>` strip unrelated OEM bloat rules, clone exclusions, and property slots at compile time. Custom AOSP ROMs select `aosp`. |
| **Kernel Tiers (2)** | `k510`, `k419` | `k510` (Linux 5.10+ w/ cgroup v2 freeze): `openat2`, `pidfd`, `process_madvise`, `cgroup.freeze`. `k419` (`-tags kernel_compat`): `openat(O_NOFOLLOW)`, verified `/proc` kill, cgroup v1 fallback. |
| **Root Managers** | `ksu`, `ksu_legacy`, `magisk`, `apatch` | Tailored `sepolicy.rule`, tool lookup, and CLI install integration. |

---

## Complete Documentation & Governance Map

| Document | Topic |
| :--- | :--- |
| [**Architecture & Trust Boundaries**](ARCHITECTURE.md) | Component topology, UDS broker separation, state machine, Zero-STL two-layer stealth, Dual JNI locale lock, boundary matrix |
| [**TProxy Integration Guide**](docs/TPROXY_INTEGRATION_EN.md) | Wiring local Mihomo / Sing-box cores via `policy.json`, `sandbox_ack.v1.json`, and zero-leak upgrade fence |
| [**Troubleshooting & FAQ**](docs/FAQ_EN.md) | Work Profile setup, signing cert binding, `neutral` vs regional presets, TrickyStore auto-sync, 12-item warnings, bootloop recovery |
| [**30-Variant Matrix**](VARIANT_MATRIX.md) | Full list of all 30 release ZIPs and compile flags |
| [**AI Operations Playbooks**](agent-prompts/INSTALL_EN.md) | [English Install](agent-prompts/INSTALL_EN.md) · [中文安装](agent-prompts/INSTALL_CN.md) · [Diagnose](agent-prompts/DIAGNOSE_EN.md) · [Upgrade & Rollback](agent-prompts/UPGRADE_AND_ROLLBACK_EN.md) |
| [**Governance & Policies**](SECURITY.md) | [Security Policy](SECURITY.md) · [Contributing & Local Checks](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md) |

---

## Build from Source & Privacy Guarantee

With `go` (matching [`guard/go.mod`](guard/go.mod)), `JAVA_HOME` (JDK 21), `ANDROID_SDK_ROOT` (`platforms;android-35`, `build-tools;35.0.0`), `ANDROID_NDK_HOME`, and Python 3.10+:

```bash
python ./tools/build_matrix.py --version 1.3.0
```

Outputs are written to `./dist/` (gitignored). All repository commits pass [`tools/verify_privacy_leak.py`](tools/verify_privacy_leak.py) with zero telemetry, hardware serials, private IPs, or prebuilt keystores, released under [Apache License 2.0](LICENSE).
