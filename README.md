<p align="center">
  <img src="assets/kernbox-icon.png" width="96" height="96" alt="KernBox" />
</p>

<h1 align="center">KernBox</h1>

<p align="center">
  <strong>One rooted Android phone. Two strictly separated worlds.</strong><br/>
  Kernel Fail-Closed TProxy Isolation · Physically Network-Stack-Free Guard · Zero-STL / 16 KiB ELF Stealth · Native AI-Agent Delivery
</p>

<p align="center">
  <a href="https://github.com/Touka404x/KernBox/actions/workflows/ci.yml"><img src="https://github.com/Touka404x/KernBox/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Touka404x/KernBox/releases/latest"><img src="https://img.shields.io/github/v/release/Touka404x/KernBox?color=B8704F&label=Release&style=flat-square" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-2F7A58.svg?style=flat-square" alt="License" /></a>
  <img src="https://img.shields.io/badge/Android-12%2B_ARM64_16KiB-2F7A58.svg?style=flat-square" alt="Android 12+ ARM64 16KiB" />
  <img src="https://img.shields.io/badge/Zero_Net_Stack-CI_Enforced-1C2026.svg?style=flat-square" alt="Zero Net Stack CI Enforced" />
</p>

<p align="center">
  <strong>English</strong> ·
  <a href="README_ZH.md">简体中文</a> ·
  <a href="https://github.com/Touka404x/KernBox/releases/latest">Download Latest</a> ·
  <a href="AGENTS.md">AGENTS.md</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/COEXISTENCE_AND_MIGRATION_EN.md">Coexistence &amp; Migration</a> ·
  <a href="docs/TPROXY_INTEGRATION_EN.md">TProxy Guide</a> ·
  <a href="docs/FAQ_EN.md">FAQ</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/kernbox-showcase-en-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/kernbox-showcase-en-light.png" />
    <img src="assets/kernbox-showcase-en-light.png" width="100%" alt="KernBox Kernel-Level Work Profile Boundary & Minimalist Controller Hero Showcase" />
  </picture>
</p>

---

## Why KernBox?

Running privacy-sensitive ecosystems (isolated Google services, regional accounts, AI clients) alongside a rooted daily driver usually forces a bad trade-off: carry a second phone, or live with app cloners and global VPNs that leak on boot/doze, expose `TRANSPORT_VPN`, contradict system locale/timezone, and drain battery.

**KernBox isolates a native Android Work Profile (e.g., User 10) directly at the kernel, Netfilter, cgroup, and Binder boundaries** — giving you a daily User 0 world and a clean User 10 world on one phone, backed by three hard engineering guarantees:

- **Physical Zero-Network-Stack Audit Guarantee**: CI strictly bans linking `net/http`, `crypto/tls`, `crypto/x509`, `vendor/golang.org/x/net`, `regexp`, `encoding/asn1`, and `math/big` into `sandbox_guard`, paired with a single static C11 `sandbox_broker`, Zero-STL C++17 Zygisk, and **SLSA build provenance attestations** — `sandbox_guard` physically cannot make arbitrary outbound HTTP/TLS calls, with a total on-device footprint of **~4.58 MiB**.
- **Native AI-Agent Delivery (Zero Copy-Paste)**: Ships first-class [`AGENTS.md`](AGENTS.md), [`CLAUDE.md`](CLAUDE.md), and portable [`skills/kernbox-operator/SKILL.md`](skills/kernbox-operator/SKILL.md). Clone the repo, plug in ADB, and tell Claude Code / Codex / Cursor / Antigravity / Gemini CLI to install KernBox — it runs conflict pre-flight, deterministic variant selection, checksum/SLSA verification, Work Profile/DPC setup, `bootstrap-pin`, non-destructive TProxy wiring, and 12/12 acceptance automatically.
- **Zero-Conflict Root Ecosystem Coexistence**: Defaults to `table 2027` / `pref 2025` / `fwmark 0x1a` / `:1537` — completely disjoint from `box4root` (`table 2024` / `:1536`); attaches cleanly to existing Shelter/Insular profiles via `--admin`; auto-syncs TrickyStore `target.txt` and security patch levels (see [`docs/COEXISTENCE_AND_MIGRATION_EN.md`](docs/COEXISTENCE_AND_MIGRATION_EN.md)).

---

## Test Your Current Setup First: Standalone 12-Point `KernBoxVerify.apk`

Want to audit your existing **Shelter / Insular + VPN / Private Space** before installing anything privileged? Download the unprivileged [`KernBoxVerify.apk`](verify/) probe from [GitHub Releases](https://github.com/Touka404x/KernBox/releases/latest) and run the 12-point scorecard inside your current Work Profile:

```bash
adb install -r --user 10 KernBoxVerify.apk
adb shell am instrument --user 10 -w com.sandbox.verify/com.sandbox.verify.NetworkProbe
# Uninstall immediately after reading the scorecard:
adb uninstall --user 10 com.sandbox.verify
```

It audits `work_profile_hidden`, `vpn_footprint_clean`, `ipv6_leak_blocked`, `proc_mounts_clean`, `proc_maps_clean`, `su_paths_hidden`, `isolated_proc_clean`, `boot_props_locked`, `usb_debugging_off`, `accessibility_risk_clean`, `keymint_rot_locked`, and `carrier_and_geo_configured` from an unprivileged app's viewpoint — letting you verify real leaks before migrating.

---

## KernBox vs. Android 15/16 Private Space vs. Common Workarounds

| Dimension | Android 15/16 Private Space | App Cloners + Global `VpnService` | **KernBox** |
| :--- | :--- | :--- | :--- |
| **Fail-Closed Leak Protection** | None; direct clearnet egress on boot/doze | Direct IPv4/IPv6 leaks during boot, doze, or proxy restarts | **Fail-Closed `SBW_RAW_OUTPUT` + `upgrade-begin` fence**, atomic `iptables-restore --noflush` + `ip6tables` block |
| **`TRANSPORT_VPN` / `tun0` Footprint** | Depends on normal VPN apps (exposed) | Exposes `TRANSPORT_VPN` & `tun0` to apps | **Native `AF_NETLINK` TProxy (TCP+UDP `:1537`)** — zero `TRANSPORT_VPN` on the default path |
| **Profile & Region Consistency** | Exposes Private/Work profile APIs; shares host locale/timezone/carrier | Proxy exit country contradicts local Java `Locale` / timezone / carrier | **Zero-STL Zygisk + `memfd` `/proc/*/maps` + Dual JNI Locale Lock + Binder Proxy** across main & `isolatedProcess` |
| **Host Proxy Coexistence & Idle Drain** | Lockscreen container only; no active cgroup reclaim | Constant background GMS wakeups; fights host proxy rules | **Disjoint `table 2027` vs `box4root` `table 2024`**; cgroup v2 hot-freeze + 4-worker `process_madvise(MADV_PAGEOUT)` + `uclamp=80` launch boost |

> [!NOTE]
> **Honest Threat-Model Boundary**  
> KernBox strictly owns **OS/kernel network isolation, Work Profile masking, consistent region/locale semantics, and low-drain hot-freeze**.  
> - **Hardware KeyMint TEE & Kernel Mount Hiding**: Pair with KernelSU umount / SuSFS / Shamiko / TrickyStore / PlayIntegrityFix on unlocked bootloaders. When TrickyStore is installed, KernBox auto-syncs `target.txt` and `security_patch.txt` without bundling third-party TEE blobs.  
> - **Server-Side History & IP Reputation**: KernBox intentionally avoids fabricating contradictory IMEIs/models; long-term stability relies on pinning one matching region preset per sandbox and preferring hot-freeze over repeated wipes.

---

## 30-Second Native AI-Agent Install (Recommended)

Plug your rooted **ARM64 Android 12+ (`KernelSU` / `Magisk` / `APatch`)** phone into your PC with **USB Debugging (ADB)** enabled. Clone the repository and open **Claude Code, Codex, Cursor, Antigravity, or Gemini CLI** inside the folder — they auto-discover [`AGENTS.md`](AGENTS.md), [`CLAUDE.md`](CLAUDE.md), and [`skills/kernbox-operator/SKILL.md`](skills/kernbox-operator/SKILL.md). Just say:

```text
Follow AGENTS.md and skills/kernbox-operator/SKILL.md to run conflict pre-flight, select and verify the exact KernBox variant, set up Work Profile / DPC, pin via bootstrap-pin, wire TProxy non-destructively, and complete the 12/12 KernBoxVerify audit on my connected phone. Pause for my confirmation before flashing, editing host proxy configs, or rebooting, and never print my serial, IP, or subscriptions.
```

(If your agent doesn't auto-read `AGENTS.md`, copy [`agent-prompts/INSTALL_EN.md`](agent-prompts/INSTALL_EN.md) and [`agent-prompts/WIRE_TPROXY_EN.md`](agent-prompts/WIRE_TPROXY_EN.md).)

```mermaid
flowchart LR
    A["Conflict Pre-Flight<br/>probe_device"] --> B["30-Variant Match<br/>select_variant.py"]
    B --> C["SHA-256 / SLSA Verify<br/>Work Profile &amp; DPC"]
    C --> D["Flash + bootstrap-pin<br/>Non-Destructive TProxy"]
    D --> E["ctl start-sandbox<br/>12/12 Verify &amp; Cleanup"]
```

---

## Real-Device Performance & Footprint Benchmarks (`v1.3.0` Baseline)

Measured on a rooted ARM64 Android device (`v1.3.0`, Linux 5.10, KernelSU + TProxy):

| Component / Metric | Measured Result | Engineering Driver |
| :--- | :--- | :--- |
| **`KernBoxVerify` 12-Item Scorecard** | **`12 / 12 PASS`** (`0 WARN` · `0 FAIL`) | Includes `exit_geo_match=match` and aligned main + `isolatedProcess` locale/timezone |
| **`sandbox_guard` Size & PSS** | **`4.06 MiB`** · **`~6.2–6.6 MiB` PSS** | Zero `net/http`, `crypto/tls`, `crypto/x509`, `regexp`, `encoding/asn1`, `math/big`; `GOMEMLIMIT=2 MiB` |
| **`sandbox_broker` Size & PSS** | **`~253 KB`** · **`~184–280 KB` PSS** | Sole production broker: static C11 single-thread `epoll` (zero `<stdio.h>`, zero `PT_INTERP`, zero `TEXTREL`, 16 KiB aligned) |
| **`zygisk/arm64-v8a.so`** | **`~119 KB`** (`122,160 B`) | `-nostdlib++` Zero-STL + `-fno-threadsafe-statics` + LTO/ICF + 16 KiB `PT_LOAD` aligned (includes 67 KB embedded DEX) |
| **Total On-Device Footprint** | **`~4.58 MiB`** (`4,694 KB` combined disk) | Zero duplicate module copies + compile-time OEM/kernel trimming |
| **UX & Control-Plane Latency** | **`279 ms`** cold Frame-1 · **`36 ms`** cached status · **`618 ms`** cached policy sync | Stale-While-Revalidate Frame-1 + lazy sheets + 600ms status cache + 4-worker sync pool + 1-RPC QS tile |

---

## 30-Variant Device Matrix & Per-Variant OTA

Every release ships `5 OEMs × 2 Kernel Tiers × 3 Root Managers per tier = 30 ARM64 ZIPs` (`KernBox-<oem>-<kernel>-<root>-arm64.zip`), 30 dedicated `update-<oem>-<kernel>-<root>.json` OTA manifests, plus [`KernBox.apk`](controller/) and [`KernBoxVerify.apk`](verify/):

| Axis | Coverage | Specialization Notes |
| :--- | :--- | :--- |
| **OEM Profiles (5)** | `hyperos`, `aosp`, `oplus`, `oneui`, `generic` | Go `-tags oem_<oem>` & C++ `-DOEM_<OEM>` strip unrelated OEM bloat rules, clone exclusions, and property slots at compile time. Custom AOSP ROMs select `aosp`. |
| **Kernel Tiers (2)** | `k510`, `k419` | `k510` (Linux 5.10+ w/ cgroup v2 freeze): `openat2`, `pidfd`, `process_madvise`, `cgroup.freeze`. `k419` (`-tags kernel_compat`): `openat(O_NOFOLLOW)`, verified `/proc` kill, cgroup v1 fallback. |
| **Root Managers** | `ksu`, `ksu_legacy`, `magisk`, `apatch` | Tailored `sepolicy.rule`, per-variant `updateJson` OTA, and official CLI install integration. |

---

## Complete Documentation, AI Playbooks & Governance Map

| Document | Topic |
| :--- | :--- |
| [**`AGENTS.md` / `CLAUDE.md` / `SKILL.md`**](AGENTS.md) | [Engineering Constitution (AGENTS.md)](AGENTS.md) · [Claude Code Entry (CLAUDE.md)](CLAUDE.md) · [Portable Operator Skill (SKILL.md)](skills/kernbox-operator/SKILL.md) |
| [**Coexistence & Migration Guide**](docs/COEXISTENCE_AND_MIGRATION_EN.md) | Migrating from Shelter / Insular + VPN + HMA (`--admin`), zero-conflict coexistence with `box4root` (`BOX_LOCAL`), `mihomo`, `sing-box`, Zygisk, TrickyStore, SuSFS, Shamiko |
| [**TProxy Integration Guide**](docs/TPROXY_INTEGRATION_EN.md) | Atomic `bootstrap-pin`, TCP+UDP `:1537` probe, `sandbox_ack.v1.json` handshake, upgrade fence, and [`adapters/`](adapters/) templates ([`box4root`](adapters/box4root/) · [`mihomo`](adapters/mihomo/) · [`sing-box`](adapters/sing-box/)) |
| [**Architecture & Trust Boundaries**](ARCHITECTURE.md) | Frozen v1 contract IDs, User 0 vs. User 10 non-conflicting topology, single static C11 broker, 16 KiB ELF alignment, Zero-STL stealth & Dual JNI locale lock |
| [**Troubleshooting & FAQ**](docs/FAQ_EN.md) | Private Space comparison, Work Profile & `bootstrap-pin`, standalone `KernBoxVerify`, `neutral` presets, 12-item warnings, bootloop recovery |
| [**AI Operations Playbooks (`agent-prompts/`)**](agent-prompts/INSTALL_EN.md) | [English Install](agent-prompts/INSTALL_EN.md) · [中文安装](agent-prompts/INSTALL_CN.md) · [Wire TProxy](agent-prompts/WIRE_TPROXY_EN.md) · [Diagnose](agent-prompts/DIAGNOSE_EN.md) · [Upgrade & Rollback](agent-prompts/UPGRADE_AND_ROLLBACK_EN.md) |
| [**Variant Matrix & Governance**](VARIANT_MATRIX.md) | [30-Variant Matrix](VARIANT_MATRIX.md) · [Security Policy](SECURITY.md) · [Contributing & Local Checks](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md) |

---

## Build from Source & Privacy Guarantee

With `go` (matching [`guard/go.mod`](guard/go.mod)), `JAVA_HOME` (JDK 21), `ANDROID_SDK_ROOT` (`platforms;android-35`, `build-tools;35.0.0`), `ANDROID_NDK_HOME`, and Python 3.10+ (version defaults to root [`VERSION`](VERSION) `1.4.0`; see [`Makefile`](Makefile) for contributor test targets and [`tools/check_elf_16k.py`](tools/check_elf_16k.py) / [`tools/render_showcase.py`](tools/render_showcase.py)):

```bash
python ./tools/build_matrix.py
# Local full verification suite (privacy, Python, Go 6-profile + 16 KiB ELF, C11/C++17 ASan+UBSan):
make test
```

Outputs are written to `./dist/` (gitignored): 30 `KernBox-*-arm64.zip` archives, 30 `update-*.json` OTA feeds, `KernBox.apk`, `KernBoxVerify.apk`, `SHA256SUMS.txt`, and `variants-manifest.json`. All commits pass [`tools/verify_privacy_leak.py`](tools/verify_privacy_leak.py) with zero telemetry, hardware serials, private IPs, or prebuilt keystores, released under [Apache License 2.0](LICENSE).
