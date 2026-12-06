# Changelog

All notable changes to **KernBox** are documented in this file.

## [Unreleased]
- Switched repository default landing page to English (`README.md`) with Chinese moved to `README_ZH.md`, and updated fallback `assets/kernbox-showcase.png` to the English dark showcase.

## [1.4.0] - 2026-12-05

### Added
- **AI-Native Repository Governance & Operator Skill (`AGENTS.md`, `CLAUDE.md`, `skills/kernbox-operator/SKILL.md`)**:
  - Established root `AGENTS.md` as the Single Source of Truth covering frozen v1 compatibility contracts, zero-bloat/Zero-STL/16 KiB ELF invariants, subsystem verification commands, and multi-agent file ownership.
  - Added thin `CLAUDE.md` entry mirror and portable `skills/kernbox-operator/SKILL.md` SOP so Claude Code, Codex, Cursor, Antigravity, and Gemini CLI deploy KernBox deterministically out of the box.
- **Non-Destructive TProxy Playbooks & Coexistence Guides (`agent-prompts/WIRE_TPROXY*.md`, `docs/COEXISTENCE_AND_MIGRATION*.md`)**:
  - Added bilingual AI playbooks for wiring `box4root` (`BOX_LOCAL` + `table 2024` vs `2027` + `flock /data/adb/.sandbox_netfilter.lock`), standalone `mihomo`, and `sing-box` into `sandbox-tproxy` (`127.0.0.1:1537` TCP+UDP + atomic `sandbox_ack.v1.json`) with instant rollback.
  - Documented zero-loss Shelter/Insular migration (`bootstrap-pin --admin`) and coexistence boundaries with `ZygiskNext`/`ReZygisk`, `TrickyStore`, `PlayIntegrityFix`, `SuSFS`, and `Shamiko`.
- **Conflict Pre-Flight Probing & Reference TProxy Adapters (`tools/`, `adapters/`)**:
  - Expanded read-only `probe_device` & `select_variant.py` pre-flight checks for 16 KiB page size (`getconf PAGESIZE`), existing proxy modules/Netfilter collisions (`pref 2025`, `table 2027`, `fwmark 0x1a`, `:1537`), granular Zygisk/stealth inventory, and active Work Profile DPC owner (`cmd device_policy list-owners`).
  - Added zero-dependency `adapters/common/write_sandbox_ack.sh` and reference `adapters/{box4root,mihomo,sing-box}/` configs.
- **Supply-Chain Hardening, Single-Source `VERSION`, `Makefile` & Per-Variant `updateJson` OTA (`VERSION`, `Makefile`, `packaging/`, `tools/`, `.github/workflows/`)**:
  - Centralized release version into root `VERSION` with CI drift assertions, APK `--version-name`/`--version-code` injection, and a contributor `Makefile` (`make test`, `make verify-privacy`, `make test-python`, `make test-go`, `make test-native`, `make build-apks`).
  - Added per-variant `update-<oem>-<kernel>-<root>.json` OTA manifests in `module.prop.tmpl` and release assets so Root Managers never cross-flash mismatched OEM/kernel tiers.
  - Added pure-Python `tools/check_elf_16k.py` 16 KiB `PT_LOAD` alignment gate, C11/C++17 ASan+UBSan CI jobs, fail-fast tagged release keystore validation, and SLSA build provenance attestations (`actions/attest-build-provenance`).
- **Direction B Editorial Showcase Suite (`assets/`, `tools/render_showcase.py`)**:
  - Upgraded bilingual Dark/Light hero showcases (`kernbox-showcase-{zh,en}-{dark,light}.png`) with reproducible renderer script.

### Changed & Fixed
- **Playbook & Docs Accuracy Closure (`agent-prompts/`, `docs/`, `README*.md`, `ARCHITECTURE.md`)**:
  - Replaced manual `policy.json` edits across all install/integration guides with atomic `sandbox_guard ctl bootstrap-pin` (writing both `policy.json` and `/dev/socket/sandbox_priv/broker_auth.json`), fixed Work Profile provisioning instructions (explicit ADB/root provisioning or Shelter/Insular `--admin`), documented mandatory TCP+UDP `:1537` `TProxyReadyProbe` checks, and added Android 15/16 Private Space comparison and standalone `KernBoxVerify.apk` pre-audit workflow to `README*.md`.
- **Broker Consolidation & Controller Monograph Polish (`guard/`, `broker/`, `controller/`)**:
  - Removed legacy Go `guard/cmd/broker/` in favor of the sole static C11 `broker/` (with expanded `broker_test.c` coverage under ASan+UBSan), and polished `KernBox.apk` (`MainActivity.java`, `ThemePalette.java`, `ToolbarIconView.java`) with a Monograph Ink FAB and crisp custom vector toolbar icons.

## [1.3.0] - 2026-12-03

### Added
- **Dual JNI Locale & Carrier Lock (`stealth/`)**: Intercepted `AssetManager.nativeSetConfiguration` (`v33` Android 11–13 and `v34` Android 14+ signatures) and deadlock-free `com.android.icu.util.LocaleNative.setDefaultNative` (with Android 10–11 `libcore.icu.ICU.setDefaultLocale` fallback) so both main sandbox processes and `isolatedProcess` keep configured locale/timezone locked against `ActivityThread`/`ResourcesImpl` resets.
- **`/proc/*/maps` `memfd` Sanitization & `Settings.Global` ADB Masking (`stealth/`)**: Sanitized `/proc/self/maps` and `/proc/*/maps` via `open`/`openat`/`fopen` PLT hooks into `memfd_create` descriptors stripping injected module traces; extended `system_server` `mCpHelper` Binder proxy (`SettingsProvider`) plus `usb` (`IUsbManager`) and `adb` (`IAdbManager`) masking when `hide_adb` is active.
- **TrickyStore Companion Integration (`guard/`)**: Automatic zero-overhead `target.txt` and `security_patch.txt` sync in `SyncSandboxAppPoliciesWithOpts` and live `tricky_store_active` / `tricky_store_keybox` status telemetry.
- **Community Governance (`CODE_OF_CONDUCT.md`)**: Added Contributor Covenant v2.1 and removed internal workspace tracking artifacts from Git.

### Changed & Optimized
- **Zero-STL Zygisk `.so` (`stealth/`)**: Replaced C++ STL containers with fixed-capacity `FixedStr`/`FixedIntVec` and static BSS buffers, compiling with `-nostdlib++ -fno-threadsafe-statics` and shrinking `zygisk-hyperos-arm64-v8a.so` by 62.2% (`322,944 B` -> `122,160 B`, including the 67 KB embedded DEX).
- **Zero-Bloat `sandbox_guard` (`guard/`, `.github/workflows/ci.yml`)**:
  - Replaced `"net/http"`, `"crypto/x509"`, `"encoding/asn1"`, `"math/big"`, and all `"regexp"` usages across `mihomo_flush.go`, `apkcert.go`, `contracts.go`, `hideapps_hyperos.go`, `sandbox_apps.go`, `identity.go`, and `user_lifecycle.go`, shrinking `sandbox_guard` from `7,143,586 B` -> `4,260,002 B` (`~4.06 MiB`) and enforcing all 9 heavy packages in CI.
  - Tuned `debug.SetMemoryLimit(2 << 20)` + `debug.FreeOSMemory()` after sync/pause, dropping active PSS to `~6.2–6.6 MiB` and total on-device module+guard footprint from `15.22 MiB` to `~4.58 MiB` (`4,694 KB`).
  - Added a `600 ms` shallow-copy `GET_STATUS` cache, 4-worker parallel policy sync & `process_madvise(MADV_PAGEOUT)` memory reclaim, and boosted `BoostUIDLaunch` `cpu.uclamp.min` to `"80"`.
- **Static C11 Zero-GC `sandbox_broker` & `AF_NETLINK` Routing (`broker/`, `guard/internal/netfilter/`)**: Replaced the Go broker with a pure C11 single-thread `<stdio.h>`-free `epoll` + `signalfd` daemon (`~253 KB`, `~184–280 KB` PSS, zero `PT_INTERP`/`TEXTREL`), and replaced `ip` subprocess forks with native `NETLINK_ROUTE` syscalls and stale `pref 2025` rule cleanup.
- **Perceived UX Performance (`controller/` -> `KernBox.apk`)**: Added `StatusSnapshot.toSafeCacheJson()` Stale-While-Revalidate Frame-1 restore (`~279 ms` cold start), background signing cert hash resolution, lazy initialization of all bottom sheets, 3-thread progressive icon decoding, batched async icon decode in `AddAppSheet`, single-RPC optimistic Quick Settings tile toggles (`SandboxTileService`), native permission-free haptics (`Motion`), and 30fps throttled active breathing halo draws.

### Fixed
- Eliminated `broker_core` mid-RPC epoll spin, fixed Netlink message alignment/dedup edge cases, removed redundant `customize.sh` binary copies (`SC2115`), removed `local` outside shell functions in `service.sh`, and resolved launcher prewarm races under `-race`.

## [1.2.0] - 2026-11-25

### Added
- **Brand Identity & Dual-Theme Showcases (`assets/`, `README*.md`)**: Designed crisp transparent superellipse squircle icon (`assets/kernbox-icon.png`) and Retina light/dark bilingual product showcases (`assets/kernbox-showcase-{zh,en}-{dark,light}.png`) rendered via `<picture>` theme switching.
- **Packaging Lifecycle Hooks (`packaging/`)**: Added POSIX-compliant `action.sh` (in-manager one-tap pause/resume toggle) and `uninstall.sh` (restores hibernated apps/bloat, flushes `SBW_*` netfilter chains & policy routing rules, cleans runtime sockets); upgraded `versionCode` generation to monotonic `major*10000 + minor*100 + patch`.
- **Verification & Governance (`.github/`, `docs/`, `agent-prompts/`)**: Added GitHub Actions `shellcheck` + full `KernBox.apk` / `KernBoxVerify.apk` CI gates, `testing`-package leak assertion on Linux/arm64 binaries, structured issue templates (`config.yml`, `feature-request.yml`), FAQ troubleshooting Mermaid decision tree, and complete English documentation (`docs/FAQ_EN.md`, `docs/TPROXY_INTEGRATION_EN.md`, `agent-prompts/DIAGNOSE_EN.md`, `agent-prompts/UPGRADE_AND_ROLLBACK_EN.md`).

### Changed & Fixed
- **Controller APK (`controller/`)**: Implemented true Android 15+ Edge-to-Edge (`WindowInsets`) across all activities/sheets, light/dark navigation bar styling (`values-v27`/`values-night-v27`), dual background executors (`rpcExecutor` + `iconExecutor`) with Work Profile `LauncherApps` icon fallback, scrollable `DiagnosticsSheet` with full 12-item scorecard & redacted JSON report export, multi-line split APK installation (`buildInstallApks`), contextual offline remediation helper, and strict `JsonParser` depth/EOF bounds.
- **Stealth & Verification Probe (`stealth/`, `verify/`)**: Added Android 15/16 `IServiceManager.getService2`/`checkService2` `ServiceWithMetadata` unwrapping, NDK `--min-sdk 31` target, expanded native property hook slots (`kMaxPropHookSlots=24`) with `gsm.sim.state` & legacy `__system_property_read`, broadened `getifaddrs` tunnel/MAC sanitization, additional Binder privacy/location/device-policy hooks, compact `am instrument` JSON output, private/loopback reject checks, and `exit_geo_match` reporting.
- **Guard Daemon, Netfilter, Android Lifecycle & SELinux (`guard/`, `tools/`)**:
  - Fixed `ksu.rule` dual `ksu`/`su` domain transitions (KernelSU >= 0.9 / KSU-Next / SukiSU), `resolveIPTablesCompanionBin` nft/legacy suffix resolution, `SBW_TPROXY_PRE` loopback target (`127.0.0.1`), `TProxyReadyProbe` UID/IP checks, and stale `pref 2025` rule cleanup.
  - Fixed empty `sandboxAckPath`/`mainConfigPath`/`proxyCtlScript` resolution for custom `policy.json` proxy layouts, added `EnsureProxyBaseWatch` + `reload-policy` error propagation, removed `"testing"` import from Linux `sysio`, and switched `InstallSandboxAPKs` to `O_NOFOLLOW` FD streaming (`pm install-write ... -`).
  - Hardened `HotFreezeSandboxUserWithOpts`, `InspectSandboxActivityFast`, `UnfreezeCgroupV1` (never thaws global `frozen/freezer.state`), `ApplyPresetFile` (`DisallowUnknownFields` + `O_NOFOLLOW`), `ReadMihomoControllerConfig` (4 MiB cap + `Proxy: nil`), `UplinkIfRegex` / `vpn_management` `(lockdown)` matching, and `probe_device` / `select_variant.py` checks.
  - Updated `golang.org/x/sys` to `v0.50.0`.

## [1.1.0] - 2026-11-25

### Added
- **Least-Privilege Workspace App Control (`guard/`)**: Added `STOP_APP` (`StopSandboxApp`) and `REMOVE_APP` (`RemoveSandboxApp`) whitelisted RPCs with strict package validation, protected package guards (`com.sandbox.controller`, `com.sandbox.verify`, GMS, Play Store, system packages), and `-race` unit test coverage, plus `active_preset` reporting in `GET_STATUS`.
- **Full `KernBox.apk` Experience Closure (`controller/`)**:
  - **Offline Cert Helper (`CertUtil`)**: Displays the controller APK's live SHA-256 signing digest with one-tap clipboard copy when the broker socket is offline or unpinned.
  - **Long-Press App Management (`AppActionSheet`)**: Long-press any workspace tile to launch, force stop (`STOP_APP`), copy package name, or safely uninstall from the sandbox (`REMOVE_APP` with second-tap confirmation).
  - **Live Diagnostics Sheet (`DiagnosticsSheet`)**: One-tap `RUN_PROBE` inspection from the header showing Isolation Gate, TProxy readiness, active preset, Zygisk stealth state, Private DNS warning, stuck sockets, and `KernBoxVerify.apk` probe posture.
  - **Adaptive Light & Dark Quiet-Luxury Theme (`ThemePalette` + `values-night/styles.xml`)**: Automatically switches between Warm Archival Ivory and Warm Obsidian Charcoal with brushed-copper accents, alongside Android 13+ `OnBackInvokedCallback` predictive back navigation.
- **Documentation & Governance**: Reorganized bilingual homepages (Chinese & English READMEs) around the core isolation problem, upgraded `ARCHITECTURE.md` with Mermaid diagrams, and added `docs/TPROXY_INTEGRATION.md`, `docs/FAQ.md`, `.github/PULL_REQUEST_TEMPLATE.md`, and `.github/dependabot.yml`.

### Changed
- **Deterministic Packaging & Zero-Warning CI**: Fixed ZIP entry timestamps/ordering across `pack_variant.py`, `build-controller.py`, and `build-probe.py`; injected `-X sandbox_guard/internal/buildinfo.Version` into release binaries; upgraded GitHub Actions to Node 24 native major versions (`checkout@v7`, `setup-python@v7`, `setup-go@v7`, `setup-java@v6`, `upload-artifact@v7`, `action-gh-release@v3`).

## [1.0.0] - 2026-11-25

### Added
- **30 Lean Device-Specialized ARM64 Builds**: Compile-time specialized module matrix across `5 OEMs` (`hyperos`, `aosp`, `oplus`, `oneui`, `generic`), `2 Kernel Tiers` (`k510` with `openat2`/`pidfd`/`process_madvise`/cgroup v2 freeze; `k419` with `-tags kernel_compat` and cgroup v1 fallback), and `4 Root Manager integrations` (`ksu`, `ksu_legacy`, `magisk`, `apatch`).
- **Fail-Closed Netfilter & Upgrade Fence (`guard/`)**: Atomic `iptables-restore --noflush` enforcement across `SBW_RAW_OUTPUT`, `SBW_OUTPUT`, `SBW_EGRESS`, and `SBW_TPROXY_*`, privilege-separated `sandbox_broker` UDS verification (`SO_PEERCRED` + APK cert SHA-256 + shared token), `ListSandboxApps` exposure in `GET_STATUS`, and 6 hot-switchable region presets (`presets/*.json`).
- **Two-Layer Zygisk + Binder Stealth (`stealth/`)**: Zero-allocation Native PLT property/interface sanitization paired with `InMemoryDexClassLoader` dynamic `IServiceManager` proxy in `system_server` & `com.android.phone`, plus automatic two-strike bootloop kill-switch.
- **Minimalist Companion Controller (`controller/` -> `KernBox.apk`)**: Zero-bloat pure Android SDK GUI with Dieter Rams warm-ivory palette, custom adaptive launcher icon, animated breathing dial, one-tap Start/Pause sandbox toggle, workspace app grid (`LAUNCH_APP`), and animated `+` bottom sheet for User 0 app import (`IMPORT_EXISTING`) and staged APK installation (`INSTALL_APK`).
- **Standalone Verification Probe (`verify/` -> `KernBoxVerify.apk`)**: Unprivileged 12-item isolation & real-device scorecard instrumentation probe with synced KernBox adaptive icon.
- **AI-Agent Co-Installation & Hygiene Gate (`tools/`, `agent-prompts/`)**: Anonymized device probers (`.ps1`/`.sh`), deterministic variant selector, privacy/CRLF gatekeeper (`verify_privacy_leak.py`), and bilingual AI deployment playbooks.
