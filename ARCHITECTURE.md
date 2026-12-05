# Architecture Overview

KernBox separates control, enforcement, privilege brokering, and in-process stealth across four minimally privileged components compiled specifically for each `(oem, kernel, root)` target. See [`AGENTS.md`](AGENTS.md) for the complete engineering constitution and local verification commands.

## 1. Component Topology & Frozen v1 Contracts

```mermaid
flowchart TD
    Ctrl["Work Profile Controller<br/>com.sandbox.controller (User 0)<br/>Stale-While-Revalidate + 1-RPC QS Tile"] -->|"Unix Stream Socket<br/>/dev/socket/sandbox_ctrl/ctrl.sock"| Broker["sandbox_broker (Sole Production Broker)<br/>Static C11 epoll (~253 KB) · SO_PEERCRED + SO_PEERSEC + Cert SHA-256"]
    Broker -->|"Mutual Auth Private UDS<br/>/dev/socket/sandbox_priv/guard.sock"| Guard["sandbox_guard (~4.06 MiB · 6.2-6.6 MiB PSS)<br/>Netfilter + Freeze + TrickyStore Auto-Sync"]
    Guard -->|"iptables-restore --noflush + AF_NETLINK<br/>SBW_RAW_OUTPUT / SBW_TPROXY_*"| Kernel["Kernel Netfilter &amp; cgroup<br/>Fail-Closed UID Range + uclamp=80 + Parallel MADV_PAGEOUT"]
    Guard -.->|"0600 root:root<br/>/dev/sandbox_cfg/stealth.json"| Stealth["Zero-STL Zygisk (~119 KB) + Binder Proxy<br/>PLT + memfd /proc Maps + Dual JNI Locale + system_server/phone"]
```

### Frozen v1 Compatibility Contract IDs

To guarantee seamless in-place upgrades and per-variant OTA (`update-<oem>-<kernel>-<root>.json`) across all v1.x releases, the following identifiers and paths are frozen:

- **Module ID & Paths**: `id=sandbox_guard`, `/data/adb/modules/sandbox_guard`, `/data/adb/sandbox_guard` (`policy.json`, `exemption.v1.json`, `stealth.json`, `perf.json`, `ctl.sock`).
- **APK Packages**: `com.sandbox.controller` (`KernBox.apk`, User 0; default DPC `com.sandbox.controller/.SandboxAdminReceiver`) and `com.sandbox.verify` (`KernBoxVerify.apk`, temporary Work Profile verification probe).
- **IPC & Auth Boundary**: `/dev/socket/sandbox_ctrl/ctrl.sock` -> **single static C11 `sandbox_broker`** (`broker/`, zero `<stdio.h>`, zero `PT_INTERP`, zero `TEXTREL`; legacy Go `guard/cmd/broker/` retired) -> `/dev/socket/sandbox_priv/guard.sock`. `sandbox_guard ctl bootstrap-pin` atomically writes both `policy.json` (`0600`) and `/dev/socket/sandbox_priv/broker_auth.json` (`u:object_r:sandbox_priv_file:s0`).
- **Netfilter & Routing Defaults**: `SBW_RAW_OUTPUT`, `SBW_OUTPUT`, `SBW_EGRESS`, `SBW_TPROXY_OUT`, `SBW_TPROXY_PRE`; `table 2027`, `pref 2025`, `fwmark 0x1a` (`26`), `127.0.0.1:1537` (**TCP + UDP required**), inbound token `sandbox-tproxy`, shared lock `/data/adb/.sandbox_netfilter.lock`.

## 2. User 0 vs. Work Profile Non-Conflicting TProxy Routing Topology

KernBox strictly scopes all Netfilter and policy-routing rules to the Work Profile UID range (`UserID * 100000 .. UserID * 100000 + 99999`, rejecting clone users like `999`), leaving User 0 host proxies (such as `box4root`) completely untouched:

```mermaid
flowchart LR
    U0["User 0 Host Apps<br/>UID 0..99999"] -->|"mangle OUTPUT"| BOX["BOX_LOCAL (box4root)<br/>fwmark 0x1000000 -> table 2024"]
    BOX -->|"TPROXY :1536"| CoreHost["Host Inbound :1536<br/>User 0 Direct / Host Proxy"]

    U10["Work Profile Apps (User 10)<br/>UID 1000000..1099999"] -->|"Early UID RETURN in BOX_LOCAL<br/>(serialized via .sandbox_netfilter.lock)"| SBWOut["SBW_TPROXY_OUT (--proxy-skip-prefix BOX_)<br/>fwmark 0x1a -> pref 2025 -> table 2027"]
    SBWOut -->|"lo PREROUTING (SBW_TPROXY_PRE)<br/>TCP + UDP"| CoreSB["sandbox-tproxy Inbound<br/>127.0.0.1:1537 (TCP+UDP)"]
    CoreSB -->|"routing-mark 255"| Exit["Dedicated Sandbox Exit<br/>(Aligned with presets/*.json)"]
```

- **Fail-Closed State Machine**:

```mermaid
stateDiagram-v2
    [*] --> StateBlockedBoot
    StateBlockedBoot --> StateBlockedLocked: bootstrap-pin applied, SBW_RAW_OUTPUT armed
    StateBlockedLocked --> StateAckWait: start-sandbox writes exemption.v1.json
    StateAckWait --> StateOpen: Fresh sandbox_ack.v1.json + TCP/UDP :1537 ready
    StateAckWait --> StateBlockedLocked: AckWaitTimeoutNs expired
    StateOpen --> StateUpgradingFence: ctl upgrade-begin (raw drop re-armed)
    StateUpgradingFence --> StateOpen: New gen sandbox_ack.v1.json + ctl upgrade-end
```

1. **`StateBlockedBoot` / `StateBlockedLocked`**: `SBW_RAW_OUTPUT` arms fail-closed drops before a verified policy and authenticated TProxy core acknowledgement exist.
2. **`StateAckWait`**: Writes `exemption.v1.json` and validates `TProxyReadyProbe` (requires **both** TCP `st=0A` and UDP `st=07` on `tproxy_port` owned by UID `0` or `core.pid` UID, plus `/proc/<pid>/cmdline` check).
3. **`StateOpen`**: Disarms `SBW_RAW_OUTPUT` and routes Work Profile IPv4 TCP/UDP into `SBW_TPROXY_OUT` / `SBW_TPROXY_PRE` while `ip6tables` blocks IPv6 egress (`ipv6_enabled: false`).
4. **`StateUpgradingFence`**: Bounded upgrade window (`ctl upgrade-begin [ttl]`) keeps exemption state intact while re-arming raw drop until the upgraded core posts a fresh generation `sandbox_ack.v1.json`.

- **Physical Zero-Network-Stack & Zero-Bloat Dependency Gate**: CI strictly forbids linking `testing`, `net/http`, `crypto/tls`, `crypto/x509`, `vendor/golang.org/x/net`, `regexp`, `regexp/syntax`, `encoding/asn1`, and `math/big` into `sandbox_guard`. APK signature digests use a strict DER TLV parser, and proxy connection flushes use a loopback-only raw TCP HTTP/1.1 helper.
- **Perceived Performance & Idle Footprint**: `debug.SetMemoryLimit(2 << 20)` + `debug.FreeOSMemory()`, a `600 ms` shallow-copy `GET_STATUS` cache, a 4-worker parallel policy sync & `process_madvise(MADV_PAGEOUT)` reclaim pool, and `cpu.uclamp.min=80` transient EAS launch boost (`BoostUIDLaunch`).
- **TrickyStore Companion Integration**: When TrickyStore is installed on the device, `SyncSandboxAppPoliciesWithOpts` automatically synchronizes Work Profile packages into `target.txt` and `security_patch.txt` and reports readiness in `GET_STATUS`.

## 3. Compile-Time Kernel Tier & 16 KiB ELF Alignment

| Feature | `k510` (Default, Linux 5.10+) | `k419` (`-tags kernel_compat`) |
| :--- | :--- | :--- |
| Confinement file I/O | `openat2` (`RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS`) | Segment-by-segment `openat(O_NOFOLLOW)` with `fstat` dir/dev verification |
| Process termination | `pidfd_open` + `pidfd_send_signal` | Two-phase `/proc/<pid>/stat` starttime + `/proc/<pid>/status` UID verification + `kill` |
| Memory reclaim | `process_madvise(MADV_PAGEOUT)` via `pidfd` (4-worker pool) | Safe no-op (`ProcessReclaim = "noop_compat"`) |
| App hot-freeze | cgroup v2 `uid_<uid>/cgroup.freeze` | cgroup v1 `/freezer/uid_<uid>/freezer.state` fallback |

- **Android 15/16 16 KiB Page-Size Compliance**: All ARM64 native ELF binaries (`sandbox_guard`, static C11 `sandbox_broker`, and Zero-STL `zygisk-*.so`) are linked with `-z,max-page-size=16384` so every `PT_LOAD` segment satisfies `p_align >= 16384` and `(p_vaddr % 16384) == (p_offset % 16384)`.

## 4. Two-Layer Stealth & Bootloop Kill-Switch (`stealth/`)

- **Layer A (Zero-STL Native PLT, `/proc` Sanitization & Dual JNI Hooks — `~119 KB`)**:
  - Compiled with `-nostdlib++ -fno-threadsafe-statics -Oz -flto` using zero-heap-allocation fixed-capacity structures (`FixedStr`/`FixedIntVec`), emitting zero `TEXTREL` and exposing only `zygisk_module_entry` and `zygisk_companion_entry`.
  - Hooks system properties across 14 libraries (`kMaxPropHookSlots=48`), `getifaddrs` across 6 network libraries (`kMaxNetHookSlots=12`, sanitizing `tun`/`wg`/`utun`/`ppp`/`tailscale`/`dummy`/`p2p` & AF_PACKET MACs), and `open`/`open2`/`fopen` across 5 `/proc` readers (`kMaxProcHookSlots=16`, sanitizing `/proc/*/maps` via `memfd_create` to mask Zygisk/Xposed/sandbox `.so` mappings).
  - **Dual JNI Locale & Carrier Lock**: Intercepts `AssetManager.nativeSetConfiguration` (`v33` & `v34` signatures) and deadlock-free `LocaleNative.setDefaultNative` (falling back to `libcore.icu.ICU.setDefaultLocale` on older Android) so both the main process and `isolatedProcess` retain consistent configured locale (`Locale.getDefault()`) across `ActivityThread`/`ResourcesImpl` re-application.
- **Layer B (`system_server` + `com.android.phone` Java Binder Proxy)**:
  - Loaded via `InMemoryDexClassLoader` (never touches app-writable storage).
  - Wraps 9 `system_server` services (`user`, `device_policy`, `crossprofileapps`, `location`, `wifi`, `connectivity`, `bluetooth_manager`, `usb`, `adb`), `SettingsProvider` (`mCpHelper` `Settings.Global` ADB hiding for sandboxed UIDs), and 3 `com.android.phone` services (`phone`, `isub`, `iphonesubinfo`).
- **Two-Strike Bootloop Kill-Switch**: `post-fs-data.sh` increments `stealth_boot_tries`; `service.sh` resets it to `0` once `sys.boot_completed=1`. If two consecutive boots fail to reach `sys.boot_completed=1`, `post-fs-data.sh` creates `zygisk_disabled` and sets `"enabled": false` in `stealth.json` before Zygote forks.

## 5. Real-Device Isolation Boundary Matrix

KernBox strictly separates **in-scope OS/kernel isolation** from **hardware TEE attestation** and **server-side account/device history**:

| Layer | Responsibility | Owner | Engineering Notes |
| :--- | :--- | :--- | :--- |
| **OS / Kernel / Binder Isolation** | Netfilter `SBW_*` fail-closed isolation, Work Profile `user`/`device_policy`/`crossprofileapps` masking, `connectivity`/`wifi`/`bluetooth_manager`/`usb`/`adb`/`phone` sanitization, Zero-STL Native PLT + `memfd` `/proc/*/maps` + Dual JNI Locale Lock, hot-freeze/parallel PSI reclaim | **KernBox** (First-party) | Applied uniformly to sandboxed apps and sandboxed GMS (`isolatedProcess` + `system_server`). |
| **Pre-flight & Hygiene Audit** | Anonymized conflict pre-flight (`probe_device`) & 12-item `KernBoxVerify.apk` scorecard (`12 / 12 PASS`) | **KernBox** (First-party) | `KernBoxVerify.apk` can also audit existing Shelter/VPN setups before installing KernBox; uninstall immediately after verification. |
| **Hardware KeyMint TEE / Root Mount Unmount** | Hardware `RootOfTrust` leaf/chain attestation (`MEETS_STRONG_INTEGRITY`) and kernel mount-namespace unmount | **Root & TEE Companions** (KernelSU umount / SuSFS / Shamiko / TrickyStore / PlayIntegrityFix) | KernBox auto-syncs TrickyStore targets/patch when installed and reports readiness without bundling third-party TEE blobs. |
| **Server-Side History & Risk Scoring** | Server-retained device trust (`Device Recall`, `Recent Device Activity`), IP reputation, phone/QR anti-abuse counters, and account eligibility | **External Service Backend (Out of Scope)** | KernBox intentionally preserves consistent real hardware identity rather than fabricating mismatched models or fake IMEIs. |
