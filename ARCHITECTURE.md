# Architecture Overview

KernBox separates control, enforcement, privilege brokering, and in-process stealth across four minimally privileged components compiled specifically for each `(oem, kernel, root)` target.

## 1. Component Topology

```mermaid
flowchart TD
    Ctrl["Work Profile Controller<br/>com.sandbox.controller (User 0)<br/>Stale-While-Revalidate + 1-RPC QS Tile"] -->|"Unix Stream Socket<br/>/dev/socket/sandbox_ctrl/ctrl.sock"| Broker["sandbox_broker<br/>Static C11 epoll (~253 KB) · SO_PEERCRED + SO_PEERSEC + Cert SHA-256"]
    Broker -->|"Mutual Auth Private UDS<br/>/dev/socket/sandbox_priv/guard.sock"| Guard["sandbox_guard (~4.06 MiB · 6.2-6.6 MiB PSS)<br/>Netfilter + Freeze + TrickyStore Auto-Sync"]
    Guard -->|"iptables-restore --noflush + AF_NETLINK<br/>SBW_RAW_OUTPUT / SBW_TPROXY_*"| Kernel["Kernel Netfilter &amp; cgroup<br/>Fail-Closed UID Range + uclamp=80 + Parallel MADV_PAGEOUT"]
    Guard -.->|"0600 root:root<br/>stealth.json (Companion UDS JSON bytes)"| Stealth["Zero-STL Zygisk (~119 KB) + Binder Proxy<br/>PLT + memfd /proc Maps + Dual JNI Locale + system_server/phone"]
```

## 2. Fail-Closed Netfilter, Upgrade Fence & Hot Path (`guard/`)

Sandbox UID traffic (`UserID * 100000 .. UserID * 100000 + 99999`, excluding clone users like `999`) is isolated fail-closed across deterministic states:

```mermaid
stateDiagram-v2
    [*] --> StateBlockedBoot
    StateBlockedBoot --> StateBlockedLocked: Policy pinned, raw drop armed
    StateBlockedLocked --> StateAckWait: Proxy core starting (exemption.v1.json)
    StateAckWait --> StateOpen: Fresh sandbox_ack.v1.json verified
    StateAckWait --> StateBlockedLocked: AckWaitTimeoutNs expired
    StateOpen --> StateUpgradingFence: ctl upgrade-begin (raw drop re-armed)
    StateUpgradingFence --> StateOpen: New gen sandbox_ack.v1.json &amp; ctl upgrade-end
```

1. **`StateBlockedBoot` / `StateBlockedLocked`**: `SBW_RAW_OUTPUT` arms TCP-reset/drop before an authenticated proxy core acknowledgement arrives.
2. **`StateAckWait`**: Transitional ack wait state (`AckWaitTimeoutNs`) with raw drop protection while writing `exemption.v1.json`.
3. **`StateOpen`**: Proxy acknowledgement (`sandbox_ack.v1.json`) matches generation & boot ID -> disarms `SBW_RAW_OUTPUT` and routes the sandbox UID range into `SBW_TPROXY_OUT` / `SBW_TPROXY_PRE`.
4. **`StateUpgradingFence`**: Bounded upgrade window (`ctl upgrade-begin`) keeps exemption candidate intact while re-arming raw drop until the upgraded core posts a fresh generation ack.
- **Zero-Bloat Dependency Discipline**: Strict CI checks forbid linking `testing`, `net/http`, `crypto/tls`, `crypto/x509`, `vendor/golang.org/x/net`, `regexp`, `regexp/syntax`, `encoding/asn1`, and `math/big` into `sandbox_guard`. APK signature digests use a compact strict DER TLV parser, and Mihomo connection flushes use a dedicated loopback HTTP/1.1 helper.
- **Perceived Performance & Idle Footprint**: `debug.SetMemoryLimit(2 << 20)` + post-sync/pause `debug.FreeOSMemory()`, a `600 ms` shallow-copy `GET_STATUS` cache (invalidated immediately on state transitions), a 4-worker parallel policy sync & `process_madvise(MADV_PAGEOUT)` reclaim pool, and `cpu.uclamp.min=80` transient EAS launch boost (`BoostUIDLaunch`).
- **TrickyStore Companion Integration**: When TrickyStore is installed on the device, `SyncSandboxAppPoliciesWithOpts` automatically keeps `target.txt` and `security_patch.txt` synchronized with active sandbox apps and probes readiness cleanly in `GET_STATUS`.

## 3. Compile-Time Kernel Tier Adaptation

| Feature | `k510` (Default, Linux 5.10+) | `k419` (`-tags kernel_compat`) |
| :--- | :--- | :--- |
| Confinement file I/O | `openat2` (`RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS`) | Segment-by-segment `openat(O_NOFOLLOW)` with `fstat` dir/dev verification |
| Process termination | `pidfd_open` + `pidfd_send_signal` | Two-phase `/proc/<pid>/stat` starttime + `/proc/<pid>/status` UID verification + `kill` |
| Memory reclaim | `process_madvise(MADV_PAGEOUT)` via `pidfd` (4-worker pool) | Safe no-op (`ProcessReclaim = "noop_compat"`) |
| App hot-freeze | cgroup v2 `uid_<uid>/cgroup.freeze` | cgroup v1 `/freezer/uid_<uid>/freezer.state` fallback |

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
| **Pre-flight & Hygiene Audit** | Anonymized `real_device_readiness` checks & 12-item `KernBoxVerify.apk` scorecard (`12 / 12 PASS`) | **KernBox** (First-party) | Probe APK is uninstalled immediately after verification passes. |
| **Hardware KeyMint TEE / Root Mount Unmount** | Hardware `RootOfTrust` leaf/chain attestation (`MEETS_STRONG_INTEGRITY`) and kernel mount-namespace unmount | **Root & TEE Companions** (KernelSU umount / Shamiko / TrickyStore / PlayIntegrityFix) | KernBox auto-syncs TrickyStore targets/patch when installed and reports readiness without bundling third-party TEE blobs. |
| **Server-Side History & Risk Scoring** | Server-retained device trust (`Device Recall`, `Recent Device Activity`), IP reputation, phone/QR anti-abuse counters, and account eligibility | **External Service Backend (Out of Scope)** | KernBox intentionally preserves consistent real hardware identity rather than fabricating mismatched models or fake IMEIs. |
