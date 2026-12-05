# Ecosystem Coexistence & Migration Guide (Shelter / Insular / `box4root` / Zygisk / TrickyStore / SuSFS)

> **Core principle**: KernBox never forces you to wipe your device, break your User 0 host proxy, or rip out your existing Root/TEE companion stack. This guide documents exact migration paths and zero-conflict coexistence boundaries.

---

## 1. Migrating from Shelter / Insular + VPN + HMA

Many rooted power users previously relied on Shelter or Insular + an in-profile `VpnService` app + LSPosed/HMA. You can either **attach KernBox non-destructively to your existing Work Profile** or provision a fresh KernBox-owned profile.

### Option A: Keep Your Existing Shelter / Insular Work Profile (Zero Data Loss)

`sandbox_guard`'s static identity verification (`WorkDPCMatches`) inspects `cmd device_policy list-owners` and defaults to expecting `com.sandbox.controller/.SandboxAdminReceiver`. If your Work Profile was created by **Shelter** or **Insular**, running `bootstrap-pin` without `--admin` fails with `device_policy owner check failed`.

1. Inspect the active Device Policy Controller (DPC) component:
   ```bash
   adb shell su -c "cmd device_policy list-owners"
   ```
   Common components:
   - **Shelter**: `net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver`
   - **Insular (F-Droid)**: `com.oasisfeng.island.fdroid/.IslandDeviceAdminReceiver`
   - **Island (Play)**: `com.oasisfeng.island/.IslandDeviceAdminReceiver`
2. Disable/uninstall the legacy `VpnService` app inside the Work Profile (and clear Always-On VPN if set) so KernBox's fail-closed TProxy removes `TRANSPORT_VPN` / `tun0` completely.
3. Install [`KernBox.apk`](../controller/) in User 0, then pin with `--admin`:
   ```bash
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin --admin <detected_dpc_component>"
   ```
4. `bootstrap-pin` auto-discovers your existing profile's `user_id`/`serial` and User 0 controller certificate, atomically writing both `policy.json` and `/dev/socket/sandbox_priv/broker_auth.json` with zero loss of Work Profile apps or data.

### Option B: Provision a Clean KernBox-Owned Work Profile

Note: `KernBox.apk` intentionally omits an in-app Work Profile creation wizard (it ships `SandboxAdminReceiver`). If no Work Profile exists yet, provision one cleanly via ADB/root:

```bash
adb shell su -c "pm create-user --profileOf 0 --managed KernBox"
# Assuming returned user id is 10
adb shell su -c "am start-user 10"
adb shell su -c "pm install-existing --user 10 com.sandbox.controller"
adb shell su -c "dpm set-profile-owner --user 10 com.sandbox.controller/.SandboxAdminReceiver"
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin"
```

### About HMA (Hide My Applist) & LSPosed

- KernBox isolates apps at the **OS/kernel boundary** (Work Profile UID separation + `system_server` Binder Proxy hiding cross-profile and Work Profile APIs) and **does not require LSPosed**, avoiding extra ART hook overhead and detection surface.
- If you keep LSPosed/HMA for other User 0 tasks, avoid targeting `com.sandbox.controller` and avoid layering conflicting Xposed locale/carrier spoofers inside the Work Profile alongside KernBox's Dual JNI Locale Lock.

---

## 2. Zero-Conflict Coexistence with `box4root`, `mihomo`, and `sing-box`

KernBox's default kernel parameters are deliberately disjoint from common host transparent proxy modules so User 0 and the Work Profile (e.g., User 10) never collide:

| Kernel Primitive | `box4root` (User 0 Host) | KernBox (Work Profile, e.g. User 10) | Collision? |
| :--- | :--- | :--- | :--- |
| **Traffic Scope** | User 0 & host defaults | Strictly `--uid-owner <user*100000>-<user*100000+99999>` | No (disjoint UIDs) |
| **Policy Routing** | `table 2024` | `pref 2025` -> `table 2027` | No |
| **TProxy Port** | `1536` | `1537` (**BOTH TCP + UDP required**) | No |
| **fwmark / Outbound Mark** | `0x1000000` / `routing_mark 239` | `0x1a` (`26`) / core outbound `routing-mark: 255` | No |
| **mangle Chain** | `BOX_LOCAL` / `BOX_EXTERNAL` | `SBW_TPROXY_OUT` / `SBW_TPROXY_PRE` | Ordered via `--proxy-skip-prefix BOX_` |
| **Inbound Flush Token** | Host inbound | `sandbox-tproxy` (flushes sandbox conns only) | No |

### 3-Step Non-Destructive `box4root` Coexistence

For automated agent execution, use [`agent-prompts/WIRE_TPROXY_EN.md`](../agent-prompts/WIRE_TPROXY_EN.md) alongside [`adapters/box4root/`](../adapters/box4root/) and [`adapters/common/write_sandbox_ack.sh`](../adapters/common/write_sandbox_ack.sh):

1. **Incrementally add ONLY a `sandbox-tproxy` inbound**: Add a `127.0.0.1:1537` TProxy listener (**TCP + UDP enabled**) to your `box4root` Mihomo or Sing-box config and route `IN-NAME,sandbox-tproxy` (Mihomo) or `inbound: ["sandbox-tproxy"]` (Sing-box) to your dedicated sandbox exit group. Leave User 0's `:1536` and `table 2024` rules completely untouched.
2. **Add an early UID `RETURN` in `BOX_LOCAL` under shared `flock`**: In your hook script, acquire `flock /data/adb/.sandbox_netfilter.lock`, insert `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN` at the top of IPv4 & IPv6 `BOX_LOCAL`, and run `write_sandbox_ack.sh` to atomically write `/data/adb/box/run/sandbox_ack.v1.json`.
3. **Pin coexistence flags via `bootstrap-pin`** (use `/data/adb/box/sing-box/config.json` if running `sing-box`):
   ```bash
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
     --proxy-dir /data/adb/box/run \
     --proxy-config /data/adb/box/mihomo/config.yaml \
     --proxy-pid /data/adb/box/run/box.pid \
     --proxy-ack /data/adb/box/run/sandbox_ack.v1.json \
     --proxy-skip-prefix BOX_"
   ```
   (For standalone `mihomo` or `sing-box` cores, use [`adapters/mihomo/`](../adapters/mihomo/) or [`adapters/sing-box/`](../adapters/sing-box/) with the default `/data/adb/sandbox_proxy` layout; see [`docs/TPROXY_INTEGRATION_EN.md`](TPROXY_INTEGRATION_EN.md).)

---

## 3. Coexistence Boundaries: Zygisk / TrickyStore / PIF / SuSFS / Shamiko

KernBox keeps clean boundaries without duplicating root-hiders or bundling third-party TEE blobs:

| Companion Module | Owned Layer | Relationship with KernBox | Practical Notes |
| :--- | :--- | :--- | :--- |
| **`ZygiskNext` / `ReZygisk` / Magisk Zygisk** | Zygisk injection host | **Required prerequisite**: loads KernBox's Zero-STL `zygisk/arm64-v8a.so` (~119 KB) and in-memory DEX Binder Proxy. | Install only one Zygisk host. KernBox's 2-strike bootloop kill-switch prevents permanent bootloops. |
| **`TrickyStore`** | Hardware KeyMint TEE `RootOfTrust` | **Native auto-sync**: when installed, KernBox `sync-policies` automatically syncs sandbox packages into `target.txt` and `security_patch.txt` and reports readiness in `ctl status`. | Avoid conflicting scripts that overwrite `target.txt` without preserving sandbox entries. |
| **`PlayIntegrityFix` (PIF)** | Fingerprint & Basic/Device PI verdicts | **Fully complementary**: PIF handles Play Integrity fingerprint properties; KernBox handles Work Profile boundary, zero-leak TProxy, and Locale/timezone/carrier alignment. | Follow PIF + TrickyStore official guidance so both don't fight over identical props. |
| **`SuSFS` / KernelSU umount** | Kernel mount-namespace & `/proc/*/mountinfo` hiding | **Strongly recommended pair**: kernel-level umount/SuSFS hides mounts while KernBox's `memfd` `/proc/*/maps` sanitization protects userspace reads. | Zero conflict; include sensitive Work Profile apps in KSU umount / SuSFS scope. |
| **`Shamiko` / Magisk DenyList** | Magisk mount & Zygisk trace hiding | **Recommended on Magisk**: enable Enforce DenyList or Shamiko so `/proc/self/mountinfo` and `su` paths stay clean. | Never block `com.sandbox.controller` from reaching `ctrl.sock`; target sandboxed apps normally. |

> **Verify your entire stack in 10 seconds**: Run [`KernBoxVerify.apk`](../verify/) once inside the Work Profile (see [`README_EN.md`](../README_EN.md)) to audit all 12 isolation, mount, `/proc/maps`, `isolatedProcess`, KeyMint, and region checks, then uninstall it immediately afterwards.
