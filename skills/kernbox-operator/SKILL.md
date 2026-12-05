---
name: kernbox-operator
description: Deterministic, zero-dead-end operator SOP for AI Coding Agents to audit, probe, select, verify, provision, install, pin (`bootstrap-pin`), wire TProxy (`box4root`/`mihomo`/`sing-box`), activate, and run 12/12 `KernBoxVerify` acceptance on a rooted ARM64 Android 12+ phone via ADB.
---

# KernBox Operator Skill (`kernbox-operator`)

Use this skill whenever the user asks you to install, configure, wire TProxy for, audit, upgrade, or troubleshoot **KernBox** on a connected rooted Android phone over USB/ADB.

---

## Mandatory Guardrails (Read Before Any Command)

1. **Zero PII Echo / Upload**: Never print hardware serial numbers, IMEIs, MAC addresses, private/exit IPs, proxy subscriptions, or personal package lists in summaries or logs. Never upload `device_profile.json` or raw `dumpsys` output externally.
2. **Explicit Confirmation Gates**: Pause and ask the user for confirmation before:
   - Creating a Work Profile or setting a Device Policy Controller (`dpm set-profile-owner`)
   - Flashing any Root module ZIP (`ksud` / `magisk` / `apd`)
   - Modifying an existing host proxy configuration (`box4root` / `mihomo` / `sing-box`)
   - Rebooting the device (`adb reboot`)
3. **Never Bypass Integrity**: Never flash a mismatched OEM/kernel/root ZIP or bypass a failed SHA-256 (or SLSA provenance) check.
4. **Never Hand-Edit `policy.json` Alone**: Always pin via `sandbox_guard ctl bootstrap-pin` so both `/data/adb/sandbox_guard/policy.json` (`0600`) and `/dev/socket/sandbox_priv/broker_auth.json` (`u:object_r:sandbox_priv_file:s0`) are written atomically.

---

## Deterministic 10-Stage Deployment SOP

### Stage 1 — Local Security Pre-Audit & ADB Check
1. Confirm the repository hygiene gate passes locally (optional reassurance if building from source):
   ```bash
   python tools/verify_privacy_leak.py
   ```
2. Verify ADB connectivity:
   ```bash
   adb devices
   ```
   - Require exactly one online `device`. If multiple devices are attached, ask the user which target to pass via `-Serial` / `--serial` without printing raw serials into final reports.

### Stage 2 — Read-Only Conflict & Environment Pre-Flight (`probe_device`)
Run the read-only anonymized prober (modifies nothing on the phone):
- Windows PowerShell:
  ```powershell
  ./tools/probe_device.ps1 -Out ./dist/device_profile.json
  ```
- macOS / Linux:
  ```bash
  sh ./tools/probe_device.sh --out ./dist/device_profile.json
  ```

Inspect `./dist/device_profile.json` and check all conflict dimensions (or run equivalent read-only checks if using an older prober):
1. **CPU ABI & SDK**: Must be `arm64-v8a` and Android 12+ (`android_sdk >= 31`).
2. **Kernel Page Size**: `getconf PAGESIZE` (`4096` vs `16384` — Android 15/16 16 KiB check; KernBox ELFs are 16 KiB aligned).
3. **Root Manager & Zygisk Provider**: Identify `ksu` / `ksu_legacy` / `magisk` / `apatch` and whether `ZygiskNext` / `ReZygisk` / Magisk Zygisk is active (`zygisk_detected`).
4. **Existing Host Proxy & Netfilter Collisions**:
   - Check `/data/adb/{box,box_bll,clash,mihomo,sing-box,sandbox_proxy}` and active `/data/adb/modules/*` IDs (names only; never read proxy credentials/IPs).
   - Check whether `ip -4 rule show` uses `pref 2025` / `table 2027`, whether `iptables-save -t mangle` uses `fwmark 0x1a` or host proxy chains (`BOX_LOCAL`, `CLASH_*`, `MIHOMO_*`), and whether TCP/UDP `:1537` is already bound in `/proc/net/{tcp,tcp6,udp,udp6}`.
5. **Work Profile & DPC Owner**:
   - Run read-only `adb shell su -c "cmd device_policy list-owners"` and check `work_profile_users`.
   - Record existing DPC component if Shelter (`net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver`) or Insular (`com.oasisfeng.island.fdroid/.IslandDeviceAdminReceiver` / `com.oasisfeng.island/.IslandDeviceAdminReceiver`) already owns the profile.
6. **Stealth Companion Inventory**: Note presence of `TrickyStore`, `PlayIntegrityFix`, `SuSFS`, `Shamiko` (see [`docs/COEXISTENCE_AND_MIGRATION_EN.md`](../../docs/COEXISTENCE_AND_MIGRATION_EN.md)).

### Stage 3 — Deterministic Variant Selection & Artifact Verification
1. Run the selector:
   ```bash
   python ./tools/select_variant.py --profile ./dist/device_profile.json --json
   ```
2. If `ok == false`, stop immediately and explain the exact remediation. Surface every entry in `warnings` (missing Zygisk, missing `xt_TPROXY`, unlocked bootloader without TrickyStore, active ADB/Accessibility, or detected collisions).
3. Locate or fetch `./dist/<artifact>`, `./dist/KernBox.apk`, `./dist/KernBoxVerify.apk`, and `./dist/SHA256SUMS.txt` (either from GitHub Releases or local `python ./tools/build_matrix.py --oems <oem>`).
4. **Mandatory SHA-256 verification**: Verify the exact SHA-256 digest of `<artifact>`, `KernBox.apk`, and `KernBoxVerify.apk` against `SHA256SUMS.txt`. Abort on mismatch.
5. **Optional SLSA provenance verification** (when `gh` CLI is available for official GitHub Releases):
   ```bash
   gh attestation verify "./dist/<artifact>" --repo Touka404x/KernBox
   ```

### Stage 4 — Controller APK & Work Profile Provisioning (or DPC Detection)
1. Install `KernBox.apk` into **User 0**:
   ```bash
   adb install -r ./dist/KernBox.apk
   ```
2. Determine Work Profile state (note: `KernBox.apk` does **not** create a Work Profile in-app):
   - **Case A — No Work Profile exists yet** (confirm with user first):
     ```bash
     # 1. Create managed profile under User 0
     adb shell su -c "pm create-user --profileOf 0 --managed KernBox"
     # Note returned user ID <work_user> (typically 10)
     adb shell su -c "am start-user <work_user>"
     adb shell su -c "pm install-existing --user <work_user> com.sandbox.controller"
     adb shell su -c "dpm set-profile-owner --user <work_user> com.sandbox.controller/.SandboxAdminReceiver"
     ```
     Verify via `adb shell su -c "cmd device_policy list-owners"` that `User <work_user>: admin=com.sandbox.controller/.SandboxAdminReceiver,ManagedProfileOwner(parentUserId=0)` (or `ProfileOwner`) is shown.
   - **Case B — Existing Shelter / Insular Work Profile**:
     Do NOT destroy the user's profile. Inspect `cmd device_policy list-owners` and record the exact `admin=<pkg/class>` string (e.g. `net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver`) to pass via `--admin` in Stage 6.

### Stage 5 — Backup, Module Flash & Confirmed Reboot
1. If `/data/adb/sandbox_guard/{stealth.json,perf.json,policy.json}` exist, pull local temporary backups first (`customize.sh` preserves user JSONs automatically).
2. Push and install the exact `<artifact>` via the Root Manager CLI reported by `select_variant.py`:
   ```bash
   adb push "./dist/<artifact>" "/data/local/tmp/<artifact>"
   # KernelSU / KSU Legacy:
   adb shell su -c "ksud module install /data/local/tmp/<artifact>"
   # Magisk:
   adb shell su -c "magisk --install-module /data/local/tmp/<artifact>"
   # APatch:
   adb shell su -c "apd module install /data/local/tmp/<artifact>"
   adb shell rm -f "/data/local/tmp/<artifact>"
   ```
3. **Ask explicit user confirmation**, then reboot (`adb reboot`) and wait for `adb wait-for-device` + `sys.boot_completed=1`.
4. Verify boot health & kill-switch state:
   ```bash
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl variant-info"
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl stealth-status"
   ```
   Confirm `oem`/`kernel` match `<artifact>`, `stealth_boot_tries` is `0`, and `zygisk_disabled` is `false`.

### Stage 6 — Atomic Policy & Broker Auth Pinning (`bootstrap-pin`)
Run `sandbox_guard ctl bootstrap-pin` (auto-discovers Work Profile `user_id` + `serial`, User 0 `com.sandbox.controller` UID + `base.apk`, extracts `caller_cert_sha256`, atomically writes both `policy.json` `0600` and `/dev/socket/sandbox_priv/broker_auth.json`, and reloads policy):

- **Default standalone proxy (`/data/adb/sandbox_proxy`) + KernBox DPC**:
  ```bash
  adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin"
  ```
- **Coexisting with `box4root` (`/data/adb/box/run`; use `/data/adb/box/sing-box/config.json` if running `sing-box`)**:
  ```bash
  adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin --proxy-dir /data/adb/box/run --proxy-config /data/adb/box/mihomo/config.yaml --proxy-pid /data/adb/box/run/box.pid --proxy-ack /data/adb/box/run/sandbox_ack.v1.json --proxy-skip-prefix BOX_"
  ```
- **Existing Shelter / Insular Work Profile**: Append `--admin <exact_dpc_component>` from Stage 4 Case B.
- **Port/Mark collision detected in Stage 2**: Append `--tproxy-port <alt_port>` and/or `--tproxy-mark <alt_mark>` (must not be `0`, `> 0xffff`, `0x14`, or `0x19`).

### Stage 7 — Non-Destructive TProxy Core Wiring
Follow [`agent-prompts/WIRE_TPROXY_EN.md`](../../agent-prompts/WIRE_TPROXY_EN.md) (or [`agent-prompts/WIRE_TPROXY.md`](../../agent-prompts/WIRE_TPROXY.md)) and the templates under `adapters/` (`adapters/box4root/`, `adapters/mihomo/`, `adapters/sing-box/`, `adapters/common/write_sandbox_ack.sh`):
1. Ensure the external proxy core exposes a `sandbox-tproxy` TProxy listener on `127.0.0.1:1537` with **BOTH TCP and UDP enabled** (`udp: true` in Mihomo; TCP+UDP TProxy inbound in Sing-box).
2. If coexisting with `box4root`, insert `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN` at the top of `BOX_LOCAL` (IPv4 & IPv6) under `flock /data/adb/.sandbox_netfilter.lock` so User 0 stays untouched on `table 2024`:`1536`.
3. Write `core.pid` and atomically emit `sandbox_ack.v1.json` (`contract_version: 1`, `applied_generation`, current `boot_id`, `core_pid`).

### Stage 8 — Activate Sandbox & Apply Region Preset
1. Start the sandbox data plane and confirm `StateOpen`:
   ```bash
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl start-sandbox"
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status"
   ```
   Verify state is `Open`, TProxy probe is ready (TCP+UDP `:1537`), and `iptables -t mangle -S | grep SBW_` plus `ip rule show | grep 2025` are active.
2. Ask the user which exit country their sandbox proxy uses, then apply a matching preset from `presets/` (`jp-docomo`, `us-tmobile`, `uk-ee`, `sg-singtel`, `de-telekom`, or keep `neutral`):
   ```bash
   adb push "./presets/<preset>.json" "/data/local/tmp/<preset>.json"
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl preset-apply /data/local/tmp/<preset>.json"
   adb shell rm -f "/data/local/tmp/<preset>.json"
   ```

### Stage 9 — 12/12 `KernBoxVerify` Acceptance Audit
Install and execute `KernBoxVerify.apk` inside the Work Profile:
```bash
adb install -r --user <work_user> ./dist/KernBoxVerify.apk
adb shell am instrument --user <work_user> -w com.sandbox.verify/com.sandbox.verify.NetworkProbe
```
Report all 12 `real_device_scorecard` items (`work_profile_hidden`, `vpn_footprint_clean`, `ipv6_leak_blocked`, `proc_mounts_clean`, `proc_maps_clean`, `su_paths_hidden`, `isolated_proc_clean`, `boot_props_locked`, `usb_debugging_off`, `accessibility_risk_clean`, `keymint_rot_locked`, `carrier_and_geo_configured`).
- `keymint_rot_locked=warn`: Explain TrickyStore + PlayIntegrityFix companion boundary (KernBox auto-syncs TrickyStore `target.txt` & `security_patch.txt` when present).
- `accessibility_risk_clean=warn`: Advise disabling non-essential Accessibility Services.
- `usb_debugging_off=warn`: Expected during ADB setup; remind user to turn off USB Debugging after Stage 10.

### Stage 10 — Mandatory Post-Verification Cleanup & Hygiene Handoff
1. Uninstall the self-signed verification probe immediately:
   ```bash
   adb uninstall --user <work_user> com.sandbox.verify
   ```
2. Remind the user to:
   - Disable **Developer Options -> USB Debugging** and unplug USB before daily use.
   - Follow the 3 steady-state rules: **(a)** pin one region preset matching the proxy exit (no rapid cross-region hopping), **(b)** prefer hot-freeze (`Pause`) over repeated data wipes/reinstalls, **(c)** keep Work Profile accounts strictly separated from User 0.
   - Keep [`agent-prompts/UPGRADE_AND_ROLLBACK_EN.md`](../../agent-prompts/UPGRADE_AND_ROLLBACK_EN.md) handy for upgrade-fence proxy updates and rollback.
