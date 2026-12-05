# Zero-Leak Upgrade, OTA & Emergency Rollback Prompt (UPGRADE_AND_ROLLBACK_EN)

Covers three common operations:
1. **Zero-Leak Module / Proxy Core Upgrade** (per-variant `updateJson` OTA & `upgrade_fence` leak protection)
2. **Controller APK Upgrade & `bootstrap-pin` Re-Pinning Check**
3. **Emergency Disable & Clean Rollback** (bootloop recovery, `uninstall.sh` cleanup, and `box4root` `BOX_LOCAL` restoration)

---

## Scenario A: Upgrade Module, Switch Variant, or Upgrade Proxy Core

> **In-Manager OTA (`v1.4.0+`)**: Each variant's `module.prop` points strictly to its matching `update-<oem>-<kernel>-<root>.json` feed so managers never cross-flash an incompatible OEM/kernel tier. For agent-assisted upgrades with local backups and checksum verification, send:

```text
Upgrade or migrate KernBox on my connected phone to the target version/variant ZIP while keeping my Work Profile intact, preserving `stealth.json` / `perf.json` / `policy.json`, and ensuring zero leaks during the transition.

1. Re-run `./tools/probe_device.ps1` (or `.sh`) and `python ./tools/select_variant.py --profile ./dist/device_profile.json --json` to confirm `<artifact>` matches my phone, and verify its SHA-256 against `SHA256SUMS.txt` (plus `gh attestation verify` for official GitHub Releases if `gh` is available).
2. Pull local temporary backups of `/data/adb/sandbox_guard/{stealth.json,perf.json,policy.json}` (never echo sensitive values).
3. Perform the appropriate zero-leak upgrade path:
   - **Upgrading external proxy core only (Mihomo / Sing-box / `box4root`)**:
     `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl upgrade-begin 90"`
     -> upgrade & restart proxy core (verify TCP+UDP `:1537` listening and fresh generation `sandbox_ack.v1.json`)
     -> `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl upgrade-end"`
   - **Upgrading KernBox module ZIP**:
     Push `/data/local/tmp/<artifact>` and install via the device's Root Manager CLI:
     - KernelSU / KSU Legacy: `ksud module install /data/local/tmp/<artifact>`
     - Magisk: `magisk --install-module /data/local/tmp/<artifact>`
     - APatch: `apd module install /data/local/tmp/<artifact>`
     Remove `/data/local/tmp/<artifact>`.
   - **Upgrading `KernBox.apk`**:
     `adb install -r ./dist/KernBox.apk` (official tagged releases fail fast unless signed with the stable release keystore; if you switched signing keys, re-run `sandbox_guard ctl bootstrap-pin` preserving your `--admin`/`--proxy-*` flags so `caller_cert_sha256` and `broker_auth.json` stay in sync).
4. **Ask my explicit confirmation before running `adb reboot`**.
5. After reboot, run `ctl variant-info`, `ctl status`, and `ctl stealth-status` to verify the new version/variant is online, `State == Open`, `stealth_boot_tries == 0`, `zygisk_disabled == false`, and both User 0 and Work Profile networks behave normally.
```

---

## Scenario B: Boot Anomaly / Emergency Disable & Clean Uninstall

KernBox ships a **Two-Strike Bootloop Kill-Switch** (`zygisk_disabled`), an in-manager **Action toggle** (`action.sh` cleanly pauses/resumes), and **`uninstall.sh`** (restores hibernated apps/bloat and tears down `SBW_*` rules + `pref 2025` / `table 2027` policy routing).

```text
Emergency-disable or roll back KernBox on my phone while preserving Work Profile app data and User 0 networking:

### Option 1: Disable Zygisk Stealth Only (Keep Daemon & Netfilter Isolation)
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl stealth-toggle off"
# Or keep Zygisk disabled across reboots:
adb shell su -c "touch /data/adb/modules/sandbox_guard/zygisk_disabled && chmod 0644 /data/adb/modules/sandbox_guard/zygisk_disabled"

### Option 2: Disable Entire Module (Preserves Work Profile Data)
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl pause-sandbox || true"
adb shell su -c "sh /data/adb/modules/sandbox_guard/service.sh stop || true"
adb shell su -c "touch /data/adb/modules/sandbox_guard/disable"
# If coexisting with box4root:
# Remove the Work Profile `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN` rule
# from BOX_LOCAL (IPv4/IPv6) and restore any `*.kernbox.bak` backup if needed.
# Ask confirmation before: adb reboot

### Option 3: Safe-Mode / Clean Uninstall
1. Use your Root Manager's hardware-key Safe Mode (volume-down on boot) or Uninstall button (runs `uninstall.sh` on next boot to restore hibernated apps and flush `SBW_*` chains & `table 2027` rules).
2. Under TWRP / ADB Root manual cleanup:
   `sh /data/adb/modules/sandbox_guard/uninstall.sh || true`
   `rm -rf /data/adb/modules/sandbox_guard /data/adb/modules_update/sandbox_guard`
   (Keep `/data/adb/sandbox_guard/*.json` if you plan to reinstall later, or remove it for a clean slate.)
```
