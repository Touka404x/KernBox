# KernBox Frequently Asked Questions (FAQ)

---

### 1. How does KernBox differ from Android 15/16 Private Space, app cloners, or a traditional VPN?

- **Android 15/16 Private Space**: Built as a local lockscreen-hiding container — it provides **no** fail-closed kernel network boundary, does **not** hide Work/Private Profile APIs, offers **no** per-sandbox locale/timezone/carrier lock, and still leaves VPN apps exposing `TRANSPORT_VPN`.
- **App cloners / virtual containers**: Run with user-space hooks inside the same UID/data namespace, making them vulnerable to higher-privilege detection and unable to stop direct clearnet leaks during startup, doze, or proxy switches.
- **Traditional Android `VpnService`**: Exposes `TRANSPORT_VPN` and `tun0` capabilities inside `ConnectivityManager`, which strict risk-scoring apps detect directly.
- **KernBox**: Enforces **Fail-Closed Netfilter (`iptables-restore --noflush`)** at the native **Android Work Profile (`user_id = 10`)** boundary over a VPN-free **TProxy** transparent path (TCP+UDP `:1537`), paired with **Zero-STL Zygisk Native PLT + Dual JNI Locale Lock + Binder Proxy** stealth, **cgroup v2 hot-freeze**, and **6 switchable region presets**.

---

### 2. How do I provision a Work Profile and bind `KernBox.apk` properly?

> **Important**: `KernBox.apk` does **not** have an in-app Work Profile creation wizard (it ships `SandboxAdminReceiver`), and **you must never hand-edit `policy.json` alone** (doing so skips `/dev/socket/sandbox_priv/broker_auth.json`).

1. **Install `KernBox.apk` in User 0**: `adb install -r KernBox.apk`.
2. **Prepare the Work Profile (choose one)**:
   - **No Work Profile yet (one-shot ADB/root provisioning)**:
     ```bash
     adb shell su -c "pm create-user --profileOf 0 --managed KernBox"
     adb shell su -c "am start-user 10"
     adb shell su -c "pm install-existing --user 10 com.sandbox.controller"
     adb shell su -c "dpm set-profile-owner --user 10 com.sandbox.controller/.SandboxAdminReceiver"
     ```
   - **Existing Shelter / Insular Work Profile (zero data loss)**:
     Run `adb shell su -c "cmd device_policy list-owners"` and capture the exact `admin=<pkg/class>` component (e.g., `net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver`) to pass via `--admin` in Step 3.
3. **Atomically pin policy & broker auth (`bootstrap-pin`)**:
   ```bash
   # Standalone proxy (/data/adb/sandbox_proxy):
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin"

   # Coexisting with host box4root (keeps User 0 proxy untouched; use /data/adb/box/sing-box/config.json for sing-box):
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
     --proxy-dir /data/adb/box/run \
     --proxy-config /data/adb/box/mihomo/config.yaml \
     --proxy-pid /data/adb/box/run/box.pid \
     --proxy-ack /data/adb/box/run/sandbox_ack.v1.json \
     --proxy-skip-prefix BOX_"
   # Append `--admin <dpc_component>` if keeping Shelter or Insular.
   ```
4. Wire your external TProxy core ([`agent-prompts/WIRE_TPROXY_EN.md`](../agent-prompts/WIRE_TPROXY_EN.md)) and run `ctl start-sandbox`. Open **KernBox** for one-tap Start/Pause, `+` User 0 import / split-APK install, long-press Stop/Remove, 1-RPC Quick Settings tile, or Root Manager Action toggle (`action.sh`).

---

### Troubleshooting Decision Tree

```mermaid
flowchart TD
    Q["Blocked network / Offline banner / Verify warning"] --> A{"What does KernBox home or ctl status show?"}
    A -- "Guard Offline" --> A1["Confirm module enabled in Root Manager &amp; rebooted<br/>Run sandbox_guard ctl status / service.sh"]
    A -- "BlockedBoot / Cert Unpinned / DPC mismatch" --> A2["Run sandbox_guard ctl bootstrap-pin<br/>Writes policy.json + broker_auth.json atomically<br/>Add --admin &lt;component&gt; for Shelter/Insular"]
    A -- "SELinux Denied" --> A3["Inspect dmesg avc denials &amp; sandbox_broker_exec label<br/>Flash the exact ZIP matching your Root Manager"]
    A -- "BlockedLocked / AckWait Timeout" --> B{"Check TProxy &amp; host proxy coexistence"}
    B -- "tproxy core not ready" --> B1["Verify BOTH TCP and UDP listen on :1537<br/>Check core.pid cmdline &amp; sandbox_ack.v1.json generation"]
    B -- "box4root coexistence issue" --> B2["Verify Work Profile UID RETURN at top of BOX_LOCAL<br/>and --proxy-skip-prefix BOX_ in bootstrap-pin"]
    A -- "State=Open but Work App misbehaves" --> C{"Any warn in KernBoxVerify 12-item audit?"}
    C -- "zygisk_disabled=true" --> C1["2-strike bootloop protection tripped; check ZygiskNext/ReZygisk &amp; ctl stealth-toggle on"]
    C -- "keymint_rot / adb / accessibility" --> C2["See FAQ #5: TrickyStore/PIF, turn off USB Debugging &amp; Accessibility, uninstall Verify APK"]
```

---

### 3. Will KernBox conflict with my existing `box4root`, Shelter, TrickyStore, or SuSFS setup?

**No.** KernBox defaults to `table 2027` / `pref 2025` / `fwmark 0x1a` / `:1537` (completely disjoint from `box4root`'s `table 2024` / `:1536` / `fwmark 0x1000000`), attaches non-destructively to existing Shelter/Insular Work Profiles via `--admin`, and auto-syncs TrickyStore `target.txt` and `security_patch.txt`. See [`docs/COEXISTENCE_AND_MIGRATION_EN.md`](COEXISTENCE_AND_MIGRATION_EN.md) for the full matrix.

---

### 4. Why is `neutral` the default preset, and when should I apply a regional preset?

- **Safe minimal default**: Fresh installs start in `presets/neutral.json` (`spoof_carrier = false`, `spoof_timezone = false`, `spoof_locale = false`, `spoof_device_region = false`, `spoof_bluetooth = false`) so your device identity is never mismatched against an unconfigured proxy exit.
- **When to switch**: Once your external TProxy exit country is verified, run `ctl preset-apply` once with the matching preset under `presets/` (`jp-docomo`, `us-tmobile`, `uk-ee`, `sg-singtel`, `de-telekom`).
- **Stability rule**: Pin **one long-lived region preset per sandbox**; avoid rapidly flipping countries back and forth, and prefer hot-freeze over repeated data wipes.

---

### 5. Can I run `KernBoxVerify.apk` before installing KernBox? How do I handle `warn` items?

- **Try the 12-point audit first**: `KernBoxVerify.apk` is a standalone, unprivileged instrumentation APK requiring zero Root access. Install it inside your current Shelter/Insular Work Profile **before** installing KernBox to see whether your existing setup leaks `TRANSPORT_VPN`, IPv6, `/proc/*/maps`, Work Profile APIs, or `isolatedProcess` locale mismatches.
- **Handling `warn` items**:
  1. **`keymint_rot_locked` = `warn`**: The bootloader is unlocked; hardware `RootOfTrust` leaf/chain attestation requires pairing with KernelSU umount / SuSFS + TrickyStore + PlayIntegrityFix. When TrickyStore is installed, KernBox automatically synchronizes sandbox packages into `target.txt` and `security_patch.txt`.
  2. **`accessibility_risk_clean` = `warn`**: Disable non-essential Accessibility Services before running sensitive apps (`appAccessRiskVerdict`).
  3. **`usb_debugging_off` = `warn`**: Expected reminder during ADB setup — once verification passes, **disable Developer Options -> USB Debugging** and unplug the cable before daily use.
- **Why uninstall `KernBoxVerify.apk`**: Keeping a self-signed instrumentation APK inside the sandbox is an unnecessary fingerprint surface. Run `adb uninstall --user <work_user> com.sandbox.verify` immediately after verification.

---

### 6. What if a boot issue or anomaly occurs after flashing?

- **Automatic Bootloop Kill-Switch**: After 2 consecutive boots that fail to reach `sys.boot_completed = 1`, `post-fs-data.sh` writes `zygisk_disabled` and sets `"enabled": false` in `stealth.json` before Zygote forks.
- **Manual recovery & rollback**: See [`agent-prompts/UPGRADE_AND_ROLLBACK_EN.md`](../agent-prompts/UPGRADE_AND_ROLLBACK_EN.md) and [`agent-prompts/DIAGNOSE_EN.md`](../agent-prompts/DIAGNOSE_EN.md).

---

### 7. Which of the 30 release ZIPs should I flash?

Do not guess manually. Connect ADB and run the read-only conflict prober + deterministic selector (also checks 16 KiB page size, existing proxy modules, and DPC owner):

- Windows: `.\tools\probe_device.ps1 -Out .\dist\device_profile.json`
- macOS / Linux: `sh ./tools/probe_device.sh --out ./dist/device_profile.json`
- Select variant: `python ./tools/select_variant.py --profile ./dist/device_profile.json --json`

See [`VARIANT_MATRIX.md`](../VARIANT_MATRIX.md) for the complete 30-variant build table.
