# Phone + PC Agent Co-Installation Prompt (English / INSTALL_EN)

> **Usage**: Modern AI Coding Agents (Claude Code, Codex, Cursor, Antigravity, Gemini CLI) automatically discover [`AGENTS.md`](../AGENTS.md), [`CLAUDE.md`](../CLAUDE.md), and [`skills/kernbox-operator/SKILL.md`](../skills/kernbox-operator/SKILL.md). You can also copy and send the prompt block below directly.  
> Prerequisites: USB Debugging (ADB) enabled & authorized on your phone, and your terminal/agent working directory set to the root of this repository.

---

## Prompt to Copy & Send to Your PC Agent

```text
You are my Android Root Sandbox deployment engineer on this PC. Follow AGENTS.md and skills/kernbox-operator/SKILL.md to execute the full deterministic install workflow for KernBox on my connected Android phone: conflict pre-flight, deterministic variant selection, integrity verification, Work Profile provisioning/DPC detection, flashing, atomic `bootstrap-pin`, non-destructive TProxy wiring, activation, and 12/12 KernBoxVerify acceptance.

Follow these steps strictly in order, report findings at each step, and pause for my explicit confirmation before creating/modifying Work Profiles, editing host proxy configs, flashing modules, or rebooting:

### Step 1: ADB Check & Read-Only Conflict Pre-Flight
1. Run `adb devices` and confirm the target phone is online (`device`). If multiple devices exist, ask me which target to pass via `-Serial` / `--serial` (never echo hardware serials, IMEIs, MACs, private/exit IPs, or subscription URLs).
2. Run the read-only anonymized device prober (modifies nothing on the phone):
   - Windows PowerShell: `./tools/probe_device.ps1 -Out ./dist/device_profile.json`
   - macOS / Linux shell: `sh ./tools/probe_device.sh --out ./dist/device_profile.json`
3. Inspect `./dist/device_profile.json` and check all conflict dimensions (read-only; never read proxy credentials or IPs):
   - **ABI, SDK & Page Size**: Confirm `arm64-v8a`, Android 12+ (`android_sdk >= 31`), and `getconf PAGESIZE` (`4096` vs `16384`; KernBox ELFs are 16 KiB `PT_LOAD` aligned).
   - **Zygisk & Stealth Companions**: Check `zygisk_detected` (Magisk built-in Zygisk, ZygiskNext, or ReZygisk) and presence of `TrickyStore`, `PlayIntegrityFix`, `SuSFS`, `Shamiko`.
   - **Existing Proxy & Netfilter Collisions**: Inspect `/data/adb/{box,box_bll,clash,mihomo,sing-box,sandbox_proxy}` and `/data/adb/modules/*` names; inspect `ip -4 rule show`, `iptables-save -t mangle`, and `/proc/net/{tcp,tcp6,udp,udp6}` for collisions on `pref 2025`, `table 2027`, `fwmark 0x1a`, port `:1537`, and host proxy mangle chains (e.g., `box4root`'s `BOX_LOCAL`).
   - **Work Profile & DPC Owner**: Run read-only `adb shell su -c "cmd device_policy list-owners"` to see whether a Work Profile already exists and which DPC owns it (KernBox vs Shelter/Insular).

### Step 2: Deterministic Variant Selection & Warning Review
1. Run:
   `python ./tools/select_variant.py --profile ./dist/device_profile.json --json`
2. Report `ok`, `oem`, `kernel`, `root`, `artifact`, and every item in `warnings` / `errors`:
   - If `ok == false` (non-arm64, Android < 12, missing root manager), stop and explain exact remediation.
   - If `zygisk_detected == false`, warn me upfront (enable Magisk Zygisk + reboot, or install ZygiskNext / ReZygisk for KSU/APatch) and confirm before continuing.
   - If `tproxy_capable == false`, warn that `xt_TPROXY` was not confirmed in `/proc/net/ip_tables_targets`.
   - If `box4root` / `mihomo` / `sing-box` or port/mark collisions are detected, summarize the exact `bootstrap-pin` flags needed (`--proxy-skip-prefix BOX_`, alternate `--tproxy-port` / `--tproxy-mark`, etc.).

### Step 3: Locate/Build Artifacts & Enforce SHA-256 / SLSA Verification
1. Verify `./dist/<artifact>`, `./dist/KernBox.apk`, `./dist/KernBoxVerify.apk`, and `./dist/SHA256SUMS.txt` are present (download from GitHub Releases or, with my confirmation and local toolchains present, run `python ./tools/build_matrix.py --oems <oem>`).
2. **Mandatory SHA-256 verification**: Verify real SHA-256 digests against `./dist/SHA256SUMS.txt`. Abort immediately on mismatch. If `gh` CLI is installed and artifacts came from official Releases, also verify SLSA provenance via `gh attestation verify "./dist/<artifact>" --repo Touka404x/KernBox`.

### Step 4: Controller APK & Work Profile Provisioning (or DPC Detection)
1. Install `KernBox.apk` into **User 0**:
   `adb install -r ./dist/KernBox.apk`
2. **Important: `KernBox.apk` does NOT have an in-app Work Profile creation UI (it only provides `SandboxAdminReceiver`).** Handle the Work Profile explicitly based on Step 1:
   - **Case A (No Work Profile yet — confirm with me first, then provision via ADB/root)**:
     ```bash
     adb shell su -c "pm create-user --profileOf 0 --managed KernBox"
     # Note returned <work_user> (typically 10)
     adb shell su -c "am start-user <work_user>"
     adb shell su -c "pm install-existing --user <work_user> com.sandbox.controller"
     adb shell su -c "dpm set-profile-owner --user <work_user> com.sandbox.controller/.SandboxAdminReceiver"
     adb shell su -c "cmd device_policy list-owners"
     ```
   - **Case B (Existing Shelter or Insular Work Profile)**:
     **Do NOT wipe my existing Work Profile!** Capture the exact `admin=<pkg/class>` component from `cmd device_policy list-owners` (e.g. Shelter `net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver` or Insular `com.oasisfeng.island.fdroid/.IslandDeviceAdminReceiver`) and pass it via `--admin` in Step 6 (otherwise `WorkDPCMatches` fails with `device_policy owner check failed`).

### Step 5: Backup Config, Flash Module & Confirmed Reboot
1. If `/data/adb/sandbox_guard/{stealth.json,perf.json,policy.json}` exist, pull local temporary backups first (`customize.sh` preserves existing user JSONs).
2. Push and flash via the Root Manager CLI reported by `select_variant.py`:
   `adb push "./dist/<artifact>" "/data/local/tmp/<artifact>"`
   - KernelSU / KSU Legacy: `adb shell su -c "ksud module install /data/local/tmp/<artifact>"`
   - Magisk: `adb shell su -c "magisk --install-module /data/local/tmp/<artifact>"`
   - APatch: `adb shell su -c "apd module install /data/local/tmp/<artifact>"`
   Remove `/data/local/tmp/<artifact>`.
3. **Ask for my explicit confirmation before running `adb reboot`** (note the built-in 2-strike bootloop kill-switch that writes `zygisk_disabled` if two boots fail to reach `sys.boot_completed=1`).
4. After reboot, wait for `adb wait-for-device` + `sys.boot_completed=1` and run:
   `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl variant-info && /data/adb/sandbox_guard/sandbox_guard ctl stealth-status"`
   Verify `oem`/`kernel` match `<artifact>`, `stealth_boot_tries == 0`, and `zygisk_disabled == false`.

### Step 6: Atomic Policy & Broker Auth Pinning (`bootstrap-pin`)
**Never hand-edit `policy.json` alone** (doing so skips `/dev/socket/sandbox_priv/broker_auth.json` and leaves the daemon in `StateBlockedBoot` or rejects controller RPCs). Run `sandbox_guard ctl bootstrap-pin`, which auto-discovers `user_id`/`serial`, User 0 `com.sandbox.controller` UID + APK `caller_cert_sha256`, atomically writes both `policy.json` (`0600`) and `/dev/socket/sandbox_priv/broker_auth.json` (`u:object_r:sandbox_priv_file:s0`), and triggers `reload-policy`:
- Standalone proxy (`/data/adb/sandbox_proxy`) + KernBox DPC:
  `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin"`
- Coexisting with host `box4root` (keeps User 0 proxy untouched; use `/data/adb/box/sing-box/config.json` for `sing-box`):
  `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin --proxy-dir /data/adb/box/run --proxy-config /data/adb/box/mihomo/config.yaml --proxy-pid /data/adb/box/run/box.pid --proxy-ack /data/adb/box/run/sandbox_ack.v1.json --proxy-skip-prefix BOX_"`
- If Step 4 used Case B (Shelter/Insular), append `--admin <dpc_component>`.
- If Step 1 detected port/mark collisions, append `--tproxy-port <port>` / `--tproxy-mark <mark>`.

### Step 7: Non-Destructive TProxy Wiring & Sandbox Activation
1. If no external TProxy listener is wired yet (`127.0.0.1:1537` with **BOTH TCP and UDP enabled**, `core.pid`, and atomic `sandbox_ack.v1.json`), follow `./agent-prompts/WIRE_TPROXY_EN.md` (and `adapters/` templates) to wire `box4root`, `mihomo`, or `sing-box` without disturbing User 0 networking.
2. Start the sandbox data plane and confirm `StateOpen`:
   `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl start-sandbox"`
   `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status"`
   Verify state is `Open` (not `BlockedLocked` or `AckWait` timeout) and confirm `iptables -t mangle -S | grep SBW_` plus `ip rule show | grep 2025` are active.

### Step 8: Region Preset, 12/12 Verification & Cleanup
1. **Ask which exit country my sandbox proxy uses and apply the matching preset** (default `neutral` leaves carrier/region untouched; pick from `./presets/`: `jp-docomo`, `us-tmobile`, `uk-ee`, `sg-singtel`, `de-telekom`, or keep `neutral`):
   - `adb push "./presets/<preset>.json" "/data/local/tmp/<preset>.json"`
   - `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl preset-apply /data/local/tmp/<preset>.json"`
   - `adb shell rm -f "/data/local/tmp/<preset>.json"`
2. Install and execute `KernBoxVerify.apk` inside Work Profile `<work_user>`:
   `adb install -r --user <work_user> ./dist/KernBoxVerify.apk`
   `adb shell am instrument --user <work_user> -w com.sandbox.verify/com.sandbox.verify.NetworkProbe`
   Report all 12 `real_device_scorecard` items (`work_profile_hidden`, `vpn_footprint_clean`, `ipv6_leak_blocked`, `proc_mounts_clean`, `proc_maps_clean`, `su_paths_hidden`, `isolated_proc_clean`, `boot_props_locked`, `usb_debugging_off`, `accessibility_risk_clean`, `keymint_rot_locked`, `carrier_and_geo_configured`):
   - `keymint_rot_locked=warn`: Explain TrickyStore + PlayIntegrityFix companion boundary (KernBox auto-syncs TrickyStore `target.txt` & `security_patch.txt` when installed).
   - `accessibility_risk_clean=warn`: Advise disabling non-essential Accessibility Services.
   - `usb_debugging_off=warn`: Expected during ADB setup; remind me to turn off USB Debugging and unplug USB after cleanup.
3. **Mandatory post-verification cleanup**:
   `adb uninstall --user <work_user> com.sandbox.verify`
   Conclude with the 3 steady-state rules (one fixed region preset per sandbox, prefer hot-freeze over wipes/reinstalls, keep Work Profile accounts separate) and reference `./agent-prompts/UPGRADE_AND_ROLLBACK_EN.md`.

### Safety Red Lines
- Never flash a mismatched OEM/ABI ZIP or bypass SHA-256 verification.
- Never publish hardware serials, IMEIs, MACs, private/exit IPs, subscription URLs, or raw `dumpsys` outputs.
- Never hand-edit `policy.json` without `bootstrap-pin`, overwrite host proxy configs without backup + confirmation, or delete an existing Work Profile.
```
