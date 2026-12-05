# AGENTS.md — KernBox Engineering Constitution & AI-Agent SSOT

> **Scope**: Single Source of Truth (SSOT) for both **internal contributor AI agents** (long-horizon refactors, packaging, CI, docs) and **external operator AI agents** (Claude Code, Codex, Cursor, Antigravity, Gemini CLI) deploying KernBox onto a user's rooted ARM64 Android 12+ phone.

---

## 1. External Operator Agent Quick-Start Routing

If a user cloned this repository and asked you to **install, wire TProxy, diagnose, upgrade, or roll back KernBox** on their connected Android device:

| User Goal | Canonical Entry Point |
| :--- | :--- |
| **End-to-End Deterministic Operator SOP** (pre-audit -> probe -> select -> verify -> provision -> flash -> `bootstrap-pin` -> TProxy -> 12/12 verify -> cleanup) | [`skills/kernbox-operator/SKILL.md`](skills/kernbox-operator/SKILL.md) |
| **Full Interactive Install Playbook** | [中文 (`agent-prompts/INSTALL_CN.md`)](agent-prompts/INSTALL_CN.md) · [English (`agent-prompts/INSTALL_EN.md`)](agent-prompts/INSTALL_EN.md) |
| **Non-Destructive TProxy Wiring (`box4root` / `mihomo` / `sing-box`)** | [中文 (`agent-prompts/WIRE_TPROXY.md`)](agent-prompts/WIRE_TPROXY.md) · [English (`agent-prompts/WIRE_TPROXY_EN.md`)](agent-prompts/WIRE_TPROXY_EN.md) |
| **Coexistence & Migration (Shelter / Insular / `box4root` / Zygisk / TrickyStore / SuSFS / Shamiko)** | [中文 (`docs/COEXISTENCE_AND_MIGRATION.md`)](docs/COEXISTENCE_AND_MIGRATION.md) · [English (`docs/COEXISTENCE_AND_MIGRATION_EN.md`)](docs/COEXISTENCE_AND_MIGRATION_EN.md) |
| **Read-Only Redacted Diagnosis** | [中文 (`agent-prompts/DIAGNOSE.md`)](agent-prompts/DIAGNOSE.md) · [English (`agent-prompts/DIAGNOSE_EN.md`)](agent-prompts/DIAGNOSE_EN.md) |
| **Zero-Leak Upgrade, OTA & Emergency Rollback** | [中文 (`agent-prompts/UPGRADE_AND_ROLLBACK.md`)](agent-prompts/UPGRADE_AND_ROLLBACK.md) · [English (`agent-prompts/UPGRADE_AND_ROLLBACK_EN.md`)](agent-prompts/UPGRADE_AND_ROLLBACK_EN.md) |

**Non-negotiable operator safety rules**:
1. Never echo, commit, or upload hardware serial numbers, IMEIs, MAC addresses, private/exit IPs, subscription URLs, or personal app lists.
2. Never flash an unverified or mismatched OEM/kernel/root ZIP; always verify SHA-256 against `SHA256SUMS.txt` (and SLSA build provenance attestation when present).
3. Always pause for explicit user confirmation before flashing modules, creating/modifying Work Profiles, modifying host proxy configs, or running `adb reboot`.
4. Always use `sandbox_guard ctl bootstrap-pin` to bind policy & broker auth — never hand-edit `policy.json` alone (doing so omits `/dev/socket/sandbox_priv/broker_auth.json`).

---

## 2. Repository Architecture & Frozen v1 Compatibility Contracts

KernBox separates control, enforcement, privilege brokering, and in-process stealth across four minimally privileged subsystems compiled into **30 device-specialized ARM64 variants** (`5 OEMs × 2 Kernel Tiers × 3 Root Managers per tier`; see [`VARIANT_MATRIX.md`](VARIANT_MATRIX.md) and [`ARCHITECTURE.md`](ARCHITECTURE.md)).

### Frozen v1 Identifiers & Paths (DO NOT BREAK across v1.x upgrades)

| Contract Surface | Frozen v1 Value | Notes |
| :--- | :--- | :--- |
| **Root Module ID** | `id=sandbox_guard` | Preserves in-place upgrades and per-variant `updateJson` OTA across KSU / Magisk / APatch |
| **Module Directory** | `/data/adb/modules/sandbox_guard` | Contains `zygisk/arm64-v8a.so`, `service.sh`, `post-fs-data.sh`, `action.sh`, `uninstall.sh` |
| **Guard Home Directory** | `/data/adb/sandbox_guard` | Holds `sandbox_guard`, `sandbox_broker`, `policy.json` (`0600`), `exemption.v1.json`, `stealth.json`, `perf.json`, `ctl.sock` |
| **Controller APK Package** | `com.sandbox.controller` (`KernBox.apk`) | Runs in **User 0**; default DPC receiver `com.sandbox.controller/.SandboxAdminReceiver` |
| **Verification Probe Package** | `com.sandbox.verify` (`KernBoxVerify.apk`) | Unprivileged 12-item scorecard probe installed inside Work Profile only during acceptance, then uninstalled |
| **Control & Private UDS** | `/dev/socket/sandbox_ctrl/ctrl.sock` -> `/dev/socket/sandbox_priv/guard.sock` | Mutual-auth privilege boundary; `broker_auth.json` (`u:object_r:sandbox_priv_file:s0`) lives in `/dev/socket/sandbox_priv/` |
| **Runtime Stealth Config** | `/dev/sandbox_cfg/stealth.json` | SELinux `u:object_r:sandbox_cfg_file:s0`; read by Zygisk companion |
| **Netfilter Flock Path** | `/data/adb/.sandbox_netfilter.lock` | Shared `flock` between `sandbox_guard` and external proxy hooks (`policy.proxy_netfilter_lock_path`) |
| **Netfilter Chains** | `SBW_RAW_OUTPUT`, `SBW_OUTPUT`, `SBW_EGRESS`, `SBW_TPROXY_OUT`, `SBW_TPROXY_PRE` | Applied atomically via `iptables-restore --noflush`; IPv6 egress is blocked (`ipv6_enabled: false`) |
| **Default TProxy Routing** | `table 2027` · `pref 2025` · `fwmark 0x1a` (`26`) · `127.0.0.1:1537` | Disjoint from `box4root` (`table 2024`, port `1536`, `fwmark 0x1000000`). Forbidden marks: `0`, `> 0xffff`, `0x14`, `0x19` |
| **Default TProxy Inbound Token** | `sandbox-tproxy` | Used by `mihomo_flush` to close only Work Profile connections on proxy restart |
| **Work Profile UID Range** | `[user_id * 100000, user_id * 100000 + 99999]` | Strict `parentId=0` `MANAGED` profile; clone users (e.g. `999`) are explicitly rejected |
| **Default Proxy Base Dir** | `/data/adb/sandbox_proxy` | Fully overrideable via `bootstrap-pin --proxy-dir/--proxy-ack/--proxy-pid/--proxy-config/--proxy-ctl/--proxy-skip-prefix` |

### Code-Verified Runtime Gotchas Every Agent Must Know

1. **`TProxyReadyProbe` requires BOTH TCP and UDP on `:1537`** (`guard/internal/android/tproxy.go`):
   - Scans `/proc/net/{tcp,tcp6}` for TCP `LISTEN` (`st=0A`) **AND** `/proc/net/{udp,udp6}` for UDP bound (`st=07`) on loopback/wildcard owned by UID `0` or the PID UID from `core.pid`.
   - Also validates `/proc/<pid>/cmdline` against `proxy_core_process` (or `mihomo|sing-box|clash|xray` when empty).
   - If UDP TProxy is omitted (`udp: false`), `sandbox_guard` stays in `StateBlockedLocked` (`tproxy core not ready`).
2. **`bootstrap-pin` is the ONLY supported pinning path** (`guard/internal/daemon/daemon.go`):
   - Automatically discovers `user_id` + `serial`, User 0 `com.sandbox.controller` UID + `base.apk`, extracts `caller_cert_sha256`, atomically writes `policy.json` (`0600`) **and** `/dev/socket/sandbox_priv/broker_auth.json` (`u:object_r:sandbox_priv_file:s0`), and triggers `reload-policy`.
   - Hand-writing `policy.json` without `broker_auth.json` leaves the daemon stuck in `StateBlockedBoot` or rejects controller RPCs.
3. **DPC Owner Verification (`WorkDPCMatches`)** (`guard/internal/android/identity.go`):
   - Checks `cmd device_policy list-owners`. Defaults to `com.sandbox.controller/.SandboxAdminReceiver`.
   - If the Work Profile was created by **Shelter** (`net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver`) or **Insular** (`com.oasisfeng.island.fdroid/.IslandDeviceAdminReceiver` / `com.oasisfeng.island/.IslandDeviceAdminReceiver`), you **MUST** pass `--admin <component>` to `bootstrap-pin`, otherwise static identity verification fails with `device_policy owner check failed`.
   - Note: `KernBox.apk` (`MainActivity.java`) does **not** include an in-app Work Profile creation wizard; provision a new profile via ADB/root (`pm create-user --profileOf 0 --managed KernBox`, `am start-user`, `pm install-existing`, `dpm set-profile-owner`) or reuse an existing Shelter/Insular profile with `--admin`.
4. **Host Proxy Coexistence (`--proxy-skip-prefix`)** (`guard/internal/netfilter/rules.go`):
   - `SBW_TPROXY_OUT` uses `hookIndex()` to place itself after host proxy jump targets matching `ProxySkipPrefix` (e.g., `--proxy-skip-prefix BOX_` for `box4root`'s `BOX_LOCAL`), while the host proxy's local chain adds an early `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN` so User 0 traffic stays on `box4root` (`table 2024`:`1536`) and Work Profile traffic goes solely to KernBox (`table 2027`:`1537`).
   - Always serialize Netfilter edits with `flock /data/adb/.sandbox_netfilter.lock`.

---

## 3. Non-Negotiable Engineering Invariants

1. **Physical Zero-Network-Stack & Zero-Bloat Go Dependency Ban (`guard/`)**:
   - Production `linux/arm64` `sandbox_guard` MUST NEVER link any of these 9 packages (enforced in CI):
     `testing`, `net/http`, `crypto/tls`, `crypto/x509`, `vendor/golang.org/x/net`, `regexp`, `regexp/syntax`, `encoding/asn1`, `math/big`.
   - This is both a footprint constraint (`~4.06 MiB` binary, `GOMEMLIMIT=2 MiB`) and a **zero-trust audit guarantee**: `sandbox_guard` physically lacks an HTTP/TLS/X.509 client stack and cannot phone home.
   - APK cert digests use a strict minimal DER TLV parser; Mihomo connection flush uses a loopback-only raw TCP HTTP/1.1 helper.
2. **Single Static C11 Broker (`broker/`)**:
   - `broker/` (`sandbox_broker`, `~253 KB`, `~184-280 KB` PSS) is the **sole** production privilege broker: pure C11, static linkage, single-threaded `epoll` + `signalfd`, zero `<stdio.h>`, zero `PT_INTERP`, zero `TEXTREL`.
   - Legacy Go `guard/cmd/broker/` has been removed in v1.4.0. Shared packages (`guard/internal/{sysio,rpc,contracts}`) remain required by `sandbox_guard`.
3. **Zero-STL C++17 Zygisk Module (`stealth/`)**:
   - Compiled with `-nostdlib++ -fno-threadsafe-statics -Oz -flto`; zero heap-allocating STL containers (`FixedStr` / `FixedIntVec` + static BSS only), zero `TEXTREL`, exporting only `zygisk_module_entry` and `zygisk_companion_entry`.
   - Preserve the **Two-Strike Bootloop Kill-Switch** (`stealth_boot_tries` -> `zygisk_disabled` + `stealth.json` `"enabled": false`).
4. **16 KiB ELF `PT_LOAD` Page Alignment (Android 15/16 Ready)**:
   - All ARM64 native ELF binaries (`sandbox_guard`, `sandbox_broker`, `zygisk-*.so`) must be linked with 16 KiB alignment (`-z,max-page-size=16384`) such that every `PT_LOAD` segment satisfies `p_align >= 16384` and `(p_vaddr % 16384) == (p_offset % 16384)` (enforced by [`tools/check_elf_16k.py`](tools/check_elf_16k.py) in CI and release builds).
5. **Compile-Time OEM & Kernel Specialization**:
   - OEM-specific hide-app lists, clone user exclusions, and property slots belong strictly behind Go build tags (`oem_hyperos`, `oem_aosp`, `oem_oplus`, `oem_oneui`, `oem_generic`) and C++ macros (`-DOEM_*`).
   - Kernel `< 5.10` / cgroup v1 fallbacks belong strictly behind `-tags kernel_compat`.
   - Runtime defaults stay strictly `neutral`; all regional/carrier values live exclusively in `presets/*.json`.
6. **Single-Source-of-Truth Version & Deterministic Packaging**:
   - Release version is defined in root [`VERSION`](VERSION) (read by build/packaging/selector scripts and validated against git tags in `release.yml`), producing deterministic ZIP timestamps/ordering, SHA-256 manifests, SLSA build provenance attestations, and 30 per-variant `update-<oem>-<kernel>-<root>.json` OTA feeds.
   - Never silently fall back to an ephemeral debug keystore on tagged releases (`refs/tags/v*`).
7. **Strict UNIX LF (`\n`) & Zero PII / Secrets Gate**:
   - Every shell script, template, SELinux rule, config, and Markdown document MUST use UNIX LF (`\n`), never CRLF (`\r\n`).
   - Zero serials, IMEIs, personal model codes, real IPs, local user paths (`Users/...`, `/home/...`), private keys/keystores, or legacy private names — strictly enforced by `python tools/verify_privacy_leak.py`.
   - Never commit compiled artifacts (`.apk`, `.zip`, `.so`, `.idsig`, keystores); build outputs live strictly in gitignored `dist/` or `build/`.

---

## 4. Local Verification Commands by Subsystem

Run every applicable check before finishing a PR or multi-agent handoff (or run `make test` via [`Makefile`](Makefile)):

```bash
# 1. Mandatory Privacy, Legacy-Token & UNIX LF Gatekeeper (ALL PRs)
python tools/verify_privacy_leak.py

# 2. Go 6-Profile Verification + Zero-Bloat Dependency Gate + Race Detector (guard/)
cd guard
for tags in oem_hyperos oem_aosp oem_oplus oem_oneui oem_generic oem_generic,kernel_compat,transport_vpn; do
  go vet -tags "$tags" ./...
  GOOS=linux GOARCH=arm64 go vet -tags "$tags" ./...
  GOOS=linux GOARCH=arm64 go build -tags "$tags" -o /tmp/sandbox_guard ./cmd/guard
  ! GOOS=linux GOARCH=arm64 go list -tags "$tags" -deps ./cmd/guard | grep -qxE 'testing|net/http|crypto/tls|crypto/x509|vendor/golang\.org/x/net|regexp|regexp/syntax|encoding/asn1|math/big'
  go test -race -count=1 -timeout 120s -tags "$tags" ./...
done
cd ..

# 3. C11 Static Broker Host Unit Tests + ASan/UBSan (broker/)
gcc -std=c11 -O2 -Wall -Wextra -Werror broker/broker_core.c broker/tests/broker_test.c -o /tmp/broker_test && /tmp/broker_test
gcc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror broker/broker_core.c broker/tests/broker_test.c -o /tmp/broker_test_asan && /tmp/broker_test_asan

# 4. C++17 Zero-STL 5-OEM Stealth Host Unit Tests + ASan/UBSan (stealth/)
for oem in OEM_HYPEROS OEM_OPLUS OEM_ONEUI OEM_AOSP OEM_GENERIC; do
  g++ -std=c++17 -O2 -Wall -Wextra -Werror "-D$oem" stealth/tests/stealth_logic_test.cpp -o /tmp/stealth_test && /tmp/stealth_test
  g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror "-D$oem" stealth/tests/stealth_logic_test.cpp -o /tmp/stealth_test_asan && /tmp/stealth_test_asan
done

# 5. Java Host Unit Tests & Pure-SDK APK Compilation (stealth/, controller/, verify/)
ANDROID_JAR="$ANDROID_HOME/platforms/android-35/android.jar"
javac --release 11 -encoding UTF-8 -Xlint:all,-options -Werror -cp "$ANDROID_JAR" -d /tmp/stealth_classes stealth/java/com/sandbox/stealth/*.java stealth/tests/StealthHookHostTest.java
java -cp "/tmp/stealth_classes:$ANDROID_JAR" com.sandbox.stealth.StealthHookHostTest
javac --release 11 -encoding UTF-8 -Xlint:all,-options -Werror -d /tmp/ctrl_classes controller/java/com/sandbox/controller/BrokerProtocol.java controller/java/com/sandbox/controller/Strings.java controller/tests/BrokerProtocolHostTest.java
java -cp /tmp/ctrl_classes com.sandbox.controller.BrokerProtocolHostTest
python controller/build-controller.py --out /tmp/KernBox.apk
python verify/build-probe.py --out /tmp/KernBoxVerify.apk

# 6. Python Selector, Adapters, Packaging, Privacy & 16 KiB ELF Checks (tools/)
python -m unittest discover -s tools -p "test_*.py" -v
python tools/check_elf_16k.py /tmp/sandbox_guard
```

---

## 5. File Ownership Map & v1.4.0 Workstreams

To prevent collisions during parallel long-horizon agent work, each directory maps to one cohesive ownership domain:

| Workstream / Domain | Owned Paths | Key v1.4.0 Deliverables |
| :--- | :--- | :--- |
| **Docs & Governance** | `AGENTS.md`, `CLAUDE.md`, `skills/`, `agent-prompts/`, `README*.md`, `ARCHITECTURE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/` | AI-native SSOT, `kernbox-operator` skill, `WIRE_TPROXY` playbooks, coexistence & migration guides, `bootstrap-pin` / DPC / TProxy playbook fixes |
| **Core Runtime & TProxy Adapters** | `guard/`, `broker/`, `stealth/`, [`adapters/`](adapters/) | Legacy Go `guard/cmd/broker/` removal, `broker_test.c` hardening, [`adapters/`](adapters/) (`common`, `box4root`, `mihomo`, `sing-box`) |
| **Probing, Packaging & Supply-Chain CI** | [`VERSION`](VERSION), [`Makefile`](Makefile), `tools/`, `packaging/`, `.github/workflows/` | Conflict pre-flight in `probe_device.{ps1,sh}` & `select_variant.py`, single-source [`VERSION`](VERSION), per-variant `updateJson` OTA, [`tools/check_elf_16k.py`](tools/check_elf_16k.py), ASan/UBSan CI, fail-fast release keystore + SLSA provenance |
| **Controller & Probe APKs** | `controller/`, `verify/` | Monograph Ink FAB / custom vector `ToolbarIconView` polish matching `ThemePalette.java`, version injection from [`VERSION`](VERSION) |
| **Brand & Showcase Assets** | `assets/`, [`tools/render_showcase.py`](tools/render_showcase.py) | 4-banner Direction B v3 production showcase set (`zh`/`en` × `dark`/`light`) & deterministic renderer |

Before editing outside your assigned domain, coordinate explicitly so two agents never touch the same file concurrently.
