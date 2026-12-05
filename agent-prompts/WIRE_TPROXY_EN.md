# Non-Destructive External TProxy Wiring Playbook (English / WIRE_TPROXY_EN)

> **Purpose**: Non-destructively wire an existing host proxy (`box4root`) or standalone proxy core (`mihomo` / `sing-box`) into KernBox's `sandbox-tproxy` inbound (`127.0.0.1:1537`, **TCP + UDP required**), guaranteeing **User 0 host networking stays 100% untouched** while giving the Work Profile (e.g., User 10) fail-closed zero-leak routing.  
> Protocol reference: [`docs/TPROXY_INTEGRATION_EN.md`](../docs/TPROXY_INTEGRATION_EN.md) and [`docs/COEXISTENCE_AND_MIGRATION_EN.md`](../docs/COEXISTENCE_AND_MIGRATION_EN.md).

---

## Prompt to Copy & Send to Your PC Agent

```text
You are my Android Netfilter / TProxy integration engineer on this PC. Wire my phone's external proxy core into KernBox's `sandbox-tproxy` data plane with strict non-destructive discipline: back up every touched config first, keep User 0 host networking 100% untouched, and provide instant rollback steps.

Never echo, log, or commit my proxy nodes, subscription URLs, API secrets, private/exit IPs, or hardware serials. Ask for my explicit confirmation before modifying any proxy file or iptables chain.

### Step 1: Read-Only Topology Survey
1. Inspect KernBox status and Work Profile UID bounds:
   `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status"`
   Record `<work_user>` (typically `10`) and compute exact UID bounds:
   `uid_start = <work_user> * 100000` (e.g. `1000000`), `uid_end = uid_start + 99999` (e.g. `1099999`).
2. Probe existing host proxy layout (paths/process/chain names only — never print secrets or IPs):
   - `adb shell su -c "ls -d /data/adb/box /data/adb/box/run /data/adb/box_bll /data/adb/mihomo /data/adb/sing-box /data/adb/sandbox_proxy 2>/dev/null || true"`
   - `adb shell su -c "ip -4 rule show"`
   - `adb shell su -c "iptables-save -t mangle | grep -E '^:|^-A (OUTPUT|PREROUTING)'"`
   - `adb shell su -c "grep -iE ':0601 ' /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null || true"` (`0x0601 == 1537`)
3. Classify the device into one topology and show me the exact backup + diff plan for approval:
   - **Topology A: `box4root` coexistence** (`/data/adb/box` + `BOX_LOCAL` chain; User 0 stays on `table 2024` / `:1536` / `fwmark 0x1000000`)
   - **Topology B: Standalone `mihomo`** (`/data/adb/sandbox_proxy`, using `adapters/mihomo/` templates)
   - **Topology C: Standalone `sing-box`** (`/data/adb/sandbox_proxy`, using `adapters/sing-box/` templates)

### Step 2: Enforce Both Kernel/Daemon Preconditions
Confirm both code-level invariants before writing configs:
1. **BOTH TCP and UDP listeners on `:1537` are mandatory**: `TProxyReadyProbe` inspects `/proc/net/{tcp,tcp6}` (`st=0A`) **AND** `/proc/net/{udp,udp6}` (`st=07`) bound to loopback/wildcard owned by UID `0` or the PID UID from `core.pid`, plus `/proc/<pid>/cmdline` matching `proxy_core_process` (or `mihomo|sing-box|clash|xray`). Missing UDP leaves the daemon stuck in `BlockedLocked` (`tproxy core not ready`).
2. **Netfilter Lock & Chain Ordering**: Serialize all mangle edits with `flock /data/adb/.sandbox_netfilter.lock`. For `box4root`, insert `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN` at the top of `BOX_LOCAL` (IPv4 & IPv6) and pass `--proxy-skip-prefix BOX_` to `bootstrap-pin` so `SBW_TPROXY_OUT` lands right after `BOX_LOCAL`.

### Step 3: Apply Non-Destructive Wiring (After Confirmation)
Always copy any existing config to `*.kernbox.bak` before editing:

- **Topology A (`box4root` coexistence — see `adapters/box4root/`)**:
  1. Leave User 0's `table 2024` / `:1536` / `routing_mark 239` rules completely intact.
  2. Incrementally add ONLY a `sandbox-tproxy` inbound on `127.0.0.1:1537` to the core config:
     - Mihomo: add `{name: sandbox-tproxy, type: tproxy, listen: 127.0.0.1, port: 1537, udp: true}` under `listeners:` and route `IN-NAME,sandbox-tproxy,<exit_group>`.
     - Sing-box: add `{type: "tproxy", tag: "sandbox-tproxy", listen: "127.0.0.1", listen_port: 1537, sniff: true}` (TCP+UDP enabled) under `inbounds:` and route `inbound: ["sandbox-tproxy"]`.
  3. Deploy `adapters/box4root/sync-sandbox-ack.sh` and `adapters/common/write_sandbox_ack.sh` (acquires `flock /data/adb/.sandbox_netfilter.lock`, inserts the Work Profile UID `RETURN` at top of `BOX_LOCAL` v4/v6, and atomically writes `/data/adb/box/run/sandbox_ack.v1.json`).
  4. Pin `box4root` paths via `bootstrap-pin` (use `/data/adb/box/sing-box/config.json` for `sing-box`; append `--admin <dpc_component>` if using Shelter/Insular):
     ```bash
     adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
       --proxy-dir /data/adb/box/run \
       --proxy-config /data/adb/box/mihomo/config.yaml \
       --proxy-pid /data/adb/box/run/box.pid \
       --proxy-ack /data/adb/box/run/sandbox_ack.v1.json \
       --proxy-skip-prefix BOX_"
     ```

- **Topology B (Standalone `mihomo` — see `adapters/mihomo/`)**:
  1. Place minimal config under `/data/adb/sandbox_proxy/` (`listeners` `sandbox-tproxy` `127.0.0.1:1537` `udp: true`, `routing-mark: 255`, loopback-only `external-controller`, `IN-NAME,sandbox-tproxy,<exit>` rule).
  2. Wrap restarts via `proxy.sh`: `ctl upgrade-begin 90` -> restart core & write `core.pid` -> wait for TCP+UDP `:1537` -> run `write_sandbox_ack.sh` to atomically write `sandbox_ack.v1.json` (`contract_version: 1`, `applied_generation`, current `boot_id`, `core_pid`, `0600 root:root`) -> `ctl upgrade-end`.
  3. Run `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin --proxy-process mihomo"`.

- **Topology C (Standalone `sing-box` — see `adapters/sing-box/`)**:
  1. Place minimal JSON config under `/data/adb/sandbox_proxy/` (`inbounds` `tproxy` `tag: "sandbox-tproxy"` `127.0.0.1:1537` TCP+UDP, `route.default_mark: 255`, `inbound: ["sandbox-tproxy"]`, loopback-only `experimental.clash_api`).
  2. Wrap restarts with `upgrade-begin 90` -> restart -> wait TCP+UDP `:1537` -> `write_sandbox_ack.sh` -> `upgrade-end`.
  3. Run `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin --proxy-process sing-box"`.

### Step 4: Activate & Dual-Space Verification
1. Start the sandbox and confirm `StateOpen`:
   ```bash
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl start-sandbox"
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status"
   ```
   Confirm `state == Open`, TProxy ready (TCP+UDP), and zero `AckWait` timeout.
2. Verify disjoint routing & Netfilter placement (never print real IPs):
   - `adb shell su -c "ip -4 rule show | grep -E '2024|2025|2027'"` (`box4root` `table 2024` vs KernBox `pref 2025 -> table 2027`)
   - `adb shell su -c "iptables -t mangle -S OUTPUT | grep -E 'BOX_LOCAL|SBW_TPROXY_OUT'"`
   - `adb shell su -c "iptables -t mangle -S SBW_TPROXY_PRE"` (both TCP and UDP `--on-port 1537 --on-ip 127.0.0.1` rules present)
3. Ask me to confirm **User 0 daily apps remain completely unaffected**, while Work Profile apps route strictly through `sandbox-tproxy` with IPv6 blocked.

### Step 5: Instant Rollback Plan
If anything behaves unexpectedly, roll back cleanly without losing Work Profile data or User 0 connectivity:
1. Pause KernBox: `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl pause-sandbox"`
2. If `box4root` was edited: delete the Work Profile `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN` rule from `BOX_LOCAL` (v4/v6), restore `*.kernbox.bak`, and restart `box4root`.
3. For full KernBox module rollback, see `./agent-prompts/UPGRADE_AND_ROLLBACK_EN.md`.
```
