# Read-Only Diagnostic & Redacted Log Collection Prompt (DIAGNOSE_EN)

When `KernBox` is installed and you experience blocked traffic, offline controller status, app crashes, inactive Zygisk stealth, or a daemon stuck in `BlockedBoot` / `BlockedLocked` / `AckWait`, send this prompt to your PC Agent for read-only, redacted root-cause analysis.

```text
Perform a read-only, redacted diagnosis of KernBox running on my connected Android phone. Never echo hardware serials, IMEIs, MAC addresses, private/exit IPs, proxy subscriptions, API secrets, or personal app lists (use redacted placeholders if a package name must be referenced).

Inspect the following 6 areas in order, then diagnose the root cause and provide minimal safe remediation commands:

1. Device, Page Size & Variant Match:
   - `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl variant-info"`
   - Check `adb shell uname -r`, page size `adb shell getconf PAGESIZE` (`4096` vs `16384`), cgroup v2 `/sys/fs/cgroup/uid_*/cgroup.freeze`, and TProxy target `grep -w TPROXY /proc/net/ip_tables_targets`.
2. `bootstrap-pin` State, Broker Auth & Work Profile DPC Owner:
   - Inspect `/data/adb/sandbox_guard/policy.json` (`0600`) and `/dev/socket/sandbox_priv/broker_auth.json` (must exist with `u:object_r:sandbox_priv_file:s0`; if missing, `policy.json` was hand-edited instead of pinned via `ctl bootstrap-pin`).
   - Run `adb shell su -c "cmd device_policy list-owners"` and compare against `admin_component` in `policy.json`. If Shelter or Insular owns the Work Profile, `bootstrap-pin --admin <component>` is required or `WorkDPCMatches` fails with `device_policy owner check failed`.
3. Daemon, Zygisk Kill-Switch & External Proxy Core (TCP + UDP):
   - `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status && /data/adb/sandbox_guard/sandbox_guard ctl stealth-status"`
   - Inspect `/data/adb/sandbox_guard/service.status`, `/data/adb/sandbox_guard/boot.status`, and the last 50 lines of `guard-svc.log` / `service-sup.log`.
   - Check `/data/adb/modules/sandbox_guard/zygisk_disabled` and `/data/adb/sandbox_guard/stealth_boot_tries` to see if the 2-strike bootloop kill-switch fired.
   - Verify `core.pid` is alive, BOTH `/proc/net/{tcp,tcp6}` (`st=0A`) AND `/proc/net/{udp,udp6}` (`st=07`) are listening on `tproxy_port` (default `1537` = hex `0601`), and `sandbox_ack.v1.json` matches `exemption.v1.json` (`applied_generation`) and `/proc/sys/kernel/random/boot_id`.
4. TProxy Chain Order, Host Proxy Coexistence (`box4root` `BOX_LOCAL`) & Policy Routing:
   - `adb shell su -c "iptables -t mangle -S OUTPUT | grep -E 'SBW_|BOX_|CLASH_|MIHOMO_' || true"`
   - `adb shell su -c "iptables -t mangle -S SBW_TPROXY_OUT SBW_TPROXY_PRE 2>/dev/null || true"`
   - `adb shell su -c "ip -4 rule show | grep -E '2024|2025|2027' || true"`
   - If `BOX_LOCAL` exists, confirm its top rule has `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN` and `policy.json` sets `proxy_skip_prefix: "BOX_"`.
5. SELinux Broker & Unix Domain Sockets:
   - `adb shell su -c "ls -lZ /dev/socket/sandbox_ctrl /dev/socket/sandbox_priv /data/adb/sandbox_guard/sandbox_broker"`
   - `adb shell su -c "dmesg | grep -E 'sandbox_broker|sandbox_ctrl|sandbox_priv|avc: denied' | tail -n 30 || true"`
6. Lightweight Verification Probe (if `com.sandbox.verify` is installed in Work Profile `<work_user>`):
   - `adb shell am instrument --user <work_user> -w -e compact true com.sandbox.verify/com.sandbox.verify.NetworkProbe`

Classify the fault clearly and provide minimal remediation:
[A] Wrong variant / kernel tier | [B] Zygisk missing or 2-strike kill-switched | [C] Missing `bootstrap-pin` / `broker_auth.json` or Shelter/Insular `--admin` mismatch | [D] External proxy missing UDP `:1537` or stale `sandbox_ack.v1.json` | [E] Host proxy chain (`BOX_LOCAL`) ordering collision | [F] SELinux / Root manager policy denial.
```
