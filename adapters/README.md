# KernBox Reference TProxy Adapters (`adapters/`)

First-class, non-conflicting reference TProxy bridges for connecting an external local proxy core (`box4root`, standalone `mihomo`, or standalone `sing-box`) to KernBox's Fail-Closed `sandbox_guard` data plane.

> Technical protocol reference: [`docs/TPROXY_INTEGRATION.md`](../docs/TPROXY_INTEGRATION.md) · Automated AI wiring playbook: [`agent-prompts/WIRE_TPROXY.md`](../agent-prompts/WIRE_TPROXY.md) · Coexistence guide: [`docs/COEXISTENCE_AND_MIGRATION.md`](../docs/COEXISTENCE_AND_MIGRATION.md).

---

## 1. Coexistence Matrix (User 0 Host Proxy vs Work Profile KernBox)

KernBox's default kernel parameters are strictly orthogonal to common User 0 host proxy modules so **User 0 traffic and rules remain 100% untouched** while Work Profile traffic (e.g. User 10, UID `1000000-1099999`) is isolated fail-closed:

| Kernel / Runtime Dimension | User 0 Host Proxy (`box4root` default) | Work Profile KernBox (`sandbox_guard` default) | Conflict? |
| :--- | :--- | :--- | :--- |
| **Traffic Scope** | User 0 + host defaults | Strictly `--uid-owner <user*100000>-<user*100000+99999>` | No (disjoint UIDs) |
| **Policy Routing (`ip -4 rule`)** | `table 2024` | `pref 2025` -> `table 2027` (`local 0.0.0.0/0 dev lo`) | No |
| **TProxy Listen Socket** | `127.0.0.1:1536` | `127.0.0.1:1537` (**TCP + UDP required**) | No |
| **Netfilter `fwmark`** | `0x1000000` (core outbound `routing_mark: 239`) | `0x1a` (`26`; core outbound `routing-mark: 255`) | No |
| **Mangle Chains** | `BOX_LOCAL` / `BOX_EXTERNAL` | `SBW_TPROXY_OUT` / `SBW_TPROXY_PRE` | No (`--proxy-skip-prefix BOX_` + `BOX_LOCAL` UID `RETURN`) |
| **Connection Flush Token** | Host inbound (untouched) | `sandbox-tproxy` (flushes Work Profile conns only) | No |
| **Netfilter Concurrency Lock** | Shared lock | `flock /data/adb/.sandbox_netfilter.lock` | Serialized |

---

## 2. Directory Layout

| Path | Target Scenario | Contents |
| :--- | :--- | :--- |
| [`common/write_sandbox_ack.sh`](common/write_sandbox_ack.sh) | Shared atomic ack writer | Zero-dependency POSIX/BusyBox `flock` + `mktemp` + `mv -f` writer producing `sandbox_ack.v1.json` (`contract_version: 1`, `applied_generation`, `boot_id`, `core_pid`, mode `0600`) |
| [`box4root/`](box4root/README.md) | Coexist with existing `box4root` (`BOX_LOCAL`, `table 2024`:`1536`) | Incremental `mihomo-sandbox-inbound.yaml`, `sing-box-sandbox-inbound.json`, and `sync-sandbox-ack.sh` (`BOX_LOCAL` UID `RETURN` + ack) |
| [`mihomo/`](mihomo/README.md) | Standalone `mihomo` in `/data/adb/sandbox_proxy` | `config-sandbox-snippet.yaml` (`listeners` `sandbox-tproxy` TCP+UDP `:1537`, `routing-mark: 255`, loopback `external-controller`) + `proxy.sh` with Upgrade Fence |
| [`sing-box/`](sing-box/README.md) | Standalone `sing-box` in `/data/adb/sandbox_proxy` | `config-sandbox-snippet.json` (`tproxy` inbound `sandbox-tproxy` TCP+UDP `:1537`, `route.default_mark: 255`, loopback `experimental.clash_api`) + `proxy.sh` with Upgrade Fence |

---

## 3. Mandatory `TProxyReadyProbe` Contract Checklist

`sandbox_guard` will only transition from `StateAckWait` / `StateBlockedLocked` to `StateOpen` when **all four** conditions hold simultaneously:

1. **Both TCP and UDP listen on `:1537`** (`0x0601`): `/proc/net/{tcp,tcp6}` has a `LISTEN` (`st=0A`) socket **and** `/proc/net/{udp,udp6}` has a bound (`st=07`) socket on `127.0.0.1:1537` (or wildcard) owned by UID `0` or the UID of `core.pid`. Enabling TCP without UDP (`udp: false`) leaves the daemon in `StateBlockedLocked`.
2. **Valid `core.pid` process**: `/proc/<core_pid>/cmdline` matches `policy.proxy_core_process` (or `mihomo|sing-box|clash|xray` when unset).
3. **Atomic `sandbox_ack.v1.json`**: Written with `contract_version: 1`, current kernel `boot_id` (`/proc/sys/kernel/random/boot_id`), matching `applied_generation` from `/data/adb/sandbox_guard/exemption.v1.json`, and live `core_pid` (`0600 root:root`).
4. **Loop-free core outbound**: Core outbound traffic carries a distinct routing mark (`routing-mark: 255` in Mihomo; `route.default_mark: 255` in Sing-box) and loopback-only control API (`127.0.0.1`).

---

## 4. Safety & Privacy Rules

- Never commit real subscription URLs, exit server IPs, passwords, API secrets, or device serials into adapter configs.
- Always serialize Netfilter edits with `flock /data/adb/.sandbox_netfilter.lock`.
- Always bracket proxy core restarts with `sandbox_guard ctl upgrade-begin 90` and `sandbox_guard ctl upgrade-end` to preserve zero-leak Fail-Closed enforcement.
