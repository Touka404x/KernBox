# TProxy External Proxy Core Integration Guide

Default OSS KernBox builds (`!transport_vpn`) route sandbox Work Profile traffic through **Netfilter TProxy**: zero `VpnService`, zero `TRANSPORT_VPN` / `tun0` footprint inside the sandbox, and **Fail-Closed blocking** (`SBW_RAW_OUTPUT`) across boot, lock-screen, and proxy upgrades.

This guide documents the filesystem, Netfilter, and handshake contract between an external TProxy core (`box4root`, `mihomo`, or `sing-box`) and `sandbox_guard`. For automated AI-Agent wiring, use [`agent-prompts/WIRE_TPROXY_EN.md`](../agent-prompts/WIRE_TPROXY_EN.md); for multi-module coexistence details, see [`docs/COEXISTENCE_AND_MIGRATION_EN.md`](COEXISTENCE_AND_MIGRATION_EN.md).

---

## 1. Data-Plane Path & Default Kernel Parameters

```mermaid
flowchart LR
    App["Work Profile App<br/>UID = user_id * 100000 .. +99999"] -->|"SBW_TPROXY_OUT (mangle)"| Mark["Mark fwmark 0x1a<br/>ip rule pref 2025 -> table 2027"]
    Mark -->|"SBW_TPROXY_PRE (PREROUTING)"| Port["Local TPROXY Listener<br/>127.0.0.1:1537 (TCP+UDP · sandbox-tproxy)"]
    Port -->|"Proxy Core Outbound (routing-mark 255)"| Out["Exit Node (Aligned w/ presets/)"]
```

- **Default TProxy port**: `1537` (`policy.tproxy_port`, valid range `1024..65535`). **BOTH TCP and UDP listeners are mandatory** (see Section 3 `TProxyReadyProbe`).
- **Default fwmark**: `0x1a` (`26`, `policy.tproxy_mark`, non-zero `<= 0xffff`, must not equal `0x14` or `0x19`).
- **Routing table & preference**: `table 2027`, `pref 2025` (maintained via native `AF_NETLINK` `local 0.0.0.0/0 dev lo`, completely disjoint from `box4root`'s `table 2024` / `:1536` / `fwmark 0x1000000`).
- **Default inbound token**: `sandbox-tproxy` (`policy.proxy_inbound_name`, used by `mihomo_flush` to close only Work Profile connections on proxy restarts without touching User 0).
- **Shared Netfilter lock**: `/data/adb/.sandbox_netfilter.lock` (`policy.proxy_netfilter_lock_path`); all host mangle hook scripts must serialize via this `flock`.
- **IPv6 constraint**: `ipv6_enabled` is forced `false`; `ip6tables` blocks sandbox IPv6 egress to prevent dual-stack leaks.

---

## 2. Canonical Pinning: `sandbox_guard ctl bootstrap-pin`

**Never hand-edit `/data/adb/sandbox_guard/policy.json` alone.** Doing so skips `/dev/socket/sandbox_priv/broker_auth.json` (`u:object_r:sandbox_priv_file:s0`), leaving the daemon in `StateBlockedBoot` or rejecting controller RPCs.

Always pin via `sandbox_guard ctl bootstrap-pin`, which auto-discovers `user_id`/`serial`, User 0 `com.sandbox.controller` UID + APK `caller_cert_sha256`, atomically writes both `policy.json` (`0600`) and `broker_auth.json`, and invokes `reload-policy`:

```bash
# Scenario 1: Standalone proxy (/data/adb/sandbox_proxy) + KernBox DPC
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin"

# Scenario 2: Coexisting with host box4root (keeps User 0 table 2024 / :1536 untouched; use /data/adb/box/sing-box/config.json for sing-box)
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
  --proxy-dir /data/adb/box/run \
  --proxy-config /data/adb/box/mihomo/config.yaml \
  --proxy-pid /data/adb/box/run/box.pid \
  --proxy-ack /data/adb/box/run/sandbox_ack.v1.json \
  --proxy-skip-prefix BOX_"

# If your Work Profile is owned by Shelter / Insular, append:
#   --admin net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver
# On port or fwmark collision, append:
#   --tproxy-port <alt_port> --tproxy-mark <alt_mark>
```

### Generated `policy.json` Reference (Atomically Written by `bootstrap-pin`, `0600 root:root`)

```json
{
  "user_id": 10,
  "serial": 1,
  "caller_package": "com.sandbox.controller",
  "caller_cert_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "mode": "tproxy",
  "ipv6_enabled": false,
  "tproxy_port": 1537,
  "tproxy_mark": 26,
  "proxy_base_dir": "/data/adb/sandbox_proxy",
  "proxy_ctl_script": "/data/adb/sandbox_proxy/proxy.sh",
  "proxy_config_path": "/data/adb/sandbox_proxy/config.json",
  "proxy_ack_path": "/data/adb/sandbox_proxy/sandbox_ack.v1.json",
  "proxy_core_pid_path": "/data/adb/sandbox_proxy/core.pid",
  "proxy_inbound_name": "sandbox-tproxy",
  "proxy_core_process": "mihomo",
  "proxy_skip_prefix": "BOX_"
}
```

> All `proxy_*` and `admin_component` options are optional overrides and are preserved across subsequent `bootstrap-pin` calls unless explicitly changed. Never commit real subscription URLs or private IPs into any repository file.

---

## 3. Handshake Contract & `TProxyReadyProbe` Requirements

1. **Daemon writes exemption target** (`/data/adb/sandbox_guard/exemption.v1.json`):
   Before opening traffic (`StateAckWait` / `StateOpen`), `sandbox_guard` atomically writes active `generation`, `boot_id`, `user_id`, UID range, `tproxy_port`, and `tproxy_mark`.
2. **External core must satisfy all 3 `TProxyReadyProbe` invariants**:
   - `proxy_core_pid_path` (default `core.pid`) points to a live PID whose `/proc/<pid>/cmdline` matches `proxy_core_process` (or `mihomo|sing-box|clash|xray` when unset).
   - **BOTH** `/proc/net/{tcp,tcp6}` (`st=0A`, TCP LISTEN) **AND** `/proc/net/{udp,udp6}` (`st=07`, UDP BOUND) are listening on `tproxy_port` (default `1537`, loopback or wildcard), owned by UID `0` or the PID's UID. **Omitting UDP leaves `sandbox_guard` stuck in `BlockedLocked` (`tproxy core not ready`).**
   - Proxy outbound traffic carries a distinct outbound mark (e.g., `routing-mark: 255` / `route.default_mark: 255`) to prevent routing loops.
3. **Atomic readiness ack** (`sandbox_ack.v1.json`, recommended via [`adapters/common/write_sandbox_ack.sh`](../adapters/common/write_sandbox_ack.sh), `0600 root:root`, `tmp + mv -f`):

```json
{
  "contract_version": 1,
  "applied_generation": 1,
  "boot_id": "00000000-0000-0000-0000-000000000000",
  "core_pid": 4321
}
```

`sandbox_guard` transitions to `StateOpen` (disarming `SBW_RAW_OUTPUT`) ONLY when `contract_version == 1`, `boot_id` matches `/proc/sys/kernel/random/boot_id`, `applied_generation` matches `exemption.v1.json`, and the TCP+UDP `TProxyReadyProbe` succeeds.

---

## 4. Reference Adapter Templates ([`adapters/`](../adapters/))

| Topology | Adapter Path | Key Configuration |
| :--- | :--- | :--- |
| **`box4root` coexistence** | [`adapters/box4root/`](../adapters/box4root/) | Preserves User 0 `table 2024`:`1536`; adds `sandbox-tproxy` (`127.0.0.1:1537` TCP+UDP); [`sync-sandbox-ack.sh`](../adapters/box4root/sync-sandbox-ack.sh) acquires `flock /data/adb/.sandbox_netfilter.lock`, inserts Work Profile UID `RETURN` at top of `BOX_LOCAL` v4/v6, and writes `sandbox_ack.v1.json`; pin with `--proxy-skip-prefix BOX_`. |
| **Standalone `mihomo`** | [`adapters/mihomo/`](../adapters/mihomo/) | `listeners: [{name: sandbox-tproxy, type: tproxy, listen: 127.0.0.1, port: 1537, udp: true}]`, `routing-mark: 255`, loopback `external-controller`, `IN-NAME,sandbox-tproxy,<exit>` rule, and fence-wrapped [`proxy.sh`](../adapters/mihomo/proxy.sh). |
| **Standalone `sing-box`** | [`adapters/sing-box/`](../adapters/sing-box/) | `inbounds: [{type: "tproxy", tag: "sandbox-tproxy", listen: "127.0.0.1", listen_port: 1537, sniff: true}]` (TCP+UDP), `route.default_mark: 255`, `inbound: ["sandbox-tproxy"]` rule, loopback `experimental.clash_api`, and fence-wrapped [`proxy.sh`](../adapters/sing-box/proxy.sh). |
| **Common ACK helper** | [`adapters/common/write_sandbox_ack.sh`](../adapters/common/write_sandbox_ack.sh) | Zero-dependency POSIX/BusyBox helper reading `boot_id`, `exemption.v1.json` `generation`, and validated `core_pid`, then atomically writing `sandbox_ack.v1.json`. |

---

## 5. Zero-Leak Hot Upgrade Fence

When upgrading the external proxy core binary or config, raise the upgrade fence first so sandbox traffic never leaks:

```bash
# 1. Raise upgrade fence (default TTL 90s, max 300s; re-arms SBW_RAW_OUTPUT)
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl upgrade-begin 90"

# 2. Restart / replace your external proxy core (verify TCP+UDP :1537 & fresh generation ack)

# 3. Clear fence
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl upgrade-end"
```

---

## 6. Activation & Verification Commands

```bash
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl start-sandbox"
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status"
adb shell su -c "iptables -t mangle -S OUTPUT | grep -E 'SBW_|BOX_'"
adb shell su -c "iptables -t mangle -S SBW_TPROXY_PRE"
adb shell su -c "ip -4 rule show | grep -E '2024|2025|2027'"
```

Finish by running `KernBoxVerify.apk` once inside the Work Profile and uninstalling it immediately afterwards (see [`agent-prompts/INSTALL_EN.md`](../agent-prompts/INSTALL_EN.md)).
