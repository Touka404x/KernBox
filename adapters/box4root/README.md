# `box4root` Coexistence Adapter (`adapters/box4root/`)

Zero-conflict integration for devices already running **`box4root`** (or `box_for_magisk`) on User 0.

- **User 0 keeps its existing `box4root` setup unchanged**: `table 2024`, port `1536`, `fwmark 0x1000000`, `routing_mark: 239`, `BOX_LOCAL` / `BOX_EXTERNAL`.
- **Work Profile (e.g. User 10) uses KernBox's disjoint path**: `pref 2025 -> table 2027`, `127.0.0.1:1537` (**TCP + UDP**), `fwmark 0x1a` (`26`), `SBW_TPROXY_OUT` / `SBW_TPROXY_PRE`, inbound name `sandbox-tproxy`.

---

## Files in This Directory

- [`mihomo-sandbox-inbound.yaml`](mihomo-sandbox-inbound.yaml) — Incremental Mihomo snippet adding `sandbox-tproxy` on `127.0.0.1:1537` (`udp: true`) and an `IN-NAME,sandbox-tproxy` routing rule.
- [`sing-box-sandbox-inbound.json`](sing-box-sandbox-inbound.json) — Incremental Sing-box snippet adding `tproxy` inbound `"sandbox-tproxy"` on `127.0.0.1:1537` (TCP+UDP enabled) and an `inbound: ["sandbox-tproxy"]` route rule.
- [`sync-sandbox-ack.sh`](sync-sandbox-ack.sh) — Hook script that acquires `flock /data/adb/.sandbox_netfilter.lock`, inserts `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN` at the top of `BOX_LOCAL` (IPv4 & IPv6), verifies TCP+UDP `:1537`, and atomically writes `/data/adb/box/run/sandbox_ack.v1.json`.

---

## Quick Integration Steps

1. **Back up your existing `box4root` core config** (never commit real nodes or secrets):
   ```sh
   adb shell su -c "cp /data/adb/box/mihomo/config.yaml /data/adb/box/mihomo/config.yaml.kernbox.bak"
   ```
2. **Merge the incremental inbound snippet** into `/data/adb/box/mihomo/config.yaml` (using `mihomo-sandbox-inbound.yaml`) or `/data/adb/box/sing-box/config.json` (using `sing-box-sandbox-inbound.json`). Do **not** alter User 0's `:1536` inbound.
3. **Deploy helper scripts onto the device**:
   ```sh
   adb push adapters/common/write_sandbox_ack.sh /data/local/tmp/write_sandbox_ack.sh
   adb push adapters/box4root/sync-sandbox-ack.sh /data/local/tmp/sync-sandbox-ack.sh
   adb shell su -c "install -m 0755 /data/local/tmp/write_sandbox_ack.sh /data/adb/box/scripts/write_sandbox_ack.sh && install -m 0755 /data/local/tmp/sync-sandbox-ack.sh /data/adb/box/scripts/sync-sandbox-ack.sh && rm -f /data/local/tmp/write_sandbox_ack.sh /data/local/tmp/sync-sandbox-ack.sh"
   ```
4. **Pin KernBox policy with `bootstrap-pin`** (swap `--proxy-config` to `/data/adb/box/sing-box/config.json` when using `sing-box`, and add `--admin <DPC>` if Shelter/Insular owns the Work Profile):
   ```sh
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
     --proxy-dir /data/adb/box/run \
     --proxy-config /data/adb/box/mihomo/config.yaml \
     --proxy-pid /data/adb/box/run/box.pid \
     --proxy-ack /data/adb/box/run/sandbox_ack.v1.json \
     --proxy-skip-prefix BOX_"
   ```
5. **Restart `box4root`, run `sync-sandbox-ack.sh`, and start the sandbox**:
   ```sh
   adb shell su -c "/data/adb/box/scripts/sync-sandbox-ack.sh"
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl start-sandbox"
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status"
   ```

## Rollback

```sh
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl pause-sandbox"
adb shell su -c "/data/adb/box/scripts/sync-sandbox-ack.sh --remove"
```
