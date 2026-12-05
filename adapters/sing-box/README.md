# Standalone Sing-box Adapter (`adapters/sing-box/`)

Reference bridge for running a dedicated **sing-box** TProxy core under KernBox's default proxy directory (`/data/adb/sandbox_proxy`).

---

## Files in This Directory

- [`config-sandbox-snippet.json`](config-sandbox-snippet.json) — Minimal loopback-only sing-box JSON config defining a `tproxy` inbound (`tag: "sandbox-tproxy"`, `listen: "127.0.0.1"`, `listen_port: 1537`, `sniff: true`, TCP+UDP enabled by default), `route.default_mark: 255`, an `inbound: ["sandbox-tproxy"]` route rule, and loopback `experimental.clash_api`.
- [`proxy.sh`](proxy.sh) — Lifecycle wrapper (`start` / `stop` / `restart` / `ack` / `status`) that brackets restarts with `sandbox_guard ctl upgrade-begin 90` and `ctl upgrade-end`, waits for **both TCP and UDP `:1537`**, and invokes [`write_sandbox_ack.sh`](../common/write_sandbox_ack.sh).

---

## Quick Deployment

1. Place your ARM64 `sing-box` binary at `/data/adb/sandbox_proxy/sing-box` (`chmod 0755`).
2. Copy `config-sandbox-snippet.json` to `/data/adb/sandbox_proxy/config.json` (`chmod 0600`) and replace the placeholder outbound & local `secret` on-device (never commit real nodes or secrets).
3. Install `write_sandbox_ack.sh` and `proxy.sh` into `/data/adb/sandbox_proxy/`:
   ```sh
   adb push adapters/common/write_sandbox_ack.sh /data/local/tmp/write_sandbox_ack.sh
   adb push adapters/sing-box/proxy.sh /data/local/tmp/proxy.sh
   adb shell su -c "mkdir -p /data/adb/sandbox_proxy && install -m 0755 /data/local/tmp/write_sandbox_ack.sh /data/adb/sandbox_proxy/write_sandbox_ack.sh && install -m 0755 /data/local/tmp/proxy.sh /data/adb/sandbox_proxy/proxy.sh && rm -f /data/local/tmp/write_sandbox_ack.sh /data/local/tmp/proxy.sh"
   ```
4. Bind policy with `bootstrap-pin` (add `--admin <DPC>` if using Shelter/Insular):
   ```sh
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
     --proxy-dir /data/adb/sandbox_proxy \
     --proxy-config /data/adb/sandbox_proxy/config.json \
     --proxy-ctl /data/adb/sandbox_proxy/proxy.sh \
     --proxy-process sing-box"
   ```
5. Start the core and sandbox:
   ```sh
   adb shell su -c "/data/adb/sandbox_proxy/proxy.sh restart"
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl start-sandbox"
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status"
   ```
