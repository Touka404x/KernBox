# TProxy 外部代理核对接指南

KernBox 默认开源构建（`!transport_vpn`）采用 **Netfilter TProxy 透明代理路径**：不走 Android `VpnService`，不在工作资料内留下 `TRANSPORT_VPN` / `tun0` 特征，且在启动窗口、锁屏状态与代理升级期间通过 `SBW_RAW_OUTPUT` 实现 **Fail-Closed 阻断防漏流**。

本指南说明外部代理核心（例如 `box4root`、`mihomo`、`sing-box` 等支持 Linux `TPROXY` 入站的本地核心）如何与 `sandbox_guard` 完成无损握手。如果你使用 AI Agent 自动对接，请直接运行 [`agent-prompts/WIRE_TPROXY.md`](../agent-prompts/WIRE_TPROXY.md)；多模块共存细节见 [`docs/COEXISTENCE_AND_MIGRATION.md`](COEXISTENCE_AND_MIGRATION.md)。

---

## 1. 数据面路径与内核默认参数

```mermaid
flowchart LR
    App["工作区 App<br/>UID = user_id * 100000 .. +99999"] -->|"SBW_TPROXY_OUT (mangle)"| Mark["打标 fwmark 0x1a<br/>ip rule pref 2025 -> table 2027"]
    Mark -->|"SBW_TPROXY_PRE (PREROUTING)"| Port["本机 TPROXY 入站<br/>127.0.0.1:1537 (TCP+UDP · sandbox-tproxy)"]
    Port -->|"外部代理核出站 (routing-mark 255)"| Out["代理出口 (与 presets/ 区域一致)"]
```

- **默认监听端口**：`1537`（`policy.tproxy_port`，允许范围 `1024..65535`）。**强制要求 TCP 与 UDP 双协议同时监听**（见第 3 节 `TProxyReadyProbe` 约束）。
- **默认 fwmark**：`0x1a`（`26`，`policy.tproxy_mark`，不可为 `0`、`> 0xffff`、`0x14` 或 `0x19`）。
- **策略路由表与优先级**：`table 2027`、`pref 2025`（通过原生 `AF_NETLINK` 维护 `local 0.0.0.0/0 dev lo`，与 `box4root` 的 `table 2024` / `:1536` / `fwmark 0x1000000` 完全正交）。
- **默认入站标识**：`sandbox-tproxy`（`policy.proxy_inbound_name`，用于 `mihomo_flush` 精准关闭工作区入站连接而不影响 User 0 连接）。
- **Netfilter 并发锁**：`/data/adb/.sandbox_netfilter.lock`（`policy.proxy_netfilter_lock_path`），所有宿主机 mangle 钩子必须持该 `flock`。
- **IPv6 约束**：当前版本强制 `ipv6_enabled: false`，`sandbox_guard` 会在 `ip6tables` 侧阻断工作区 IPv6 直连防止双栈泄漏。

---

## 2. 推荐绑定方式：`sandbox_guard ctl bootstrap-pin`

**请勿手动只编辑 `/data/adb/sandbox_guard/policy.json`**！手动改写会遗漏 `/dev/socket/sandbox_priv/broker_auth.json`（SELinux 标签 `u:object_r:sandbox_priv_file:s0`），导致守护停留在 `StateBlockedBoot` 或控制端 RPC 被 Broker 拒绝。

始终使用 `sandbox_guard ctl bootstrap-pin` 自动探测 `user_id`、`serial`、User 0 `com.sandbox.controller` UID 与 `caller_cert_sha256`，原子写出 `policy.json`（`0600`）与 `broker_auth.json` 并立即触发 `reload-policy`：

```bash
# 场景 1：独立代理目录（默认 /data/adb/sandbox_proxy）+ KernBox DPC
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin"

# 场景 2：与宿主机 box4root 共存（保留 User 0 原有 table 2024 / :1536 代理不动；sing-box 将 --proxy-config 换为 /data/adb/box/sing-box/config.json）
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
  --proxy-dir /data/adb/box/run \
  --proxy-config /data/adb/box/mihomo/config.yaml \
  --proxy-pid /data/adb/box/run/box.pid \
  --proxy-ack /data/adb/box/run/sandbox_ack.v1.json \
  --proxy-skip-prefix BOX_"

# 若现有工作资料由 Shelter / Insular 托管，追加：
#   --admin net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver
# 若检测到端口或 fwmark 冲突，追加：
#   --tproxy-port <自定义端口> --tproxy-mark <自定义标记>
```

### 生成的 `policy.json` 结构参考（由 `bootstrap-pin` 原子写出，`0600 root:root`）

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

> 所有 `proxy_*` 与 `admin_component` 字段均支持在 `bootstrap-pin` 中按需覆写，且重跑 `bootstrap-pin` 时会自动继承既有非空配置。严禁将真实订阅链接或私有 IP 写入仓库。

---

## 3. 状态握手契约与 `TProxyReadyProbe` 强制条件

1. **Daemon 写出豁免目标** (`/data/adb/sandbox_guard/exemption.v1.json`)：
   进入 `StateAckWait` 或打开流量时，守护进程原子写出当前 `generation`、`boot_id`、`user_id`、`uid_start` / `uid_end`、`mode: "tproxy"`、`tproxy_port` 与 `tproxy_mark`。
2. **外部代理核必须满足 3 个探活条件（`TProxyReadyProbe`）**：
   - `proxy_core_pid_path`（默认 `core.pid`）指向存活进程，且 `/proc/<pid>/cmdline` 包含 `proxy_core_process`（未指定时匹配 `mihomo|sing-box|clash|xray`）。
   - `/proc/net/{tcp,tcp6}` 存在 `st=0A`（TCP LISTEN）**且** `/proc/net/{udp,udp6}` 存在 `st=07`（UDP BOUND）监听在 `tproxy_port`（默认 `1537`，回环或通配地址），属主 UID 为 `0` 或 `core.pid` 所属 UID。**只开 TCP 不开 UDP 会导致一直停在 `BlockedLocked`！**
   - 代理核出站流量需打独立出站标记（例如 `routing-mark: 255` / `route.default_mark: 255`）避免回环。
3. **原子写出就绪回执** (`sandbox_ack.v1.json`，建议使用 [`adapters/common/write_sandbox_ack.sh`](../adapters/common/write_sandbox_ack.sh)，权限 `0600 root:root`，`tmp + mv -f`)：

```json
{
  "contract_version": 1,
  "applied_generation": 1,
  "boot_id": "00000000-0000-0000-0000-000000000000",
  "core_pid": 4321
}
```

仅当 `contract_version == 1`、`boot_id` 匹配 `/proc/sys/kernel/random/boot_id`、`applied_generation` 匹配 `exemption.v1.json` 且 TCP+UDP `TProxyReadyProbe` 通过后，`sandbox_guard` 才会切入 `StateOpen` 并解除 `SBW_RAW_OUTPUT`。

---

## 4. 适配模板速查（[`adapters/`](../adapters/)）

| 目标形态 | 适配目录 | 关键配置要点 |
| :--- | :--- | :--- |
| **`box4root` 共存** | [`adapters/box4root/`](../adapters/box4root/) | 保留 User 0 `table 2024`:`1536`；核心新增 `sandbox-tproxy` (`127.0.0.1:1537` TCP+UDP)；[`sync-sandbox-ack.sh`](../adapters/box4root/sync-sandbox-ack.sh) 持 `flock /data/adb/.sandbox_netfilter.lock` 在 `BOX_LOCAL` v4/v6 顶部插工作区 UID `RETURN` 并写 `sandbox_ack.v1.json`；`bootstrap-pin --proxy-skip-prefix BOX_`。 |
| **独立 `mihomo`** | [`adapters/mihomo/`](../adapters/mihomo/) | `listeners: [{name: sandbox-tproxy, type: tproxy, listen: 127.0.0.1, port: 1537, udp: true}]`、`routing-mark: 255`、仅回环 `external-controller`、`IN-NAME,sandbox-tproxy,<出口>` 规则 + 带升级围栏的 [`proxy.sh`](../adapters/mihomo/proxy.sh)。 |
| **独立 `sing-box`** | [`adapters/sing-box/`](../adapters/sing-box/) | `inbounds: [{type: "tproxy", tag: "sandbox-tproxy", listen: "127.0.0.1", listen_port: 1537, sniff: true}]`（TCP+UDP）、`route.default_mark: 255`、`inbound: ["sandbox-tproxy"]` 规则、仅回环 `experimental.clash_api` + 带升级围栏的 [`proxy.sh`](../adapters/sing-box/proxy.sh)。 |
| **通用回执助手** | [`adapters/common/write_sandbox_ack.sh`](../adapters/common/write_sandbox_ack.sh) | 零依赖 POSIX/BusyBox 脚本，读取 `boot_id`、`exemption.v1.json` `generation` 与校验后的 `core_pid`，原子落盘 `sandbox_ack.v1.json`。 |

---

## 5. 代理核无漏流热升级流程（Upgrade Fence）

日常更新外部代理核二进制或配置时，务必使用升级围栏防止升级瞬间工作区流量直连：

```bash
# 1. 升起升级围栏（默认 TTL 90 秒，上限 300 秒；期间重新闭锁 SBW_RAW_OUTPUT 防漏流）
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl upgrade-begin 90"

# 2. 重启 / 替换外部代理核（确认 TCP+UDP :1537 恢复监听并写入新 generation ack）

# 3. 解除围栏
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl upgrade-end"
```

---

## 6. 启动与上线自检命令

```bash
# 1. 启动沙盒并查看 Daemon 与 TProxy 就绪状态
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl start-sandbox"
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status"

# 2. 检查工作区 mangle 链路、宿主机共存顺序与策略路由
adb shell su -c "iptables -t mangle -S OUTPUT | grep -E 'SBW_|BOX_'"
adb shell su -c "iptables -t mangle -S SBW_TPROXY_PRE"
adb shell su -c "ip -4 rule show | grep -E '2024|2025|2027'"
```

最后在工作资料中运行一次 `KernBoxVerify.apk` 跑完 12 项体检并卸载清理（详见 [`agent-prompts/INSTALL_CN.md`](../agent-prompts/INSTALL_CN.md)）。
