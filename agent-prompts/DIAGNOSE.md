# 故障诊断与日志脱敏收集提示词（DIAGNOSE）

当你已安装 `KernBox` 但出现网络阻断、控制端离线、App 闪退、Zygisk 未生效、或升级后卡在 `BlockedBoot` / `BlockedLocked` / `AckWait` 时，把下面这段发给你的电脑 Agent，让它自动采集脱敏状态并定位根因。

```text
请以只读、脱敏的方式诊断我当前手机上运行的 KernBox。全程严禁回显硬件序列号、IMEI、MAC 地址、私有/出口 IP、代理订阅、API Secret 或隐私包名列表（如必须提及自定义包名，仅保留脱敏占位符）。

请依次检查以下 6 项并给出根因分析与精确修复命令：

1. 检查设备、页大小与变体匹配度：
   - `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl variant-info"`
   - 核对内核版本 `adb shell uname -r`、页大小 `adb shell getconf PAGESIZE`（`4096` 或 `16384`）、cgroup v2 `/sys/fs/cgroup/uid_*/cgroup.freeze`、TProxy 目标 `grep -w TPROXY /proc/net/ip_tables_targets`。
2. 检查 `bootstrap-pin` 锚定、Broker 鉴权与 Work Profile DPC 所有者：
   - 检查 `/data/adb/sandbox_guard/policy.json`（确认权限 `0600`）与 `/dev/socket/sandbox_priv/broker_auth.json`（确认存在且 SELinux 标签为 `u:object_r:sandbox_priv_file:s0`；若缺失说明此前手动改过 `policy.json` 而未运行 `ctl bootstrap-pin`）。
   - 运行 `adb shell su -c "cmd device_policy list-owners"` 并与 `policy.json` 中的 `admin_component` 对比：若工作资料由 Shelter 或 Insular 托管，必须已通过 `bootstrap-pin --admin <组件名>` 绑定，否则 `WorkDPCMatches` 会报 `device_policy owner check failed`。
3. 检查守护进程、Zygisk 熔断与外部代理核（TCP+UDP 双协议）：
   - `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl status && /data/adb/sandbox_guard/sandbox_guard ctl stealth-status"`
   - 检查 `/data/adb/sandbox_guard/service.status`、`/data/adb/sandbox_guard/boot.status`、`guard-svc.log` / `service-sup.log` 最后 50 行。
   - 检查 `/data/adb/modules/sandbox_guard/zygisk_disabled` 与 `/data/adb/sandbox_guard/stealth_boot_tries`（判断是否触发 2 次开机熔断）。
   - 检查外部代理核 `core.pid` 存活、`/proc/net/{tcp,tcp6}`（`st=0A`）**与** `/proc/net/{udp,udp6}`（`st=07`）是否**同时**监听 `tproxy_port`（默认 `1537`，十六进制 `0601`），以及 `sandbox_ack.v1.json` 的 `applied_generation` / `boot_id` 是否与 `exemption.v1.json` 和 `/proc/sys/kernel/random/boot_id` 一致。
4. 检查透明代理链顺序、宿主机共存（如 `box4root` `BOX_LOCAL`）与策略路由：
   - `adb shell su -c "iptables -t mangle -S OUTPUT | grep -E 'SBW_|BOX_|CLASH_|MIHOMO_' || true"`
   - `adb shell su -c "iptables -t mangle -S SBW_TPROXY_OUT SBW_TPROXY_PRE 2>/dev/null || true"`
   - `adb shell su -c "ip -4 rule show | grep -E '2024|2025|2027' || true"`
   - 若存在 `BOX_LOCAL` 链，检查顶部是否已含工作区 UID 的 `-j RETURN` 豁免，以及 `policy.json` 是否配置了 `proxy_skip_prefix: "BOX_"`。
5. 检查 SELinux Broker 与 UDS 套接字（排查 IPC / 权限问题）：
   - `adb shell su -c "ls -lZ /dev/socket/sandbox_ctrl /dev/socket/sandbox_priv /data/adb/sandbox_guard/sandbox_broker"`
   - `adb shell su -c "dmesg | grep -E 'sandbox_broker|sandbox_ctrl|sandbox_priv|avc: denied' | tail -n 30 || true"`
6. 如 Work Profile `<work_user>` 内已安装 `com.sandbox.verify`，运行一次轻量探针检查：
   - `adb shell am instrument --user <work_user> -w -e compact true com.sandbox.verify/com.sandbox.verify.NetworkProbe`

根据以上输出，明确告诉我故障属于哪一类并给出最小安全修复命令：
[A] 选错变体 / 内核不兼容 | [B] Zygisk 未开启或触发 2 次开机熔断 | [C] 未执行 `bootstrap-pin` / 缺少 `broker_auth.json` / Shelter·Insular 缺 `--admin` | [D] 外部代理核缺少 UDP `:1537` 或 `sandbox_ack.v1.json` 失配 | [E] 宿主机代理链（如 `BOX_LOCAL`）顺序冲突 | [F] SELinux / Root 管理器策略拦截。
```
