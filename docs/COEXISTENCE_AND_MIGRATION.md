# 生态共存与迁移指南（Shelter / Insular / `box4root` / Zygisk / TrickyStore / SuSFS）

> **核心原则**：KernBox 不要求你推倒重来重刷系统，也不抢占你的 User 0 主空间代理或现有 Root 隐身模块。本文档给出从旧方案迁移与多模块零冲突共存的精确边界与命令。

---

## 1. 从 Shelter / Insular + VPN + HMA 迁移到 KernBox

很多进阶 Root 用户此前使用「Shelter/Insular 创建工作资料 + 内部装 VPN 客户端 + LSPosed/HMA」方案。你可以选择**原地无损接入现有工作资料**，也可以新建干净的工作资料。

### 方式 A：保留现有 Shelter / Insular 工作资料（推荐老用户无损迁移）

`sandbox_guard` 的静态身份校验（`WorkDPCMatches`）会通过 `cmd device_policy list-owners` 核验工作资料的 Device Policy Controller（DPC）所有者，默认期望 `com.sandbox.controller/.SandboxAdminReceiver`。如果工作资料原本由 **Shelter** 或 **Insular** 创建，直接运行不带 `--admin` 的 `bootstrap-pin` 会报 `device_policy owner check failed`。

1. 先查看手机当前的 DPC 组件名：
   ```bash
   adb shell su -c "cmd device_policy list-owners"
   ```
   常见输出组件名：
   - **Shelter**：`net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver`
   - **Insular (F-Droid)**：`com.oasisfeng.island.fdroid/.IslandDeviceAdminReceiver`
   - **Island (Play)**：`com.oasisfeng.island/.IslandDeviceAdminReceiver`
2. 停用并卸载工作资料里原有的 Android `VpnService` 客户端（或关闭其 Always-On VPN），改由 KernBox Fail-Closed TProxy 接管，彻底消除 `TRANSPORT_VPN` / `tun0` 特征。
3. 在 User 0 安装 [`KernBox.apk`](../controller/)，然后通过 `--admin` 将现有 DPC 写入锚定策略：
   ```bash
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin --admin <上一步查到的DPC组件名>"
   ```
4. `bootstrap-pin` 会自动识别现有工作资料的 `user_id`、`serial` 与 User 0 控制端签名，原子写出 `policy.json` 和 `/dev/socket/sandbox_priv/broker_auth.json`，你的工作资料 App 和数据零丢失。

### 方式 B：新建由 KernBox 托管的纯净工作资料

注意：`KernBox.apk` 本身不内置创建工作资料的 UI，仅提供 `SandboxAdminReceiver`。如果手机上还没有工作资料，用 ADB/Root 一次性创建并绑定即可：

```bash
adb shell su -c "pm create-user --profileOf 0 --managed KernBox"
# 假设返回 user id 10
adb shell su -c "am start-user 10"
adb shell su -c "pm install-existing --user 10 com.sandbox.controller"
adb shell su -c "dpm set-profile-owner --user 10 com.sandbox.controller/.SandboxAdminReceiver"
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin"
```

### 关于 HMA（Hide My Applist）与 LSPosed

- KernBox 在 **系统层（Work Profile UID 隔离 + `system_server` Binder Proxy 隐藏跨空间与 Work Profile 语义）** 完成应用边界隔离，**不依赖 LSPosed**，从而避免额外 ART Hook 框架带来的稳定性与检测面开销。
- 如果你为了其他主空间需求保留了 LSPosed / HMA，请注意不要将 `com.sandbox.controller` 加入过激的进程拦截列表，也不要在 Work Profile 内重复安装相互冲突的 Xposed 地区伪装插件（避免与 KernBox 的双重 JNI Locale 锁打架）。

---

## 2. 与 `box4root` / `mihomo` / `sing-box` 零冲突共存

KernBox 的默认内核参数在设计时即与常见宿主机透明代理模块**完全正交**，User 0 主空间与 Work Profile（如 User 10）各走独立端口、独立 fwmark、独立策略路由表：

| 内核维度 | `box4root`（User 0 主空间） | KernBox（Work Profile，如 User 10） | 是否冲突 |
| :--- | :--- | :--- | :--- |
| **匹配范围** | User 0 及宿主机默认规则 | 仅 `--uid-owner <user*100000>-<user*100000+99999>` | 否（UID 严格不相交） |
| **策略路由表 / 优先级** | `table 2024` | `pref 2025` -> `table 2027` | 否 |
| **TProxy 端口** | `1536` | `1537`（**TCP + UDP 双协议**） | 否 |
| **fwmark / 出站 mark** | `0x1000000` / `routing_mark 239` | `0x1a` (`26`) / 核心出站 `routing-mark: 255` | 否 |
| **mangle 链名** | `BOX_LOCAL` / `BOX_EXTERNAL` | `SBW_TPROXY_OUT` / `SBW_TPROXY_PRE` | 通过 `--proxy-skip-prefix BOX_` 精确排序 |
| **入站连接清理标识** | 宿主机默认入站 | `sandbox-tproxy`（仅清理工作区连接） | 否 |

### `box4root` 无损共存 3 步要点

完整自动化操作请直接交给 AI Agent 执行 [`agent-prompts/WIRE_TPROXY.md`](../agent-prompts/WIRE_TPROXY.md)（配合 [`adapters/box4root/`](../adapters/box4root/) 与 [`adapters/common/write_sandbox_ack.sh`](../adapters/common/write_sandbox_ack.sh)）：

1. **核心配置仅增量加一个 `sandbox-tproxy` 入站**：在 `box4root` 使用的 Mihomo / Sing-box 配置中新增 `127.0.0.1:1537` 的 TProxy 入站（**必须同时开启 TCP 与 UDP**），并按 `IN-NAME,sandbox-tproxy`（Mihomo）或 `inbound: ["sandbox-tproxy"]`（Sing-box）路由到你希望沙盒使用的独立出口策略组；User 0 原有规则与 `:1536` 保持零改动。
2. **`BOX_LOCAL` 顶部加工作区 UID 放行 + 共享锁**：在 `box4root` 的钩子脚本中获取 `flock /data/adb/.sandbox_netfilter.lock`，在 IPv4 与 IPv6 的 `BOX_LOCAL` 链首插入 `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN`，并调用 `write_sandbox_ack.sh` 原子写出 `/data/adb/box/run/sandbox_ack.v1.json`。
3. **运行 `bootstrap-pin` 绑定共存参数**（若使用 `sing-box` 将 `--proxy-config` 换为 `/data/adb/box/sing-box/config.json`）：
   ```bash
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
     --proxy-dir /data/adb/box/run \
     --proxy-config /data/adb/box/mihomo/config.yaml \
     --proxy-pid /data/adb/box/run/box.pid \
     --proxy-ack /data/adb/box/run/sandbox_ack.v1.json \
     --proxy-skip-prefix BOX_"
   ```
   （若你的宿主机代理是独立部署的 `mihomo` 或 `sing-box`，直接使用 [`adapters/mihomo/`](../adapters/mihomo/) 或 [`adapters/sing-box/`](../adapters/sing-box/) 模板和默认 `/data/adb/sandbox_proxy` 即可；详见 [`docs/TPROXY_INTEGRATION.md`](TPROXY_INTEGRATION.md)。）

---

## 3. 与 Zygisk / TrickyStore / PIF / SuSFS / Shamiko 的共存边界

KernBox 明确划清职责边界，绝不重复造轮子、不内置第三方闭源 TEE Blob，也不与底层 Root 隐藏方案互斥：

| 伴侣模块 | 负责层级 | 与 KernBox 的协作关系 | 注意事项 |
| :--- | :--- | :--- | :--- |
| **`ZygiskNext` / `ReZygisk` / Magisk Zygisk** | Zygisk 注入宿主 | **强前置依赖**：加载 KernBox 的 Zero-STL `zygisk/arm64-v8a.so`（~119 KB）与内存 DEX Binder Proxy。 | 任选其一即可，勿同时装两个 Zygisk 宿主；KernBox 内置 2 次开机熔断，不会导致永久卡开机。 |
| **`TrickyStore`** | 硬件 KeyMint TEE `RootOfTrust` 伪装 | **原生自动联动**：当本机检测到 TrickyStore 时，KernBox 的 `sync-policies` 会自动把工作区应用同步写入 `target.txt` 并同步 `security_patch.txt`，在 `ctl status` 中如实上报就绪度。 | 不要再装会反复覆写 `target.txt` 的冲突脚本，或在其中保留 KernBox 同步的包名。 |
| **`PlayIntegrityFix` (PIF)** | 设备指纹与 PI Basic/Device 裁决 | **完全互补**：PIF 负责 Play Integrity 指纹层，KernBox 负责 Work Profile 隔离、网络防漏流与 Locale/时区/运营商一致性。 | 与 TrickyStore 搭配使用时遵循 PIF 官方推荐模式（避免重复劫持同一字段）。 |
| **`SuSFS` / KernelSU umount** | 内核级挂载命名空间与 `/proc/*/mountinfo` 隐藏 | **高度推荐搭配**：SuSFS / KSU umount 在内核态隐藏挂载点与路径，KernBox 的 `memfd` `/proc/*/maps` 洁净化在用户态兜底，形成双层防线。 | 将工作区敏感 App 纳入 KSU umount / SuSFS 策略即可，与 KernBox 零冲突。 |
| **`Shamiko` / Magisk DenyList** | Magisk 挂载与 Zygisk 痕迹隐藏 | **Magisk 路线推荐**：Magisk 用户建议开启 Enforce DenyList 或安装 Shamiko 隐藏 `/proc/self/mountinfo` 与 `su` 路径。 | 切勿把 `com.sandbox.controller` 加入阻断其连接 `ctrl.sock` 的限制；工作区目标 App 可正常纳入隐藏。 |

> **如何一键验证整套生态是否真正干净？**  
> 在安装完上述组合后，在 Work Profile 内跑一次 [`KernBoxVerify.apk`](../verify/)（见 [`README_ZH.md`](../README_ZH.md)），12 项评分卡会一次性验证网络、挂载、`/proc/maps`、`isolatedProcess`、KeyMint TEE 与区域配置，测完立即卸载即可。
