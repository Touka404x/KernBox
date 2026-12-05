# KernBox 常见问题排查 (FAQ)

---

### 1. KernBox 和 Android 15/16 私密空间、普通双开 App 或全局 VPN 有什么本质区别？

- **Android 15/16 私密空间 (Private Space)**：属于系统内置的「本地防窥锁屏容器」，**不提供**内核级 Fail-Closed 网络防漏流、不隐藏 Work/Private Profile 管理特征、也不提供独立于主空间的 Locale/时区/运营商锁与无 `TRANSPORT_VPN` 透明代理。
- **普通双开 / 虚拟容器**：运行在应用层 Hook 或同用户目录隔离下，无法阻止高权限检测，也无法防止启动、休眠或切节点时的直连漏流。
- **传统 Android `VpnService`**：会在系统网络能力中暴露 `TRANSPORT_VPN` / `tun0` 标志，许多强风控应用会直接识别并降权或拒服。
- **KernBox**：直接在 Linux 内核 **Netfilter (`iptables-restore --noflush`)** 与 **Android 原生 Work Profile（如 User 10）** 边界实施 Fail-Closed 流量隔离，默认采用无 `TRANSPORT_VPN` 特征的 **TProxy 透明代理（TCP+UDP `:1537`）**；配合 **Zero-STL Zygisk Native PLT + 双重 JNI Locale 锁 + Binder 动态代理**、**cgroup v2 热冻结** 与 **6 套可切换区域预设**，让一台主力机同时拥有两个互不干扰的纯净世界。

---

### 2. 如何创建工作资料（Work Profile）并正确绑定 `KernBox.apk` 控制端？

> **关键提醒**：`KernBox.apk` 本身**不内置**创建 Work Profile 的界面（仅提供 `SandboxAdminReceiver`），且**切勿手动只编辑 `policy.json`**（会漏写 `/dev/socket/sandbox_priv/broker_auth.json`）。

1. **安装控制端到主空间（User 0）**：`adb install -r KernBox.apk`。
2. **准备 Work Profile（二选一）**：
   - **尚无工作资料（ADB/Root 一键创建）**：
     ```bash
     adb shell su -c "pm create-user --profileOf 0 --managed KernBox"
     adb shell su -c "am start-user 10"
     adb shell su -c "pm install-existing --user 10 com.sandbox.controller"
     adb shell su -c "dpm set-profile-owner --user 10 com.sandbox.controller/.SandboxAdminReceiver"
     ```
   - **已有 Shelter / Insular 工作资料（零损保留）**：
     运行 `adb shell su -c "cmd device_policy list-owners"` 记下真实的 `admin=<组件名>`（例如 Shelter 为 `net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver`），在第 3 步通过 `--admin` 传入。
3. **原子锚定（同时写入 `policy.json` 与 `broker_auth.json`）**：
   ```bash
   # 独立代理目录（默认 /data/adb/sandbox_proxy）：
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin"

   # 与宿主机 box4root 共存（不破坏 User 0 代理；sing-box 将 --proxy-config 换为 /data/adb/box/sing-box/config.json）：
   adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin \
     --proxy-dir /data/adb/box/run \
     --proxy-config /data/adb/box/mihomo/config.yaml \
     --proxy-pid /data/adb/box/run/box.pid \
     --proxy-ack /data/adb/box/run/sandbox_ack.v1.json \
     --proxy-skip-prefix BOX_"
   # 若为 Shelter / Insular 现有工作资料，追加：--admin <DPC组件名>
   ```
4. 绑定并对接外部 TProxy 代理核（[`agent-prompts/WIRE_TPROXY.md`](../agent-prompts/WIRE_TPROXY.md)）后执行 `ctl start-sandbox`，打开 **KernBox** 即可一键启停、导入应用、添加控制中心 **1-RPC 快捷磁贴**，或在 Root 管理器模块页点击 Action 按钮（`action.sh`）快捷暂停/恢复。

---

### 故障排查决策树

```mermaid
flowchart TD
    Q["遇到无法上网 / 控制端离线 / 体检告警"] --> A{"KernBox 首页或 ctl status 显示什么?"}
    A -- "Guard Offline" --> A1["检查 Root 管理器模块是否启用并重启<br/>执行 sandbox_guard ctl status / service.sh"]
    A -- "BlockedBoot / Cert Unpinned / DPC mismatch" --> A2["执行 sandbox_guard ctl bootstrap-pin<br/>同步写出 policy.json 与 broker_auth.json<br/>Shelter/Insular 务必加 --admin &lt;组件名&gt;"]
    A -- "SELinux Denied" --> A3["检查 dmesg avc 拒绝与 sandbox_broker_exec 标签<br/>确认刷新匹配 Root 管理器的专版 ZIP"]
    A -- "BlockedLocked / AckWait 超时" --> B{"检查 TProxy 与共存链"}
    B -- "tproxy core not ready" --> B1["确认外部核心同时监听 TCP+UDP :1537<br/>且 core.pid 进程名与 sandbox_ack.v1.json generation 匹配"]
    B -- "与 box4root 共存异常" --> B2["确认 BOX_LOCAL 顶部已加工作区 UID RETURN<br/>且 bootstrap-pin 已传入 --proxy-skip-prefix BOX_"]
    A -- "State=Open 但 App 仍异常" --> C{"KernBoxVerify 12 项体检有 warn?"}
    C -- "zygisk_disabled=true" --> C1["触发了 2 次开机熔断，检查 ZygiskNext/ReZygisk 并执行 ctl stealth-toggle on"]
    C -- "keymint_rot / adb / accessibility" --> C2["按 FAQ #5 配合 TrickyStore/PIF，验收完关闭 USB 调试与无障碍并卸载 Verify APK"]
```

---

### 3. 我已经在用 `box4root`、Shelter、TrickyStore 或 SuSFS，会冲突吗？

**不会。** KernBox 默认使用 `table 2027` / `pref 2025` / `fwmark 0x1a` / `:1537`（与 `box4root` 的 `table 2024` / `:1536` / `fwmark 0x1000000` 完全正交），支持 Shelter/Insular 通过 `--admin` 无损接管，并与 TrickyStore 自动同步 `target.txt` 与安全补丁级别。完整对照与命令见 [`docs/COEXISTENCE_AND_MIGRATION.md`](COEXISTENCE_AND_MIGRATION.md)。

---

### 4. 为什么默认是 `neutral` 预设？什么时候切换区域预设？

- **安全最小化默认值**：开源版刚刷入时默认使用 `presets/neutral.json`，**不会主动覆写语言、时区与运营商**，避免预设地区与你真实代理出口不一致导致风控矛盾。
- **切换时机**：确认你的本地 TProxy 出口国家后，再从 `presets/` 挑出匹配的预设（如 `jp-docomo`、`us-tmobile`、`uk-ee`、`sg-singtel`、`de-telekom`）执行一次 `ctl preset-apply`。
- **稳态原则**：**一个沙盒长期绑定一个固定区域**，不要高频跨区来回切换 `preset-apply`，也优先使用热冻结暂停而不是反复清数据重装。

---

### 5. `KernBoxVerify.apk` 的 12 项体检可以单独先用吗？出现 `warn` 怎么办？

- **先体检再决定装不装 KernBox**：`KernBoxVerify.apk` 是完全独立、零 Root 依赖的非特权探针包。**在安装 KernBox 之前**，你就可以直接把它装进现有的 Shelter/Insular 工作资料运行一次，看看你当前方案是否暴露了 `TRANSPORT_VPN`、IPv6 泄漏、`/proc/*/maps`、工作资料特征或 `isolatedProcess` Locale 矛盾！
- **常见 `warn` 处理**：
  1. **`keymint_rot_locked` = `warn`**：说明手机 Bootloader 处于解锁状态，硬件密钥认证链需搭配 KernelSU umount / SuSFS、TrickyStore 与 PlayIntegrityFix 处理（属于 TEE 伴侣层职责）。若设备已安装 TrickyStore，KernBox 的 `sync-policies` 会自动同步 `target.txt` 与 `security_patch.txt`。
  2. **`accessibility_risk_clean` = `warn`**：关闭非必要系统无障碍服务即可通过 `appAccessRiskVerdict` 洁净检查。
  3. **`usb_debugging_off` = `warn`**：这是故意设计的真机验收提醒——全部检查确认通过后，**关闭「开发者选项 -> USB 调试」并拔掉数据线**再投入日常使用。
- **为什么验收完必须卸载探针**：日常保留自签名测试包会成为不必要的已安装应用指纹，验收完成后请立即执行 `adb uninstall --user <work_user> com.sandbox.verify`。

---

### 6. 万一刷入后卡开机或遇到异常怎么安全恢复？

- **自动熔断保护（无需手动抢救）**：模块自带 **Two-Strike Bootloop Kill-Switch**。若连续 2 次重启未到达 `sys.boot_completed=1`，`post-fs-data.sh` 会在 Zygote fork 前自动写入 `zygisk_disabled` 并将 `stealth.json` 置为 `"enabled": false`，保底让你正常进入系统。
- **手动临时关闭隐身或回滚模块**：完整恢复与回滚命令见 [`agent-prompts/UPGRADE_AND_ROLLBACK.md`](../agent-prompts/UPGRADE_AND_ROLLBACK.md) 与 [`agent-prompts/DIAGNOSE.md`](../agent-prompts/DIAGNOSE.md)。

---

### 7. 发布页面有 30 个 ZIP，我怎么知道手机该用哪一个？

**不要人工瞎猜。** 把手机连上电脑运行只读冲突探测脚本与选包器即可 100% 精准命中（同时探测 16 KiB 页大小、宿主机代理与 DPC 冲突）：

- Windows：`.\tools\probe_device.ps1 -Out .\dist\device_profile.json`
- macOS / Linux：`sh ./tools/probe_device.sh --out ./dist/device_profile.json`
- 自动选包：`python ./tools/select_variant.py --profile ./dist/device_profile.json --json`

所有变体明细与编译期裁剪标志见 [`VARIANT_MATRIX.md`](../VARIANT_MATRIX.md)。
