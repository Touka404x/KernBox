# 无感升级、OTA 与应急回滚提示词（UPGRADE_AND_ROLLBACK）

包含三个常用场景：
1. **模块 / 代理核无感升级**（支持 30 变体专属 `updateJson` OTA 与 `upgrade_fence` 防漏流围栏）
2. **控制端 APK 升级与 `bootstrap-pin` 签名自检**
3. **应急停用与彻底回滚**（含开机熔断恢复、`uninstall.sh` 清理与 `box4root` `BOX_LOCAL` 还原）

---

## 场景 A：升级模块、切换变体或升级外部代理核（发给电脑 Agent）

> **关于 Root 管理器内 OTA（v1.4.0+）**：每个专版模块的 `module.prop` 指向自身变体专属的 `update-<oem>-<kernel>-<root>.json`（绝不混刷其他 OEM/内核变体）。如需通过电脑 Agent 完成带备份和校验的升级，发送下面这段：

```text
请帮我将手机上的 KernBox 升级（或迁移）到目标新版本/新变体 ZIP，保持工作资料用户不丢失、保留 `stealth.json` / `perf.json` / `policy.json` 配置，并保证升级期间工作区零漏流。

1. 重新运行 `./tools/probe_device.ps1`（或 `.sh`）与 `python ./tools/select_variant.py --profile ./dist/device_profile.json --json`，确认目标 ZIP `<artifact>` 与手机 100% 匹配，并强制校验 SHA-256（来自官方 Release 时可用 `gh attestation verify` 校验 SLSA 溯源）。
2. 在电脑本地临时目录备份当前 `/data/adb/sandbox_guard/{stealth.json,perf.json,policy.json}`（严禁在汇报中回显敏感字段）。
3. 按升级对象执行防漏流流程：
   - **仅升级外部代理核（Mihomo / Sing-box / box4root）**：
     `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl upgrade-begin 90"`
     -> 升级并重启代理核（确认 TCP+UDP `:1537` 就绪并写入新 generation `sandbox_ack.v1.json`）
     -> `adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl upgrade-end"`
   - **升级 KernBox 模块 ZIP**：
     推送 `/data/local/tmp/<artifact>` 后按当前 Root 管理器刷入：
     - KernelSU / KSU Legacy: `ksud module install /data/local/tmp/<artifact>`
     - Magisk: `magisk --install-module /data/local/tmp/<artifact>`
     - APatch: `apd module install /data/local/tmp/<artifact>`
     清理 `/data/local/tmp/<artifact>`。
   - **同步升级 `KernBox.apk`**：
     `adb install -r ./dist/KernBox.apk`（若签名证书变化，必须重新执行一次 `sandbox_guard ctl bootstrap-pin` 保留原有 `--admin`/`--proxy-*` 参数以同步 `caller_cert_sha256` 与 `broker_auth.json`；正式 Release 强制使用固定发布签名，通常无需重绑）。
4. **征求我明确确认后**执行 `adb reboot`。
5. 开机后运行 `ctl variant-info`、`ctl status` 与 `ctl stealth-status`，确认新版本与变体已上线、`State == Open`、`stealth_boot_tries == 0`、`zygisk_disabled == false`，且工作资料与主空间网络均正常。
```

---

## 场景 B：开机卡顿 / 一键紧急停用与彻底回滚

KernBox 内置 **2 次连续开机未完成自动写入 `zygisk_disabled` 熔断保护**、Root 管理器内 Action 按钮（`action.sh` 一键暂停/恢复）以及 `uninstall.sh`（自动还原休眠应用并清理 `SBW_*` 规则）。

```text
请帮我紧急停用或彻底回滚手机上的 KernBox，恢复常规网络放行，同时保留工作资料应用数据与 User 0 主空间网络：

### 方案 1：仅关闭 Zygisk 隐身钩子（保留守护与网络隔离）
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl stealth-toggle off"
# 若需重启后也保持禁用 Zygisk 组件：
adb shell su -c "touch /data/adb/modules/sandbox_guard/zygisk_disabled && chmod 0644 /data/adb/modules/sandbox_guard/zygisk_disabled"

### 方案 2：临时停用整个 KernBox 模块（不清工作资料数据）
adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl pause-sandbox || true"
adb shell su -c "sh /data/adb/modules/sandbox_guard/service.sh stop || true"
adb shell su -c "touch /data/adb/modules/sandbox_guard/disable"
# 若此前与 box4root 共存并修改过 BOX_LOCAL：
# 从 BOX_LOCAL (v4/v6) 移除 `-m owner --uid-owner <uid_start>-<uid_end> -j RETURN`，
# 按需将 `*.kernbox.bak` 还原为原配置文件。
# 征求确认后执行：adb reboot

### 方案 3：安全模式 / 彻底卸载与清理
1. 开机按物理音量键触发 Root 管理器安全模式，或在管理器中点击卸载模块（下次启动自动执行 `uninstall.sh` 还原休眠应用并清理 `SBW_*` 防火墙链与 `pref 2025` / `table 2027` 策略路由）。
2. 如在 TWRP / ADB Root 下手工清理：
   `sh /data/adb/modules/sandbox_guard/uninstall.sh || true`
   `rm -rf /data/adb/modules/sandbox_guard /data/adb/modules_update/sandbox_guard`
   （如需日后重装保留配置可保留 `/data/adb/sandbox_guard/*.json`，否则一并删除）。
```
