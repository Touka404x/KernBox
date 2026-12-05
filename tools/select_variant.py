#!/usr/bin/env python3
"""Deterministic variant selector mapping an anonymized device_profile.json to the optimal build."""

import argparse
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Tuple


SUPPORTED_OEMS = ("hyperos", "oplus", "oneui", "aosp", "generic")
SUPPORTED_KERNELS = ("k510", "k419")
SUPPORTED_ROOTS = ("ksu", "ksu_legacy", "magisk", "apatch")
MATRIX_KERNEL_ROOTS = {
    "k510": ("ksu", "magisk", "apatch"),
    "k419": ("ksu_legacy", "magisk", "apatch"),
}
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_DPC_COMPONENT = "com.sandbox.controller/.SandboxAdminReceiver"
VALID_ZYGISK_PROVIDERS = ("zygisknext", "rezygisk", "magisk_builtin", "none")
VALID_MANGLE_PREFIXES = ("BOX_", "CLASH_", "MIHOMO_", "SINGBOX_")


def read_default_version() -> str:
    version_file = REPO_ROOT / "VERSION"
    try:
        text = version_file.read_text(encoding="utf-8").strip()
        if text:
            return text
    except OSError:
        pass
    return "1.4.0"


DEFAULT_VERSION = read_default_version()
CUSTOM_AOSP_FLAVOR_TOKENS = (
    "lineage",
    "graphene",
    "calyx",
    "crdroid",
    "aosp",
    "evolution",
    "pixelexperience",
    "pixelos",
    "paranoid",
)
PIXEL_FLAVOR_TOKENS = ("pixel", "panther", "cheetah", "husky", "shiba", "oriole", "raven", "komodo", "tokay")


def parse_kernel_tuple(profile: Dict[str, Any]) -> Tuple[int, int]:
    maj = profile.get("kernel_major")
    min_v = profile.get("kernel_minor")
    if isinstance(maj, int) and isinstance(min_v, int) and maj > 0:
        return maj, min_v
    krel = str(profile.get("kernel_release") or "")
    m = re.match(r"^(\d+)\.(\d+)", krel.strip())
    if m:
        return int(m.group(1)), int(m.group(2))
    return 0, 0


def parse_semver_tuple(ver_str: str) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"v?(\d+)\.(\d+)(?:\.(\d+))?", str(ver_str or ""))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def determine_oem(profile: Dict[str, Any]) -> Tuple[str, str]:
    brand = str(profile.get("brand") or "").strip().lower()
    mfg = str(profile.get("manufacturer") or "").strip().lower()
    sigs = profile.get("oem_signals") or {}
    miui = str(sigs.get("miui_ui_version") or "").strip()
    hyperos = str(sigs.get("hyperos_version") or "").strip()
    oplusrom = str(sigs.get("oplusrom") or "").strip()
    oneui = str(sigs.get("oneui") or "").strip()
    flavor = str(sigs.get("build_flavor") or "").strip().lower()

    has_oem_ui = bool(miui or hyperos or oplusrom or oneui)
    if not has_oem_ui and any(tok in flavor for tok in CUSTOM_AOSP_FLAVOR_TOKENS):
        return "aosp", "Detected custom AOSP-based ROM without proprietary OEM skin; using oem_aosp."

    if miui or hyperos or brand in ("xiaomi", "redmi", "poco") or mfg in ("xiaomi",):
        return "hyperos", "Detected Xiaomi/HyperOS/MIUI ROM signals; using oem_hyperos (MIUI hide-app + Millet + clone exclusions)."
    if oplusrom or brand in ("oneplus", "oppo", "realme") or mfg in ("oneplus", "oppo", "realme"):
        return "oplus", "Detected ColorOS/OxygenOS/RealmeUI signals; using oem_oplus (Hans freezer + multi-app clone 999)."
    if oneui or brand in ("samsung",) or mfg in ("samsung",):
        return "oneui", "Detected Samsung One UI signals; using oem_oneui (Dual Messenger/Secure Folder clone protections)."
    if brand in ("google",) or mfg in ("google",) or any(tok in flavor for tok in PIXEL_FLAVOR_TOKENS):
        return "aosp", "Detected Pixel / pure AOSP-based ROM; using oem_aosp (minimal lean profile)."
    return "generic", "No specialized OEM skin detected; falling back to oem_generic (safe conservative compatibility)."


def determine_kernel(profile: Dict[str, Any]) -> Tuple[str, str]:
    maj, min_v = parse_kernel_tuple(profile)
    cg2 = bool(profile.get("cgroup_v2_freeze"))
    if (maj, min_v) >= (5, 10) and cg2:
        return "k510", f"Kernel {maj}.{min_v} >= 5.10 with cgroup v2 freezer active -> fast k510 tier (openat2 + pidfd + cgroup v2 freeze + process_madvise)."
    if (maj, min_v) >= (5, 10) and not cg2:
        return "k419", f"Kernel {maj}.{min_v} >= 5.10 lacks active cgroup v2 freezer -> falling back safely to k419 compat tier."
    if maj > 0:
        return "k419", f"Kernel {maj}.{min_v} < 5.10 -> using k419 compat tier (openat O_NOFOLLOW walk + cgroup v1 freezer fallback)."
    return "k419", "Kernel version undetermined; conservatively selecting k419 compat tier."


def determine_root_and_tier(profile: Dict[str, Any], kernel: str) -> Tuple[str, Optional[str], str, Optional[str]]:
    raw_root = str(profile.get("root_manager") or "").strip().lower()
    raw_ver = str(profile.get("root_version") or "").strip()

    if raw_root in ("", "none", "unknown"):
        if profile.get("root_access_denied"):
            return (
                kernel,
                None,
                "ADB shell su permission was denied by your root manager: grant Shell (com.android.shell) root access in KernelSU / Magisk / APatch Manager and re-run probe_device.",
                None,
            )
        return kernel, None, "No supported root manager (KernelSU / Magisk / APatch) detected via ADB.", None
    if raw_root == "ksu_legacy":
        warn = None
        if kernel != "k419":
            warn = f"Explicit ksu_legacy root requires the k419 compat matrix tier (downgrading {kernel} -> k419)."
            kernel = "k419"
        return kernel, "ksu_legacy", "Explicit ksu_legacy root profile mapped to k419/ksu_legacy.", warn
    if raw_root in ("ksu", "kernelsu"):
        ver = parse_semver_tuple(raw_ver)
        is_legacy_ver = ver is not None and (ver[0], ver[1]) < (0, 9)
        if ver is None:
            cm = re.search(r"\b(\d{4,6})\b", raw_ver)
            if cm and int(cm.group(1)) < 11400:
                is_legacy_ver = True
        if is_legacy_ver:
            warn = None
            if kernel != "k419":
                warn = f"Legacy KernelSU {raw_ver} (< 0.9 / versionCode < 11400) maps to k419/ksu_legacy release artifact."
                kernel = "k419"
            return kernel, "ksu_legacy", f"KernelSU ({raw_ver}) mapped to k419/ksu_legacy.", warn
        if kernel == "k419":
            return kernel, "ksu_legacy", f"KernelSU ({raw_ver or 'compat'}) on k419 mapped to ksu_legacy.", None
        return kernel, "ksu", f"KernelSU ({raw_ver or 'modern'}) on {kernel} mapped to ksu.", None
    if raw_root == "magisk":
        return kernel, "magisk", f"Magisk ({raw_ver or 'detected'}) mapped to {kernel}/magisk.", None
    if raw_root == "apatch":
        return kernel, "apatch", f"APatch ({raw_ver or 'detected'}) mapped to {kernel}/apatch.", None
    return kernel, None, f"Unsupported root manager {raw_root!r}; expected one of ksu, ksu_legacy, magisk, apatch.", None


def install_command_for_root(root: str, artifact: str) -> str:
    remote = f"/data/local/tmp/{artifact}"
    if root in ("ksu", "ksu_legacy"):
        return f'adb push "{artifact}" {remote} && adb shell su -c "ksud module install {remote}"'
    if root == "magisk":
        return f'adb push "{artifact}" {remote} && adb shell su -c "magisk --install-module {remote}"'
    if root == "apatch":
        return f'adb push "{artifact}" {remote} && adb shell su -c "apd module install {remote}"'
    return f"adb push {artifact} {remote}"


def _describe_dpc_owner(component: str) -> str:
    low = component.lower()
    if "shelter" in low:
        return "Shelter"
    if "island.fdroid" in low:
        return "Insular"
    if "island" in low:
        return "Island"
    return "non-default DPC"


def select_variant(profile: Dict[str, Any], version: Optional[str] = None, preset: Optional[str] = None) -> Dict[str, Any]:
    resolved_version = version if version is not None else read_default_version()
    errors: List[str] = []
    warnings: List[str] = []
    reasons: List[str] = []
    recommended_bootstrap_pin_args: List[str] = []
    collisions: List[str] = []
    conflict_notes: List[str] = []

    abi = str(profile.get("cpu_abi") or "").strip().lower()
    if abi != "arm64-v8a":
        errors.append(f"Unsupported CPU ABI {abi!r}: KernBox only supports arm64-v8a devices.")

    sdk = int(profile.get("android_sdk") or 0)
    if sdk <= 0:
        errors.append("Missing android_sdk in device profile (Android 12 / API 31+ required).")
    elif sdk < 31:
        errors.append(f"Unsupported Android SDK {sdk} (Android {profile.get('android_release') or '?'}): API 31+ (Android 12+) is required.")

    raw_page_size = profile.get("page_size_bytes")
    page_size_bytes = int(raw_page_size) if isinstance(raw_page_size, int) and not isinstance(raw_page_size, bool) and raw_page_size > 0 else 0
    if page_size_bytes == 16384:
        reasons.append("16 KiB page size (16384 B) detected: KernBox v1.4.0+ ARM64 ELF binaries are 16 KiB PT_LOAD aligned.")
        warnings.append(
            "16 KiB page size (16384 B) detected: KernBox ARM64 binaries are 16 KiB page-size ready, "
            "but verify your external TProxy core (mihomo/sing-box) and Zygisk provider also support 16 KiB pages."
        )

    oem, oem_reason = determine_oem(profile)
    reasons.append(oem_reason)

    kernel, kernel_reason = determine_kernel(profile)
    reasons.append(kernel_reason)

    kernel, root, root_reason, tier_warn = determine_root_and_tier(profile, kernel)
    if tier_warn:
        warnings.append(tier_warn)
    if root is None:
        errors.append(root_reason)
    else:
        reasons.append(root_reason)
        allowed_roots = MATRIX_KERNEL_ROOTS.get(kernel, ())
        if root not in allowed_roots:
            errors.append(f"Unsupported combination ({kernel}, {root}); expected root in {allowed_roots}.")

    zygisk_provider = str(profile.get("zygisk_provider") or "").strip().lower()
    zygisk_detected = bool(profile.get("zygisk_detected", False))
    if not zygisk_detected:
        if root == "magisk":
            warnings.append("Zygisk is NOT active in Magisk: enable 'Zygisk' in Magisk Settings and reboot so SystemServer/Phone stealth works.")
        else:
            warnings.append(f"Zygisk module (ZygiskNext / ReZygisk) NOT detected alongside {root or 'root'}: install ZygiskNext or ReZygisk before expecting SystemServer/Phone stealth.")
    elif zygisk_provider in ("zygisknext", "rezygisk", "magisk_builtin"):
        reasons.append(f"Zygisk provider detected: {zygisk_provider}.")
        if root in ("ksu", "ksu_legacy", "apatch") and zygisk_provider == "magisk_builtin":
            warnings.append(
                f"Zygisk provider reports 'magisk_builtin' alongside {root}: install ZygiskNext or ReZygisk for reliable injection."
            )
    elif zygisk_provider == "none":
        warnings.append("zygisk_provider reports 'none': confirm ZygiskNext, ReZygisk, or Magisk built-in Zygisk is active.")

    if "tproxy_capable" in profile and not profile.get("tproxy_capable"):
        warnings.append("TProxy netfilter target not confirmed in /proc/net/ip_tables_targets; verify kernel CONFIG_NETFILTER_XT_TARGET_TPROXY or use a TProxy-capable kernel.")

    work_users = profile.get("work_profile_users") or []
    work_user = int(work_users[0]) if work_users else 10
    if not work_users:
        warnings.append("No active Work Profile user detected yet; provision User 10 via ADB (pm create-user --profileOf 0 --managed KernBox) or Shelter/Insular before activating guard rules.")

    work_profile_dpc = str(profile.get("work_profile_dpc") or "").strip()
    non_default_dpc = ""
    if work_profile_dpc and work_profile_dpc != DEFAULT_DPC_COMPONENT:
        non_default_dpc = work_profile_dpc
        recommended_bootstrap_pin_args.extend(["--admin", work_profile_dpc])
        dpc_label = _describe_dpc_owner(work_profile_dpc)
        warnings.append(
            f"Work Profile DPC is owned by {dpc_label} ({work_profile_dpc}): pass --admin {work_profile_dpc} "
            "to `sandbox_guard ctl bootstrap-pin` so WorkDPCMatches succeeds without 'device_policy owner check failed'."
        )
        conflict_notes.append(f"Non-default Work Profile DPC owner ({dpc_label}): {work_profile_dpc}")

    readiness = profile.get("real_device_readiness")
    if not isinstance(readiness, dict):
        readiness = {}

    trickystore_detected = (
        bool(profile.get("trickystore_detected"))
        if "trickystore_detected" in profile
        else bool(readiness.get("trickystore_detected"))
    )
    susfs_detected = (
        bool(profile.get("susfs_detected"))
        if "susfs_detected" in profile
        else bool(readiness.get("susfs_detected"))
    )
    shamiko_detected = (
        bool(profile.get("shamiko_detected"))
        if "shamiko_detected" in profile
        else bool(readiness.get("shamiko_detected"))
    )

    if trickystore_detected:
        reasons.append("TrickyStore detected: KernBox sync-policies will auto-sync Work Profile packages to target.txt.")
    if susfs_detected:
        reasons.append("SuSFS detected: kernel-level mount hiding pairs cleanly with KernBox memfd /proc/maps hygiene.")
    if shamiko_detected:
        reasons.append("Shamiko detected: keep com.sandbox.controller exempt from socket blocking so ctrl.sock stays reachable.")

    if not preset:
        warnings.append(
            "Default 'neutral' config leaves spoof_carrier=false and spoof_device_region=false; "
            "pass --preset <name> (e.g. jp-docomo, us-tmobile, uk-ee, sg-singtel, de-telekom) "
            "or run `ctl preset-apply` to align carrier/locale/timezone with your proxy exit country."
        )
    vb_state = str(readiness.get("bootloader_verified_state") or "").strip().lower()
    flash_locked = str(readiness.get("bootloader_flash_locked") or "").strip()
    if ((vb_state and vb_state != "green") or flash_locked == "0") and not trickystore_detected:
        warnings.append(
            "Unlocked bootloader detected without TrickyStore: hardware KeyMint RootOfTrust attestation "
            "will still reveal unlocked state unless paired with TrickyStore (+ PlayIntegrityFix)."
        )
    has_root_hider = susfs_detected or shamiko_detected or bool(readiness.get("root_hider_detected"))
    root_hider_explicitly_false = (
        readiness.get("root_hider_detected") is False
        or (
            "susfs_detected" in profile
            and "shamiko_detected" in profile
            and not has_root_hider
        )
    )
    if root == "magisk" and not has_root_hider and root_hider_explicitly_false:
        warnings.append(
            "Magisk detected without Shamiko / Zygisk Assistant / SuSFS: enable Enforce DenyList "
            "(or install Shamiko) so /proc/self/mountinfo and su paths stay hidden."
        )
    if readiness.get("adb_enabled") is True:
        warnings.append(
            "USB Debugging (adb_enabled=1) is active: turn off USB Debugging after installation and "
            "verification so apps inspecting Settings.Global.ADB_ENABLED see a retail device."
        )
    if readiness.get("accessibility_services_active") is True:
        warnings.append(
            "Active Android Accessibility Service(s) detected: non-essential accessibility services "
            "can trigger Play Integrity appAccessRiskVerdict; disable them before sensitive use."
        )

    conflicts = profile.get("conflicts")
    if not isinstance(conflicts, dict):
        conflicts = {}
    proxy_dirs = [
        str(d).rstrip("/").split("/")[-1]
        for d in (conflicts.get("proxy_dirs") or [])
        if str(d).strip()
    ]
    proxy_modules = [
        str(m).strip()
        for m in (conflicts.get("proxy_modules") or [])
        if str(m).strip()
    ]
    raw_prefix = str(conflicts.get("host_proxy_mangle_prefix") or "").strip().upper()
    host_mangle_prefix = raw_prefix if raw_prefix in VALID_MANGLE_PREFIXES else ""
    existing_guard = bool(profile.get("existing_guard_installed"))

    is_box4root = (
        host_mangle_prefix == "BOX_"
        or any(d in ("box", "box_bll") for d in proxy_dirs)
        or any("box" in m.lower() and "sandbox" not in m.lower() for m in proxy_modules)
    )
    uses_singbox_only = (
        (
            any("sing-box" in d.lower() or "singbox" in d.lower() for d in proxy_dirs)
            or any("sing" in m.lower() for m in proxy_modules)
        )
        and not any(d in ("mihomo", "clash") for d in proxy_dirs)
    )

    coexistence_mode = "standalone"
    if is_box4root:
        coexistence_mode = "box4root"
        box_cfg = "/data/adb/box/sing-box/config.json" if uses_singbox_only else "/data/adb/box/mihomo/config.yaml"
        recommended_bootstrap_pin_args.extend([
            "--proxy-dir", "/data/adb/box/run",
            "--proxy-config", box_cfg,
            "--proxy-pid", "/data/adb/box/run/box.pid",
            "--proxy-ack", "/data/adb/box/run/sandbox_ack.v1.json",
            "--proxy-skip-prefix", "BOX_",
        ])
        warnings.append(
            "Host proxy box4root detected (BOX_ chain / /data/adb/box): use adapters/box4root/ for zero-conflict coexistence "
            "(User 0 stays on table 2024:1536, Work Profile uses table 2027:1537) and pass the recommended --proxy-* flags to bootstrap-pin."
        )
        conflict_notes.append("Coexistence with box4root: use adapters/box4root/ with --proxy-skip-prefix BOX_.")
    elif host_mangle_prefix:
        coexistence_mode = "host_proxy"
        recommended_bootstrap_pin_args.extend(["--proxy-skip-prefix", host_mangle_prefix])
        warnings.append(
            f"Host proxy mangle chain prefix {host_mangle_prefix} detected: pass --proxy-skip-prefix {host_mangle_prefix} "
            "to bootstrap-pin and add a Work Profile UID RETURN rule at the top of the host proxy chain."
        )
        conflict_notes.append(f"Host proxy mangle prefix detected: {host_mangle_prefix}.")
    elif any(d != "sandbox_proxy" for d in proxy_dirs) or proxy_modules:
        coexistence_mode = "host_proxy"
        warnings.append(
            f"Existing host proxy artifacts detected (dirs={proxy_dirs or 'none'}, modules={proxy_modules or 'none'}): "
            "verify host mangle chains do not capture Work Profile UIDs before activating sandbox_guard."
        )
        conflict_notes.append("Existing host proxy directories or modules detected.")

    if bool(conflicts.get("tproxy_port_1537_in_use")):
        if not existing_guard:
            collisions.append("tproxy_port_1537")
            recommended_bootstrap_pin_args.extend(["--tproxy-port", "1538"])
            warnings.append(
                "TProxy port 1537 (0x0601) is already in use: pass an alternate --tproxy-port (e.g. --tproxy-port 1538) "
                "to bootstrap-pin and configure your sandbox-tproxy inbound to match."
            )
        else:
            conflict_notes.append("Port 1537 is in use alongside an existing KernBox install.")

    if bool(conflicts.get("fwmark_0x1a")):
        if not existing_guard:
            collisions.append("fwmark_0x1a")
            recommended_bootstrap_pin_args.extend(["--tproxy-mark", "0x1b"])
            warnings.append(
                "Netfilter fwmark 0x1a (26) is already in use: pass an alternate --tproxy-mark (e.g. --tproxy-mark 0x1b; "
                "avoid forbidden marks 0x14 and 0x19) to bootstrap-pin."
            )
        else:
            conflict_notes.append("fwmark 0x1a is present alongside an existing KernBox install.")

    if bool(conflicts.get("ip_rule_pref_2025")):
        if not existing_guard:
            collisions.append("ip_rule_pref_2025")
            warnings.append(
                "Policy routing priority 2025 (ip -4 rule show) is already occupied: inspect existing host ip rules "
                "to avoid priority conflicts with sandbox_guard."
            )
        else:
            conflict_notes.append("ip rule pref 2025 is present alongside an existing KernBox install.")

    if bool(conflicts.get("route_table_2027")):
        if not existing_guard:
            collisions.append("route_table_2027")
            warnings.append(
                "Routing table 2027 is already populated (ip -4 route show table 2027): verify no third-party proxy "
                "owns table 2027 before starting sandbox_guard."
            )
        else:
            conflict_notes.append("Route table 2027 is present alongside an existing KernBox install.")

    conflict_summary: Dict[str, Any] = {
        "has_conflicts": bool(collisions) or bool(non_default_dpc) or coexistence_mode != "standalone",
        "coexistence_mode": coexistence_mode,
        "proxy_dirs": proxy_dirs,
        "proxy_modules": proxy_modules,
        "host_proxy_mangle_prefix": host_mangle_prefix,
        "non_default_dpc": non_default_dpc,
        "page_size_bytes": page_size_bytes,
        "page_size_16k": page_size_bytes == 16384,
        "collisions": collisions,
        "notes": conflict_notes,
    }

    artifact = f"KernBox-{oem}-{kernel}-{root}-arm64.zip" if (not errors and root) else None

    result: Dict[str, Any] = {
        "ok": len(errors) == 0,
        "oem": oem,
        "kernel": kernel,
        "root": root,
        "version": resolved_version,
        "artifact": artifact,
        "target_work_user": work_user,
        "reasons": reasons,
        "warnings": warnings,
        "errors": errors,
        "conflict_summary": conflict_summary,
        "recommended_bootstrap_pin_args": recommended_bootstrap_pin_args,
        "commands": {},
    }
    if artifact:
        pin_tail = (" " + " ".join(recommended_bootstrap_pin_args)) if recommended_bootstrap_pin_args else ""
        cmds = {
            "install": install_command_for_root(root, artifact),
            "reboot": "adb reboot",
            "bootstrap_pin": f'adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl bootstrap-pin{pin_tail}"',
            "status_check": 'adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl variant-info && /data/adb/sandbox_guard/sandbox_guard ctl status && /data/adb/sandbox_guard/sandbox_guard ctl stealth-status"',
            "verify_install": f'adb install -r --user {work_user} KernBoxVerify.apk && adb shell am instrument --user {work_user} -w com.sandbox.verify/com.sandbox.verify.NetworkProbe',
            "verify_cleanup": f"adb uninstall --user {work_user} com.sandbox.verify",
        }
        if preset:
            preset_name = preset if preset.endswith(".json") else f"{preset}.json"
            cmds["preset_apply"] = (
                f'adb push "presets/{preset_name}" "/data/local/tmp/{preset_name}" && '
                f'adb shell su -c "/data/adb/sandbox_guard/sandbox_guard ctl preset-apply /data/local/tmp/{preset_name}"'
            )
        result["commands"] = cmds
    return result


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Select optimal KernBox variant from device_profile.json")
    p.add_argument("--profile", required=True, help="Path to device_profile.json (or '-' for stdin)")
    p.add_argument("--version", default=None, help="Release version tag (defaults to root VERSION file)")
    p.add_argument("--preset", help="Optional preset name under presets/ (e.g. jp-docomo, us-tmobile)")
    p.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = p.parse_args(argv)

    raw = sys.stdin.read() if args.profile == "-" else pathlib.Path(args.profile).read_text(encoding="utf-8")
    profile = json.loads(raw)
    res = select_variant(profile, version=args.version, preset=args.preset)

    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if not res["ok"]:
            print("SELECTION FAILED:", file=sys.stderr)
            for err in res["errors"]:
                print(f"  [ERROR] {err}", file=sys.stderr)
            for warn in res["warnings"]:
                print(f"  [WARN]  {warn}", file=sys.stderr)
            return 2
        print(f"SELECTED VARIANT : {res['artifact']}")
        print(f"PROFILE TUPLE    : oem={res['oem']} kernel={res['kernel']} root={res['root']} work_user={res['target_work_user']} version={res['version']}")
        for r in res["reasons"]:
            print(f"  - {r}")
        cs = res["conflict_summary"]
        if cs["has_conflicts"] or cs["page_size_16k"]:
            print(
                f"CONFLICT SUMMARY : mode={cs['coexistence_mode']} "
                f"dpc={cs['non_default_dpc'] or 'default'} "
                f"collisions={','.join(cs['collisions']) or 'none'} "
                f"page_size={cs['page_size_bytes'] or 'unknown'}"
            )
        if res["recommended_bootstrap_pin_args"]:
            print(f"BOOTSTRAP-PIN    : {' '.join(res['recommended_bootstrap_pin_args'])}")
        for w in res["warnings"]:
            print(f"  [WARN] {w}")
        print("\nNEXT COMMANDS:")
        for label, cmd in res["commands"].items():
            print(f"  {label}: {cmd}")

    return 0 if res["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
