import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build_matrix as bm
import select_variant as sv


def base_profile(**overrides):
    p = {
        "schema_version": 1,
        "manufacturer": "Google",
        "brand": "google",
        "android_sdk": 35,
        "android_release": "15",
        "cpu_abi": "arm64-v8a",
        "kernel_release": "6.1.75-android14-11",
        "kernel_major": 6,
        "kernel_minor": 1,
        "oem_signals": {
            "miui_ui_version": "",
            "hyperos_version": "",
            "oplusrom": "",
            "oneui": "",
            "build_flavor": "husky-user",
        },
        "root_manager": "ksu",
        "root_version": "0.9.5",
        "zygisk_detected": True,
        "cgroup_v2_freeze": True,
        "tproxy_capable": True,
        "work_profile_users": [10],
        "existing_guard_installed": False,
    }
    for k, v in overrides.items():
        if k == "oem_signals":
            p["oem_signals"].update(v)
        else:
            p[k] = v
    return p


class SelectVariantTests(unittest.TestCase):
    def test_hyperos_k510_ksu(self):
        p = base_profile(
            manufacturer="Xiaomi", brand="Redmi",
            oem_signals={"hyperos_version": "OS1.0", "build_flavor": "corot-user"},
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["artifact"], "KernBox-hyperos-k510-ksu-arm64.zip")

    def test_miui_poco_k419_ksu_legacy(self):
        p = base_profile(
            manufacturer="Xiaomi", brand="POCO",
            android_sdk=31, android_release="12",
            kernel_release="4.19.157-perf", kernel_major=4, kernel_minor=19,
            cgroup_v2_freeze=False,
            oem_signals={"miui_ui_version": "V130", "build_flavor": "alioth-user"},
            root_manager="ksu", root_version="0.8.1",
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["artifact"], "KernBox-hyperos-k419-ksu_legacy-arm64.zip")

    def test_custom_aosp_rom_on_xiaomi_hardware_selects_aosp(self):
        p = base_profile(
            manufacturer="Xiaomi", brand="Xiaomi",
            oem_signals={"miui_ui_version": "", "hyperos_version": "", "build_flavor": "lineage_munch-userdebug"},
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["oem"], "aosp")
        self.assertEqual(r["artifact"], "KernBox-aosp-k510-ksu-arm64.zip")

    def test_oplus_oneplus_k510_apatch(self):
        p = base_profile(
            manufacturer="OnePlus", brand="OnePlus",
            oem_signals={"oplusrom": "V14.1.0", "build_flavor": "waffle-user"},
            root_manager="apatch", root_version="10763",
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["artifact"], "KernBox-oplus-k510-apatch-arm64.zip")
        self.assertIn("apd module install", r["commands"]["install"])

    def test_oplus_oppo_k419_magisk(self):
        p = base_profile(
            manufacturer="OPPO", brand="OPPO",
            kernel_release="5.4.210", kernel_major=5, kernel_minor=4,
            cgroup_v2_freeze=False,
            oem_signals={"oplusrom": "V13.1"},
            root_manager="magisk", root_version="27.0:MAGISK",
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["artifact"], "KernBox-oplus-k419-magisk-arm64.zip")
        self.assertIn("magisk --install-module", r["commands"]["install"])

    def test_oneui_samsung_k510_magisk(self):
        p = base_profile(
            manufacturer="samsung", brand="samsung",
            oem_signals={"oneui": "60101", "build_flavor": "dm3q-user"},
            root_manager="magisk",
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["artifact"], "KernBox-oneui-k510-magisk-arm64.zip")

    def test_aosp_pixel_k510_ksu(self):
        p = base_profile()
        r = sv.select_variant(p, preset="jp-docomo")
        self.assertTrue(r["ok"])
        self.assertEqual(r["artifact"], "KernBox-aosp-k510-ksu-arm64.zip")
        self.assertIn("preset-apply", r["commands"]["preset_apply"])

    def test_aosp_lineage_flavor_detection(self):
        p = base_profile(
            manufacturer="Motorola", brand="motorola",
            oem_signals={"build_flavor": "lineage_devon-userdebug"},
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["oem"], "aosp")

    def test_unknown_oem_falls_back_to_generic(self):
        p = base_profile(
            manufacturer="Nothing", brand="Nothing",
            oem_signals={"build_flavor": "Tetris-user"},
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["oem"], "generic")
        self.assertEqual(r["artifact"], "KernBox-generic-k510-ksu-arm64.zip")

    def test_510_without_cgroupv2_uses_k419_compat(self):
        p = base_profile(
            kernel_release="5.10.168", kernel_major=5, kernel_minor=10,
            cgroup_v2_freeze=False,
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["kernel"], "k419")
        self.assertEqual(r["root"], "ksu_legacy")

    def test_ksu_sub_09_on_k510_maps_to_valid_k419_ksu_legacy_matrix_artifact(self):
        p = base_profile(root_manager="ksu", root_version="0.7.6")
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertEqual(r["kernel"], "k419")
        self.assertEqual(r["root"], "ksu_legacy")
        self.assertEqual(r["artifact"], "KernBox-aosp-k419-ksu_legacy-arm64.zip")

    def test_all_valid_selections_match_build_matrix(self):
        matrix_set = {
            f"KernBox-{oem}-{kernel}-{root}-arm64.zip"
            for oem in bm.OEMS
            for kernel, roots in bm.KERNEL_ROOT_PAIRS
            for root in roots
        }
        self.assertEqual(len(matrix_set), 30)
        for brand, sigs in [
            ("Xiaomi", {"hyperos_version": "OS2"}),
            ("Google", {}),
            ("OnePlus", {"oplusrom": "V14"}),
            ("samsung", {"oneui": "60101"}),
            ("Nothing", {}),
        ]:
            for cg2 in (True, False):
                for rmgr, rver in (("ksu", "1.0.2"), ("ksu", "0.7.6"), ("magisk", "27.0"), ("apatch", "10763")):
                    p = base_profile(
                        brand=brand, manufacturer=brand,
                        oem_signals=sigs, cgroup_v2_freeze=cg2,
                        root_manager=rmgr, root_version=rver,
                    )
                    r = sv.select_variant(p)
                    self.assertTrue(r["ok"], r)
                    self.assertIn(r["artifact"], matrix_set)

    def test_reject_non_arm64(self):
        p = base_profile(cpu_abi="armeabi-v7a")
        r = sv.select_variant(p)
        self.assertFalse(r["ok"])
        self.assertIsNone(r["artifact"])
        self.assertTrue(any("arm64-v8a" in e for e in r["errors"]))

    def test_reject_sdk_below_31(self):
        p = base_profile(android_sdk=30, android_release="11")
        r = sv.select_variant(p)
        self.assertFalse(r["ok"])
        self.assertTrue(any("API 31+" in e for e in r["errors"]))

    def test_reject_missing_root(self):
        p = base_profile(root_manager="none")
        r = sv.select_variant(p)
        self.assertFalse(r["ok"])
        self.assertTrue(any("root manager" in e.lower() for e in r["errors"]))

    def test_missing_zygisk_emits_warning_not_error(self):
        p = base_profile(zygisk_detected=False)
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertTrue(any("ZygiskNext" in w for w in r["warnings"]))

    def test_missing_tproxy_emits_warning(self):
        p = base_profile(tproxy_capable=False)
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        self.assertTrue(any("TProxy" in w for w in r["warnings"]))

    def test_readiness_warnings_for_unlocked_bl_magisk_adb_and_neutral_preset(self):
        p = base_profile(
            root_manager="magisk",
            root_version="27.0:MAGISK",
            real_device_readiness={
                "bootloader_verified_state": "orange",
                "bootloader_flash_locked": "0",
                "build_tags": "release-keys",
                "adb_enabled": True,
                "accessibility_services_active": True,
                "trickystore_detected": False,
                "pif_detected": False,
                "root_hider_detected": False,
            },
        )
        r = sv.select_variant(p)
        self.assertTrue(r["ok"])
        joined = "\n".join(r["warnings"])
        self.assertIn("neutral", joined)
        self.assertIn("TrickyStore", joined)
        self.assertIn("Shamiko", joined)
        self.assertIn("USB Debugging", joined)
        self.assertIn("appAccessRiskVerdict", joined)

    def test_readiness_clean_with_preset_locked_and_companions_no_warnings(self):
        p = base_profile(
            real_device_readiness={
                "bootloader_verified_state": "green",
                "bootloader_flash_locked": "1",
                "build_tags": "release-keys",
                "adb_enabled": False,
                "accessibility_services_active": False,
                "trickystore_detected": True,
                "pif_detected": True,
                "root_hider_detected": True,
            },
        )
        r = sv.select_variant(p, preset="jp-docomo")
        self.assertTrue(r["ok"])
        self.assertEqual(r["warnings"], [])
        self.assertEqual(r["commands"]["verify_cleanup"], "adb uninstall --user 10 com.sandbox.verify")

    def test_android16_pixel_magisk_k510_and_generic_k419_apatch(self):
        p_pixel = base_profile(
            brand="Google",
            manufacturer="Google",
            android_sdk=36,
            android_release="16",
            root_manager="magisk",
            root_version="28.1:MAGISK",
            cgroup_v2_freeze=True,
        )
        r_pixel = sv.select_variant(p_pixel)
        self.assertTrue(r_pixel["ok"])
        self.assertEqual(r_pixel["artifact"], "KernBox-aosp-k510-magisk-arm64.zip")

        p_gen = base_profile(
            brand="Sony",
            manufacturer="Sony",
            oem_signals={"build_flavor": "xq_dq72-user"},
            android_sdk=35,
            android_release="15",
            root_manager="apatch",
            root_version="10888",
            cgroup_v2_freeze=False,
        )
        r_gen = sv.select_variant(p_gen)
        self.assertTrue(r_gen["ok"])
        self.assertEqual(r_gen["artifact"], "KernBox-generic-k419-apatch-arm64.zip")

    def test_numeric_ksu_version_code_and_root_denied_message(self):
        p_legacy = base_profile(root_manager="ksu", root_version="11200")
        r_leg = sv.select_variant(p_legacy)
        self.assertTrue(r_leg["ok"])
        self.assertEqual(r_leg["kernel"], "k419")
        self.assertEqual(r_leg["root"], "ksu_legacy")

        p_mod = base_profile(root_manager="ksu", root_version="11986")
        r_mod = sv.select_variant(p_mod)
        self.assertTrue(r_mod["ok"])
        self.assertEqual(r_mod["kernel"], "k510")
        self.assertEqual(r_mod["root"], "ksu")

        p_denied = base_profile(root_manager="none", root_version="", root_access_denied=True)
        r_den = sv.select_variant(p_denied)
        self.assertFalse(r_den["ok"])
        self.assertTrue(any("com.android.shell" in e for e in r_den["errors"]))

    def test_default_version_reads_version_file_or_fallback(self):
        r = sv.select_variant(base_profile())
        self.assertTrue(r["ok"])
        version_file = sv.REPO_ROOT / "VERSION"
        expected = version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else "1.4.0"
        self.assertEqual(r["version"], expected)
        r_override = sv.select_variant(base_profile(), version="1.9.9")
        self.assertEqual(r_override["version"], "1.9.9")

    def test_page_size_16k_readiness_vs_4k(self):
        p_16k = base_profile(page_size_bytes=16384)
        r_16k = sv.select_variant(p_16k, preset="jp-docomo")
        self.assertTrue(r_16k["ok"])
        self.assertTrue(r_16k["conflict_summary"]["page_size_16k"])
        self.assertEqual(r_16k["conflict_summary"]["page_size_bytes"], 16384)
        self.assertTrue(any("16 KiB" in reason for reason in r_16k["reasons"]))
        self.assertTrue(any("16 KiB" in warn for warn in r_16k["warnings"]))

        p_4k = base_profile(page_size_bytes=4096)
        r_4k = sv.select_variant(p_4k, preset="jp-docomo")
        self.assertTrue(r_4k["ok"])
        self.assertFalse(r_4k["conflict_summary"]["page_size_16k"])
        self.assertEqual(r_4k["warnings"], [])

    def test_work_profile_dpc_shelter_and_insular_vs_default(self):
        shelter = "net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver"
        r_sh = sv.select_variant(base_profile(work_profile_dpc=shelter), preset="jp-docomo")
        self.assertTrue(r_sh["ok"])
        self.assertEqual(r_sh["conflict_summary"]["non_default_dpc"], shelter)
        self.assertTrue(r_sh["conflict_summary"]["has_conflicts"])
        self.assertIn("--admin", r_sh["recommended_bootstrap_pin_args"])
        self.assertIn(shelter, r_sh["recommended_bootstrap_pin_args"])
        self.assertIn(f"--admin {shelter}", r_sh["commands"]["bootstrap_pin"])
        self.assertTrue(any("Shelter" in w and "--admin" in w for w in r_sh["warnings"]))

        insular = "com.oasisfeng.island.fdroid/.IslandDeviceAdminReceiver"
        r_in = sv.select_variant(base_profile(work_profile_dpc=insular), preset="jp-docomo")
        self.assertTrue(any("Insular" in w and "--admin" in w for w in r_in["warnings"]))
        self.assertIn(insular, r_in["recommended_bootstrap_pin_args"])

        r_def = sv.select_variant(
            base_profile(work_profile_dpc="com.sandbox.controller/.SandboxAdminReceiver"),
            preset="jp-docomo",
        )
        self.assertEqual(r_def["conflict_summary"]["non_default_dpc"], "")
        self.assertEqual(r_def["recommended_bootstrap_pin_args"], [])
        self.assertEqual(r_def["warnings"], [])

    def test_box4root_coexistence_preflight(self):
        p = base_profile(
            conflicts={
                "proxy_dirs": ["box"],
                "proxy_modules": ["box_for_root"],
                "ip_rule_pref_2025": False,
                "route_table_2027": False,
                "fwmark_0x1a": False,
                "tproxy_port_1537_in_use": False,
                "host_proxy_mangle_prefix": "BOX_",
            },
        )
        r = sv.select_variant(p, preset="jp-docomo")
        self.assertTrue(r["ok"])
        self.assertEqual(r["conflict_summary"]["coexistence_mode"], "box4root")
        self.assertTrue(r["conflict_summary"]["has_conflicts"])
        args = r["recommended_bootstrap_pin_args"]
        self.assertIn("--proxy-skip-prefix", args)
        self.assertIn("BOX_", args)
        self.assertIn("--proxy-dir", args)
        self.assertIn("/data/adb/box/run", args)
        self.assertIn("--proxy-config", args)
        self.assertIn("/data/adb/box/mihomo/config.yaml", args)
        self.assertIn("adapters/box4root/", "\n".join(r["warnings"]))

        p_sb = base_profile(
            conflicts={
                "proxy_dirs": ["box", "sing-box"],
                "proxy_modules": ["box4root"],
                "host_proxy_mangle_prefix": "BOX_",
            },
        )
        r_sb = sv.select_variant(p_sb, preset="jp-docomo")
        self.assertIn("/data/adb/box/sing-box/config.json", r_sb["recommended_bootstrap_pin_args"])

    def test_non_box_host_proxy_mangle_prefix(self):
        p = base_profile(
            conflicts={
                "proxy_dirs": ["clash"],
                "proxy_modules": ["clash_for_magisk"],
                "host_proxy_mangle_prefix": "CLASH_",
            },
        )
        r = sv.select_variant(p, preset="jp-docomo")
        self.assertTrue(r["ok"])
        self.assertEqual(r["conflict_summary"]["coexistence_mode"], "host_proxy")
        self.assertEqual(r["recommended_bootstrap_pin_args"], ["--proxy-skip-prefix", "CLASH_"])
        self.assertTrue(any("CLASH_" in w for w in r["warnings"]))

    def test_port_mark_rule_table_collisions_and_existing_guard_suppression(self):
        collisions_obj = {
            "proxy_dirs": [],
            "proxy_modules": [],
            "ip_rule_pref_2025": True,
            "route_table_2027": True,
            "fwmark_0x1a": True,
            "tproxy_port_1537_in_use": True,
            "host_proxy_mangle_prefix": "",
        }
        r = sv.select_variant(base_profile(conflicts=collisions_obj), preset="jp-docomo")
        self.assertTrue(r["ok"])
        self.assertEqual(
            set(r["conflict_summary"]["collisions"]),
            {"tproxy_port_1537", "fwmark_0x1a", "ip_rule_pref_2025", "route_table_2027"},
        )
        self.assertIn("--tproxy-port", r["recommended_bootstrap_pin_args"])
        self.assertIn("1538", r["recommended_bootstrap_pin_args"])
        self.assertIn("--tproxy-mark", r["recommended_bootstrap_pin_args"])
        self.assertIn("0x1b", r["recommended_bootstrap_pin_args"])
        joined = "\n".join(r["warnings"])
        self.assertIn("1537", joined)
        self.assertIn("0x1a", joined)
        self.assertIn("2025", joined)
        self.assertIn("2027", joined)

        r_existing = sv.select_variant(
            base_profile(existing_guard_installed=True, conflicts=collisions_obj),
            preset="jp-docomo",
        )
        self.assertEqual(r_existing["conflict_summary"]["collisions"], [])
        self.assertEqual(r_existing["recommended_bootstrap_pin_args"], [])
        self.assertTrue(len(r_existing["conflict_summary"]["notes"]) >= 4)

    def test_granular_stealth_ecosystem_fields(self):
        p_ksu = base_profile(
            zygisk_provider="zygisknext",
            susfs_detected=True,
            trickystore_detected=True,
            shamiko_detected=False,
            real_device_readiness={
                "bootloader_verified_state": "orange",
                "bootloader_flash_locked": "0",
            },
        )
        r_ksu = sv.select_variant(p_ksu, preset="jp-docomo")
        self.assertTrue(r_ksu["ok"])
        # Top-level trickystore_detected satisfies unlocked BL warning
        self.assertFalse(any("TrickyStore" in w for w in r_ksu["warnings"]))
        reasons = "\n".join(r_ksu["reasons"])
        self.assertIn("zygisknext", reasons)
        self.assertIn("SuSFS", reasons)
        self.assertIn("TrickyStore", reasons)

        p_mismatch = base_profile(root_manager="ksu", zygisk_provider="magisk_builtin")
        r_mis = sv.select_variant(p_mismatch, preset="jp-docomo")
        self.assertTrue(any("magisk_builtin" in w for w in r_mis["warnings"]))

        p_magisk_shamiko = base_profile(
            root_manager="magisk",
            root_version="27.0:MAGISK",
            zygisk_provider="magisk_builtin",
            shamiko_detected=True,
            susfs_detected=False,
        )
        r_ms = sv.select_variant(p_magisk_shamiko, preset="jp-docomo")
        self.assertFalse(any("Enforce DenyList" in w for w in r_ms["warnings"]))
        self.assertTrue(any("Shamiko" in reason for reason in r_ms["reasons"]))

    def test_combined_shelter_box4root_16k_and_port_collision(self):
        shelter = "net.typeblog.shelter/.receiver.ShelterDeviceAdminReceiver"
        p = base_profile(
            page_size_bytes=16384,
            work_profile_dpc=shelter,
            conflicts={
                "proxy_dirs": ["box"],
                "proxy_modules": ["box_for_root"],
                "host_proxy_mangle_prefix": "BOX_",
                "tproxy_port_1537_in_use": True,
                "fwmark_0x1a": False,
                "ip_rule_pref_2025": False,
                "route_table_2027": False,
            },
        )
        r = sv.select_variant(p, preset="us-tmobile")
        self.assertTrue(r["ok"])
        cmd = r["commands"]["bootstrap_pin"]
        self.assertIn(f"--admin {shelter}", cmd)
        self.assertIn("--proxy-skip-prefix BOX_", cmd)
        self.assertIn("--proxy-dir /data/adb/box/run", cmd)
        self.assertIn("--tproxy-port 1538", cmd)


if __name__ == "__main__":
    unittest.main()
