import importlib.util
import io
import json
import pathlib
import re
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGING = REPO_ROOT / "packaging"
TOOLS = REPO_ROOT / "tools"

sys.path.insert(0, str(PACKAGING))
sys.path.insert(0, str(TOOLS))
import build_matrix  # noqa: E402
import check_elf_16k  # noqa: E402
import pack_variant  # noqa: E402


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_synthetic_elf64(
    segments,
    *,
    ei_class: int = 2,
    ei_data: int = 1,
    e_machine: int = 183,
    e_phentsize: int = 56,
) -> bytes:
    """Build a minimal ELF64 little-endian binary with specified program headers."""
    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = ei_class
    e_ident[5] = ei_data
    e_ident[6] = 1  # EV_CURRENT

    e_phoff = 64
    e_phnum = len(segments)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        bytes(e_ident),
        2,  # ET_EXEC
        e_machine,
        1,  # EV_CURRENT
        0x10000,  # e_entry
        e_phoff,
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        e_phentsize,
        e_phnum,
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    phdrs = bytearray()
    for p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align in segments:
        entry = struct.pack(
            "<IIQQQQQQ",
            p_type,
            p_flags,
            p_offset,
            p_vaddr,
            p_vaddr,  # p_paddr
            p_filesz,
            p_memsz,
            p_align,
        )
        if e_phentsize > len(entry):
            entry += b"\x00" * (e_phentsize - len(entry))
        phdrs.extend(entry[:e_phentsize])
    return ehdr + bytes(phdrs)


class TestPackagingVariants(unittest.TestCase):
    def test_ksu_and_legacy_sepolicy_cover_both_ksu_and_su_domains(self):
        for rule_name in ("ksu.rule", "ksu_legacy.rule"):
            text = (PACKAGING / "sepolicy" / rule_name).read_text(encoding="utf-8")
            for required in (
                "allow ksu sandbox_broker process transition",
                "allow su sandbox_broker process transition",
                "type_transition ksu sandbox_broker_exec process sandbox_broker",
                "type_transition su sandbox_broker_exec process sandbox_broker",
                "allow sandbox_broker su fd use",
                "allow sandbox_broker ksu fd use",
            ):
                self.assertIn(required, text, f"{rule_name} missing: {required}")

    def test_version_to_code_monotonic(self):
        c1 = int(pack_variant.version_to_code("1.1.0"))
        c2 = int(pack_variant.version_to_code("1.1.10"))
        c3 = int(pack_variant.version_to_code("1.2.0"))
        c4 = int(pack_variant.version_to_code("1.4.0"))
        self.assertLess(c1, c2)
        self.assertLess(c2, c3)
        self.assertLess(c3, c4)
        self.assertEqual(c3, 10200)
        self.assertEqual(c4, 10400)

    def test_version_ssot_no_drift(self):
        ver_path = REPO_ROOT / "VERSION"
        self.assertTrue(ver_path.is_file(), "Root VERSION file missing")
        raw = ver_path.read_bytes()
        self.assertNotIn(b"\r", raw, "VERSION must use UNIX LF")
        version = raw.decode("utf-8").strip()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$", f"Invalid semver in VERSION: {version!r}")
        expected_code = pack_variant.version_to_code(version)

        self.assertEqual(pack_variant.read_default_version(), version)
        self.assertEqual(build_matrix.read_default_version(), version)

        ctrl_build = _load_module("build_controller", REPO_ROOT / "controller" / "build-controller.py")
        probe_build = _load_module("build_probe", REPO_ROOT / "verify" / "build-probe.py")
        self.assertEqual(ctrl_build.read_default_version(), version)
        self.assertEqual(probe_build.read_default_version(), version)
        self.assertEqual(ctrl_build.version_to_code(version), expected_code)
        self.assertEqual(probe_build.version_to_code(version), expected_code)

        buildinfo_go = (REPO_ROOT / "guard" / "internal" / "buildinfo" / "buildinfo.go").read_text(encoding="utf-8")
        self.assertRegex(
            buildinfo_go,
            rf'Version\s*=\s*"{re.escape(version)}"',
            "guard/internal/buildinfo/buildinfo.go default Version drifted from root VERSION",
        )

        for manifest_rel in ("controller/AndroidManifest.xml", "verify/AndroidManifest.xml"):
            xml_text = (REPO_ROOT / manifest_rel).read_text(encoding="utf-8")
            self.assertIn(f'android:versionName="{version}"', xml_text, f"{manifest_rel} versionName drifted")
            self.assertIn(f'android:versionCode="{expected_code}"', xml_text, f"{manifest_rel} versionCode drifted")

        ps1_text = (REPO_ROOT / "tools" / "build_matrix.ps1").read_text(encoding="utf-8")
        self.assertIn("VERSION", ps1_text, "tools/build_matrix.ps1 must read root VERSION")
        self.assertNotIn('"1.3.0"', ps1_text, "stale 1.3.0 default in tools/build_matrix.ps1")

        rel_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("VERSION", rel_yml, "release.yml must read root VERSION")
        self.assertNotIn('"1.3.0"', rel_yml, "stale 1.3.0 literal in release.yml")

    def test_pack_variant_emits_unix_lf_update_json_and_valid_zip(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            dummy = tmp / "bin"
            dummy.write_bytes(b"\x7fELFdummy")
            out_zip = tmp / "KernBox-test.zip"
            pack_variant.pack_variant(
                oem="hyperos",
                kernel="k510",
                root="ksu",
                version="1.4.0",
                guard_bin=dummy,
                broker_bin=dummy,
                zygisk_so=dummy,
                out_zip=out_zip,
                quiet=True,
            )
            with zipfile.ZipFile(out_zip) as zf:
                self.assertIsNone(zf.testzip())
                for name in ("service.sh", "post-fs-data.sh", "customize.sh", "action.sh", "uninstall.sh", "sepolicy.rule", "module.prop"):
                    self.assertIn(name, zf.namelist())
                    raw = zf.read(name)
                    self.assertNotIn(b"\r\n", raw, f"CRLF detected in {name}")
                for exec_sh in ("service.sh", "post-fs-data.sh", "customize.sh", "action.sh", "uninstall.sh"):
                    mode = (zf.getinfo(exec_sh).external_attr >> 16) & 0o777
                    self.assertEqual(mode, 0o755, f"{exec_sh} mode={oct(mode)}")

                module_prop = zf.read("module.prop").decode("utf-8")
                self.assertIn("version=v1.4.0\n", module_prop)
                self.assertIn("versionCode=10400\n", module_prop)
                self.assertIn(
                    "updateJson=https://github.com/Touka404x/KernBox/releases/latest/download/update-hyperos-k510-ksu.json",
                    module_prop,
                )

                uninstall_sh = zf.read("uninstall.sh").decode("utf-8")
                self.assertIn("ctl start-sandbox", uninstall_sh)
                self.assertNotIn("ctl resume", uninstall_sh)
                self.assertIn("mangle -D POSTROUTING -j SBW_EGRESS", uninstall_sh)
                self.assertIn("mangle:SBW_EGRESS", uninstall_sh)

                action_sh = zf.read("action.sh").decode("utf-8")
                self.assertIn("ctl start-sandbox", action_sh)
                self.assertIn("ctl pause-sandbox", action_sh)
                self.assertNotIn("ctl resume", action_sh)
                self.assertNotIn("ctl pause\n", action_sh)

                customize_sh = zf.read("customize.sh").decode("utf-8")
                for must_exec in ("action.sh", "uninstall.sh", "bin/sandbox_guard", "bin/sandbox_broker"):
                    self.assertIn(must_exec, customize_sh)

                service_sh = zf.read("service.sh").decode("utf-8")
                self.assertIn("9>&- &", service_sh)

    def test_per_variant_update_json_ota_matrix(self):
        version = pack_variant.read_default_version()
        expected_code = int(pack_variant.version_to_code(version))
        with tempfile.TemporaryDirectory() as td:
            out_dir = pathlib.Path(td)
            count = 0
            for oem in build_matrix.OEMS:
                for kernel, roots in build_matrix.KERNEL_ROOT_PAIRS:
                    for root in roots:
                        p = build_matrix.write_update_json(out_dir, oem=oem, kernel=kernel, root=root, version=version)
                        self.assertEqual(p.name, f"update-{oem}-{kernel}-{root}.json")
                        raw = p.read_bytes()
                        self.assertNotIn(b"\r", raw)
                        data = json.loads(raw.decode("utf-8"))
                        self.assertEqual(set(data.keys()), {"version", "versionCode", "zipUrl", "changelog"})
                        self.assertEqual(data["version"], f"v{version}")
                        self.assertIsInstance(data["versionCode"], int)
                        self.assertEqual(data["versionCode"], expected_code)
                        self.assertEqual(
                            data["zipUrl"],
                            f"https://github.com/Touka404x/KernBox/releases/download/v{version}/KernBox-{oem}-{kernel}-{root}-arm64.zip",
                        )
                        self.assertEqual(
                            data["changelog"],
                            "https://raw.githubusercontent.com/Touka404x/KernBox/main/CHANGELOG.md",
                        )
                        count += 1
            self.assertEqual(count, 30)


class TestCheckElf16k(unittest.TestCase):
    def test_pass_16k_and_64k_aligned_segments(self):
        # Segment 0: 16 KiB aligned with matching non-zero modulo (0x1000)
        # Segment 1: 64 KiB aligned (Go arm64 style)
        # Segment 2: PT_GNU_STACK (p_type=0x6474e551) with p_align=8 -> ignored
        elf = _make_synthetic_elf64([
            (1, 5, 0x00001000, 0x00011000, 0x2000, 0x2000, 0x4000),
            (1, 6, 0x00010000, 0x00020000, 0x1000, 0x3000, 0x10000),
            (0x6474E551, 6, 0, 0, 0, 0, 8),
        ])
        res = check_elf_16k.check_elf_bytes(elf, label="good.elf")
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["pt_load_count"], 2)
        self.assertEqual(res["e_machine"], 183)

    def test_fail_4k_alignment(self):
        elf = _make_synthetic_elf64([
            (1, 5, 0x00000000, 0x00010000, 0x2000, 0x2000, 0x1000),
        ])
        res = check_elf_16k.check_elf_bytes(elf, label="bad_4k.elf")
        self.assertFalse(res["ok"])
        self.assertTrue(any("p_align" in e for e in res["errors"]))

    def test_fail_incongruent_vaddr_and_offset_mod_16k(self):
        elf = _make_synthetic_elf64([
            (1, 5, 0x00001000, 0x00012000, 0x2000, 0x2000, 0x4000),
        ])
        res = check_elf_16k.check_elf_bytes(elf, label="bad_mod.elf")
        self.assertFalse(res["ok"])
        self.assertTrue(any("p_vaddr" in e for e in res["errors"]))

    def test_fail_invalid_elf_and_zero_pt_load(self):
        self.assertFalse(check_elf_16k.check_elf_bytes(b"not-an-elf", label="junk")["ok"])
        elf32 = _make_synthetic_elf64([(1, 5, 0, 0, 0, 0, 0x4000)], ei_class=1)
        self.assertFalse(check_elf_16k.check_elf_bytes(elf32, label="elf32")["ok"])
        elf_be = _make_synthetic_elf64([(1, 5, 0, 0, 0, 0, 0x4000)], ei_data=2)
        self.assertFalse(check_elf_16k.check_elf_bytes(elf_be, label="elfbe")["ok"])
        no_load = _make_synthetic_elf64([(4, 4, 0, 0, 0, 0, 4)])  # PT_NOTE only
        self.assertFalse(check_elf_16k.check_elf_bytes(no_load, label="noload")["ok"])

    def test_cli_multi_file_and_json_output(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            good = tmp / "good.so"
            bad = tmp / "bad.so"
            good.write_bytes(_make_synthetic_elf64([(1, 5, 0, 0x10000, 0x1000, 0x1000, 0x4000)]))
            bad.write_bytes(_make_synthetic_elf64([(1, 5, 0, 0x10000, 0x1000, 0x1000, 0x1000)]))

            out_ok = io.StringIO()
            with redirect_stdout(out_ok):
                rc = check_elf_16k.main(["--json", str(good)])
            self.assertEqual(rc, 0)
            parsed_ok = json.loads(out_ok.getvalue())
            self.assertTrue(parsed_ok["ok"])
            self.assertEqual(len(parsed_ok["results"]), 1)

            out_mix = io.StringIO()
            err_mix = io.StringIO()
            with redirect_stdout(out_mix), redirect_stderr(err_mix):
                rc2 = check_elf_16k.main(["--json", str(good), str(bad)])
            self.assertEqual(rc2, 1)
            parsed_mix = json.loads(out_mix.getvalue())
            self.assertFalse(parsed_mix["ok"])
            self.assertTrue(parsed_mix["results"][0]["ok"])
            self.assertFalse(parsed_mix["results"][1]["ok"])


if __name__ == "__main__":
    unittest.main()
