import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ADAPTERS_DIR = REPO_ROOT / "adapters"

EXPECTED_ADAPTER_FILES = (
    "README.md",
    "common/write_sandbox_ack.sh",
    "box4root/README.md",
    "box4root/mihomo-sandbox-inbound.yaml",
    "box4root/sing-box-sandbox-inbound.json",
    "box4root/sync-sandbox-ack.sh",
    "mihomo/README.md",
    "mihomo/config-sandbox-snippet.yaml",
    "mihomo/proxy.sh",
    "sing-box/README.md",
    "sing-box/config-sandbox-snippet.json",
    "sing-box/proxy.sh",
)

SHELL_SCRIPTS = (
    ADAPTERS_DIR / "common/write_sandbox_ack.sh",
    ADAPTERS_DIR / "box4root/sync-sandbox-ack.sh",
    ADAPTERS_DIR / "mihomo/proxy.sh",
    ADAPTERS_DIR / "sing-box/proxy.sh",
)

ALLOWED_IPV4_LITERALS = {"127.0.0.1", "0.0.0.0"}
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BASHISM_PATTERNS = (
    re.compile(r"(^|[\s;])\[\["),
    re.compile(r"(^|[\s;])declare\s+"),
    re.compile(r"(^|[\s;])function\s+[A-Za-z_][A-Za-z0-9_]*"),
    re.compile(r"(^|[\s;])source\s+"),
)
DANGEROUS_PATTERNS = (
    re.compile(r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$|\"|')"),
    re.compile(r"rm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+/(?:\s|$|\"|')"),
)


class AdapterTests(unittest.TestCase):
    def test_expected_adapter_files_exist(self):
        for rel in EXPECTED_ADAPTER_FILES:
            fpath = ADAPTERS_DIR / rel
            self.assertTrue(fpath.is_file(), f"Missing adapter file: {fpath}")
            self.assertGreater(fpath.stat().st_size, 0, f"Empty adapter file: {fpath}")

    def test_all_adapter_files_use_strict_unix_lf(self):
        files = sorted(p for p in ADAPTERS_DIR.rglob("*") if p.is_file())
        self.assertGreaterEqual(len(files), len(EXPECTED_ADAPTER_FILES))
        for fpath in files:
            raw = fpath.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte found in {fpath}; UNIX LF required")
            self.assertTrue(raw.endswith(b"\n"), f"Missing trailing LF in {fpath}")

    def test_probe_and_selector_files_use_strict_unix_lf(self):
        for rel in (
            "tools/probe_device.sh",
            "tools/probe_device.ps1",
            "tools/select_variant.py",
            "tools/test_select_variant.py",
            "tools/test_adapters.py",
        ):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte found in {rel}; UNIX LF required")

    def test_json_snippets_valid_and_meet_tproxy_contract(self):
        for rel, require_default_mark in (
            ("box4root/sing-box-sandbox-inbound.json", False),
            ("sing-box/config-sandbox-snippet.json", True),
        ):
            text = (ADAPTERS_DIR / rel).read_text(encoding="utf-8")
            data = json.loads(text)
            inbounds = data.get("inbounds")
            self.assertIsInstance(inbounds, list, rel)
            tproxy_inbounds = [i for i in inbounds if i.get("tag") == "sandbox-tproxy"]
            self.assertEqual(len(tproxy_inbounds), 1, rel)
            ib = tproxy_inbounds[0]
            self.assertEqual(ib.get("type"), "tproxy", rel)
            self.assertEqual(ib.get("listen"), "127.0.0.1", rel)
            self.assertEqual(ib.get("listen_port"), 1537, rel)
            self.assertTrue(ib.get("sniff"), rel)
            self.assertNotEqual(ib.get("network"), "tcp", f"{rel} must allow both TCP and UDP")

            route = data.get("route") or {}
            if require_default_mark:
                self.assertEqual(route.get("default_mark"), 255, rel)
            rules = route.get("rules") or []
            self.assertTrue(
                any("sandbox-tproxy" in (r.get("inbound") or []) for r in rules),
                f"{rel} missing inbound route rule for sandbox-tproxy",
            )
            clash_api = ((data.get("experimental") or {}).get("clash_api") or {})
            ext_ctl = str(clash_api.get("external_controller") or "")
            self.assertTrue(
                ext_ctl.startswith("127.0.0.1:"),
                f"{rel} clash_api external_controller must bind loopback only, got {ext_ctl!r}",
            )

    def test_yaml_snippets_valid_and_meet_tproxy_contract(self):
        try:
            import yaml  # type: ignore
        except ImportError:
            yaml = None

        for rel, require_routing_mark in (
            ("box4root/mihomo-sandbox-inbound.yaml", False),
            ("mihomo/config-sandbox-snippet.yaml", True),
        ):
            text = (ADAPTERS_DIR / rel).read_text(encoding="utf-8")
            self.assertNotIn("\t", text, f"Tab indentation forbidden in YAML: {rel}")
            self.assertIn("name: sandbox-tproxy", text, rel)
            self.assertIn("type: tproxy", text, rel)
            self.assertIn("listen: 127.0.0.1", text, rel)
            self.assertIn("port: 1537", text, rel)
            self.assertIn("udp: true", text, rel)
            self.assertIn("external-controller: 127.0.0.1:", text, rel)
            self.assertIn("IN-NAME,sandbox-tproxy,", text, rel)
            if require_routing_mark:
                self.assertIn("routing-mark: 255", text, rel)

            if yaml is not None:
                parsed = yaml.safe_load(text)
                self.assertIsInstance(parsed, dict, rel)
                listeners = parsed.get("listeners") or []
                self.assertTrue(
                    any(
                        item.get("name") == "sandbox-tproxy"
                        and item.get("type") == "tproxy"
                        and item.get("listen") == "127.0.0.1"
                        and item.get("port") == 1537
                        and item.get("udp") is True
                        for item in listeners
                    ),
                    f"{rel} parsed listeners missing valid sandbox-tproxy TCP+UDP entry",
                )
                if require_routing_mark:
                    self.assertEqual(parsed.get("routing-mark"), 255, rel)

    def test_shell_scripts_safety_portability_and_contract_tokens(self):
        for script in SHELL_SCRIPTS:
            text = script.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines[0].startswith("#!/"), f"Missing shebang in {script}")
            self.assertIn("set -eu", text, f"Missing set -eu in {script}")
            for pat in DANGEROUS_PATTERNS:
                self.assertIsNone(pat.search(text), f"Dangerous command pattern in {script}")
            for lineno, line in enumerate(lines, 1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                for bpat in BASHISM_PATTERNS:
                    self.assertIsNone(
                        bpat.search(line),
                        f"Bash-only construct in {script}:{lineno}: {line}",
                    )
                for ip in IPV4_RE.findall(line):
                    self.assertIn(
                        ip,
                        ALLOWED_IPV4_LITERALS,
                        f"Unexpected hardcoded IP {ip} in {script}:{lineno}",
                    )

        ack_sh = (ADAPTERS_DIR / "common/write_sandbox_ack.sh").read_text(encoding="utf-8")
        for tok in ("contract_version", "applied_generation", "boot_id", "core_pid", "mktemp", "flock", "mv -f"):
            self.assertIn(tok, ack_sh)

        box_sh = (ADAPTERS_DIR / "box4root/sync-sandbox-ack.sh").read_text(encoding="utf-8")
        for tok in ("BOX_LOCAL", "1537", ".sandbox_netfilter.lock", "flock", "write_sandbox_ack.sh"):
            self.assertIn(tok, box_sh)

        for core_sh_rel in ("mihomo/proxy.sh", "sing-box/proxy.sh"):
            text = (ADAPTERS_DIR / core_sh_rel).read_text(encoding="utf-8")
            for tok in ("upgrade-begin", "upgrade-end", "1537", "sandbox-tproxy", "write_sandbox_ack.sh", "core.pid"):
                self.assertIn(tok, text, f"Missing {tok} in {core_sh_rel}")

    def test_no_hardcoded_private_or_public_ips_anywhere_in_adapters(self):
        for fpath in sorted(p for p in ADAPTERS_DIR.rglob("*") if p.is_file()):
            text = fpath.read_text(encoding="utf-8")
            for ip in IPV4_RE.findall(text):
                self.assertIn(
                    ip,
                    ALLOWED_IPV4_LITERALS,
                    f"Hardcoded non-loopback IP {ip} found in {fpath}",
                )

    def test_readme_coexistence_tokens(self):
        root_md = (ADAPTERS_DIR / "README.md").read_text(encoding="utf-8")
        for tok in ("table 2027", "pref 2025", "0x1a", "127.0.0.1:1537", "sandbox-tproxy", "table 2024"):
            self.assertIn(tok, root_md)

        box_md = (ADAPTERS_DIR / "box4root/README.md").read_text(encoding="utf-8")
        for tok in ("BOX_LOCAL", "--proxy-dir /data/adb/box/run", "--proxy-config", "2024", "2027", "1537"):
            self.assertIn(tok, box_md)

    def test_posix_sh_syntax_and_write_sandbox_ack_smoke(self):
        sh_bin = shutil.which("sh")
        if not sh_bin:
            git_bin = shutil.which("git")
            if git_bin:
                cand = pathlib.Path(git_bin).resolve().parent.parent / "bin" / "sh.exe"
                if cand.is_file():
                    sh_bin = str(cand)
        if not sh_bin:
            self.skipTest("No POSIX sh binary available on host")
        for script in list(SHELL_SCRIPTS) + [REPO_ROOT / "tools/probe_device.sh"]:
            proc = subprocess.run([sh_bin, "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"sh -n failed for {script}: {proc.stderr}")

        with tempfile.TemporaryDirectory() as tmp:
            tdir = pathlib.Path(tmp)
            ex_path = tdir / "exemption.v1.json"
            pid_path = tdir / "core.pid"
            boot_path = tdir / "boot_id"
            ack_path = tdir / "sandbox_ack.v1.json"
            ex_path.write_text('{"contract_version":1,"generation":42,"uid_start":1000000,"uid_end":1099999}\n', encoding="utf-8")
            pid_path.write_text("4321\n", encoding="utf-8")
            boot_path.write_text("11111111-2222-3333-4444-555555555555\n", encoding="utf-8")

            env = dict(os.environ)
            env["SKIP_PROC_CHECK"] = "1"
            proc = subprocess.run(
                [
                    sh_bin,
                    str(ADAPTERS_DIR / "common/write_sandbox_ack.sh"),
                    "--no-lock",
                    "--exemption", ex_path.as_posix(),
                    "--pid-file", pid_path.as_posix(),
                    "--boot-id-file", boot_path.as_posix(),
                    "--out", ack_path.as_posix(),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, f"write_sandbox_ack.sh failed: {proc.stderr}")
            ack_data = json.loads(ack_path.read_text(encoding="utf-8"))
            self.assertEqual(ack_data["contract_version"], 1)
            self.assertEqual(ack_data["applied_generation"], 42)
            self.assertEqual(ack_data["boot_id"], "11111111-2222-3333-4444-555555555555")
            self.assertEqual(ack_data["core_pid"], 4321)

            # Live smoke test for sync-sandbox-ack.sh UID validation & --remove rollback path
            proc_rm = subprocess.run(
                [
                    sh_bin,
                    str(ADAPTERS_DIR / "box4root/sync-sandbox-ack.sh"),
                    "--locked",
                    "--remove",
                    "--exemption", ex_path.as_posix(),
                    "--out", ack_path.as_posix(),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc_rm.returncode, 0, f"sync-sandbox-ack.sh --remove failed: {proc_rm.stderr}")
            self.assertFalse(ack_path.exists(), "sync-sandbox-ack.sh --remove should remove ack file")

            # Verify unsafe UID range (User 0) is rejected
            bad_ex = tdir / "bad_exemption.v1.json"
            bad_ex.write_text('{"contract_version":1,"generation":42,"uid_start":0,"uid_end":99999}\n', encoding="utf-8")
            proc_bad = subprocess.run(
                [
                    sh_bin,
                    str(ADAPTERS_DIR / "box4root/sync-sandbox-ack.sh"),
                    "--locked",
                    "--remove",
                    "--exemption", bad_ex.as_posix(),
                    "--out", ack_path.as_posix(),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(proc_bad.returncode, 0, "sync-sandbox-ack.sh must reject User 0 UID range")

            # Verify missing uid fields are rejected
            empty_ex = tdir / "empty_exemption.v1.json"
            empty_ex.write_text('{"contract_version":1,"generation":42}\n', encoding="utf-8")
            proc_empty = subprocess.run(
                [
                    sh_bin,
                    str(ADAPTERS_DIR / "box4root/sync-sandbox-ack.sh"),
                    "--locked",
                    "--remove",
                    "--exemption", empty_ex.as_posix(),
                    "--out", ack_path.as_posix(),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(proc_empty.returncode, 0, "sync-sandbox-ack.sh must reject missing uid_start/uid_end")


if __name__ == "__main__":
    unittest.main()
