# CLAUDE.md

This repository's authoritative engineering constitution and AI-Agent Single Source of Truth is [`AGENTS.md`](AGENTS.md). Read [`AGENTS.md`](AGENTS.md) first before modifying code or operating on a connected Android device.

## Immediate Routing

- **Installing, wiring TProxy, or verifying KernBox on a connected phone**: Follow [`skills/kernbox-operator/SKILL.md`](skills/kernbox-operator/SKILL.md) (or bilingual playbooks in [`agent-prompts/INSTALL_CN.md`](agent-prompts/INSTALL_CN.md), [`agent-prompts/INSTALL_EN.md`](agent-prompts/INSTALL_EN.md), [`agent-prompts/WIRE_TPROXY.md`](agent-prompts/WIRE_TPROXY.md), [`agent-prompts/WIRE_TPROXY_EN.md`](agent-prompts/WIRE_TPROXY_EN.md)).
- **Diagnosing or rolling back**: Follow [`agent-prompts/DIAGNOSE.md`](agent-prompts/DIAGNOSE.md) / [`agent-prompts/DIAGNOSE_EN.md`](agent-prompts/DIAGNOSE_EN.md) and [`agent-prompts/UPGRADE_AND_ROLLBACK.md`](agent-prompts/UPGRADE_AND_ROLLBACK.md) / [`agent-prompts/UPGRADE_AND_ROLLBACK_EN.md`](agent-prompts/UPGRADE_AND_ROLLBACK_EN.md).
- **Coexistence with Shelter / Insular / `box4root` / Zygisk / TrickyStore / SuSFS**: Read [`docs/COEXISTENCE_AND_MIGRATION.md`](docs/COEXISTENCE_AND_MIGRATION.md) / [`docs/COEXISTENCE_AND_MIGRATION_EN.md`](docs/COEXISTENCE_AND_MIGRATION_EN.md).

## Hard Safety & Engineering Red Lines

1. **Zero PII / Secrets**: Never echo, log, commit, or upload hardware serials, IMEIs, MACs, real/private IPs, subscription URLs, local home paths, or keystores. Run `python tools/verify_privacy_leak.py` before every commit or handoff.
2. **Strict UNIX LF**: All `.sh`, `.sh.tmpl`, `.rule`, `.prop.tmpl`, and Markdown files must use `\n` (never `\r\n`).
3. **Frozen v1 Contracts**: Never rename `id=sandbox_guard`, `com.sandbox.controller`, `com.sandbox.verify`, `/data/adb/sandbox_guard`, `SBW_*` chains, or default `table 2027` / `pref 2025` / `fwmark 0x1a` / `:1537` (both TCP+UDP required).
4. **Zero-Bloat Dependency Gate**: Never import `testing`, `net/http`, `crypto/tls`, `crypto/x509`, `vendor/golang.org/x/net`, `regexp`, `regexp/syntax`, `encoding/asn1`, or `math/big` into `guard/` production binaries, and never link C++ STL (`-nostdlib++`) into `stealth/jni/`.
5. **Single Broker & 16 KiB ELF**: `broker/` (static C11) is the sole production broker; all ARM64 ELFs must maintain 16 KiB `PT_LOAD` alignment.
6. **Pinning Discipline**: On-device pinning MUST use `sandbox_guard ctl bootstrap-pin` (writes both `policy.json` and `/dev/socket/sandbox_priv/broker_auth.json`); pass `--admin <component>` if the Work Profile is owned by Shelter or Insular.

## Essential Verification Commands

```bash
python tools/verify_privacy_leak.py
python -m unittest discover -s tools -p "test_*.py" -v
(cd guard && go test -race -count=1 -tags oem_generic ./...)
gcc -std=c11 -O2 -Wall -Wextra -Werror broker/broker_core.c broker/tests/broker_test.c -o /tmp/broker_test && /tmp/broker_test
g++ -std=c++17 -O2 -Wall -Wextra -Werror -DOEM_GENERIC stealth/tests/stealth_logic_test.cpp -o /tmp/stealth_test && /tmp/stealth_test
```

See [`AGENTS.md`](AGENTS.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full 6-profile Go bloat gate, 5-OEM ASan/UBSan matrix, Java host tests, and APK build checks.
