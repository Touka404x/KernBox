# Contributing to KernBox

Thank you for contributing! Before making code or documentation changes, read [`AGENTS.md`](AGENTS.md) — it is the repository's Single Source of Truth for frozen v1 compatibility contracts, non-negotiable engineering invariants, and file ownership boundaries.

## Mandatory Hygiene & Engineering Rules

1. **Zero Personal Data or Device Identifiers**: Never commit serial numbers, device model codes tied to personal hardware, IP addresses, local filesystem paths, or keystores (`.p12`, `.jks`, `.keystore`). Enforced by [`tools/verify_privacy_leak.py`](tools/verify_privacy_leak.py).
2. **Strict UNIX LF Line Endings**: All `.sh`, `.sh.tmpl`, `.rule`, `.prop.tmpl`, and Markdown files must use LF (`\n`), never CRLF (`\r\n`).
3. **Compile-Time Specialization & Zero-Bloat Dependency Discipline**:
   - Put OEM-specific constants, clone user exclusions, bloat lists, and property slots strictly behind OEM build tags (`oem_hyperos`, `oem_aosp`, `oem_oplus`, `oem_oneui`, `oem_generic` / `-DOEM_*`).
   - Keep runtime defaults strictly `neutral`; place all regional/carrier values in `presets/*.json`.
   - Never link heavy/network Go packages (`testing`, `net/http`, `crypto/tls`, `crypto/x509`, `vendor/golang.org/x/net`, `regexp`, `regexp/syntax`, `encoding/asn1`, `math/big`) into `guard/` production binaries, and never link C++ STL (`-nostdlib++`) into `stealth/jni/`.
4. **Single Static C11 Broker & 16 KiB ELF Alignment**:
   - `broker/` (pure static C11) is the sole production broker (legacy Go `guard/cmd/broker/` was removed in v1.4.0).
   - All ARM64 native ELF binaries (`sandbox_guard`, `sandbox_broker`, `zygisk-*.so`) must satisfy Android 15/16 16 KiB `PT_LOAD` page alignment (`-z,max-page-size=16384`, `p_align >= 16384`, `(p_vaddr % 16384) == (p_offset % 16384)`), verified by [`tools/check_elf_16k.py`](tools/check_elf_16k.py).
5. **Single-Source Version & No Compiled Artifacts in Git**:
   - Keep release version synchronized from root [`VERSION`](VERSION); never hardcode ad-hoc version strings across build scripts.
   - Built ZIPs, `.so`, `.apk`, and intermediate headers live strictly under gitignored `dist/` or `build/`.

## Pre-PR Verification Checklist

Run `make test` via [`Makefile`](Makefile) (or run each check individually below) before opening a pull request:

```bash
# 1. Privacy, legacy-branding & LF gatekeeper
python tools/verify_privacy_leak.py

# 2. Go 6-profile verification (host + linux/arm64 + bloat dep gate + race detector)
cd guard
for tags in oem_hyperos oem_aosp oem_oplus oem_oneui oem_generic oem_generic,kernel_compat,transport_vpn; do
  go vet -tags "$tags" ./...
  GOOS=linux GOARCH=arm64 go vet -tags "$tags" ./...
  GOOS=linux GOARCH=arm64 go build -tags "$tags" -o /tmp/sandbox_guard ./cmd/guard
  ! GOOS=linux GOARCH=arm64 go list -tags "$tags" -deps ./cmd/guard | grep -qxE 'testing|net/http|crypto/tls|crypto/x509|vendor/golang\.org/x/net|regexp|regexp/syntax|encoding/asn1|math/big'
  go test -race -count=1 -timeout 120s -tags "$tags" ./...
done
cd ..

# 3. C11 Broker & C++17 5-OEM Stealth unit tests (standard + ASan/UBSan)
gcc -std=c11 -O2 -Wall -Wextra -Werror broker/broker_core.c broker/tests/broker_test.c -o /tmp/broker_test && /tmp/broker_test
gcc -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror broker/broker_core.c broker/tests/broker_test.c -o /tmp/broker_test_asan && /tmp/broker_test_asan
for oem in OEM_HYPEROS OEM_OPLUS OEM_ONEUI OEM_AOSP OEM_GENERIC; do
  g++ -std=c++17 -O2 -Wall -Wextra -Werror "-D$oem" stealth/tests/stealth_logic_test.cpp -o /tmp/stealth_test && /tmp/stealth_test
  g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror "-D$oem" stealth/tests/stealth_logic_test.cpp -o /tmp/stealth_test_asan && /tmp/stealth_test_asan
done

# 4. Java Host Unit Tests & APK Compilation
javac --release 11 -encoding UTF-8 -Xlint:all,-options -Werror -cp "$ANDROID_HOME/platforms/android-35/android.jar" -d /tmp/stealth_classes stealth/java/com/sandbox/stealth/*.java stealth/tests/StealthHookHostTest.java
java -cp "/tmp/stealth_classes:$ANDROID_HOME/platforms/android-35/android.jar" com.sandbox.stealth.StealthHookHostTest
javac --release 11 -encoding UTF-8 -Xlint:all,-options -Werror -d /tmp/ctrl_classes controller/java/com/sandbox/controller/BrokerProtocol.java controller/java/com/sandbox/controller/Strings.java controller/tests/BrokerProtocolHostTest.java
java -cp /tmp/ctrl_classes com.sandbox.controller.BrokerProtocolHostTest
python controller/build-controller.py --out /tmp/KernBox.apk
python verify/build-probe.py --out /tmp/KernBoxVerify.apk

# 5. Python selector, adapters, packaging, privacy & 16 KiB ELF checks
python -m unittest discover -s tools -p "test_*.py" -v
python tools/check_elf_16k.py /tmp/sandbox_guard
```
