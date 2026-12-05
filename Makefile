PYTHON ?= python3
GO ?= go
CC ?= gcc
CXX ?= g++
GO_PROFILES ?= oem_hyperos oem_aosp oem_oplus oem_oneui oem_generic oem_generic,kernel_compat,transport_vpn
STEALTH_OEMS ?= OEM_HYPEROS OEM_OPLUS OEM_ONEUI OEM_AOSP OEM_GENERIC
BUILD_TMP ?= /tmp/kernbox-check
ASAN ?= 1

.PHONY: help test verify-privacy test-python test-go test-native build-apks

help:
	@echo "KernBox contributor targets:"
	@echo "  make test            Run privacy gate, Python tests, Go multi-variant checks, and native host tests"
	@echo "  make verify-privacy  Run privacy, legacy-token, and UNIX LF gatekeeper"
	@echo "  make test-python     Run Python syntax checks and all tools/test_*.py suites"
	@echo "  make test-go         Run go vet, arm64 build + 16 KiB ELF check, zero-bloat gate, and go test"
	@echo "  make test-native     Run C11 broker and C++17 5-OEM stealth host tests (ASAN=1 enables ASan/UBSan)"
	@echo "  make build-apks      Build dist/KernBox.apk and dist/KernBoxVerify.apk using root VERSION"

test: verify-privacy test-python test-go test-native

verify-privacy:
	$(PYTHON) tools/verify_privacy_leak.py

test-python:
	$(PYTHON) -m py_compile tools/render_showcase.py tools/check_elf_16k.py tools/build_matrix.py packaging/pack_variant.py
	$(PYTHON) -m unittest discover -s tools -p "test_*.py" -v

test-go:
	@mkdir -p "$(BUILD_TMP)"
	@set -e; \
	for tags in $(GO_PROFILES); do \
		echo "=== Go profile: $$tags ==="; \
		(cd guard && $(GO) vet -tags "$$tags" ./...); \
		(cd guard && GOOS=linux GOARCH=arm64 $(GO) vet -tags "$$tags" ./...); \
		(cd guard && GOOS=linux GOARCH=arm64 $(GO) build -tags "$$tags" -o "$(BUILD_TMP)/sandbox_guard" ./cmd/guard); \
		$(PYTHON) tools/check_elf_16k.py "$(BUILD_TMP)/sandbox_guard"; \
		if (cd guard && GOOS=linux GOARCH=arm64 $(GO) list -tags "$$tags" -deps ./cmd/guard | grep -qxE 'testing|net/http|crypto/tls|crypto/x509|vendor/golang\.org/x/net|regexp|regexp/syntax|encoding/asn1|math/big'); then \
			echo "ERROR: forbidden bloat/test package linked into sandbox_guard ($$tags)"; \
			exit 1; \
		fi; \
		(cd guard && $(GO) test -count=1 -timeout 120s -tags "$$tags" ./...); \
	done

test-native:
	@mkdir -p "$(BUILD_TMP)"
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror broker/broker_core.c broker/tests/broker_test.c -o "$(BUILD_TMP)/broker_test"
	"$(BUILD_TMP)/broker_test"
	@if [ "$(ASAN)" = "1" ]; then \
		$(CC) -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
			-Wall -Wextra -Werror broker/broker_core.c broker/tests/broker_test.c -o "$(BUILD_TMP)/broker_test_asan"; \
		"$(BUILD_TMP)/broker_test_asan"; \
	fi
	@set -e; \
	for oem in $(STEALTH_OEMS); do \
		$(CXX) -std=c++17 -O2 -Wall -Wextra -Werror "-D$$oem" stealth/tests/stealth_logic_test.cpp -o "$(BUILD_TMP)/stealth_test"; \
		"$(BUILD_TMP)/stealth_test"; \
		if [ "$(ASAN)" = "1" ]; then \
			$(CXX) -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
				-Wall -Wextra -Werror "-D$$oem" stealth/tests/stealth_logic_test.cpp -o "$(BUILD_TMP)/stealth_test_asan"; \
			"$(BUILD_TMP)/stealth_test_asan"; \
		fi; \
	done

build-apks:
	$(PYTHON) controller/build-controller.py --out dist/KernBox.apk
	$(PYTHON) verify/build-probe.py --out dist/KernBoxVerify.apk
