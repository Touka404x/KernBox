#!/system/bin/sh
# Atomic sandbox_ack.v1.json writer for KernBox TProxy adapters.
# Strict POSIX/ash/mksh compatible (zero jq/python/bash dependency).
# Reads /data/adb/sandbox_guard/exemption.v1.json, /proc/sys/kernel/random/boot_id,
# and core.pid, then atomically writes sandbox_ack.v1.json under shared flock.
set -eu

EXEMPTION_PATH=${EXEMPTION_PATH:-/data/adb/sandbox_guard/exemption.v1.json}
PID_FILE=${PID_FILE:-/data/adb/sandbox_proxy/core.pid}
ACK_OUT=${ACK_OUT:-/data/adb/sandbox_proxy/sandbox_ack.v1.json}
LOCK_FILE=${LOCK_FILE:-/data/adb/.sandbox_netfilter.lock}
BOOT_ID_FILE=${BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}
SKIP_PROC_CHECK=${SKIP_PROC_CHECK:-0}
LOCKED=0

usage() {
    cat <<'EOF'
Usage: write_sandbox_ack.sh [options]
  --exemption <path>   Path to exemption.v1.json (default: /data/adb/sandbox_guard/exemption.v1.json)
  --pid-file <path>    Path to core.pid (default: /data/adb/sandbox_proxy/core.pid)
  --out <path>         Output sandbox_ack.v1.json path (default: /data/adb/sandbox_proxy/sandbox_ack.v1.json)
  --lock <path>        Shared flock path (default: /data/adb/.sandbox_netfilter.lock)
  --boot-id-file <p>   Kernel boot_id path (default: /proc/sys/kernel/random/boot_id)
  --no-lock            Skip flock acquisition (caller already holds lock)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --exemption) EXEMPTION_PATH="$2"; shift 2 ;;
        --pid-file) PID_FILE="$2"; shift 2 ;;
        --out) ACK_OUT="$2"; shift 2 ;;
        --lock) LOCK_FILE="$2"; shift 2 ;;
        --boot-id-file) BOOT_ID_FILE="$2"; shift 2 ;;
        --no-lock|--locked) LOCKED=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "write_sandbox_ack: unknown argument: $1" >&2; exit 2 ;;
    esac
done

find_flock() {
    if command -v flock >/dev/null 2>&1; then
        command -v flock
        return 0
    fi
    for bb in /data/adb/ksu/bin/busybox /data/adb/ap/bin/busybox /data/adb/magisk/busybox; do
        if [ -x "$bb" ] && "$bb" flock --help >/dev/null 2>&1; then
            printf '%s\n' "$bb"
            return 0
        fi
    done
    return 1
}

# Acquire shared lock via command-mode flock (avoids mksh FD_CLOEXEC issues on fd>=3).
if [ "$LOCKED" = "0" ]; then
    LOCK_DIR=$(dirname -- "$LOCK_FILE")
    [ -d "$LOCK_DIR" ] || mkdir -p -- "$LOCK_DIR"
    FLOCK_BIN=$(find_flock || true)
    if [ -n "$FLOCK_BIN" ]; then
        case "$FLOCK_BIN" in
            *busybox)
                exec "$FLOCK_BIN" flock -w 15 "$LOCK_FILE" sh "$0" \
                    --locked \
                    --exemption "$EXEMPTION_PATH" \
                    --pid-file "$PID_FILE" \
                    --out "$ACK_OUT" \
                    --lock "$LOCK_FILE" \
                    --boot-id-file "$BOOT_ID_FILE"
                ;;
            *)
                exec "$FLOCK_BIN" -w 15 "$LOCK_FILE" sh "$0" \
                    --locked \
                    --exemption "$EXEMPTION_PATH" \
                    --pid-file "$PID_FILE" \
                    --out "$ACK_OUT" \
                    --lock "$LOCK_FILE" \
                    --boot-id-file "$BOOT_ID_FILE"
                ;;
        esac
    fi
fi

if [ ! -f "$EXEMPTION_PATH" ]; then
    echo "write_sandbox_ack: exemption file not found: $EXEMPTION_PATH" >&2
    exit 1
fi
if [ ! -r "$BOOT_ID_FILE" ]; then
    echo "write_sandbox_ack: boot_id file unreadable: $BOOT_ID_FILE" >&2
    exit 1
fi
if [ ! -f "$PID_FILE" ]; then
    echo "write_sandbox_ack: core pid file not found: $PID_FILE" >&2
    exit 1
fi

GEN=$(tr '\r\n' '  ' < "$EXEMPTION_PATH" | sed -n 's/.*"generation"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')
case "$GEN" in
    ''|*[!0-9]*)
        echo "write_sandbox_ack: failed to parse numeric generation from $EXEMPTION_PATH" >&2
        exit 1
        ;;
esac

BOOT_ID=$(tr -d '\r\n[:space:]' < "$BOOT_ID_FILE")
case "$BOOT_ID" in
    ''|*[!0-9a-fA-F-]*)
        echo "write_sandbox_ack: invalid boot_id in $BOOT_ID_FILE" >&2
        exit 1
        ;;
esac

CORE_PID=$(tr -d '\r\n[:space:]' < "$PID_FILE")
case "$CORE_PID" in
    ''|0|*[!0-9]*)
        echo "write_sandbox_ack: invalid core_pid in $PID_FILE" >&2
        exit 1
        ;;
esac

if [ "$SKIP_PROC_CHECK" != "1" ] && [ ! -d "/proc/$CORE_PID" ]; then
    echo "write_sandbox_ack: core process $CORE_PID is not alive" >&2
    exit 1
fi

ACK_DIR=$(dirname -- "$ACK_OUT")
[ -d "$ACK_DIR" ] || mkdir -p -- "$ACK_DIR"

umask 077
TMP_FILE=$(mktemp "${ACK_DIR}/.sandbox_ack.tmp.XXXXXX")
cleanup() {
    if [ -n "${TMP_FILE:-}" ] && [ -e "$TMP_FILE" ]; then
        rm -f -- "$TMP_FILE"
    fi
}
trap cleanup EXIT INT TERM

cat > "$TMP_FILE" <<EOF
{
  "contract_version": 1,
  "applied_generation": ${GEN},
  "boot_id": "${BOOT_ID}",
  "core_pid": ${CORE_PID}
}
EOF

chmod 0600 "$TMP_FILE"
chown 0:0 "$TMP_FILE" 2>/dev/null || true
mv -f -- "$TMP_FILE" "$ACK_OUT"
TMP_FILE=""
trap - EXIT INT TERM
