#!/system/bin/sh
# box4root coexistence hook for KernBox sandbox_guard.
# 1. Acquires shared flock (/data/adb/.sandbox_netfilter.lock).
# 2. Inserts Work Profile UID RETURN at the top of BOX_LOCAL (IPv4 & IPv6) so
#    User 0 stays on box4root (table 2024, :1536) while Work Profile uses
#    KernBox (table 2027, :1537, fwmark 0x1a).
# 3. Verifies BOTH TCP and UDP are listening on TPROXY_PORT (default 1537) and
#    atomically writes /data/adb/box/run/sandbox_ack.v1.json.
set -eu

SCRIPT_DIR=$(dirname -- "$0")
EXEMPTION_PATH=${EXEMPTION_PATH:-/data/adb/sandbox_guard/exemption.v1.json}
PROXY_RUN_DIR=${PROXY_RUN_DIR:-/data/adb/box/run}
PID_FILE=${PID_FILE:-${PROXY_RUN_DIR}/box.pid}
ACK_OUT=${ACK_OUT:-${PROXY_RUN_DIR}/sandbox_ack.v1.json}
LOCK_FILE=${LOCK_FILE:-/data/adb/.sandbox_netfilter.lock}
CHAIN_NAME=${CHAIN_NAME:-BOX_LOCAL}
TPROXY_PORT=${TPROXY_PORT:-1537}
WAIT_SECONDS=${WAIT_SECONDS:-15}
ACK_WRITER=${ACK_WRITER:-}
ACTION="apply"
LOCKED=0

if [ -z "$ACK_WRITER" ]; then
    if [ -x "${SCRIPT_DIR}/write_sandbox_ack.sh" ]; then
        ACK_WRITER="${SCRIPT_DIR}/write_sandbox_ack.sh"
    elif [ -x "${SCRIPT_DIR}/../common/write_sandbox_ack.sh" ]; then
        ACK_WRITER="${SCRIPT_DIR}/../common/write_sandbox_ack.sh"
    else
        ACK_WRITER="/data/adb/box/scripts/write_sandbox_ack.sh"
    fi
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --remove|remove) ACTION="remove"; shift ;;
        --apply|apply) ACTION="apply"; shift ;;
        --exemption) EXEMPTION_PATH="$2"; shift 2 ;;
        --pid-file) PID_FILE="$2"; shift 2 ;;
        --out) ACK_OUT="$2"; shift 2 ;;
        --port) TPROXY_PORT="$2"; shift 2 ;;
        --lock) LOCK_FILE="$2"; shift 2 ;;
        --locked) LOCKED=1; shift ;;
        *) echo "sync-sandbox-ack: unknown argument: $1" >&2; exit 2 ;;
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

if [ "$LOCKED" = "0" ]; then
    LOCK_DIR=$(dirname -- "$LOCK_FILE")
    [ -d "$LOCK_DIR" ] || mkdir -p -- "$LOCK_DIR"
    FLOCK_BIN=$(find_flock || true)
    if [ -n "$FLOCK_BIN" ]; then
        case "$FLOCK_BIN" in
            *busybox)
                exec "$FLOCK_BIN" flock -w 15 "$LOCK_FILE" sh "$0" \
                    --locked "--${ACTION}" \
                    --exemption "$EXEMPTION_PATH" \
                    --pid-file "$PID_FILE" \
                    --out "$ACK_OUT" \
                    --port "$TPROXY_PORT" \
                    --lock "$LOCK_FILE"
                ;;
            *)
                exec "$FLOCK_BIN" -w 15 "$LOCK_FILE" sh "$0" \
                    --locked "--${ACTION}" \
                    --exemption "$EXEMPTION_PATH" \
                    --pid-file "$PID_FILE" \
                    --out "$ACK_OUT" \
                    --port "$TPROXY_PORT" \
                    --lock "$LOCK_FILE"
                ;;
        esac
    fi
fi

if [ ! -f "$EXEMPTION_PATH" ]; then
    echo "sync-sandbox-ack: exemption file not found: $EXEMPTION_PATH" >&2
    exit 1
fi

UID_START=$(tr '\r\n' '  ' < "$EXEMPTION_PATH" | sed -n 's/.*"uid_start"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')
UID_END=$(tr '\r\n' '  ' < "$EXEMPTION_PATH" | sed -n 's/.*"uid_end"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p')
case "$UID_START:$UID_END" in
    :*|*:|*:*:*|*[!0-9:]*)
        echo "sync-sandbox-ack: invalid uid range in $EXEMPTION_PATH" >&2
        exit 1
        ;;
esac
if [ "$UID_START" -lt 100000 ] || [ "$UID_END" -lt "$UID_START" ]; then
    echo "sync-sandbox-ack: refusing unsafe uid range ${UID_START}-${UID_END}" >&2
    exit 1
fi
UID_RANGE="${UID_START}-${UID_END}"

sync_chain_rule() {
    ipt_bin="$1"
    command -v "$ipt_bin" >/dev/null 2>&1 || return 0
    "$ipt_bin" -w -t mangle -L "$CHAIN_NAME" -n >/dev/null 2>&1 || return 0

    while "$ipt_bin" -w -t mangle -C "$CHAIN_NAME" -m owner --uid-owner "$UID_RANGE" -j RETURN >/dev/null 2>&1; do
        "$ipt_bin" -w -t mangle -D "$CHAIN_NAME" -m owner --uid-owner "$UID_RANGE" -j RETURN
    done

    if [ "$ACTION" = "apply" ]; then
        "$ipt_bin" -w -t mangle -I "$CHAIN_NAME" 1 -m owner --uid-owner "$UID_RANGE" -j RETURN
    fi
}

sync_chain_rule iptables
sync_chain_rule ip6tables

if [ "$ACTION" = "remove" ]; then
    rm -f -- "$ACK_OUT"
    exit 0
fi

PORT_HEX=$(printf '%04X' "$TPROXY_PORT")
port_ready() {
    grep -Eqi "^[[:space:]]*[0-9]+:[[:space:]]+[0-9A-Fa-f]+:${PORT_HEX}[[:space:]]+[0-9A-Fa-f]+:[0-9A-Fa-f]+[[:space:]]+0A[[:space:]]" /proc/net/tcp /proc/net/tcp6 2>/dev/null || return 1
    grep -Eqi "^[[:space:]]*[0-9]+:[[:space:]]+[0-9A-Fa-f]+:${PORT_HEX}[[:space:]]+[0-9A-Fa-f]+:[0-9A-Fa-f]+[[:space:]]+07[[:space:]]" /proc/net/udp /proc/net/udp6 2>/dev/null || return 1
    return 0
}

elapsed=0
while [ "$elapsed" -lt "$WAIT_SECONDS" ]; do
    if port_ready; then
        break
    fi
    sleep 1
    elapsed=$((elapsed + 1))
done

if ! port_ready; then
    echo "sync-sandbox-ack: TCP+UDP TProxy port ${TPROXY_PORT} (0x${PORT_HEX}) not ready" >&2
    exit 1
fi

sh "$ACK_WRITER" \
    --no-lock \
    --exemption "$EXEMPTION_PATH" \
    --pid-file "$PID_FILE" \
    --out "$ACK_OUT" \
    --lock "$LOCK_FILE"
