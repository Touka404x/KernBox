#!/system/bin/sh
# Standalone sing-box lifecycle wrapper for KernBox sandbox_guard.
# Brackets restarts with `ctl upgrade-begin` / `ctl upgrade-end` to preserve
# zero-leak Fail-Closed protection while waiting for TCP+UDP :1537 readiness.
set -eu

SCRIPT_DIR=$(dirname -- "$0")
PROXY_DIR=${PROXY_DIR:-/data/adb/sandbox_proxy}
CORE_BIN=${CORE_BIN:-${PROXY_DIR}/sing-box}
CONFIG_PATH=${CONFIG_PATH:-${PROXY_DIR}/config.json}
PID_FILE=${PID_FILE:-${PROXY_DIR}/core.pid}
ACK_OUT=${ACK_OUT:-${PROXY_DIR}/sandbox_ack.v1.json}
LOG_FILE=${LOG_FILE:-${PROXY_DIR}/sing-box.log}
GUARD_BIN=${GUARD_BIN:-/data/adb/sandbox_guard/sandbox_guard}
EXEMPTION_PATH=${EXEMPTION_PATH:-/data/adb/sandbox_guard/exemption.v1.json}
LOCK_FILE=${LOCK_FILE:-/data/adb/.sandbox_netfilter.lock}
TPROXY_PORT=${TPROXY_PORT:-1537}
UPGRADE_TTL=${UPGRADE_TTL:-90}
WAIT_SECONDS=${WAIT_SECONDS:-15}
ACK_WRITER=${ACK_WRITER:-}

if [ -z "$ACK_WRITER" ]; then
    if [ -x "${SCRIPT_DIR}/write_sandbox_ack.sh" ]; then
        ACK_WRITER="${SCRIPT_DIR}/write_sandbox_ack.sh"
    elif [ -x "${SCRIPT_DIR}/../common/write_sandbox_ack.sh" ]; then
        ACK_WRITER="${SCRIPT_DIR}/../common/write_sandbox_ack.sh"
    else
        ACK_WRITER="${PROXY_DIR}/write_sandbox_ack.sh"
    fi
fi

PORT_HEX=$(printf '%04X' "$TPROXY_PORT")

port_ready() {
    grep -Eqi "^[[:space:]]*[0-9]+:[[:space:]]+[0-9A-Fa-f]+:${PORT_HEX}[[:space:]]+[0-9A-Fa-f]+:[0-9A-Fa-f]+[[:space:]]+0A[[:space:]]" /proc/net/tcp /proc/net/tcp6 2>/dev/null || return 1
    grep -Eqi "^[[:space:]]*[0-9]+:[[:space:]]+[0-9A-Fa-f]+:${PORT_HEX}[[:space:]]+[0-9A-Fa-f]+:[0-9A-Fa-f]+[[:space:]]+07[[:space:]]" /proc/net/udp /proc/net/udp6 2>/dev/null || return 1
    return 0
}

wait_ready() {
    elapsed=0
    while [ "$elapsed" -lt "$WAIT_SECONDS" ]; do
        if port_ready; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    return 1
}

stop_core() {
    if [ -f "$PID_FILE" ]; then
        old_pid=$(tr -d '\r\n[:space:]' < "$PID_FILE" 2>/dev/null || true)
        case "$old_pid" in
            ''|0|*[!0-9]*) ;;
            *)
                if [ -d "/proc/$old_pid" ]; then
                    kill -TERM "$old_pid" 2>/dev/null || true
                    tries=0
                    while [ "$tries" -lt 10 ] && [ -d "/proc/$old_pid" ]; do
                        sleep 1
                        tries=$((tries + 1))
                    done
                    [ -d "/proc/$old_pid" ] && kill -9 "$old_pid" 2>/dev/null || true
                fi
                ;;
        esac
        rm -f -- "$PID_FILE"
    fi
}

start_core() {
    if [ ! -x "$CORE_BIN" ]; then
        echo "sing-box proxy.sh: binary not executable: $CORE_BIN" >&2
        exit 1
    fi
    if [ ! -f "$CONFIG_PATH" ]; then
        echo "sing-box proxy.sh: config not found: $CONFIG_PATH" >&2
        exit 1
    fi
    umask 077
    nohup "$CORE_BIN" run -D "$PROXY_DIR" -c "$CONFIG_PATH" >"$LOG_FILE" 2>&1 &
    new_pid=$!
    printf '%s\n' "$new_pid" > "$PID_FILE"
    chmod 0600 "$PID_FILE"
}

write_ack() {
    if [ -f "$EXEMPTION_PATH" ]; then
        sh "$ACK_WRITER" \
            --exemption "$EXEMPTION_PATH" \
            --pid-file "$PID_FILE" \
            --out "$ACK_OUT" \
            --lock "$LOCK_FILE"
    fi
}

cmd=${1:-status}
case "$cmd" in
    start)
        stop_core
        start_core
        if ! wait_ready; then
            echo "sing-box proxy.sh: TCP+UDP :${TPROXY_PORT} (sandbox-tproxy) failed to become ready" >&2
            exit 1
        fi
        write_ack
        ;;
    stop)
        stop_core
        rm -f -- "$ACK_OUT"
        ;;
    restart|reload)
        fence_active=0
        if [ -x "$GUARD_BIN" ]; then
            if "$GUARD_BIN" ctl upgrade-begin "$UPGRADE_TTL" >/dev/null 2>&1; then
                fence_active=1
            fi
        fi
        stop_core
        start_core
        if ! wait_ready; then
            echo "sing-box proxy.sh: TCP+UDP :${TPROXY_PORT} not ready; keeping upgrade fence closed" >&2
            exit 1
        fi
        write_ack
        if [ "$fence_active" = "1" ]; then
            "$GUARD_BIN" ctl upgrade-end >/dev/null 2>&1 || true
        fi
        ;;
    ack)
        if ! port_ready; then
            echo "sing-box proxy.sh: TCP+UDP :${TPROXY_PORT} not ready" >&2
            exit 1
        fi
        write_ack
        ;;
    status)
        if [ -f "$PID_FILE" ]; then
            cur_pid=$(tr -d '\r\n[:space:]' < "$PID_FILE" 2>/dev/null || true)
            if [ -n "$cur_pid" ] && [ -d "/proc/$cur_pid" ] && port_ready; then
                echo "running pid=${cur_pid} tproxy_port=${TPROXY_PORT}"
                exit 0
            fi
        fi
        echo "stopped"
        exit 1
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|reload|ack|status}" >&2
        exit 2
        ;;
esac
