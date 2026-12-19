#!/bin/sh

cd "$(dirname "$0")" || exit 1

BIN="../crocgw"
RUNDIR="/tmp/run/crocgw"
PIDFILE="$RUNDIR/daemon.pid"
LOCKFILE="$RUNDIR/daemon.lock"

RELAY_PASSWORD='LONG-RELAY-PASSWORD'
CROC_GATEWAY_TOKEN='CROC-GATEWAY-TOKEN'

umask 077
mkdir -p "$RUNDIR" || exit 1

http_error() {
    printf 'Status: %s\r\n' "$1"
    printf 'Content-Type: text/plain\r\n\r\n'
    printf '%s\n' "$2"
    exit 0
}

daemon_running() {
    [ -s "$PIDFILE" ] || return 1

    PID=$(cat "$PIDFILE")

    case "$PID" in
        ''|*[!0-9]*) return 1 ;;
    esac

    [ "$PID" -gt 1 ] || return 1
    kill -0 "$PID" 2>/dev/null || return 1

    [ "$(readlink "/proc/$PID/exe")" = "$(readlink -f "$BIN")" ]
}

# Authorize restart
RESTART=0

case "${QUERY_STRING:-}" in
    restart|restart\&*)
        [ "${REQUEST_METHOD:-}" = "GET" ] ||
            http_error "405 Method Not Allowed" "GET required"

        [ "$QUERY_STRING" = "restart&token=$CROC_GATEWAY_TOKEN" ] ||
            http_error "403 Forbidden" "Invalid token"

        RESTART=1
        ;;
esac

# Acquire exclusive startup lock
exec 9>"$LOCKFILE"
flock -x 9 || exit 1

# Handle restart
if [ "$RESTART" -eq 1 ]; then
    if daemon_running; then
        echo "Stopping crocgw daemon (PID $PID)" >&2

        kill -TERM "$PID" 2>/dev/null

        COUNT=0

        while daemon_running; do
            if [ "$COUNT" -ge 10 ]; then
                http_error "503 Service Unavailable" "Daemon shutdown timeout"
            fi

            sleep 1
            COUNT=$((COUNT + 1))
        done
    fi

    rm -f "$PIDFILE"
fi

# Start daemon if not running
if ! daemon_running; then
    echo "Starting crocgw daemon" >&2

    nohup "$BIN" daemon \
        -password "$RELAY_PASSWORD" \
        -ports 9009,9010,9011,9012 \
        </dev/null >/dev/null 2>&1 9>&- &

    echo "$!" > "$PIDFILE"

    sleep 1
fi

# Check daemon status
if ! daemon_running; then
    http_error "503 Service Unavailable" "Daemon startup failed"
fi

# Release startup lock
flock -u 9
exec 9>&-

# Return restart confirmation
if [ "$RESTART" -eq 1 ]; then
    printf 'Content-Type: text/plain\r\n'
    printf 'Cache-Control: no-store\r\n\r\n'
    printf 'Daemon restarted (PID %s)\n' "$PID"
    exit 0
fi

exec "$BIN" cgi -token "$CROC_GATEWAY_TOKEN"
