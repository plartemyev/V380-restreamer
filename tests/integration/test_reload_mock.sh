#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: SIGHUP configuration reload and systemd notify readiness,
# watchdog and stopping messages (PLAN.md sections 6.3, 14, 17).
# args: <service binary> <mock camera binary> <rtsp probe binary>

set -eu

svc=$1
mock=$2
probe=$3
base=$(pwd)/reload-work
pwtext='s3cr3t-RELOAD!'
export MOCK_PASSWORD="$pwtext"
unset WATCHDOG_PID || true
svc_pid=0
mock_pid=0
notify_pid=0

cleanup() {
    if [ "$svc_pid" -ne 0 ]; then
        kill "$svc_pid" >/dev/null 2>&1 || true
        wait "$svc_pid" 2>/dev/null || true
    fi
    if [ "$mock_pid" -ne 0 ]; then
        kill "$mock_pid" >/dev/null 2>&1 || true
        wait "$mock_pid" 2>/dev/null || true
    fi
    if [ "$notify_pid" -ne 0 ]; then
        kill "$notify_pid" >/dev/null 2>&1 || true
        wait "$notify_pid" 2>/dev/null || true
    fi
    rm -rf "$base"
}
trap cleanup EXIT INT TERM

rm -rf "$base"
mkdir -p "$base"
pw=$base/cam.password
printf '%s\n' "$pwtext" > "$pw"
chmod 600 "$pw"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

wait_for_file() { # $1=file $2=extended regex
    i=0
    while [ $i -lt 150 ]; do
        if grep -qE -- "$2" "$1" 2>/dev/null; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}

http_ok() { # $1=port; succeeds on 200 "ok"
    python3 -I - "$1" <<'PY'
import http.client
import sys
try:
    c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=2)
    c.request("GET", "/healthz", headers={"Host": "127.0.0.1"})
    r = c.getresponse()
    body = r.read()
    sys.exit(0 if (r.status == 200 and body == b"ok\n") else 1)
except Exception:
    sys.exit(1)
PY
}

wait_http() { # $1=port $2=description
    i=0
    while [ $i -lt 100 ]; do
        if http_ok "$1"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "HTTP $2 port $1 never answered"
}

port_dead() { # $1=port
    python3 -I - "$1" <<'PY'
import socket
import sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1)
sys.exit(1 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 0)
PY
}

"$mock" 0 1001 stream:0 tone > "$base/mock.out" 2>&1 &
mock_pid=$!
wait_for_file "$base/mock.out" '^ready [0-9]+$' ||
    fail "mock did not become ready"
mock_port=$(sed -n 's/^ready \([0-9][0-9]*\)$/\1/p' "$base/mock.out")
[ -n "$mock_port" ] || fail "mock port not reported"

# A tiny receiver for sd_notify datagrams; it records each line into a file.
notify_name="@v380-reload-$$"
python3 -I - "$notify_name" "$base/notify.log" "$base/notify.ready" <<'PY' &
import os
import socket
import sys

name, out, ready = sys.argv[1], sys.argv[2], sys.argv[3]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind("\0" + name[1:])
open(ready, "w").close()
with open(out, "a", buffering=1) as f:
    s.settimeout(60)
    while True:
        try:
            data = s.recv(4096)
        except socket.timeout:
            break
        if not data:
            break
        f.write(data.decode("ascii", "replace") + "\n")
        if data == b"STOPPING=1":
            break
PY
notify_pid=$!
i=0
while [ $i -lt 100 ] && [ ! -f "$base/notify.ready" ]; do
    i=$((i + 1))
    sleep 0.1
done
[ -f "$base/notify.ready" ] || fail "notify listener did not start"

rtsp_port=$("$probe" --free-port)
http_port=$("$probe" --free-port)
while [ "$http_port" = "$rtsp_port" ]; do
    http_port=$("$probe" --free-port)
done
cat > "$base/v380.conf" <<CONF
[server]
bind = 127.0.0.1
rtsp_port = $rtsp_port
http_port = $http_port
stream_mode = always

[camera front]
id = 12345
ip = 127.0.0.1
port = $mock_port
streams = sd
password_file = $pw
CONF

: > "$base/svc.log"
NOTIFY_SOCKET="$notify_name" WATCHDOG_USEC=2000000 \
    "$svc" --config "$base/v380.conf" >> "$base/svc.log" 2>&1 &
svc_pid=$!
wait_for_file "$base/svc.log" 'event=started' ||
    fail "service did not start: $(tail -n 5 "$base/svc.log")"
wait_http "$http_port" "initial"
wait_for_file "$base/notify.log" '^READY=1$' ||
    fail "READY=1 was not sent to NOTIFY_SOCKET"
wait_for_file "$base/notify.log" '^WATCHDOG=1$' ||
    fail "WATCHDOG=1 was not sent by the watchdog timer"

# A valid reload switches listeners to the new ports without exiting.
rtsp_port2=$("$probe" --free-port)
http_port2=$("$probe" --free-port)
while [ "$http_port2" = "$rtsp_port2" ] || [ "$http_port2" = "$http_port" ]; do
    http_port2=$("$probe" --free-port)
done
sed -e "s/^rtsp_port = .*/rtsp_port = $rtsp_port2/" \
    -e "s/^http_port = .*/http_port = $http_port2/" \
    "$base/v380.conf" > "$base/v380.new"
mv "$base/v380.new" "$base/v380.conf"
kill -HUP "$svc_pid"
wait_for_file "$base/svc.log" 'event=reloading' ||
    fail "service did not log the reload"
wait_for_file "$base/svc.log" "component=http event=listening bind=127.0.0.1 port=$http_port2" ||
    fail "new HTTP listener was not announced: $(tail -n 8 "$base/svc.log")"
wait_http "$http_port2" "reloaded"
port_dead "$http_port" || fail "old HTTP listener still accepts connections"
kill -0 "$svc_pid" || fail "service exited on SIGHUP"
[ "$(grep -c '^READY=1$' "$base/notify.log")" -ge 2 ] ||
    fail "reload did not send READY=1 again"

# An invalid config on SIGHUP is rejected and the running service stays up.
printf 'not a config line\n' > "$base/v380.conf"
kill -HUP "$svc_pid"
wait_for_file "$base/svc.log" 'event=reload_failed' ||
    fail "service did not report the rejected reload"
kill -0 "$svc_pid" || fail "service exited on a rejected reload"
wait_http "$http_port2" "after rejected reload"

# A clean SIGTERM sends STOPPING=1 and exits 0.
kill -TERM "$svc_pid"
rc=0
wait "$svc_pid" || rc=$?
svc_pid=0
[ "$rc" -eq 0 ] || fail "service did not exit cleanly (rc=$rc)"
i=0
while [ $i -lt 50 ]; do
    if grep -q '^STOPPING=1$' "$base/notify.log" 2>/dev/null; then
        break
    fi
    i=$((i + 1))
    sleep 0.1
done
grep -q '^STOPPING=1$' "$base/notify.log" ||
    fail "STOPPING=1 was not sent on SIGTERM"
if grep -q 'event=assert_failed' "$base/svc.log"; then
    fail "service raised an assertion failure"
fi

echo "reload tests passed"
