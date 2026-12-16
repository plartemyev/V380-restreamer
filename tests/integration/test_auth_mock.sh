#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: service authentication against the mock camera
# (PLAN.md sections 17 and 19, M1 acceptance). Scenarios: success, two
# cameras in parallel, every documented rejection code, a camera-specific
# code, truncated/aborted responses, a camera that closes before the request,
# the auth-response timeout, and connection refusal with bounded backoff
# (including the documented 1 s first backoff). Every scenario asserts that
# no secret material appears in the logs. args: <service binary> <mock camera
# binary> <rtsp probe binary>

set -eu

svc=$1
mock=$2
probe=$3
base=$(pwd)/auth-work
pwtext='s3cr3t-PW!'
export MOCK_PASSWORD="$pwtext" # the mock decrypts the cmd 1167 envelope
svc_pid=0
mock_pid=0

cleanup() {
    if [ "$svc_pid" -ne 0 ]; then
        kill "$svc_pid" >/dev/null 2>&1 || true
    fi
    if [ "$mock_pid" -ne 0 ]; then
        kill "$mock_pid" >/dev/null 2>&1 || true
    fi
    rm -rf "$base"
}
trap cleanup EXIT INT TERM

rm -rf "$base"
mkdir -p "$base"
pw=$base/front.password
printf '%s\n' "$pwtext" > "$pw"
chmod 600 "$pw"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

start_mock() { # $1=result  $2=mode (optional)
    "$mock" 0 "$1" "${2:-normal}" > "$base/mock.out" 2>&1 &
    mock_pid=$!
    i=0
    while [ $i -lt 150 ]; do
        if grep -q '^ready ' "$base/mock.out" 2>/dev/null; then
            break
        fi
        i=$((i + 1))
        sleep 0.1
    done
    grep -q '^ready ' "$base/mock.out" || fail "mock did not become ready"
    mock_port=$(sed -n 's/^ready \([0-9][0-9]*\)$/\1/p' "$base/mock.out")
    [ -n "$mock_port" ] || fail "mock port not reported"
}

server_section() { # listeners on loopback, on ports nothing else holds
    rp=$("$probe" --free-port)
    hp=$("$probe" --free-port)
    while [ "$hp" = "$rp" ]; do hp=$("$probe" --free-port); done
    printf '[server]\nbind = 127.0.0.1\nrtsp_port = %s\nhttp_port = %s\nstream_mode = always\n' \
        "$rp" "$hp"
}

write_conf() { # $1=camera port
    server_section > "$base/v380.conf"
    printf '[camera front]\nid = 12345\nip = 127.0.0.1\nport = %s\nstreams = sd\npassword_file = %s\n' \
        "$1" "$pw" >> "$base/v380.conf"
}

write_conf_two() { # $1=camera port for both cameras
    server_section > "$base/v380.conf"
    printf '[camera front]\nid = 12345\nip = 127.0.0.1\nport = %s\nstreams = sd\npassword_file = %s\n[camera drive]\nid = 67890\nip = 127.0.0.1\nport = %s\nstreams = hd\npassword_file = %s\n' \
        "$1" "$pw" "$1" "$pw" >> "$base/v380.conf"
}

start_svc() {
    : > "$base/svc.log"
    "$svc" --config "$base/v380.conf" >> "$base/svc.log" 2>&1 &
    svc_pid=$!
    i=0
    while [ $i -lt 150 ]; do
        if grep -q 'event=listening' "$base/svc.log" 2>/dev/null; then
            return 0
        fi
        kill -0 "$svc_pid" 2>/dev/null || break
        i=$((i + 1))
        sleep 0.1
    done
    fail "service did not start listening: $(tail -n 3 "$base/svc.log")"
}

# Terminates the service with SIGTERM and asserts a clean exit.
stop_svc() {
    kill -TERM "$svc_pid" 2>/dev/null || fail "service already exited"
    rc=0
    wait "$svc_pid" || rc=$?
    svc_pid=0
    [ "$rc" -eq 0 ] || fail "service did not exit cleanly (rc=$rc)"
}

stop_mock() {
    kill "$mock_pid" >/dev/null 2>&1 || true
    wait "$mock_pid" 2>/dev/null || true
    mock_pid=0
}

wait_log() { # $1=extended regex; bounded to ~15 s
    i=0
    while [ $i -lt 150 ]; do
        if grep -qE -- "$1" "$base/svc.log"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "timeout waiting for log pattern: $1"
}

check_no_secrets() {
    if grep -qF -- "$pwtext" "$base/svc.log"; then
        fail "password text leaked into the log"
    fi
    if grep -qE 'ticket=|envelope=' "$base/svc.log"; then
        fail "ticket or envelope material logged"
    fi
}

wait_auth_ok_count() { # $1=expected count; bounded to ~15 s
    i=0
    while [ $i -lt 150 ]; do
        count=$(grep -c 'event=auth_ok' "$base/svc.log" || true)
        if [ "$count" -ge "$1" ]; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "timeout waiting for $1 auth_ok lines (got $count)"
}

# --- scenario: success ----------------------------------------------------

start_mock 1001 normal
write_conf "$mock_port"
start_svc
wait_log 'event=auth_ok'
grep -q 'channels=1' "$base/svc.log" || fail "channel count not logged"
grep -q 'audio=1' "$base/svc.log" || fail "audio capability not logged"
grep -q 'ptz=1' "$base/svc.log" || fail "ptz capability not logged"
check_no_secrets
stop_svc
stop_mock

# --- scenario: two cameras authenticate in parallel ------------------------

start_mock 1001 normal
write_conf_two "$mock_port"
start_svc
wait_auth_ok_count 2
grep -q 'event=auth_ok camera=front' "$base/svc.log" ||
    fail "front camera did not authenticate"
grep -q 'event=auth_ok camera=drive' "$base/svc.log" ||
    fail "drive camera did not authenticate"
check_no_secrets
stop_svc
stop_mock

# --- scenarios: rejection codes -------------------------------------------

for pair in '1011 invalid_username' '1012 invalid_password' \
    '1018 invalid_device'; do
    set -- $pair
    start_mock "$1" normal
    write_conf "$mock_port"
    start_svc
    wait_log "event=auth_rejected.*result=$2"
    grep -q 'hint=' "$base/svc.log" || fail "no actionable hint for $2"
    check_no_secrets
    stop_svc
    stop_mock
done

# --- scenario: camera-specific result code (bounded retry) -----------------

start_mock 20017 normal
write_conf "$mock_port"
start_svc
wait_log 'event=auth_error.*result=20017'
check_no_secrets
stop_svc
stop_mock

# --- scenarios: broken responses (EOF mid-auth) -----------------------------

for mode in truncate close; do
    start_mock 1001 "$mode"
    write_conf "$mock_port"
    start_svc
    wait_log 'event=reconnect.*reason=auth_eof'
    check_no_secrets
    stop_svc
    stop_mock
done

# --- scenario: camera closes before reading the request ---------------------

start_mock 1001 early
write_conf "$mock_port"
start_svc
wait_log 'event=reconnect.*reason=(auth_eof|auth_read_error|send_failed|connection_lost|connect_failed)'
check_no_secrets
stop_svc
stop_mock

# --- scenario: auth response timeout (mock answers too late) ----------------

start_mock 1001 delay:8000
write_conf "$mock_port"
start_svc
wait_log 'event=reconnect.*reason=auth_timeout'
check_no_secrets
stop_svc
stop_mock

# --- scenario: connection refused with bounded backoff ----------------------

write_conf 1 # port 1: nothing listens on loopback
start_svc
wait_log 'event=reconnect.*(reason=connect_refused|reason=connect_failed)'
i=0
while [ $i -lt 50 ]; do # observe ~5 s of retries
    i=$((i + 1))
    sleep 0.1
done
count=$(grep -c 'event=reconnect.*reason=connect' "$base/svc.log" ||
    true)
if [ "$count" -lt 2 ]; then
    fail "no reconnect attempts observed (count=$count)"
fi
if [ "$count" -gt 8 ]; then
    fail "backoff is not bounded (count=$count in ~5 s)"
fi
# The first network failure uses the documented 1 s base (+/-20% jitter).
# A 2 s base means the failure counter is off by one.
first_delay=$(sed -n 's/.*delay_ms=\([0-9][0-9]*\).*/\1/p' "$base/svc.log" |
    head -n 1)
[ -n "$first_delay" ] || fail "no delay_ms in the reconnect log"
if [ "$first_delay" -lt 800 ] || [ "$first_delay" -gt 1200 ]; then
    fail "first backoff is ${first_delay}ms, expected 800..1200ms"
fi
check_no_secrets
stop_svc

echo "auth integration tests passed"
