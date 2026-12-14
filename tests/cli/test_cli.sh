#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# CLI acceptance checks (PLAN.md section 17): exit codes, option parsing and
# --check output. Runs in the Meson test workdir; all scratch files live in a
# local cli-work directory.

set -eu

bin=$1
base=$(pwd)/cli-work
rm -rf "$base"
mkdir -p "$base"
trap 'rm -rf "$base"' EXIT

pw=$base/front.password
cfg=$base/v380.conf
printf 'secret\n' > "$pw"
chmod 600 "$pw"
printf '[camera front]\nid = 12345\nip = 192.0.2.10\nstreams = sd,hd\npassword_file = %s\n' "$pw" > "$cfg"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

"$bin" --version | grep -q '^v380-restreamer ' || fail "--version output"
"$bin" --help | grep -q '^usage: v380-restreamer' || fail "--help output"

out=$("$bin" --config "$cfg" --check) || fail "--check rejected a valid config"
printf '%s\n' "$out" | grep -q 'config OK: 1 camera' || fail "--check summary"
printf '%s\n' "$out" | grep -q 'camera front:' || fail "--check camera line"
"$bin" --config="$cfg" --check >/dev/null || fail "--config=path form"

if "$bin" --check >/dev/null 2>&1; then
    fail "missing --config accepted"
fi
if "$bin" --bogus >/dev/null 2>&1; then
    fail "unknown option accepted"
fi
if "$bin" --config "$cfg" --config "$cfg" --check >/dev/null 2>&1; then
    fail "duplicate --config accepted"
fi
if "$bin" --config >/dev/null 2>&1; then
    fail "missing --config value accepted"
fi
if "$bin" --config "$cfg" --log-level loud --check >/dev/null 2>&1; then
    fail "invalid --log-level accepted"
fi
if "$bin" --config= --check >/dev/null 2>&1; then
    fail "empty --config= accepted"
fi
if "$bin" --config "" --check >/dev/null 2>&1; then
    fail "empty --config value accepted"
fi
if "$bin" --config "$cfg" --log-level= --check >/dev/null 2>&1; then
    fail "empty --log-level= accepted"
fi
if "$bin" --config "$cfg" --log-level info --log-level debug --check \
    >/dev/null 2>&1; then
    fail "duplicate --log-level accepted"
fi
"$bin" --config "$cfg" --log-level debug --check >/dev/null ||
    fail "valid --log-level rejected"

printf '[server]\nrtsp_port = 9000\nhttp_port = 9000\n' > "$base/bad.conf"
printf '[camera c]\nid = 1\nip = 192.0.2.10\nstreams = sd\npassword_file = %s\n' "$pw" >> "$base/bad.conf"
if "$bin" --config "$base/bad.conf" --check >/dev/null 2>&1; then
    fail "equal rtsp/http ports accepted"
fi

chmod 644 "$pw"
if "$bin" --config "$cfg" --check >/dev/null 2>&1; then
    fail "world-readable password file accepted"
fi

# ptz_step = on is reported on the camera line.
chmod 600 "$pw"
printf 'ptz_step = on\n' >> "$cfg"
out=$("$bin" --config "$cfg" --check) || fail "--check rejected ptz_step = on"
printf '%s\n' "$out" | grep -q 'camera front:.* ptz=step$' ||
    fail "--check does not report ptz=step"
sed 's/^ptz_step = on$/ptz_step = maybe/' "$cfg" > "$base/step.conf"
if "$bin" --config "$base/step.conf" --check >"$base/step.out" 2>&1; then
    fail "ptz_step = maybe accepted"
fi
grep -q 'ptz_step must be on|off' "$base/step.out" ||
    fail "ptz_step error message: $(cat "$base/step.out")"

echo "cli tests passed"
