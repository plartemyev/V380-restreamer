#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Runs a libFuzzer harness against a private copy of its seed corpus
# (PLAN.md sections 16 and 17). FUZZ_SECONDS bounds the run; CI raises it.
# The harnesses run in parallel under Meson, so each one gets a work
# directory of its own. args: <fuzz binary> <corpus dir>

set -eu

bin=$1
corpus=$2
seconds=${FUZZ_SECONDS:-15}
work=$(pwd)/fuzz-work-$(basename "$bin")

# Meson passes the harness as a bare name relative to the test workdir;
# prefix it so exec resolves the file instead of searching PATH.
case "$bin" in
    */*) ;;
    *) bin="./$bin" ;;
esac

rm -rf "$work"
mkdir -p "$work"
for f in "$corpus"/*; do
    cp "$f" "$work/"
done

exec "$bin" -max_total_time="$seconds" -max_len=65536 \
    -print_final_stats=1 "$work"
