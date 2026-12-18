#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Checks the gcovr JSON-summary coverage floors for protocol/RTSP parsers
and the camera state machine.

usage: coverage_floor.py coverage-summary.json
"""

import json
import re
import sys

FLOOR = 80.0
GROUPS = {
    'protocol/crypto/RTSP': [
        r'^src/(auth|crypto|digest|frame|audio|media_login|prelogin)\.c$',
        r'^src/rtsp/.*\.c$',
    ],
    'parsers': [
        r'^src/(frame|audio|config|crypto)\.c$',
        r'^src/rtsp/(rtsp_msg|rtp)\.c$',
        r'^src/http/(xml|http)\.c$',
    ],
    'camera state machine': [
        r'^src/(camera|camera_login|camera_media|camera_ptz|ptz)\.c$',
    ],
}


def totals(files, patterns):
    covered = total = 0
    for entry in files:
        if any(re.match(p, entry['filename']) for p in patterns):
            covered += entry['line_covered']
            total += entry['line_total']
    return covered, total


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as handle:
            data = json.load(handle)
        files = data['files']
    except (OSError, ValueError, KeyError) as problem:
        print(f'coverage floor: cannot read summary: {problem}')
        return 2
    failed = False
    for name, patterns in GROUPS.items():
        covered, total = totals(files, patterns)
        pct = (100.0 * covered / total) if total else 0.0
        print(f'{name}: {pct:.1f}% ({covered}/{total}) floor {FLOOR:.0f}%')
        if pct < FLOOR:
            failed = True
    if failed:
        print('coverage floor: FAILED')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
