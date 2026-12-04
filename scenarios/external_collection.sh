#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later

set -eu
if [ "$(id -u)" -eq 0 ]; then
    printf '%s\n' "Run as a normal user; this script invokes sudo for BPF operations." >&2
    exit 2
fi
repository=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
make -C "$repository/src/collector"
exec sudo timeout --signal=TERM --kill-after=10s 1800s \
    python3 "$repository/tests/collector_scenarios.py" external-collection
