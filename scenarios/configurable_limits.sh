#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later

set -eu

usage()
{
    printf '%s\n' "Usage: sh scenarios/configurable_limits.sh [--thread-limit N] [--frame-count N] [--workers N] [--capture hybrid|compare|exit]"
}

thread_limit=4
frame_count=8
workers=7
capture=hybrid
while [ "$#" -gt 0 ]; do
    option=$1
    shift
    case "$option" in
        --thread-limit)
            [ "$#" -gt 0 ] || { usage >&2; exit 2; }
            thread_limit=$1
            shift
            ;;
        --frame-count)
            [ "$#" -gt 0 ] || { usage >&2; exit 2; }
            frame_count=$1
            shift
            ;;
        --workers)
            [ "$#" -gt 0 ] || { usage >&2; exit 2; }
            workers=$1
            shift
            ;;
        --capture)
            [ "$#" -gt 0 ] || { usage >&2; exit 2; }
            capture=$1
            shift
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            printf '%s\n' "Unknown option: $option" >&2
            usage >&2
            exit 2
            ;;
    esac
done
case "$thread_limit:$frame_count:$workers" in
    *[!0-9:]*|:*|*::*|*:) printf '%s\n' "Limits and workers must be positive integers." >&2; exit 2;;
esac
case "$capture" in hybrid|compare|exit) ;; *) printf '%s\n' "Unknown capture mode: $capture" >&2; exit 2;; esac
if [ "$(id -u)" -eq 0 ]; then
    printf '%s\n' "Run as a normal user; this script invokes sudo for BPF operations." >&2
    exit 2
fi
repository=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
make -C "$repository/src/multithread" clean
make -C "$repository/src/multithread" \
    THREAD_LIMIT="$thread_limit" FRAME_COUNT="$frame_count"
output=$(sudo mktemp -d /var/lib/crashsight-limits.XXXXXX)
printf 'Evidence directory: %s\n' "$output"
exec sudo timeout --signal=TERM --kill-after=10s 1800s \
    python3 "$repository/tests/multithread_scenarios.py" \
    --scenario limit --workers "$workers" --capture "$capture" \
    --output "$output/results.jsonl"
