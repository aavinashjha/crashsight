# Multithread crash capture

The multithread path captures a primary stack at default-fatal signal delivery
and bounded sibling stacks as each admitted thread enters natural teardown.
It does not periodically sample, inject signals into siblings, install an
application crash handler, or require a live collector.

Sibling evidence can be late, unordered, incomplete, or absent. It represents
teardown context, not a simultaneous all-thread snapshot.

## Build

```sh
make -C src/multithread -j1
```

The default build admits eight threads and stores sixteen frames per record.
The generated `src/multithread/limits.h` keeps the BPF and Python record ABI in
sync.

## Main-thread and worker-thread scenarios

```sh
sh scenarios/multi_thread.sh main hybrid
sh scenarios/multi_thread.sh worker hybrid
```

Hybrid mode captures the primary stack at `signal_deliver` and sibling stacks
at `do_exit` entry. Compare mode captures both hooks for every admitted thread.
Exit mode captures every admitted stack at exit while still using
`signal_deliver` to establish the incident and primary identity.

```sh
sh scenarios/multi_thread.sh main compare
sh scenarios/multi_thread.sh main exit
```

Expected fixture roles include a crashing thread, a CPU-spinning worker, a
mutex-waiting worker, and a sleeping worker. Thread IDs, ordering, timings,
and exact frame counts vary between runs.

## Configurable limits

Rebuild and execute with explicit admission and frame limits:

```sh
sh scenarios/configurable_limits.sh \
  --thread-limit 4 \
  --frame-count 8 \
  --workers 7 \
  --capture hybrid
```

The arguments are:

1. `--thread-limit`: admitted thread limit, from 1 to 32;
2. `--frame-count`: frames per record, from 1 to 32;
3. `--workers`: worker count, from 1 to 63;
4. `--capture`: `hybrid`, `compare`, or `exit`.

The example creates eight total threads but admits only four. The primary
thread is retained, scheduling determines which siblings win the remaining
slots, and the output reports omitted threads.

## Complete multithread validation

```sh
make -C src/multithread -j1
OUTPUT="$(sudo mktemp -d /var/lib/crashsight-multithread-check.XXXXXX)"
sudo timeout --signal=TERM --kill-after=10s 1800s \
  python3 tests/multithread_scenarios.py \
  --repeat 10 \
  --output "$OUTPUT/results.jsonl"
```

The suite covers main-thread and worker-thread faults, admission pressure,
normal exit, handled `SIGSEGV`, external `SIGKILL`, and all three capture
modes. Negative cases verify that no incident, stack record, or stack walk is
created.

## Lifecycle and storage

The fixture waits behind a start gate while the orchestrator configures its
PID. The loader pins maps and links and exits before the fixture is released.
A default-disposition positive-code `SIGSEGV` establishes the incident. Other
threads terminate naturally and capture their own stacks.

The instance admits only one controlled process. Incident identity includes
the process start time and each member includes its thread start time.
Unresolved frame slots remain zeroed.

## Cleanup and limitations

Core dumping is disabled per fixture using `RLIMIT_CORE=0` and
`PR_SET_DUMPABLE=0`; host-wide core settings remain unchanged. Normal
completion and handled interruption remove owned fixtures and pins. Evidence
files remain for inspection.

The implementation does not establish behavior for older kernels, unusual
unwind layouts, core-enabled teardown, uninterruptible tasks, concurrent
primary faults, PID reuse stress, or production multi-process collection.
Timing output includes scheduling and capture work and is not an overhead
benchmark.
