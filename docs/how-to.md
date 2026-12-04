# Operating CrashSight

This guide covers the collector in `src/collector/`: scope configuration,
single-process crash capture, live collection, retained evidence, recovery,
and cleanup.

## Supported trial environment

- x86_64 Linux with cgroup v2 and systemd.
- Readable `/sys/kernel/btf/vmlinux`.
- bpffs mounted at `/sys/fs/bpf`.
- Signal tracepoints, BPF links, ring buffers, build-ID user stacks, map
  iteration, and `task_struct.start_boottime`.
- Clang/LLVM with the BPF backend, a C compiler, make, pkg-config, libbpf,
  bpftool, Python 3.9+, binutils, GNU timeout, strace, and sudo.

Containers commonly lack the required capabilities even when running as root.
Verifier, capability, and prerequisite failures are reported as failures.

## Build

```sh
make -C src/collector -j1
```

If tools have non-default names:

```sh
make -C src/collector -j1 \
  CLANG=/absolute/path/to/clang \
  BPFTOOL=/absolute/path/to/bpftool
```

## Single-process recovery scenario

```sh
sh scenarios/single_thread.sh
```

The scenario creates a private transient service and cgroup, loads the BPF
programs, exits the loader, crashes the controlled process, reopens the pinned
maps from a fresh process, persists the record, acknowledges the exact key,
and cleans up owned kernel resources.

The recovery process is launched by the scenario orchestrator. Automatic
service restart policy is outside this repository.

## External collection scenario

```sh
sh scenarios/external_collection.sh
```

This starts a separate live collector, captures a controlled hardware
`SIGSEGV`, stops the collector, crashes a second target while no collector is
running, and then recovers both retained records. Live and recovered copies
share the same key and must be deduplicated.

## Manual cgroup integration

Use only a disposable cgroup-v2 subtree that you own:

```sh
REPOSITORY="$(pwd)"
COLLECTOR="$REPOSITORY/src/collector"
CONTROL="$REPOSITORY/tests/collector_scenarios.py"
CGROUP=/sys/fs/cgroup/system.slice/my-disposable-test.service
PINS="/sys/fs/bpf/crashsight-$(cat /proc/sys/kernel/random/uuid)"

make -C "$COLLECTOR" -j1
sudo python3 "$CONTROL" attach "$PINS" "$CGROUP"
sudo python3 "$CONTROL" stats "$PINS"
```

Listen without acknowledging retained evidence:

```sh
sudo python3 "$CONTROL" listen "$PINS" --seconds 30
```

In another terminal, launch a controlled target:

```sh
sudo "$COLLECTOR/probe" target "$CGROUP" segv 11
```

Persist retained evidence and acknowledge exact keys:

```sh
JOURNAL=/var/lib/crashsight-manual-journal
sudo python3 "$CONTROL" recover "$PINS" "$JOURNAL"
sudo python3 "$CONTROL" stats "$PINS"
sudo python3 "$CONTROL" show "$JOURNAL/EXACT_KEY.record"
```

Recover before detaching if evidence is required:

```sh
sudo python3 "$CONTROL" detach "$PINS"
```

Use one live reader and one durable journal per pin set. A live read is not an
acknowledgement. Recovery serializes readers, validates records, writes and
fsyncs a private pending file, acknowledges the exact retained key, and then
publishes the durable record.

## Complete collector validation

```sh
make -C src/collector -j1
sudo timeout --signal=TERM --kill-after=10s 1800s \
  python3 tests/collector_scenarios.py run 1
```

Repeat timing, concurrency, retention, and lifecycle coverage:

```sh
sudo timeout --signal=TERM --kill-after=10s 1800s \
  python3 tests/collector_scenarios.py run 10
```

The suite covers:

- six default-fatal signals and a hardware `SIGSEGV`;
- cgroup scope, process and thread identity, non-root targets, and descendants;
- handled, ignored, externally generated, cross-thread, normal-exit,
  `SIGTERM`, `SIGKILL`, and disabled-scope exclusions;
- build-ID normalization, post-exit symbolication, unresolved frames, and
  frame capacity;
- live collection, collector absence, restart recovery, and pre-attachment
  exclusion;
- partial writes, interruption before and after acknowledgement, invalid
  records, private-directory enforcement, and reader locking;
- simultaneous faults, exact-key acknowledgement, retained-map capacity,
  ring pressure, stale cgroups, and owned-resource cleanup.

## Capture contract

Raw signal generation qualifies six crash signals and records a bounded
candidate. Signal delivery rechecks scope and default disposition, consumes
the candidate, and captures the current thread's user stack.

Each record contains sixteen 32-byte frame slots by default. Valid frames use
ELF build IDs and module-relative offsets. Invalid, unresolved, or raw-IP
frames are zeroed before retained or live output.

Retained-map insertion and ring emission are independent operations. Either
can fail. Inspect the counters alongside records; a live event is not proof of
durable retention.

## Evidence and cleanup

Validation writes root-owned evidence under `/var/lib/crashsight-results`.
Existing evidence is never represented as fresh validation.

Normal completion, errors, `Ctrl+C`, and `SIGTERM` clean up owned transient
services and bpffs pins. `SIGKILL`, host failure, or cleanup errors can leave
resources behind. Inspect and remove only the exact service, pin path, journal,
or evidence directory printed by the failed invocation. Never use wildcard
deletion.

## Limits

- Retained records and frames are deliberately bounded.
- Pinned maps survive userspace failure but not host reboot.
- Fatal delivery is observed; subsequent exit is not correlated.
- Cross-thread and externally sent fatal signals are excluded from the
  single-process fault-site policy.
- OOM, PID reuse stress, ptrace/seccomp interactions, unusual unwind layouts,
  network delivery, and performance overhead are not established.
