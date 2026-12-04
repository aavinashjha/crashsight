# CrashSight

CrashSight uses Linux eBPF to capture privacy-bounded
crash fingerprints outside the crashing process. It records normalized
build-ID and module-offset frames, retains bounded evidence in kernel-pinned
maps, and supports recovery after the collector or monitored process exits.

The repository also includes multithread capture that correlates a primary
fatal signal with bounded sibling-thread stacks collected during natural
process teardown. Sibling records are teardown context, not an atomic
all-thread snapshot.

## Features

- Default-fatal signal qualification and primary-thread stack capture.
- Cgroup-v2 scoping before stack collection.
- Build-ID and module-relative offset normalization without raw-address fallback.
- Bounded retained records that survive userspace restart, but not host reboot.
- Live collection plus durable local recovery with exact-key acknowledgement.
- Primary and sibling stack capture with configurable thread and frame limits.
- Real-process positive and negative scenarios; no mocked BPF capture path.

## Architecture

![CrashSight architecture from crash evidence to fleet action](docs/images/crashsight-fosdem-architecture.png)

The figure shows the proposal's end-to-end integration model. This repository
implements the on-device scope verification, stack capture, normalization,
bounded retained records, live events, and restart recovery. Fleet aggregation
and deployment workflows are integration points outside this repository. The
multithread source currently attaches `kprobe/do_exit`; the figure uses
`sched_process_exit` as a conceptual label for teardown-time sibling capture.

## How it works

### Single-process capture

1. `raw_tracepoint/signal_generate` qualifies supported default-fatal signals,
   rejects external or unsuccessful generation, and stages a candidate keyed by
   process, thread, process start time, and signal.
2. `tracepoint/signal/signal_deliver` rechecks cgroup scope and default signal
   disposition, consumes the candidate, and captures the crashing thread.
3. `bpf_get_stack` requests user frames as ELF build IDs and module-relative
   offsets. Unresolved or raw-address frames are zeroed before output.
4. The record is written independently to a bounded retained map and a ring
   buffer. A live reader does not acknowledge or remove retained evidence.
5. Recovery validates and durably writes a record before acknowledging its exact
   retained-map key.

### Multithread capture

- `tracepoint/signal/signal_deliver` establishes the incident and primary thread.
  Depending on the selected mode, it also captures delivery-time stacks.
- `kprobe/do_exit` captures admitted threads as they enter natural teardown.
- Process and thread start times prevent stale PID or TID reuse from joining an
  incident. The primary thread is retained when the configured admission limit
  is reached.
- Sibling records are ordered by teardown and may be incomplete; they are not a
  simultaneous snapshot.

### Infrastructure and lifecycle

- **Scope:** the collector uses a configured cgroup-v2 ancestor; multithread
  capture uses a configured TGID plus process and thread start-time identity.
- **Maps:** control/configuration, pending candidates or active incidents,
  admitted members, retained records, per-CPU scratch storage, statistics, and
  the collector ring buffer.
- **Kernel metadata:** `bpftool` generates `vmlinux.h` from host BTF and CO-RE
  reads stable `task_struct` fields needed for process and thread identity.
- **Pinned lifetime:** libbpf loaders attach the programs and pin maps and BPF
  links in bpffs. The loaders can exit while the hooks and retained records
  remain available. Pins do not survive reboot.
- **Bounded data:** record, thread, and frame capacities are fixed before BPF
  load so memory use and verifier-visible loops remain bounded.
- **Userspace control:** Python scenario controllers configure scope, launch
  fixtures, read live events, recover retained records, acknowledge exact keys,
  report counters, and clean up owned resources.

## Code organization and important files

| Path | Role |
|---|---|
| `src/collector/capture.bpf.c` | Signal-generation and signal-delivery hooks, cgroup filtering, stack capture, retained records, ring output, and counters |
| `src/collector/capture.h` | Collector map values, record ABI, frame layout, capacities, and statistics |
| `src/collector/probe.c` | libbpf loader, map/link pinning, live ring reader, and controlled crash fixtures |
| `src/collector/unresolved.c` | Fixture used to verify that unresolved frames are removed from output |
| `src/collector/Makefile` | Collector prerequisite checks and host-specific BPF/userspace build |
| `src/multithread/capture.bpf.c` | Primary incident correlation, thread admission, `signal_deliver` and `do_exit` capture, and normalized records |
| `src/multithread/capture.h` | Multithread configuration, incident, member, record, hook, and statistics ABI |
| `src/multithread/loader.c` | Loads and pins multithread programs, maps, and links, then exits |
| `src/multithread/fixture.c` | Main-thread and worker-thread crash workloads with spinning, waiting, and sleeping siblings |
| `src/multithread/Makefile` | Generates shared thread/frame limits and builds the BPF program, loader, and fixture |
| `tests/collector_scenarios.py` | Collector orchestration, recovery implementation, negative cases, lifecycle checks, and repeated real-process validation |
| `tests/multithread_scenarios.py` | Multithread orchestration, stack resolution, mode checks, admission checks, and cleanup validation |
| `scenarios/` | Focused commands for single-process, external-collector, multithread, and configurable-limit examples |
| `tests/run_all.sh` | Complete collector and multithread validation entry point |
| `docs/how-to.md` | Collector operation, manual integration, recovery contract, cleanup, and limits |
| `docs/multithread.md` | Multithread lifecycle, capture modes, output interpretation, and caveats |

## Prerequisites

The current validation target is x86_64 Linux with cgroup v2, systemd, readable
kernel BTF at `/sys/kernel/btf/vmlinux`, and bpffs mounted at `/sys/fs/bpf`.
Required tools include Clang/LLVM with the BPF backend, a C compiler, make,
pkg-config, libbpf development files, bpftool, Python 3.9 or newer, binutils,
GNU timeout, strace, and sudo.

Install prerequisites through the normal administrator process. CrashSight
does not install packages, mount filesystems, change sysctls, or modify
unrelated services.

## Build

Build as a normal user:

```sh
make -j1
```

Generated objects and `vmlinux.h` are host-specific. Rebuild on each target
host rather than copying build output.

## Scenarios

Run focused scenarios as a normal user. Each script invokes `sudo` only for
the privileged BPF and cgroup operations. `single_thread.sh` and
`external_collection.sh` take no arguments.

### Multithread parameters

`multi_thread.sh` accepts a failure location followed by a capture mode. The
defaults are `main hybrid`.

- `main`: the main thread crashes while three workers are spinning, waiting on
  a mutex, and sleeping.
- `worker`: one worker crashes while the main thread and two sibling workers
  are still active.
- `hybrid`: capture the primary stack at `signal_deliver`, then capture each
  admitted sibling as it enters `do_exit`.
- `compare`: capture every admitted thread at both `signal_deliver` and
  `do_exit` so the normalized stacks can be compared.
- `exit`: use `signal_deliver` to establish the incident and primary identity,
  but capture every admitted stack at `do_exit`.

`configurable_limits.sh` accepts named options. Its defaults are
`--thread-limit 4 --frame-count 8 --workers 7 --capture hybrid`.

- `--thread-limit N`: admit 1 to 32 threads for the incident. The primary is
  retained; scheduling determines which siblings occupy the remaining slots.
- `--frame-count N`: store 1 to 32 normalized frames per stack record.
- `--workers N`: start 1 to 63 workers in addition to the main thread.
- `--capture MODE`: select `hybrid`, `compare`, or `exit` as described above.

Sibling records describe teardown context and are not a simultaneous snapshot
of every thread.

### Single-process recovery

```sh
sh scenarios/single_thread.sh
```

![CrashSight single-process recovery](docs/images/scenario-single-thread.png)

### External collection and recovery

```sh
sh scenarios/external_collection.sh
```

![CrashSight external collection and recovery](docs/images/scenario-external-collection.png)

### Main-thread failure with sibling capture

```sh
sh scenarios/multi_thread.sh main hybrid
```

![CrashSight main-thread failure with sibling stacks](docs/images/scenario-multi-thread-main-hybrid.png)

### Worker-thread failure with hook comparison

```sh
sh scenarios/multi_thread.sh worker compare
```

![CrashSight worker-thread failure with delivery and exit stacks](docs/images/scenario-multi-thread-worker-compare.png)

### Configurable limits

```sh
sh scenarios/configurable_limits.sh \
  --thread-limit 4 \
  --frame-count 8 \
  --workers 7 \
  --capture hybrid
```

![CrashSight configurable thread and frame limits](docs/images/scenario-configurable-limits.png)

This admits at most four threads, stores eight frames per record, and starts
seven workers plus the main thread.

### Complete validation suites

```sh
sh tests/run_all.sh 1
sh tests/run_all.sh 10
```

See [the operating guide](docs/how-to.md) and
[the multithread guide](docs/multithread.md) for expected output and cleanup.

## Safety and privacy

Run only on a disposable test host. The supplied scenarios crash only their own
fixtures, disable core dumps per process, use uniquely named cgroups and bpffs
paths, and validate ownership and permissions before reading or writing
evidence.

CrashSight does not collect process memory, registers, command lines, file
paths, environment variables, customer content, or raw unresolved addresses.
Captured stacks remain bounded and unresolved frames are zeroed before output.

## Scope

CrashSight captures bounded crash evidence and multithread teardown context.
Kernel and unwind portability are limited to environments explicitly validated
by contributors.

## Contributing and support

See [CONTRIBUTING.md](CONTRIBUTING.md), [SUPPORT.md](SUPPORT.md),
[SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

CrashSight source is licensed under the GNU Lesser General Public License,
version 2.1 or later. See [LICENSE](LICENSE). The BPF objects declare `GPL` to
the kernel for BPF program loading and helper eligibility.
