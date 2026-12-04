# SPDX-License-Identifier: LGPL-2.1-or-later

import argparse
import ctypes as C
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import uuid


REPOSITORY = Path(__file__).resolve().parents[1]
ROOT = REPOSITORY / "src" / "multithread"

def configured_limit(name):
    match = re.search(rf"^#define {name} ([0-9]+)$", (ROOT / "limits.h").read_text(), re.MULTILINE)
    if not match:
        sys.exit(f"Missing {name} in {ROOT / 'limits.h'}; build first")
    return int(match.group(1))

FRAME_COUNT = configured_limit("FRAME_COUNT")
THREAD_LIMIT = configured_limit("THREAD_LIMIT")
STAT_COUNT = 6
CAPTURE_MODES = {"compare": 0, "hybrid": 1, "exit": 2}
try:
    lib = C.CDLL("libbpf.so.1", use_errno=True)
except OSError as error:
    sys.exit(f"Missing libbpf.so.1 runtime: {error}")
lib.bpf_obj_get.argtypes = [C.c_char_p]
lib.bpf_obj_get.restype = C.c_int
lib.bpf_map_lookup_elem.argtypes = [C.c_int, C.c_void_p, C.c_void_p]
lib.bpf_map_update_elem.argtypes = [C.c_int, C.c_void_p, C.c_void_p, C.c_ulonglong]
lib.bpf_map_get_next_key.argtypes = [C.c_int, C.c_void_p, C.c_void_p]


class Frame(C.Structure):
    _fields_ = [
        ("status", C.c_int32),
        ("build_id", C.c_uint8 * 20),
        ("offset", C.c_uint64),
    ]


class Record(C.Structure):
    _fields_ = [
        ("timestamp", C.c_uint64),
        ("process_start", C.c_uint64),
        ("thread_start", C.c_uint64),
        ("tgid", C.c_uint32),
        ("tid", C.c_uint32),
        ("hook", C.c_uint32),
        ("signal", C.c_int32),
        ("stack_bytes", C.c_int32),
        ("valid", C.c_uint32),
        ("frames", Frame * FRAME_COUNT),
    ]


class Key(C.Structure):
    _fields_ = [("tid", C.c_uint32), ("hook", C.c_uint32)]


class Incident(C.Structure):
    _fields_ = [
        ("start", C.c_uint64),
        ("timestamp", C.c_uint64),
        ("primary_tid", C.c_uint32),
        ("signal", C.c_uint32),
    ]


class Config(C.Structure):
    _fields_ = [("tgid", C.c_uint32), ("siblings", C.c_uint32),
                ("capture_mode", C.c_uint32)]


def require_call(result, operation):
    if result:
        error = C.get_errno()
        raise OSError(error, f"{operation}: {os.strerror(error)}")


def open_map(pins, name):
    fd = lib.bpf_obj_get(os.fsencode(pins / name))
    if fd < 0:
        error = C.get_errno()
        raise OSError(error, f"open map {name}: {os.strerror(error)}")
    return fd


def configure(pins, pid, siblings, capture_mode):
    fd = open_map(pins, "control")
    try:
        key = C.c_uint32(0)
        value = Config(pid, siblings, CAPTURE_MODES[capture_mode])
        require_call(lib.bpf_map_update_elem(fd, C.byref(key), C.byref(value), 0),
                     "configure")
    finally:
        os.close(fd)


def read_map(pins, name, key_type, value_type):
    fd = open_map(pins, name)
    output = []
    previous = None
    try:
        while True:
            key = key_type()
            result = lib.bpf_map_get_next_key(fd, previous, C.byref(key))
            if result:
                error = C.get_errno()
                if error == errno.ENOENT:
                    break
                raise OSError(error, f"iterate {name}: {os.strerror(error)}")
            value = value_type()
            require_call(lib.bpf_map_lookup_elem(fd, C.byref(key), C.byref(value)),
                         f"lookup {name}")
            output.append((key, value))
            previous = C.byref(key)
    finally:
        os.close(fd)
    return output


def elf_information():
    notes = subprocess.check_output(["readelf", "-n", str(ROOT / "fixture")], text=True)
    match = re.search(r"Build ID: ([0-9a-f]+)", notes)
    assert match, "fixture is missing its build ID"
    headers = subprocess.check_output(["readelf", "-lW", str(ROOT / "fixture")],
                                      text=True)
    segments = []
    for line in headers.splitlines():
        fields = line.split()
        if fields and fields[0] == "LOAD":
            segments.append((int(fields[1], 16), int(fields[2], 16),
                             int(fields[4], 16)))
    assert segments, "no ELF load segments"
    return match[1], segments


def symbolize(record, build_id, segments):
    addresses = []
    for frame in record.frames:
        if frame.status != 1 or bytes(frame.build_id).hex() != build_id:
            continue
        for offset, address, size in segments:
            if offset <= frame.offset < offset + size:
                addresses.append(hex(address + frame.offset - offset))
                break
        else:
            raise AssertionError("fixture frame outside ELF segments")
    if not addresses:
        return []
    text = subprocess.check_output(
        ["addr2line", "-f", "-e", str(ROOT / "fixture"), *addresses], text=True)
    return text.splitlines()[::2]


def record_json(record, build_id, segments, origin):
    frames = []
    for frame in record.frames:
        if frame.status == 0:
            assert bytes(frame) == bytes(C.sizeof(Frame)), "nonzero unresolved frame"
            frames.append(None)
        else:
            assert frame.status == 1, "raw address or unsupported frame status retained"
            assert any(frame.build_id), "empty build ID retained"
            frames.append({"build_id": bytes(frame.build_id).hex(), "offset": frame.offset})
    assert sum(frame is not None for frame in frames) == record.valid
    assert record.timestamp >= origin.timestamp
    assert record.process_start == origin.start
    return {
        "tid": record.tid,
        "tgid": record.tgid,
        "thread_start": record.thread_start,
        "hook": "signal_deliver" if record.hook == 0 else "do_exit",
        "signal_or_exit_code": record.signal,
        "delay_us": (record.timestamp - origin.timestamp) / 1000,
        "stack_bytes": record.stack_bytes,
        "valid_frames": record.valid,
        "frames": frames,
        "fixture_symbols": symbolize(record, build_id, segments),
    }


def stop_on_signal(number, frame):
    del frame
    raise InterruptedError(f"interrupted by signal {number}")


def external_kill(target):
    output = []
    selector = selectors.DefaultSelector()
    selector.register(target.stdout, selectors.EVENT_READ)
    deadline = time.monotonic() + 20
    try:
        while True:
            remaining = deadline - time.monotonic()
            assert remaining > 0, "external fixture did not become ready"
            assert selector.select(remaining), "external fixture readiness timeout"
            chunk = os.read(target.stdout.fileno(), 4096).decode()
            assert chunk, "external fixture exited before kill readiness"
            output.append(chunk)
            if "KILL_READY\n" in "".join(output):
                target.kill()
                tail, errors = target.communicate(timeout=20)
                return "".join(output) + tail, errors
    finally:
        selector.close()


def execute_case(mode, workers, siblings, build_id, segments, capture_mode):
    pins = Path("/sys/fs/bpf") / ("crashsight-thread-" + uuid.uuid4().hex)
    pins.mkdir(mode=0o700)
    target = None
    expected_pins = {"control", "incidents", "members", "records", "scratch", "stats",
                     "delivery_link", "exiting_link"}
    try:
        loaded = subprocess.run([str(ROOT / "loader"), str(ROOT / "capture.bpf.o"),
                                 str(pins)], capture_output=True, text=True, timeout=1800)
        assert loaded.returncode == 0, loaded.stderr
        assert loaded.stdout.strip() == "LOADER_EXITED_WITH_PINS"
        target = subprocess.Popen([str(ROOT / "fixture"), mode, str(workers)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, bufsize=1)
        selector = selectors.DefaultSelector()
        try:
            selector.register(target.stdout, selectors.EVENT_READ)
            assert selector.select(20), "fixture start-gate readiness timeout"
            first = target.stdout.readline()
        finally:
            selector.close()
        assert first.strip() == f"READY {target.pid}", first
        configure(pins, target.pid, siblings, capture_mode)
        if mode == "external":
            target.stdin.write("G")
            target.stdin.flush()
            output, errors = external_kill(target)
        else:
            output, errors = target.communicate("G", timeout=20)
        expected_exit = 0 if mode in ("normal", "handled") else -signal.SIGSEGV
        if mode == "external":
            expected_exit = -signal.SIGKILL
        assert target.returncode == expected_exit, (target.returncode, errors)
        assert not errors, errors
        roles = {}
        for line in output.splitlines():
            if line.startswith("THREAD "):
                _, tid, role = line.split()
                roles[int(tid)] = role
        assert len(roles) == workers + 1, output
        entries = read_map(pins, "records", Key, Record)
        origins = read_map(pins, "incidents", C.c_uint32, Incident)
        members = read_map(pins, "members", C.c_uint32, C.c_uint64)
        stats = dict((key.value, value.value) for key, value in
                     read_map(pins, "stats", C.c_uint32, C.c_uint64))
        assert stats[5] == 0, ("output failure", stats)
        assert stats[1] == workers + 1, ("exit hook coverage", stats)
        records = []
        origin_data = None
        if mode in ("normal", "handled", "external"):
            assert not entries and not origins and not members, "negative case captured"
            assert stats[2] == 0, "negative case unwound a stack"
            if mode == "external":
                assert stats[0] >= 1, "external-signal negative lacked positive control"
        else:
            assert len(origins) == 1
            origin = origins[0][1]
            origin_data = {
                "process_start": origin.start,
                "timestamp_ns": origin.timestamp,
                "primary_tid": origin.primary_tid,
                "signal": origin.signal,
            }
            expected_count = min(workers + 1, THREAD_LIMIT) if siblings else 1
            expected_records = expected_count * (2 if capture_mode == "compare" else 1)
            assert len(members) == expected_count, ("member count", len(members))
            assert len(entries) == expected_records, (
                "capture count", capture_mode, len(entries), expected_records)
            assert stats[2] == expected_records, ("unwind cap", stats)
            assert stats[4] == 0, ("helper failure", stats)
            primary = origin.primary_tid
            assert (primary == target.pid) == (mode == "main"), "wrong primary identity"
            for key, record in entries:
                assert key.tid == record.tid and key.hook == record.hook
                assert record.tgid == target.pid and record.tid in roles
                decoded = record_json(record, build_id, segments, origin)
                expected_symbol = "crash_site" if record.tid == primary else roles[record.tid]
                assert expected_symbol in decoded["fixture_symbols"], (
                    expected_symbol, decoded)
                records.append(decoded)
            for member, start in members:
                pair = [record for record in records if record["tid"] == member.value]
                assert start.value == pair[0]["thread_start"]
                if capture_mode == "compare":
                    assert len(pair) == 2
                    assert {record["hook"] for record in pair} == {"signal_deliver", "do_exit"}
                    delivery = next(record for record in pair if record["hook"] == "signal_deliver")
                    exiting = next(record for record in pair if record["hook"] == "do_exit")
                    assert delivery["delay_us"] <= exiting["delay_us"]
                else:
                    expected_hook = "do_exit"
                    if capture_mode == "hybrid" and member.value == primary:
                        expected_hook = "signal_deliver"
                    assert len(pair) == 1 and pair[0]["hook"] == expected_hook
            if workers + 1 > THREAD_LIMIT and siblings:
                assert stats[3] > 0, "cap case never exceeded admission"
        return {
            "mode": mode, "workers": workers, "siblings": bool(siblings),
            "pid": target.pid, "roles": roles, "stats": stats,
            "capture_mode": capture_mode, "incident": origin_data,
            "records": records, "status": "PASS",
        }
    finally:
        if target is not None:
            if target.poll() is None:
                target.kill()
                target.communicate(timeout=20)
            for stream in (target.stdin, target.stdout, target.stderr):
                if stream is not None:
                    stream.close()
        actual = {path.name for path in pins.iterdir()}
        assert actual <= expected_pins, ("unexpected pin", actual - expected_pins)
        for name in ("delivery_link", "exiting_link"):
            path = pins / name
            if path.exists():
                path.unlink()
        for path in pins.iterdir():
            path.unlink()
        pins.rmdir()
        assert not pins.exists(), "owned pins remain"


def print_scenario(result):
    records = result["records"]
    primary = result["incident"]["primary_tid"]
    tids = sorted({record["tid"] for record in records})
    total = result["workers"] + 1
    print(f"\nCrashSight multithread scenario: {result['capture_mode']}")
    print(f"Kernel: {platform.release()} | PID: {result['pid']} | Primary TID: {primary}")
    print(f"Captured {len(tids)}/{total} threads; {len(records)} stack records; "
          f"limit {THREAD_LIMIT} threads x {FRAME_COUNT} frames")
    print("Loader exited before the crash; no live ring reader or periodic sampling.")
    for tid in tids:
        label = "PRIMARY" if tid == primary else "SIBLING"
        print(f"\n{label} TID {tid}: {result['roles'][tid]}")
        by_hook = {}
        for record in records:
            if record["tid"] != tid:
                continue
            by_hook[record["hook"]] = record
        for hook in ("signal_deliver", "do_exit"):
            if hook not in by_hook:
                continue
            record = by_hook[hook]
            print(f"  {hook:14} +{record['delay_us']:9.3f} us "
                  f"| {record['valid_frames']} resolved frames")
            print("    fixture frames: " + " -> ".join(record["fixture_symbols"]))
        if len(by_hook) == 2:
            equal = by_hook["signal_deliver"]["frames"] == by_hook["do_exit"]["frames"]
            print("  normalized stacks: " + ("IDENTICAL" if equal else "DIFFERENT"))
    omitted = total - len(tids)
    print(f"\nThreads omitted by the cap: {omitted}")
    print("PASS: expected fixture stacks, privacy normalization, capture policy and cleanup.")
    print("Teardown context, not a simultaneous snapshot. Delays are not overhead measurements.")


def validate_output(path, parser):
    if not path.is_absolute() or ".." in path.parts:
        parser.error("--output must be an absolute path without '..'")
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            parser.error("output parents must be root-owned directories, not symlinks, "
                         "and not group/world writable")
    if stat.S_IMODE(path.parent.stat().st_mode) != 0o700:
        parser.error("the output directory must have mode 0700")


def main():
    parser = argparse.ArgumentParser(
        description="Real multithread crash scenarios; disposable host only.")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--scenario", choices=("main", "worker", "limit"))
    parser.add_argument("--workers", type=int,
                        help="worker threads for a selected scenario")
    parser.add_argument("--capture", choices=tuple(CAPTURE_MODES), default="compare",
                        help="capture mode; the full validation exercises all modes")
    arguments = parser.parse_args()
    if sys.flags.optimize:
        parser.error("optimized Python is not supported")
    if os.geteuid() != 0:
        parser.error("run with sudo")
    if not 1 <= arguments.repeat <= 10:
        parser.error("--repeat must be between 1 and 10")
    if not arguments.scenario and (arguments.capture != "compare" or arguments.workers):
        parser.error("--capture and --workers require --scenario")
    if arguments.workers is not None and not 1 <= arguments.workers <= 63:
        parser.error("--workers must be between 1 and 63")
    if platform.machine() != "x86_64":
        parser.error("this implementation is built for x86_64")
    validate_output(arguments.output, parser)
    assert C.sizeof(Record) == 48 + FRAME_COUNT * 32 and C.sizeof(Frame) == 32
    os.umask(0o077)
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, stop_on_signal)
    build_id, segments = elf_information()
    results = []
    cases = [("main", 3, 0, "compare")]
    for capture_mode in CAPTURE_MODES:
        cases.extend([
            ("main", 3, 1, capture_mode), ("worker", 3, 1, capture_mode),
            ("main", 11, 1, capture_mode), ("normal", 3, 1, capture_mode),
            ("handled", 3, 1, capture_mode), ("external", 3, 1, capture_mode),
        ])
    if arguments.scenario:
        mode = "worker" if arguments.scenario == "worker" else "main"
        default_workers = THREAD_LIMIT + 3 if arguments.scenario == "limit" else 3
        workers = arguments.workers if arguments.workers is not None else default_workers
        cases = [(mode, workers, 1, arguments.capture)]
    with arguments.output.open("x") as evidence:
        for repetition in range(arguments.repeat):
            for mode, workers, siblings, capture_mode in cases:
                result = execute_case(mode, workers, siblings, build_id, segments, capture_mode)
                result["repetition"] = repetition + 1
                results.append(result)
                evidence.write(json.dumps(result) + "\n")
                evidence.flush()
                os.fsync(evidence.fileno())
                if arguments.scenario:
                    print_scenario(result)
                else:
                    print(json.dumps({
                        "case": f"{mode}/{workers}/{siblings}/{capture_mode}",
                        "repetition": repetition + 1,
                        "records": len(result["records"]), "status": "PASS",
                    }), flush=True)
        source_paths = {
            "src/multithread/capture.h": ROOT / "capture.h",
            "src/multithread/capture.bpf.c": ROOT / "capture.bpf.c",
            "src/multithread/fixture.c": ROOT / "fixture.c",
            "src/multithread/loader.c": ROOT / "loader.c",
            "src/multithread/Makefile": ROOT / "Makefile",
            "src/multithread/limits.h": ROOT / "limits.h",
            "tests/multithread_scenarios.py": Path(__file__).resolve(),
            "docs/multithread.md": REPOSITORY / "docs" / "multithread.md",
        }
        sources = {
            name: hashlib.sha256(path.read_bytes()).hexdigest()
            for name, path in source_paths.items()
        }
        summary = {
            "summary": True, "kernel": platform.release(), "machine": platform.machine(),
            "source_sha256": sources, "fixture_build_id": build_id,
            "passed": len(results), "repeat": arguments.repeat,
            "core_policy": "RLIMIT_CORE=0 and PR_SET_DUMPABLE=0; host unchanged",
            "capture_record_bytes": C.sizeof(Record),
        }
        evidence.write(json.dumps(summary) + "\n")
        evidence.flush()
        os.fsync(evidence.fileno())
        if arguments.scenario:
            print(f"\nEvidence: {arguments.output}")
        else:
            print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
