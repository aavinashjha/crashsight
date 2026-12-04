#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
import ctypes as c
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid


REPOSITORY = Path(__file__).resolve().parents[1]
ROOT = REPOSITORY / "src" / "collector"
TOOL = ROOT / "probe"
FRAME_COUNT = 16
RECORD_CAPACITY = 4
PR_SET_DUMPABLE = 4
SOURCE_FILES = {
    "src/collector/Makefile": ROOT / "Makefile",
    "src/collector/capture.h": ROOT / "capture.h",
    "src/collector/capture.bpf.c": ROOT / "capture.bpf.c",
    "src/collector/probe.c": ROOT / "probe.c",
    "src/collector/unresolved.c": ROOT / "unresolved.c",
    "tests/collector_scenarios.py": Path(__file__).resolve(),
    "docs/how-to.md": REPOSITORY / "docs" / "how-to.md",
}
STAT_NAMES = (
    "generated", "staged", "rejected_origin", "rejected_result",
    "delivered", "handled", "missing", "captured", "full",
    "duplicate", "insert_failure", "ring_drop", "helper_failure",
    "scope_reject", "pending_failure",
)


class Key(c.Structure):
    _fields_ = [("pid_tgid", c.c_uint64), ("start", c.c_uint64),
                ("timestamp", c.c_uint64)]


class Frame(c.Structure):
    _fields_ = [("status", c.c_int32), ("build_id", c.c_ubyte * 20),
                ("offset", c.c_uint64)]


class Record(c.Structure):
    _fields_ = [
        ("key", Key), ("scope", c.c_uint64), ("leaf", c.c_uint64),
        ("version", c.c_uint32), ("signal", c.c_int32),
        ("code", c.c_int32), ("stack_bytes", c.c_int32),
        ("count", c.c_uint32), ("valid", c.c_uint32),
        ("unresolved", c.c_uint32), ("capacity_reached", c.c_uint32),
        ("comm", c.c_char * 16), ("frames", Frame * FRAME_COUNT),
    ]


class Config(c.Structure):
    _fields_ = [("scope", c.c_uint64), ("level", c.c_uint32),
                ("enabled", c.c_uint32)]


try:
    LIB = c.CDLL("libbpf.so.1", use_errno=True)
except OSError as error:
    sys.exit(f"Missing libbpf.so.1 runtime: {error}")
LIB.bpf_obj_get.argtypes = [c.c_char_p]
LIB.bpf_obj_get.restype = c.c_int
LIB.bpf_map_get_next_key.argtypes = [c.c_int, c.c_void_p, c.c_void_p]
LIB.bpf_map_lookup_elem.argtypes = [c.c_int, c.c_void_p, c.c_void_p]
LIB.bpf_map_update_elem.argtypes = [c.c_int, c.c_void_p, c.c_void_p, c.c_uint64]
LIB.bpf_map_delete_elem.argtypes = [c.c_int, c.c_void_p]
LIB.libbpf_num_possible_cpus.restype = c.c_int
assert c.sizeof(Record) == 600 and c.sizeof(Key) == 24


def checked(result, operation):
    if result < 0:
        sys.exit(f"{operation}: {os.strerror(c.get_errno())}")
    return result


def map_fd(pins, name):
    return checked(LIB.bpf_obj_get(os.fsencode(pins / name)), f"open {name}")


def configure(pins, scope, enabled=True):
    scope = scope.resolve(strict=True)
    config = Config(scope.stat().st_ino, len(scope.relative_to("/sys/fs/cgroup").parts),
                    int(enabled))
    fd = map_fd(pins, "control")
    try:
        checked(LIB.bpf_map_update_elem(fd, c.byref(c.c_uint32(0)),
                                       c.byref(config), 0), "configure")
    finally:
        os.close(fd)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def private_directory(path, create=False):
    path = Path(os.path.abspath(path))
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
                not info.st_mode & 0o022, f"unsafe parent directory: {parent}")
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
            stat.S_IMODE(info.st_mode) == 0o700, f"expected root-owned 0700 directory: {path}")
    return path


def private_file(fd):
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
            stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
            "expected root-owned, unlinked-to-other-names 0600 regular file")


def read_evidence(path):
    private_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        private_file(fd)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def validate(record):
    require(record.version == 1, "unsupported record version")
    require(record.key.start and record.key.timestamp and record.scope, "invalid record identity")
    require(record.signal in (4, 6, 7, 8, 11, 31), "invalid crash signal")
    require(record.count <= FRAME_COUNT, "invalid frame count")
    require(record.valid + record.unresolved == record.count, "invalid frame quality counts")
    require(record.capacity_reached == int(record.stack_bytes == FRAME_COUNT * c.sizeof(Frame)),
            "invalid stack capacity indicator")
    if record.stack_bytes <= 0:
        require(record.count == 0, "frames present despite failed/empty stack")
    else:
        require(record.stack_bytes == record.count * c.sizeof(Frame), "invalid stack length")
    valid = 0
    for index, frame in enumerate(record.frames):
        if index < record.count and frame.status == 1:
            require(any(frame.build_id), "empty build ID")
            valid += 1
        else:
            require(bytes(frame) == bytes(c.sizeof(Frame)), "raw address or unresolved data escaped")
    require(valid == record.valid, "invalid resolved frame count")


def describe(record):
    validate(record)
    return {
        "key": bytes(record.key).hex(), "pid": record.key.pid_tgid >> 32,
        "tid": record.key.pid_tgid & 0xffffffff, "start_ns": record.key.start,
        "timestamp_ns": record.key.timestamp, "scope": record.scope, "leaf": record.leaf,
        "signal": record.signal, "signal_code": record.code,
        "comm": bytes(record.comm).decode("utf-8", errors="replace"),
        "stack_bytes": record.stack_bytes, "valid": record.valid,
        "unresolved": record.unresolved, "capacity_reached": bool(record.capacity_reached),
        "frames": [{"build_id": bytes(frame.build_id).hex(), "file_offset": frame.offset}
                   if frame.status == 1 else None
                   for frame in record.frames[:record.count]],
    }


def show(path):
    data = read_evidence(path)
    require(len(data) % c.sizeof(Record) == 0, "truncated binary record stream")
    for offset in range(0, len(data), c.sizeof(Record)):
        print(json.dumps(describe(Record.from_buffer_copy(data, offset))), flush=True)


def records(pins):
    fd = map_fd(pins, "records")
    result = {}
    try:
        previous = None
        while True:
            key = Key()
            status = LIB.bpf_map_get_next_key(fd, previous, c.byref(key))
            if status < 0:
                require(c.get_errno() == errno.ENOENT, "map enumeration failed")
                break
            record = Record()
            checked(LIB.bpf_map_lookup_elem(fd, c.byref(key), c.byref(record)), "lookup")
            require(bytes(key) == bytes(record.key), "record/map key mismatch")
            result[bytes(key).hex()] = record
            previous = c.byref(key)
        return result
    finally:
        os.close(fd)


def statistics(pins):
    fd = map_fd(pins, "stats")
    cpu_count = LIB.libbpf_num_possible_cpus()
    assert cpu_count > 0
    result = {}
    try:
        for index, name in enumerate(STAT_NAMES):
            values = (c.c_uint64 * cpu_count)()
            checked(LIB.bpf_map_lookup_elem(fd, c.byref(c.c_uint32(index)),
                                           c.byref(values)), "statistics")
            result[name] = sum(values)
        return result
    finally:
        os.close(fd)


def acknowledge(pins, record):
    fd = map_fd(pins, "records")
    try:
        checked(LIB.bpf_map_delete_elem(fd, c.byref(record.key)), "acknowledge")
    finally:
        os.close(fd)


def replace_record(pins, record):
    fd = map_fd(pins, "records")
    try:
        checked(LIB.bpf_map_update_elem(fd, c.byref(record.key), c.byref(record), 2),
                "replace test record")
    finally:
        os.close(fd)


def recover(pins, output, stop_at=None):
    pins = private_directory(pins)
    pins_fd = os.open(pins, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(pins_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        recover_locked(pins, output, stop_at)
    finally:
        os.close(pins_fd)


def recover_locked(pins, output, stop_at):
    output = private_directory(output, create=True)
    directory_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lock_fd = os.open(output / "reader.lock",
                      os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        private_file(lock_fd)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = records(pins)
        for writing in sorted(output.glob("*.writing")):
            read_evidence(writing)
            assert writing.stem in current, "unfinished journal has no retained record"
            print(f"Discarding unfinished journal for {writing.stem}; kernel record retained",
                  file=sys.stderr)
            writing.unlink()
            os.fsync(directory_fd)
        for pending in sorted(output.glob("*.pending")):
            data = read_evidence(pending)
            require(len(data) == c.sizeof(Record), "invalid journal record size")
            record = Record.from_buffer_copy(data)
            validate(record)
            require(pending.stem == bytes(record.key).hex(), "journal filename/key mismatch")
            current = records(pins)
            if pending.stem in current:
                require(bytes(current[pending.stem]) == data, "journal/kernel record mismatch")
                acknowledge(pins, record)
            os.replace(pending, pending.with_suffix(".record"))
            os.fsync(directory_fd)
        for key, record in records(pins).items():
            validate(record)
            pending = output / f"{key}.pending"
            writing = output / f"{key}.writing"
            fd = os.open(writing, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                data = bytes(record)
                if stop_at == "partial_write":
                    assert os.write(fd, data[:len(data) // 2]) > 0
                    os.kill(os.getpid(), signal.SIGKILL)
                while data:
                    written = os.write(fd, data)
                    assert written > 0
                    data = data[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(writing, pending)
            os.fsync(directory_fd)
            if stop_at == "before_ack":
                os.kill(os.getpid(), signal.SIGKILL)
            acknowledge(pins, record)
            if stop_at == "after_ack":
                os.kill(os.getpid(), signal.SIGKILL)
            os.replace(pending, pending.with_suffix(".record"))
            os.fsync(directory_fd)
    finally:
        os.close(lock_fd)
        os.close(directory_fd)


def command(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, text=True,
                          capture_output=True, timeout=1800, **kwargs).stdout.strip()


def ready(process):
    selector = selectors.DefaultSelector()
    try:
        selector.register(process.stdout, selectors.EVENT_READ)
        assert selector.select(15), "process did not become ready"
        line = process.stdout.readline()
        assert line.startswith(b"READY"), line
        return line
    finally:
        selector.close()


def target(scope, mode, number=11, executable=TOOL):
    result = subprocess.run([str(executable), "target", str(scope), mode, str(number)],
                            text=True, capture_output=True, timeout=30)
    expected = 0 if mode in ("handled", "ignored", "flip", "grandchild") else -number
    if mode == "exit":
        expected = 7
    assert result.returncode == expected, (mode, result.returncode, result.stdout, result.stderr)
    return result


def start_scope(unit):
    try:
        command("systemd-run", "--quiet", f"--unit={unit}", "--property=Delegate=yes",
                "--property=LimitCORE=0", "--property=Type=exec", "/bin/sleep", "infinity")
        path = command("systemctl", "show", unit, "--property=ControlGroup", "--value")
        assert path and path != "/"
        scope = Path("/sys/fs/cgroup" + path)
        assert scope.is_dir()
        return scope
    except BaseException:
        command("systemctl", "stop", unit)
        raise


def stop_scope(unit):
    command("systemctl", "stop", unit)
    state = command("systemctl", "show", unit, "--property=ActiveState", "--value")
    assert state == "inactive", state


def remove_pins(pins):
    require(pins.parent == Path("/sys/fs/bpf") and pins.name.startswith("crashsight-"),
            "refusing cleanup outside /sys/fs/bpf/crashsight-*")
    if not pins.exists():
        return
    private_directory(pins)
    owned_names = {"generation_link", "delivery_link", "control", "pending",
                   "scratch", "records", "stats", "events"}
    require({path.name for path in pins.iterdir()} <= owned_names, "unexpected pin contents")
    for name in ("generation_link", "delivery_link", "control", "pending",
                 "scratch", "records", "stats", "events"):
        path = pins / name
        if path.exists():
            path.unlink()
    if pins.exists():
        pins.rmdir()


def prerequisites():
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
            "CrashSight currently supports x86_64 Linux")
    require(Path("/sys/kernel/btf/vmlinux").is_file(), "missing kernel BTF")
    require(Path("/sys/fs/cgroup/cgroup.controllers").is_file(), "cgroup v2 is required")
    require(command("stat", "-f", "-c", "%T", "/sys/fs/bpf") == "bpf_fs",
            "bpffs must already be mounted at /sys/fs/bpf")
    for tool in ("systemd-run", "systemctl", "readelf", "addr2line", "pkg-config"):
        require(shutil.which(tool), f"missing dependency: {tool}")
    for name in ("probe", "capture.bpf.o", "worker-alpha", "worker-beta", "libunresolved.so",
                 "clang-version.txt"):
        require((ROOT / name).is_file(), f"missing {name}; run make in {ROOT}")


def new_resources(label):
    name = f"crashsight-{label}-{uuid.uuid4().hex}"
    return Path("/sys/fs/bpf") / name, f"{name}.service"


def attach(pins, scope):
    require(pins.parent == Path("/sys/fs/bpf") and pins.name.startswith("crashsight-"),
            "pins must be a new /sys/fs/bpf/crashsight-* directory")
    pins.mkdir(mode=0o700)
    try:
        private_directory(pins)
        command(TOOL, "load", pins, ROOT / "capture.bpf.o")
        configure(pins, scope)
    except BaseException:
        remove_pins(pins)
        raise


def listen(pins, seconds):
    private_directory(pins)
    process = subprocess.Popen([str(TOOL), "listen", str(pins)],
                               stdout=subprocess.PIPE)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    deadline = time.monotonic() + seconds
    data = b""
    try:
        while time.monotonic() < deadline:
            if not selector.select(max(0, deadline - time.monotonic())):
                break
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                raise RuntimeError(f"live reader exited unexpectedly: {process.wait(timeout=10)}")
            data += chunk
            while len(data) >= c.sizeof(Record):
                print(json.dumps(describe(Record.from_buffer_copy(data))), flush=True)
                data = data[c.sizeof(Record):]
        require(not data, "truncated live record")
    finally:
        selector.close()
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
        process.stdout.close()
    require(process.returncode == 0, f"live reader failed: {process.returncode}")


def run_owned_scenario(kind, output):
    prerequisites()
    output = private_directory(output, create=True)
    pins, unit = new_resources(kind)
    run_dir = output / unit.removesuffix(".service")
    run_dir.mkdir(mode=0o700)
    scope = start_scope(unit)
    collector = None
    try:
        if kind == "self":
            pins.mkdir(mode=0o700)
            result = subprocess.run([sys.executable, __file__, "self-crash", str(pins),
                                     str(scope)], capture_output=True, timeout=30)
            require(result.returncode == -signal.SIGABRT, f"self-crash failed: {result.stderr!r}")
        else:
            attach(pins, scope)
            with (run_dir / "live.bin").open("xb") as stream:
                collector = subprocess.Popen([str(TOOL), "listen", str(pins)],
                                             stdout=stream, stderr=subprocess.PIPE)
                selector = selectors.DefaultSelector()
                try:
                    selector.register(collector.stderr, selectors.EVENT_READ)
                    require(selector.select(15), "collector did not become ready")
                    require(collector.stderr.readline() == b"READY\n", "collector startup failed")
                finally:
                    selector.close()
                target(scope, "segv")
                deadline = time.monotonic() + 15
                while (run_dir / "live.bin").stat().st_size < c.sizeof(Record):
                    require(time.monotonic() < deadline, "live record not delivered")
                    time.sleep(0.01)
                show(run_dir / "live.bin")
                collector.kill()
                collector.wait(timeout=10)
                target(scope, "segv")
            require(len(records(pins)) == 2, "live/absent collector records not retained")
        expected = len(records(pins))
        require(expected == (1 if kind == "self" else 2), "unexpected retained count")
        command(sys.executable, __file__, "recover", pins, run_dir / "journal")
        require(not records(pins), "recovery did not acknowledge records")
        saved = list((run_dir / "journal").glob("*.record"))
        require(len(saved) == expected, "recovery lost records")
        for path in saved:
            show(path)
        print(json.dumps({"scenario": kind, "status": "PASS", "recovered": expected,
                          "journal": str(run_dir / "journal"), "stats": statistics(pins)}))
    finally:
        if collector is not None and collector.poll() is None:
            collector.kill()
            collector.wait(timeout=10)
        try:
            remove_pins(pins)
        finally:
            stop_scope(unit)


def scenario_directory_failure(kind, output):
    result = subprocess.run(
        ["strace", "-qq", "-e", "trace=mkdir", "-e", "inject=mkdir:error=ENOSPC:when=2",
         sys.executable, __file__, ("self-recovery" if kind == "self" else "external-collection"), "--output", str(output)],
        capture_output=True, text=True, timeout=30)
    match = re.search(
        r'mkdir\("([^"]+/crashsight-' + kind + r'-[a-f0-9]{32})", 0700\).*ENOSPC',
        result.stderr)
    require(result.returncode != 0 and match and "INJECTED" in result.stderr,
            f"scenario mkdir failure injection did not execute: {result.stderr}")
    unit = Path(match.group(1)).name + ".service"
    remaining = command("systemctl", "list-units", "--all", "--no-legend", "--no-pager", unit)
    try:
        require(not remaining, f"scenario leaked service after ENOSPC: {unit}")
    finally:
        if remaining:
            stop_scope(unit)


def suite(repetitions, artifact_dir):
    prerequisites()
    require(shutil.which("strace"), "strace is required for scenario ENOSPC self-checks")
    results = []
    artifact_dir = private_directory(artifact_dir, create=True)
    for iteration in range(1, repetitions + 1):
        run_dir = artifact_dir / f"run-{iteration}-{time.time_ns()}"
        run_dir.mkdir(mode=0o700)
        pins, unit = new_resources("check")
        scope = start_scope(unit)
        scope_id = scope.stat().st_ino
        collector = None
        try:
            target(scope, "segv")
            pins.mkdir(mode=0o700)
            command(TOOL, "load", pins, ROOT / "capture.bpf.o")
            configure(pins, scope)
            nested = scope / "nested"
            nested.mkdir()
            before_attach = run_dir / "journal"

            def passed(name, **details):
                row = {"iteration": iteration, "scenario": name, "status": "PASS", **details}
                results.append(row)
                print(json.dumps(row), flush=True)

            def clear():
                recover(pins, before_attach)
                assert not records(pins)

            def captured(name, mode, number=11, group=scope, executable=TOOL):
                assert not records(pins)
                victim = target(group, mode, number, executable)
                found = list(records(pins).values())
                assert len(found) == 1, (name, len(found), victim.stdout, statistics(pins))
                record = found[0]
                validate(record)
                assert record.signal == number and record.scope == scope_id
                expected_leaf = nested if mode == "grandchild" else group
                assert record.leaf == expected_leaf.stat().st_ino
                victim_ids = re.findall(r"READY (\d+) (\d+)", victim.stdout)
                assert victim_ids
                pid, tid = map(int, victim_ids[-1])
                assert record.key.pid_tgid == (pid << 32) | tid
                passed(name, pid=pid, tid=tid, frames=record.count,
                       valid=record.valid, unresolved=record.unresolved, leaf=record.leaf)
                return record

            def excluded(name, mode, number=11, group=scope):
                before = statistics(pins)
                target(group, mode, number)
                assert not records(pins), name
                after = statistics(pins)
                passed(name, counter_delta={key: after[key] - before[key] for key in after
                                            if after[key] != before[key]})

            assert not records(pins)
            passed("pre_attachment_crash_not_retroactively_captured")
            for number in (4, 6, 7, 8, 11, 31):
                captured(f"self_signal_{number}", "raise", number)
                clear()
            record = captured("hardware_segv", "segv")
            build_id = re.search(r"Build ID: ([a-f0-9]+)", command("readelf", "-n", TOOL)).group(1)
            assert any(bytes(frame.build_id).hex() == build_id
                       for frame in record.frames if frame.status == 1)
            passed("elf_build_id_matches_binary")
            segments = re.findall(
                r"LOAD\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+0x[0-9a-f]+\s+(0x[0-9a-f]+)",
                command("readelf", "-Wl", TOOL))
            symbols = []
            for frame in record.frames:
                if frame.status != 1 or bytes(frame.build_id).hex() != build_id:
                    continue
                for offset_text, address_text, size_text in segments:
                    offset, address, size = int(offset_text, 16), int(address_text, 16), int(size_text, 16)
                    if offset <= frame.offset < offset + size:
                        symbol = command("addr2line", "-f", "-e", TOOL,
                                         hex(frame.offset - offset + address)).splitlines()[0]
                        symbols.append(symbol)
            assert "fault" in symbols, symbols
            passed("offline_symbolication_after_process_exit", symbols=symbols, build_id=build_id)
            clear()
            for role in ("role-engine", "role-observer"):
                captured(f"same_binary_{role}", role)
                clear()
            for executable in ("worker-alpha", "worker-beta"):
                captured(f"different_name_{executable}", "segv", executable=ROOT / executable)
                clear()
            captured("nested_descendant", "grandchild")
            clear()
            record = captured("worker_thread_fault", "worker")
            assert (record.key.pid_tgid >> 32) != (record.key.pid_tgid & 0xffffffff)
            clear()
            captured("non_root_target", "nonroot")
            clear()
            record = captured("unresolved_frames_sanitized", "unresolved")
            assert record.unresolved > 0
            clear()
            record = captured("deep_stack_capacity_reported", "deep")
            assert record.capacity_reached == 1
            clear()
            before = statistics(pins)
            captured("coalesced_signal_single_record", "coalesced", 6)
            assert statistics(pins)["rejected_result"] > before["rejected_result"]
            clear()
            for mode in ("handled", "ignored", "flip", "cross"):
                excluded(f"{mode}_not_retained", mode, 6)
            excluded("discarded_self_then_cross_thread_not_retained", "discarded-cross", 6)
            for mode in ("discarded", "discarded-worker"):
                victim = subprocess.Popen([str(TOOL), "target", str(scope), mode, "6"],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    ready(victim)
                    victim.send_signal(signal.SIGABRT)
                    assert victim.wait(timeout=15) == -signal.SIGABRT
                    assert not records(pins), f"{mode}: stale self-signal matched external delivery"
                    passed(f"{mode}_self_then_external_not_retained", pid=victim.pid)
                finally:
                    if victim.poll() is None:
                        victim.kill()
                        victim.wait(timeout=10)
            external_victim = subprocess.Popen(
                [str(TOOL), "target", str(scope), "pause", "6"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                ready(external_victim)
                external_victim.send_signal(signal.SIGABRT)
                assert external_victim.wait(timeout=15) == -signal.SIGABRT
                assert not records(pins)
                passed("external_sender_not_retained", pid=external_victim.pid)
            finally:
                if external_victim.poll() is None:
                    external_victim.kill()
                    external_victim.wait(timeout=10)
            for mode, number in (("raise", 9), ("raise", 15), ("exit", 11)):
                excluded(f"non_crash_{mode}_{number}", mode, number)
            excluded("outside_scope_not_retained", "segv", group=Path("/"))
            configure(pins, scope, False)
            excluded("disabled_capture_not_retained", "segv")
            configure(pins, scope)
            captured("positive_control_after_exclusions", "segv")
            clear()

            with (run_dir / "live.bin").open("wb") as stream:
                collector = subprocess.Popen([str(TOOL), "listen", str(pins)],
                                             stdout=stream, stderr=subprocess.PIPE)
                selector = selectors.DefaultSelector()
                selector.register(collector.stderr, selectors.EVENT_READ)
                assert selector.select(15)
                assert collector.stderr.readline() == b"READY\n"
                selector.close()
                old_size = (run_dir / "live.bin").stat().st_size
                record = captured("live_collection", "segv")
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    stream_data = (run_dir / "live.bin").read_bytes()
                    if bytes(record) in stream_data[old_size:]:
                        break
                    time.sleep(0.01)
                else:
                    assert False, "live event absent"
                collector.kill()
                collector.wait(timeout=10)
                collector = None
            clear()
            captured("collector_absent_capture", "segv")
            command(sys.executable, __file__, "recover", str(pins), str(run_dir / "restart"))
            assert not records(pins)
            assert len(list((run_dir / "restart").glob("*.record"))) == 1
            passed("collector_restart_recovery")

            for boundary in ("partial_write", "before_ack", "after_ack"):
                captured(f"reader_{boundary}_input", "segv")
                output = run_dir / boundary
                interrupted = subprocess.run([sys.executable, __file__, "recover",
                                              str(pins), str(output), boundary],
                                             timeout=30, capture_output=True)
                assert interrupted.returncode == -signal.SIGKILL
                assert len(records(pins)) == (0 if boundary == "after_ack" else 1)
                extension = "*.writing" if boundary == "partial_write" else "*.pending"
                assert len(list(output.glob(extension))) == 1
                command(sys.executable, __file__, "recover", pins, output)
                assert not records(pins)
                assert len(list(output.glob("*.record"))) == 1
                assert not list(output.glob("*.pending"))
                assert not list(output.glob("*.writing"))
                passed(f"reader_crash_{boundary}_replayed")

            captured("failed_persistence_input", "segv")
            original = {key: bytes(value) for key, value in records(pins).items()}
            failure = subprocess.run([sys.executable, __file__, "recover", str(pins),
                                      "/proc/crashsight-unwritable"], capture_output=True, timeout=30)
            assert failure.returncode != 0
            assert original == {key: bytes(value) for key, value in records(pins).items()}
            passed("persistence_failure_keeps_kernel_record")
            clear()

            record = captured("invalid_record_input", "segv")
            valid_record = bytes(record)
            record.version = 0
            replace_record(pins, record)
            failure = subprocess.run([sys.executable, __file__, "recover", str(pins),
                                      str(run_dir / "invalid")], capture_output=True, timeout=30)
            assert failure.returncode != 0
            assert bytes(records(pins)[bytes(record.key).hex()]) == bytes(record)
            optimized = subprocess.run([sys.executable, "-O", __file__, "recover", str(pins),
                                        str(run_dir / "optimized")],
                                       capture_output=True, timeout=30)
            assert optimized.returncode != 0
            assert bytes(records(pins)[bytes(record.key).hex()]) == bytes(record)
            passed("optimized_python_refused_without_ack")
            replace_record(pins, Record.from_buffer_copy(valid_record))
            passed("invalid_record_rejected_without_ack")
            unsafe = run_dir / "unsafe"
            unsafe.mkdir(mode=0o755)
            unsafe.chmod(0o755)
            linked = run_dir / "linked"
            linked.symlink_to(unsafe, target_is_directory=True)
            unowned = run_dir / "unowned"
            unowned.mkdir(mode=0o700)
            os.chown(unowned, 65534, 65534)
            for name, output in (("public_directory", unsafe), ("symlink_directory", linked),
                                 ("nonroot_directory", unowned)):
                failure = subprocess.run([sys.executable, __file__, "recover", str(pins),
                                          str(output)], capture_output=True, timeout=30)
                assert failure.returncode != 0
                assert bytes(records(pins)[bytes(record.key).hex()]) == valid_record
                passed(f"{name}_rejected_without_ack")
            symlink_journal = run_dir / "symlink-journal"
            symlink_journal.mkdir(mode=0o700)
            linked_record = symlink_journal / f"{bytes(record.key).hex()}.pending"
            linked_record.symlink_to(run_dir / "nonexistent-record")
            failure = subprocess.run([sys.executable, __file__, "recover", str(pins),
                                      str(symlink_journal)], capture_output=True, timeout=30)
            assert failure.returncode != 0
            assert bytes(records(pins)[bytes(record.key).hex()]) == valid_record
            passed("symlink_journal_rejected_without_ack")
            clear()

            captured("exclusive_reader_input", "segv")
            locked_output = run_dir / "locked"
            locked_output.mkdir(mode=0o700)
            with (locked_output / "reader.lock").open("w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                failure = subprocess.run([sys.executable, __file__, "recover", str(pins),
                                          str(locked_output)], capture_output=True, timeout=30)
                assert failure.returncode != 0
                assert len(records(pins)) == 1
            recover(pins, locked_output)
            assert not records(pins)
            passed("concurrent_reader_rejected_without_ack")
            captured("cross_directory_reader_input", "segv")
            pins_fd = os.open(pins, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(pins_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                failure = subprocess.run([sys.executable, __file__, "recover", str(pins),
                                          str(run_dir / "other-reader")],
                                         capture_output=True, timeout=30)
                assert failure.returncode != 0
                assert len(records(pins)) == 1
            finally:
                os.close(pins_fd)
            passed("cross_directory_reader_rejected_without_ack")
            clear()

            for _ in range(2):
                target(scope, "segv")
            pair = list(records(pins).values())
            assert len(pair) == 2
            with (run_dir / "exact-ack.record").open("xb") as persisted:
                persisted.write(bytes(pair[0]))
                persisted.flush()
                os.fsync(persisted.fileno())
            directory_fd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY)
            os.fsync(directory_fd)
            os.close(directory_fd)
            acknowledge(pins, pair[0])
            assert {key: bytes(record) for key, record in records(pins).items()} == {
                bytes(pair[1].key).hex(): bytes(pair[1])
            }
            passed("exact_key_ack_preserves_other_record")
            clear()

            children = [subprocess.Popen([str(TOOL), "target", str(scope), "segv", "11"],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        for _ in range(RECORD_CAPACITY)]
            for child in children:
                assert child.wait(timeout=15) == -signal.SIGSEGV
            full = records(pins)
            assert len(full) == RECORD_CAPACITY
            for record in full.values():
                validate(record)
            assert {record.key.pid_tgid >> 32 for record in full.values()} == {p.pid for p in children}
            passed("concurrent_crashes_distinct_records")
            immutable = {key: bytes(record) for key, record in full.items()}
            before = statistics(pins)
            for _ in range(12):
                target(scope, "segv")
            after = statistics(pins)
            assert after["full"] - before["full"] == 12
            assert after["ring_drop"] > before["ring_drop"]
            assert immutable == {key: bytes(record) for key, record in records(pins).items()}
            passed("map_full_preserves_records_and_counts_loss",
                   full_drops=after["full"] - before["full"],
                   ring_drops=after["ring_drop"] - before["ring_drop"])
            clear()

            stop_scope(unit)
            scope = start_scope(unit)
            assert not nested.exists()
            assert scope.stat().st_ino != scope_id
            excluded("stale_scope_rejects_recreated_service", "segv", group=scope)
            configure(pins, scope)
            scope_id = scope.stat().st_ino
            captured("refreshed_scope_captures_recreated_service", "segv", group=scope)
            clear()
            final_stats = statistics(pins)
            assert final_stats["insert_failure"] == 0
            assert final_stats["pending_failure"] == 0
            passed("capture_health", counters=final_stats)
            remove_pins(pins)
            pins.mkdir(mode=0o700)
            monitored = subprocess.run([sys.executable, __file__, "self-crash", str(pins),
                                        str(scope)], timeout=30, capture_output=True)
            assert monitored.returncode == -signal.SIGABRT, monitored.stderr
            retained = records(pins)
            assert len(retained) == 1
            command(sys.executable, __file__, "recover", pins, run_dir / "self-recovery")
            assert not records(pins)
            passed("monitored_application_self_recovery")
            for kind in ("self", "external"):
                scenario_directory_failure(kind, artifact_dir)
                passed(f"{kind}_scenario_enospc_no_service_leak")
        finally:
            if collector is not None and collector.poll() is None:
                collector.kill()
                collector.wait(timeout=10)
            try:
                remove_pins(pins)
            finally:
                stop_scope(unit)
            assert not pins.exists() and not scope.exists()
        passed("owned_pins_and_service_removed")
    kernel = command("uname", "-r")
    architecture = command("uname", "-m")
    report = {"kernel": kernel, "repetitions": repetitions,
              "architecture": architecture,
              "libbpf": command("pkg-config", "--modversion", "libbpf"),
              "clang": re.fullmatch(r"\d+(?:\.\d+){0,2}",
                                   (ROOT / "clang-version.txt").read_text().strip()).group(0),
              "source_sha256": {
                  name: hashlib.sha256(path.read_bytes()).hexdigest()
                  for name, path in SOURCE_FILES.items()
              },
              "results": results, "limitations": [
                  "Not a production integration or performance evaluation.",
                  "Same-thread generation policy excludes cross-thread/external termination.",
                  "Default-fatal delivery is observed; subsequent exit is not correlated.",
                  "No reboot survival, OOM trigger, PID-reuse stress, or seccomp/ptrace validation.",
                  "Four retained records and sixteen frames are deliberate default limits.",
                  "Journal replay covers one serialized reader; production outbox/telemetry is not implemented.",
                  "Pending-candidate LRU eviction and helper-failure paths are not stress-tested.",
                  f"Executed on {architecture} Linux {kernel} only; portability is not established by this matrix.",
              ]}
    report_path = artifact_dir / f"scenario-results-{time.time_ns()}.json"
    with report_path.open("x") as stream:
        stream.write(json.dumps(report, indent=2) + "\n")
    print(f"PASS: {len(results)} scenario checks; report={report_path}", flush=True)


def bounded_count(value):
    count = int(value)
    if not 1 <= count <= 100:
        raise argparse.ArgumentTypeError("expected an integer between 1 and 100")
    return count


def interrupted(number, frame):
    raise KeyboardInterrupt(f"interrupted by signal {number}")


def main():
    if not __debug__:
        sys.exit("Optimized Python (-O / PYTHONOPTIMIZE) is unsupported; checks must remain enabled")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = c.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [c.c_int, c.c_ulong, c.c_ulong, c.c_ulong, c.c_ulong]
    checked(libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0), "disable core dumps")
    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser(description="CrashSight crash capture; see README.md")
    modes = parser.add_subparsers(dest="mode", required=True)
    run = modes.add_parser("run", help="run real-process self-checks")
    run.add_argument("repetitions", nargs="?", type=bounded_count, default=1)
    run.add_argument("--output", type=Path, default=Path("/var/lib/crashsight-results"))
    for mode in ("self-recovery", "external-collection"):
        scenario_parser = modes.add_parser(mode, help="bounded scenario with owned cleanup")
        scenario_parser.add_argument("--output", type=Path, default=Path("/var/lib/crashsight-results"))
    recovery = modes.add_parser("recover", help="persist retained records, then acknowledge exact keys")
    recovery.add_argument("pins", type=Path)
    recovery.add_argument("output", type=Path)
    recovery.add_argument("stop_at", nargs="?", choices=("partial_write", "before_ack", "after_ack"),
                          help=argparse.SUPPRESS)
    for mode in ("attach", "self-crash"):
        loader = modes.add_parser(mode)
        loader.add_argument("pins", type=Path)
        loader.add_argument("scope", type=Path)
    for mode in ("detach", "stats", "listen"):
        operation = modes.add_parser(mode)
        operation.add_argument("pins", type=Path)
        if mode == "listen":
            operation.add_argument("--seconds", type=bounded_count, default=30)
    inspector = modes.add_parser("show", help="decode a private binary record or stream as JSONL")
    inspector.add_argument("file", type=Path)
    args = parser.parse_args()
    require(os.geteuid() == 0, "run with sudo")
    if args.mode == "run":
        suite(args.repetitions, args.output)
    elif args.mode in ("self-recovery", "external-collection"):
        kind = "self" if args.mode == "self-recovery" else "external"
        run_owned_scenario(kind, args.output)
    elif args.mode == "recover":
        recover(args.pins, args.output, args.stop_at)
    elif args.mode == "attach":
        prerequisites()
        attach(args.pins, args.scope)
        print(f"Attached: {args.pins}")
    elif args.mode == "detach":
        remove_pins(args.pins)
    elif args.mode == "stats":
        print(json.dumps(statistics(private_directory(args.pins))))
    elif args.mode == "listen":
        listen(args.pins, args.seconds)
    elif args.mode == "show":
        show(args.file)
    elif args.mode == "self-crash":
        private_directory(args.pins)
        (args.scope / "cgroup.procs").write_text(str(os.getpid()))
        command(TOOL, "load", args.pins, ROOT / "capture.bpf.o")
        configure(args.pins, args.scope)
        os.abort()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, AssertionError, KeyboardInterrupt,
            subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr, file=sys.stderr)
        sys.exit(1)
