// SPDX-License-Identifier: LGPL-2.1-or-later

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "capture.h"

enum
{
    signal_ill = 4,
    signal_abrt = 6,
    signal_bus = 7,
    signal_fpe = 8,
    signal_segv = 11,
    signal_sys = 31,
    result_delivered = 0,
    result_lose_info = 4,
    info_private = 1,
    code_user = 0,
    code_kernel = 128,
    error_no_entry = 2,
    error_exists = 17,
    error_too_big = 7
};

struct pending_key
{
    __u64 pid_tgid;
    __u64 start;
    __s32 signal;
    __u32 reserved;
};

struct candidate
{
    __u64 scope;
    __s32 code;
    __s32 result;
};

struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct configuration);
} control SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 64);
    __type(key, struct pending_key);
    __type(value, struct candidate);
} pending SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, RECORD_CAPACITY);
    __type(key, struct record_key);
    __type(value, struct record);
} records SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct record);
} scratch SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, stat_count);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} events SEC(".maps");

static __always_inline void increment(__u32 key)
{
    __u64 *count = bpf_map_lookup_elem(&stats, &key);
    if (count)
    {
        ++*count;
    }
}

static __always_inline int crash_signal(int signal)
{
    return signal == signal_ill || signal == signal_abrt ||
           signal == signal_bus || signal == signal_fpe ||
           signal == signal_segv || signal == signal_sys;
}

static __always_inline __u64 current_scope(void)
{
    __u32 zero = 0;
    struct configuration *config = bpf_map_lookup_elem(&control, &zero);
    if (!config || !config->enabled || !config->scope)
    {
        return 0;
    }
    __u64 ancestor = bpf_get_current_ancestor_cgroup_id(config->level);
    if (ancestor != config->scope)
    {
        increment(stat_scope_reject);
        return 0;
    }
    return ancestor;
}

static __always_inline int task_identity(struct pending_key *key, struct task_struct *task,
                                        int signal)
{
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    __u32 pid = 0;
    __u32 tgid = 0;
    if (BPF_CORE_READ_INTO(&pid, task, pid) != 0 ||
        BPF_CORE_READ_INTO(&tgid, task, tgid) != 0)
    {
        return 0;
    }
    key->pid_tgid = ((__u64)tgid << 32) | pid;
    key->signal = signal;
    return leader &&
           BPF_CORE_READ_INTO(&key->start, leader, start_boottime) == 0 &&
           key->start != 0;
}

static __always_inline int identity(struct pending_key *key, int signal)
{
    return task_identity(key, (struct task_struct *)bpf_get_current_task(), signal);
}

static __always_inline void invalidate_candidate(const struct pending_key *key)
{
    long result = bpf_map_delete_elem(&pending, key);
    if (result != 0 && result != -error_no_entry)
    {
        increment(stat_pending_failure);
    }
}

static long invalidate_group_candidate(void *map, const struct pending_key *key,
                                       struct candidate *value, struct pending_key *target)
{
    (void)map;
    (void)value;
    if ((key->pid_tgid >> 32) == (target->pid_tgid >> 32) &&
        key->start == target->start && key->signal == target->signal)
    {
        invalidate_candidate(key);
    }
    return 0;
}

SEC("raw_tracepoint/signal_generate")
int generation(struct bpf_raw_tracepoint_args *context)
{
    int signal = context->args[0];
    int result = context->args[4];
    if (!crash_signal(signal))
    {
        return 0;
    }
    __u64 scope = current_scope();
    if (scope)
    {
        increment(stat_generated);
    }
    if (result != result_delivered && result != result_lose_info)
    {
        if (scope)
        {
            increment(stat_rejected_result);
        }
        return 0;
    }
    struct pending_key key = {};
    if (!task_identity(&key, (struct task_struct *)context->args[2], signal))
    {
        increment(stat_pending_failure);
        return 0;
    }
    if (context->args[3])
    {
        if (bpf_for_each_map_elem(&pending, invalidate_group_candidate, &key, 0) < 0)
        {
            increment(stat_pending_failure);
            return 0;
        }
    }
    else
    {
        invalidate_candidate(&key);
    }
    if (!scope || key.pid_tgid != bpf_get_current_pid_tgid())
    {
        if (scope)
        {
            increment(stat_rejected_origin);
        }
        return 0;
    }
    struct kernel_siginfo *info = (struct kernel_siginfo *)context->args[1];
    int code = code_user;
    if (info == (struct kernel_siginfo *)info_private)
    {
        code = code_kernel;
    }
    else if (info && BPF_CORE_READ_INTO(&code, info, si_code) != 0)
    {
        increment(stat_pending_failure);
        return 0;
    }
    struct candidate value = {
        .scope = scope,
        .code = code,
        .result = result
    };
    if (bpf_map_update_elem(&pending, &key, &value, BPF_ANY) != 0)
    {
        increment(stat_pending_failure);
    }
    else
    {
        increment(stat_staged);
    }
    return 0;
}

SEC("tracepoint/signal/signal_deliver")
int delivery(struct trace_event_raw_signal_deliver *context)
{
    if (!crash_signal(context->sig))
    {
        return 0;
    }
    __u64 scope = current_scope();
    if (!scope)
    {
        return 0;
    }
    increment(stat_delivered);
    struct pending_key key = {};
    if (!identity(&key, context->sig))
    {
        increment(stat_pending_failure);
        return 0;
    }
    struct candidate *staged = bpf_map_lookup_elem(&pending, &key);
    if (!staged)
    {
        increment(stat_missing);
        return 0;
    }
    struct candidate candidate = *staged;
    bpf_map_delete_elem(&pending, &key);
    if (candidate.scope != scope || context->sa_handler != 0)
    {
        increment(stat_handled);
        return 0;
    }
    __u32 zero = 0;
    struct record *event = bpf_map_lookup_elem(&scratch, &zero);
    if (!event)
    {
        increment(stat_helper_failure);
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));
    event->version = EVENT_VERSION;
    event->key.pid_tgid = key.pid_tgid;
    event->key.start = key.start;
    event->key.timestamp = bpf_ktime_get_ns();
    event->scope = scope;
    event->leaf = bpf_get_current_cgroup_id();
    event->signal = context->sig;
    event->code = candidate.code;
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    long bytes = bpf_get_stack(context, event->frames, sizeof(event->frames),
                              BPF_F_USER_STACK | BPF_F_USER_BUILD_ID);
    event->stack_bytes = bytes;
    if (bytes < 0)
    {
        increment(stat_helper_failure);
    }
    if (bytes > 0 && bytes <= sizeof(event->frames))
    {
        event->count = bytes / sizeof(event->frames[0]);
    }
    event->capacity_reached = bytes == sizeof(event->frames);
#pragma unroll
    for (int index = 0; index < FRAME_COUNT; ++index)
    {
        struct frame *frame = &event->frames[index];
        __u8 id_bits = 0;
#pragma unroll
        for (int byte = 0; byte < sizeof(frame->build_id); ++byte)
        {
            id_bits |= frame->build_id[byte];
        }
        if (index < event->count && frame->status == 1 && id_bits)
        {
            ++event->valid;
        }
        else
        {
            if (index < event->count)
            {
                ++event->unresolved;
            }
            __builtin_memset(frame, 0, sizeof(*frame));
        }
    }
    long result = bpf_map_update_elem(&records, &event->key, event, BPF_NOEXIST);
    if (result == 0)
    {
        increment(stat_captured);
    }
    else if (result == -error_too_big)
    {
        increment(stat_full);
    }
    else if (result == -error_exists)
    {
        increment(stat_duplicate);
    }
    else
    {
        increment(stat_insert_failure);
    }
    if (bpf_ringbuf_output(&events, event, sizeof(*event), 0) != 0)
    {
        increment(stat_ring_drop);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
