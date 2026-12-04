// SPDX-License-Identifier: LGPL-2.1-or-later

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "capture.h"

struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct configuration);
} control SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct incident);
} incidents SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, THREAD_LIMIT);
    __type(key, __u32);
    __type(value, __u64);
} members SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, THREAD_LIMIT * HOOK_COUNT);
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
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, stat_count);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void increment(__u32 index)
{
    __u64 *value = bpf_map_lookup_elem(&stats, &index);
    if (value)
    {
        __sync_fetch_and_add(value, 1);
    }
}

static __always_inline int capture(void *context, __u32 hook, int signal)
{
    __u32 zero = 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid = pid_tgid;
    struct configuration *config = bpf_map_lookup_elem(&control, &zero);
    if (!config || !config->tgid || tgid != config->tgid)
    {
        return 0;
    }
    increment(hook == 0 ? stat_scoped_delivery : stat_scoped_exit);
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 start = BPF_CORE_READ(task, group_leader, start_boottime);
    __u64 thread_start = BPF_CORE_READ(task, start_boottime);
    if (!start || !thread_start)
    {
        return 0;
    }
    struct incident *active = bpf_map_lookup_elem(&incidents, &zero);
    if (!active && hook == 0 && signal == 11)
    {
        struct incident value = {
            .start = start,
            .timestamp = bpf_ktime_get_ns(),
            .primary_tid = tid,
            .signal = signal
        };
        if (bpf_map_update_elem(&members, &tid, &thread_start, BPF_NOEXIST) != 0)
        {
            increment(stat_output_failure);
            return 0;
        }
        if (bpf_map_update_elem(&incidents, &zero, &value, BPF_NOEXIST) != 0)
        {
            increment(stat_output_failure);
            return 0;
        }
        active = bpf_map_lookup_elem(&incidents, &zero);
    }
    if (!active || active->start != start ||
        (!config->siblings && tid != active->primary_tid))
    {
        return 0;
    }
    if (hook == 0 && tid != active->primary_tid && signal != 9)
    {
        return 0;
    }
    if (config->capture_mode == capture_exit && hook == 0)
    {
        return 0;
    }
    if (config->capture_mode == capture_hybrid &&
        ((hook == 0 && tid != active->primary_tid) ||
         (hook == 1 && tid == active->primary_tid)))
    {
        return 0;
    }
    __u64 *member_start = bpf_map_lookup_elem(&members, &tid);
    if (!member_start)
    {
        if (bpf_map_update_elem(&members, &tid, &thread_start, BPF_NOEXIST) != 0)
        {
            increment(stat_cap_reject);
            return 0;
        }
    }
    else if (*member_start != thread_start)
    {
        return 0;
    }
    struct record_key key = {.tid = tid, .hook = hook};
    if (bpf_map_lookup_elem(&records, &key))
    {
        return 0;
    }
    struct record *event = bpf_map_lookup_elem(&scratch, &zero);
    if (!event)
    {
        increment(stat_output_failure);
        return 0;
    }
    event->valid = 0;
    event->timestamp = bpf_ktime_get_ns();
    event->process_start = start;
    event->thread_start = thread_start;
    event->tgid = tgid;
    event->tid = tid;
    event->hook = hook;
    event->signal = signal;
    increment(stat_stack_attempts);
    long bytes = bpf_get_stack(context, event->frames, sizeof(event->frames),
                              BPF_F_USER_STACK | BPF_F_USER_BUILD_ID);
    event->stack_bytes = bytes;
    if (bytes < 0)
    {
        increment(stat_helper_failure);
    }
#pragma unroll
    for (int index = 0; index < FRAME_COUNT; ++index)
    {
        struct frame *frame = &event->frames[index];
        __u8 id_bits = 0;
#pragma unroll
        for (int byte = 0; byte < 20; ++byte)
        {
            id_bits |= frame->build_id[byte];
        }
        if (bytes >= (index + 1) * (int)sizeof(*frame) &&
            frame->status == 1 && id_bits)
        {
            ++event->valid;
        }
        else
        {
            __builtin_memset(frame, 0, sizeof(*frame));
        }
    }
    if (bpf_map_update_elem(&records, &key, event, BPF_NOEXIST) != 0)
    {
        increment(stat_output_failure);
    }
    return 0;
}

SEC("tracepoint/signal/signal_deliver")
int delivery(struct trace_event_raw_signal_deliver *context)
{
    if (context->sa_handler != 0 ||
        (context->sig != 11 && context->sig != 9))
    {
        return 0;
    }
    if (context->sig == 11 && context->code <= 0)
    {
        return 0;
    }
    return capture(context, 0, context->sig);
}

SEC("kprobe/do_exit")
int BPF_KPROBE(exiting, long code)
{
    return capture(ctx, 1, (int)code);
}

char LICENSE[] SEC("license") = "GPL";
