// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef CRASHSIGHT_THREAD_SPIKE_H
#define CRASHSIGHT_THREAD_SPIKE_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif
#include "limits.h"
#define HOOK_COUNT 2

struct frame
{
    __s32 status;
    __u8 build_id[20];
    __u64 offset;
};

struct configuration
{
    __u32 tgid;
    __u32 siblings;
    __u32 capture_mode;
};

enum capture_mode
{
    capture_compare,
    capture_hybrid,
    capture_exit
};

struct incident
{
    __u64 start;
    __u64 timestamp;
    __u32 primary_tid;
    __u32 signal;
};

struct record_key
{
    __u32 tid;
    __u32 hook;
};

struct record
{
    __u64 timestamp;
    __u64 process_start;
    __u64 thread_start;
    __u32 tgid;
    __u32 tid;
    __u32 hook;
    __s32 signal;
    __s32 stack_bytes;
    __u32 valid;
    struct frame frames[FRAME_COUNT];
};

enum statistic
{
    stat_scoped_delivery,
    stat_scoped_exit,
    stat_stack_attempts,
    stat_cap_reject,
    stat_helper_failure,
    stat_output_failure,
    stat_count
};

_Static_assert(sizeof(struct frame) == 32, "frame ABI");
_Static_assert(sizeof(struct record) == 48 + FRAME_COUNT * 32, "record ABI");

#endif
