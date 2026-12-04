// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef CRASHSIGHT_SCENARIO_CAPTURE_H
#define CRASHSIGHT_SCENARIO_CAPTURE_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define FRAME_COUNT 16
#define RECORD_CAPACITY 4
#define EVENT_VERSION 1

struct record_key
{
    __u64 pid_tgid;
    __u64 start;
    __u64 timestamp;
};

struct frame
{
    __s32 status;
    __u8 build_id[20];
    __u64 offset;
};

struct record
{
    struct record_key key;
    __u64 scope;
    __u64 leaf;
    __u32 version;
    __s32 signal;
    __s32 code;
    __s32 stack_bytes;
    __u32 count;
    __u32 valid;
    __u32 unresolved;
    __u32 capacity_reached;
    char comm[16];
    struct frame frames[FRAME_COUNT];
};

struct configuration
{
    __u64 scope;
    __u32 level;
    __u32 enabled;
};

enum statistic
{
    stat_generated,
    stat_staged,
    stat_rejected_origin,
    stat_rejected_result,
    stat_delivered,
    stat_handled,
    stat_missing,
    stat_captured,
    stat_full,
    stat_duplicate,
    stat_insert_failure,
    stat_ring_drop,
    stat_helper_failure,
    stat_scope_reject,
    stat_pending_failure,
    stat_count
};

_Static_assert(sizeof(struct record) == 600, "record ABI");
_Static_assert(sizeof(struct record_key) == 24, "key ABI");
_Static_assert(sizeof(struct frame) == 32, "native build-ID frame ABI");

#endif
