#ifndef GTK_SNITCH_LAUNCH_PROVENANCE_H
#define GTK_SNITCH_LAUNCH_PROVENANCE_H

#include <linux/types.h>

#define LAUNCH_SHA256_BYTES 32
#define LAUNCH_PENDING 0
#define LAUNCH_VERIFIED 1
#define LAUNCH_UNAVAILABLE 2

struct launch_digest {
    __u16 algorithm;
    __u16 size;
    __u8 bytes[LAUNCH_SHA256_BYTES];
};

struct launch_record {
    struct launch_digest launcher;
    struct launch_digest helper;
    __u32 uid;
    __u32 creator_tgid;
    __u32 parent_at_fork;
    __u32 helper_tgid;
    __u32 state;
};

#endif
