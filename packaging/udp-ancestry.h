#ifndef GTKSNITCH_UDP_ANCESTRY_H
#define GTKSNITCH_UDP_ANCESTRY_H

#define MAX_UDP_ANCESTORS 64

struct udp_ancestor {
    __u64 start_time;
    __u32 pid, uid;
    char name[16];
};

struct udp_ancestry {
    __u32 count, complete;
    struct udp_ancestor entries[MAX_UDP_ANCESTORS];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 2048);
    __type(key, __u64);
    __type(value, struct udp_ancestry);
} udp_ancestries SEC(".maps");

#endif
