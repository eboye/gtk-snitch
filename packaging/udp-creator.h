#ifndef GTKSNITCH_UDP_CREATOR_H
#define GTKSNITCH_UDP_CREATOR_H

struct cred {
    struct { __u32 val; } uid;
} __attribute__((preserve_access_index));

struct task_struct {
    struct task_struct *group_leader;
    struct task_struct *real_parent;
    const struct cred *real_cred;
    struct mm_struct *mm;
    int tgid;
    __u64 start_time;
    __u64 self_exec_id;
    char comm[16];
} __attribute__((preserve_access_index));

struct udp_creator {
    __u32 pid, uid;
    char name[16];
    __u32 parent_pid, parent_uid;
    char parent_name[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct udp_creator);
} udp_creators SEC(".maps");

#endif
