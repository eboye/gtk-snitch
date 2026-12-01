#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "udp-creator.h"
#include "udp-ancestry.h"

#define MAX_COMMAND_LINE_BYTES 4096

struct sock;

struct socket {
    struct sock *sk;
} __attribute__((preserve_access_index));

struct mm_struct {
    unsigned long arg_start, arg_end, env_start;
} __attribute__((preserve_access_index));

extern struct task_struct *bpf_task_from_pid(__s32 pid) __ksym;
extern void bpf_task_release(struct task_struct *task) __ksym;

struct command_line_key {
    __u64 cookie;
    __u32 depth, padding;
};

struct command_line {
    __u32 length, truncated;
    char bytes[MAX_COMMAND_LINE_BYTES];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} udp_args_owner SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct command_line);
} udp_args_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct command_line_key);
    __type(value, struct command_line);
} udp_command_lines SEC(".maps");

static __always_inline int accountable(__u32 uid, __u32 desktop_uid)
{
    return uid == desktop_uid || uid <= 999 || (uid >= 61184 && uid <= 65519);
}

static __always_inline void record_command_line(
    struct task_struct *task, __u32 uid, const struct command_line_key *key, struct command_line *scratch)
{
    __u64 exec_id = BPF_CORE_READ(task, self_exec_id);
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (!mm)
        return;
    unsigned long start = BPF_CORE_READ(mm, arg_start);
    unsigned long end = BPF_CORE_READ(mm, arg_end);
    unsigned long env_start = BPF_CORE_READ(mm, env_start);
    if (!start || end <= start || (env_start && end > env_start))
        return;
    unsigned long total = end - start;
    __u32 size = total > MAX_COMMAND_LINE_BYTES ? MAX_COMMAND_LINE_BYTES : total;
    if (bpf_copy_from_user_task(scratch->bytes, size, (const void *)start, task, 0))
        return;
    __u32 current_uid = 0;
    // A process may exec or exit while the remote copy sleeps.
    if (BPF_CORE_READ(task, self_exec_id) != exec_id || BPF_CORE_READ(task, mm) != mm
        || BPF_CORE_READ(mm, arg_start) != start || BPF_CORE_READ(mm, arg_end) != end
        || BPF_CORE_READ(mm, env_start) != env_start
        || BPF_CORE_READ_INTO(&current_uid, task, real_cred, uid.val) || current_uid != uid)
        return;
    scratch->length = size;
    scratch->truncated = total > size;
    bpf_map_update_elem(&udp_command_lines, key, scratch, BPF_ANY);
}

SEC("lsm.s/socket_post_create")
int BPF_PROG(udp_commandline, struct socket *sock, int family, int type, int protocol, int kern, int ret)
{
    (void)ctx;
    enum { INET4 = 2, INET6 = 10, DGRAM = 2 };
    if (ret || kern || type != DGRAM || (family != INET4 && family != INET6)
        || (protocol && protocol != IPPROTO_UDP))
        return ret;
    struct sock *sk = sock->sk;
    if (!sk)
        return ret;
    __u32 index = 0;
    const __u32 *desktop_uid = bpf_map_lookup_elem(&udp_args_owner, &index);
    if (!desktop_uid)
        return ret;
    __u32 allowed_uid = *desktop_uid;
    __u64 cookie = bpf_get_socket_cookie(sk);
    const struct udp_creator *creator = bpf_map_lookup_elem(&udp_creators, &cookie);
    if (!creator || !accountable(creator->uid, allowed_uid))
        return ret;
    struct task_struct *task = bpf_get_current_task_btf();
    struct command_line *scratch = bpf_task_storage_get(
        &udp_args_scratch, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!scratch)
        return ret;
    struct command_line_key key = { .cookie = cookie };
    record_command_line(task, creator->uid, &key, scratch);

    for (__u32 depth = 0; depth < MAX_UDP_ANCESTORS; depth++) {
        const struct udp_ancestry *tree = bpf_map_lookup_elem(&udp_ancestries, &cookie);
        if (!tree || depth >= tree->count)
            break;
        struct udp_ancestor ancestor = tree->entries[depth];
        if (!ancestor.pid || !accountable(ancestor.uid, allowed_uid))
            break;
        task = bpf_task_from_pid(ancestor.pid);
        if (!task)
            continue;
        __u32 current_uid = 0;
        if (ancestor.start_time && BPF_CORE_READ(task, start_time) == ancestor.start_time
            && !BPF_CORE_READ_INTO(&current_uid, task, real_cred, uid.val) && current_uid == ancestor.uid) {
            key.depth = depth + 1;
            record_command_line(task, ancestor.uid, &key, scratch);
        }
        bpf_task_release(task);
    }
    return ret;
}

char LICENSE[] SEC("license") = "GPL";
