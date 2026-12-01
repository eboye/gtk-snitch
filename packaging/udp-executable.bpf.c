#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/limits.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "udp-creator.h"
#include "udp-ancestry.h"

struct sock;
struct vfsmount;
struct dentry;

struct socket {
    struct sock *sk;
} __attribute__((preserve_access_index));

struct path {
    struct vfsmount *mnt;
    struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
    struct path f_path;
} __attribute__((preserve_access_index));

extern struct file *bpf_get_task_exe_file(struct task_struct *task) __ksym;
extern struct task_struct *bpf_task_from_pid(__s32 pid) __ksym;
extern void bpf_task_release(struct task_struct *task) __ksym;
extern void bpf_put_file(struct file *file) __ksym;
extern int bpf_path_d_path(const struct path *path, char *buf, __SIZE_TYPE__ size) __ksym;

struct executable {
    char path[PATH_MAX];
    char parent_path[PATH_MAX];
};

struct ancestor_path_key {
    __u64 cookie;
    __u32 depth, padding;
};

struct ancestor_path {
    char path[PATH_MAX];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct executable);
} path_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 2048);
    __type(key, __u64);
    __type(value, struct executable);
} udp_exec_paths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct ancestor_path_key);
    __type(value, struct ancestor_path);
} udp_ancestor_paths SEC(".maps");

static __always_inline void read_executable(struct task_struct *task, char *path)
{
    struct file *exe = bpf_get_task_exe_file(task);
    if (!exe)
        return;
    int size = bpf_path_d_path(&exe->f_path, path, PATH_MAX);
    bpf_put_file(exe);
    if (size <= 0)
        path[0] = '\0';
}

static __always_inline void read_verified_executable(__u32 pid, __u32 uid, __u64 start_time, char *path)
{
    struct task_struct *task = bpf_task_from_pid(pid);
    if (!task)
        return;
    __u32 current_uid = 0;
    if (BPF_CORE_READ(task, start_time) == start_time
        && !BPF_CORE_READ_INTO(&current_uid, task, real_cred, uid.val) && current_uid == uid)
        read_executable(task, path);
    bpf_task_release(task);
}

static __always_inline void read_parent_executable(
    struct task_struct *task, const struct udp_creator *creator, char *path)
{
    if (!creator->parent_pid)
        return;
    struct task_struct *parent = BPF_CORE_READ(task, real_parent, group_leader);
    __u64 start_time = 0;
    if (!parent || (__u32)BPF_CORE_READ(parent, tgid) != creator->parent_pid
        || BPF_CORE_READ_INTO(&start_time, parent, start_time))
        return;
    read_verified_executable(creator->parent_pid, creator->parent_uid, start_time, path);
}

static __always_inline void record_ancestor_paths(__u64 cookie, char *scratch_path)
{
    const struct udp_ancestry *tree = bpf_map_lookup_elem(&udp_ancestries, &cookie);
    if (!tree)
        return;
    // The parent has a dedicated path slot. Walk the rest of the ancestry saved at socket creation.
    for (__u32 depth = 1; depth < MAX_UDP_ANCESTORS && depth < tree->count; depth++) {
        const struct udp_ancestor *ancestor = &tree->entries[depth];
        if (!ancestor->start_time || !ancestor->pid)
            continue;
        scratch_path[0] = '\0';
        read_verified_executable(ancestor->pid, ancestor->uid, ancestor->start_time, scratch_path);
        if (scratch_path[0]) {
            struct ancestor_path_key key = { .cookie = cookie, .depth = depth };
            bpf_map_update_elem(&udp_ancestor_paths, &key, scratch_path, BPF_ANY);
        }
    }
}

SEC("lsm/socket_post_create")
int BPF_PROG(udp_executable, struct socket *sock, int family, int type, int protocol, int kern, int ret)
{
    (void)ctx;
    enum { INET4 = 2, INET6 = 10, DGRAM = 2 };
    // The creator map restricts cookies to the monitored network namespace.
    if (ret || kern || type != DGRAM || (family != INET4 && family != INET6)
        || (protocol && protocol != IPPROTO_UDP))
        return ret;
    struct sock *sk = sock->sk;
    if (!sk)
        return ret;
    __u64 cookie = bpf_get_socket_cookie(sk);
    const struct udp_creator *creator = bpf_map_lookup_elem(&udp_creators, &cookie);
    if (!creator)
        return ret;

    __u32 index = 0;
    struct executable *scratch = bpf_map_lookup_elem(&path_scratch, &index);
    if (!scratch)
        return ret;
    struct task_struct *task = bpf_get_current_task_btf();
    scratch->path[0] = '\0';
    scratch->parent_path[0] = '\0';
    read_executable(task, scratch->path);
    read_parent_executable(task, creator, scratch->parent_path);
    if (scratch->path[0] || scratch->parent_path[0])
        bpf_map_update_elem(&udp_exec_paths, &cookie, scratch, BPF_ANY);
    record_ancestor_paths(cookie, scratch->path);
    return ret;
}

char LICENSE[] SEC("license") = "GPL";
