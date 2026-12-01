#include <stdbool.h>
#include <linux/bpf.h>
#include <linux/fsverity.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "launch-provenance.h"

struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode {
    unsigned long i_ino;
    struct super_block *i_sb;
} __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct linux_binprm { struct file *file; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct cred { struct { __u32 val; } euid; } __attribute__((preserve_access_index));
struct task_struct {
    int pid, tgid;
    struct task_struct *real_parent, *group_leader;
    struct mm_struct *mm;
    const struct cred *cred;
} __attribute__((preserve_access_index));

struct image_file {
    __u64 inode;
    __u32 device;
    struct launch_digest digest;
};

struct process_images {
    struct image_file input;
    struct image_file executable;
};

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct process_images);
} images SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct launch_record);
} launches SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __uint(max_entries, 1);
    __type(key, int);
    __type(value, __u32);
} watched_uid SEC(".maps");

extern int bpf_get_fsverity_digest(struct file *file, const struct bpf_dynptr *digest) __ksym;

static __always_inline __u32 current_watched_uid(struct task_struct *task)
{
    int key = 0;
    __u32 *watch = bpf_map_lookup_elem(&watched_uid, &key);
    __u32 real_uid = (__u32)bpf_get_current_uid_gid();
    if (!watch || !real_uid || real_uid != *watch || real_uid != BPF_CORE_READ(task, cred, euid.val))
        return 0;
    return real_uid;
}

static __always_inline bool same_digest(const struct launch_digest *input, const struct launch_digest *output)
{
    if (input->algorithm != FS_VERITY_HASH_ALG_SHA256 || input->size != LAUNCH_SHA256_BYTES ||
        output->algorithm != FS_VERITY_HASH_ALG_SHA256 || output->size != LAUNCH_SHA256_BYTES)
        return false;
    for (int i = 0; i < LAUNCH_SHA256_BYTES; i++) {
        if (input->bytes[i] != output->bytes[i])
            return false;
    }
    return true;
}

static __always_inline bool file_matches(struct file *file, const struct image_file *image)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    return inode && image->inode &&
           image->inode == BPF_CORE_READ(inode, i_ino) &&
           image->device == BPF_CORE_READ(inode, i_sb, s_dev);
}

static __always_inline bool measure_file(struct file *file, struct image_file *image)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return false;
    image->inode = BPF_CORE_READ(inode, i_ino);
    image->device = BPF_CORE_READ(inode, i_sb, s_dev);

    struct bpf_dynptr digest;
    return image->inode &&
           !bpf_dynptr_from_mem(&image->digest, sizeof(image->digest), 0, &digest) &&
           !bpf_get_fsverity_digest(file, &digest) &&
           image->digest.algorithm == FS_VERITY_HASH_ALG_SHA256 &&
           image->digest.size == LAUNCH_SHA256_BYTES;
}

SEC("lsm.s/bprm_creds_for_exec")
int BPF_PROG(record_input, struct linux_binprm *bprm, int previous)
{
    (void)ctx;
    if (previous)
        return previous;

    struct task_struct *task = bpf_get_current_task_btf();
    __u32 uid = current_watched_uid(task);
    struct process_images *process = bpf_task_storage_get(&images, task, 0,
        uid ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
    if (!process)
        return 0;

    /* A failed exec must leave the old running image intact. */
    __builtin_memset(&process->input, 0, sizeof(process->input));
    struct file *file = bprm->file;
    if (uid && file && !measure_file(file, &process->input))
        __builtin_memset(&process->input, 0, sizeof(process->input));
    return 0;
}

SEC("lsm.s/bprm_committed_creds")
int BPF_PROG(commit_image, struct linux_binprm *bprm)
{
    (void)ctx;
    struct task_struct *task = bpf_get_current_task_btf();
    struct launch_record *launch = bpf_task_storage_get(&launches, task, 0, 0);
    if (launch && launch->state == LAUNCH_VERIFIED)
        __sync_lock_test_and_set(&launch->state, LAUNCH_UNAVAILABLE);

    struct process_images *process = bpf_task_storage_get(&images, task, 0, 0);
    if (!process)
        return 0;

    __builtin_memset(&process->executable, 0, sizeof(process->executable));
    struct file *file = bprm->file;
    if (current_watched_uid(task) && file && file_matches(file, &process->input) &&
        (!measure_file(file, &process->executable) ||
         !same_digest(&process->input.digest, &process->executable.digest)))
        __builtin_memset(&process->executable, 0, sizeof(process->executable));
    __builtin_memset(&process->input, 0, sizeof(process->input));
    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(record_exec, struct task_struct *task)
{
    (void)ctx;
    struct launch_record *launch = bpf_task_storage_get(&launches, task, 0, 0);
    if (!launch || launch->state != LAUNCH_PENDING)
        return 0;

    struct process_images *process = bpf_task_storage_get(&images, task, 0, 0);
    struct file *running = BPF_CORE_READ(task, mm, exe_file);
    if (current_watched_uid(task) != launch->uid || !process ||
        !running || !file_matches(running, &process->executable)) {
        __sync_lock_test_and_set(&launch->state, LAUNCH_UNAVAILABLE);
        return 0;
    }

    launch->helper = process->executable.digest;
    __sync_lock_test_and_set(&launch->state, LAUNCH_VERIFIED);
    return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(record_fork, struct task_struct *creator, struct task_struct *child)
{
    (void)ctx;
    __u32 uid = current_watched_uid(creator);
    int child_pid = BPF_CORE_READ(child, pid);
    if (!uid || child_pid != BPF_CORE_READ(child, tgid))
        return 0;

    struct task_struct *leader = creator->group_leader;
    if (!leader)
        return 0;
    struct process_images *process = bpf_task_storage_get(&images, leader, 0, 0);
    struct file *running = BPF_CORE_READ(creator, mm, exe_file);
    if (!process || !running || !file_matches(running, &process->executable))
        return 0;

    struct launch_record launch = {
        .launcher = process->executable.digest,
        .uid = uid,
        .creator_tgid = BPF_CORE_READ(creator, tgid),
        .parent_at_fork = BPF_CORE_READ(child, real_parent, tgid),
        .helper_tgid = child_pid,
    };
    bpf_task_storage_get(&launches, child, &launch, BPF_LOCAL_STORAGE_GET_F_CREATE);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
