/* Read the pinned kernel objects used by the privileged TLS verifier. */
#include <bpf/bpf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <unistd.h>

int gtks_evidence_map_open(const char *name, unsigned int value_size)
{
    int fd = bpf_obj_get(name);
    if (fd < 0)
        return -errno;
    struct bpf_map_info info = {};
    __u32 length = sizeof(info);
    if (bpf_obj_get_info_by_fd(fd, &info, &length)) {
        int error = errno;
        close(fd);
        return -error;
    }
    if ((info.type != BPF_MAP_TYPE_HASH && info.type != BPF_MAP_TYPE_LRU_HASH) ||
        info.key_size != sizeof(__u64) || info.value_size != value_size) {
        close(fd);
        return -EINVAL;
    }
    return fd;
}

int gtks_evidence_map_read(int map, __u64 cookie, void *output)
{
    return bpf_map_lookup_elem(map, &cookie, output) ? -errno : 0;
}

int gtks_evidence_task_open(const char *name)
{
    int fd = bpf_obj_get(name);
    if (fd < 0)
        return -errno;
    struct bpf_prog_info info = {};
    __u32 length = sizeof(info);
    if (bpf_obj_get_info_by_fd(fd, &info, &length)) {
        int error = errno;
        close(fd);
        return -error;
    }
    if (info.type != BPF_PROG_TYPE_TRACING) {
        close(fd);
        return -EINVAL;
    }
    return fd;
}

int gtks_evidence_task_read(int program, int pidfd, void *output, size_t size)
{
    union bpf_iter_link_info info = {.task.pid_fd = pidfd};
    struct bpf_link_create_opts opts = {
        .sz = sizeof(opts), .iter_info = &info, .iter_info_len = sizeof(info),
    };
    int link = bpf_link_create(program, 0, BPF_TRACE_ITER, &opts);
    if (link < 0)
        return -errno;
    int iter = bpf_iter_create(link);
    int error = errno;
    close(link);
    if (iter < 0)
        return -error;

    ssize_t amount = read(iter, output, size);
    int result = amount < 0 ? -errno : -ESRCH;
    if (amount == (ssize_t)size) {
        char extra;
        result = read(iter, &extra, 1) == 0 ? 0 : -EIO;
    }
    close(iter);
    return result;
}
