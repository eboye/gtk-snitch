#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <linux/magic.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MAX_COOKIES 256
#define INSN(opcode, dst, src, offset, value) ((struct bpf_insn){opcode, dst, src, offset, value})

static void fail(const char *reason)
{
    perror(reason);
    exit(EXIT_FAILURE);
}

static uint64_t number(const char *value, int base, uint64_t maximum)
{
    char *end;
    errno = 0;
    uint64_t parsed = strtoull(value, &end, base);
    if (errno || end == value || *end || *value == '-' || parsed > maximum) {
        errno = EINVAL;
        fail("invalid listener guard argument");
    }
    return parsed;
}

static int load_program(const uint64_t *cookies, unsigned count)
{
    struct bpf_insn code[1 + 3 * MAX_COOKIES + 4];
    unsigned length = 0;
    code[length++] = INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_socket_cookie);
    for (unsigned index = 0; index < count; index++) {
        code[length++] = INSN(BPF_LD | BPF_DW | BPF_IMM, BPF_REG_1, 0, 0, (uint32_t)cookies[index]);
        code[length++] = INSN(0, 0, 0, 0, (uint32_t)(cookies[index] >> 32));
        code[length++] = INSN(BPF_JMP | BPF_JEQ | BPF_X, BPF_REG_0, BPF_REG_1,
                              2 + 3 * (count - index - 1), 0);
    }
    code[length++] = INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1);
    code[length++] = INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0);
    code[length++] = INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0);
    code[length++] = INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0);

    union bpf_attr config = {
        .prog_type = BPF_PROG_TYPE_CGROUP_SKB,
        .expected_attach_type = BPF_CGROUP_INET_INGRESS,
        .insn_cnt = length,
        .insns = (uintptr_t)code,
        .license = (uintptr_t)"GPL",
    };
    int program = syscall(SYS_bpf, BPF_PROG_LOAD, &config, sizeof(config));
    if (program < 0)
        fail("load the listener block");
    return program;
}

int main(int argc, char **argv)
{
    if (geteuid() != 0 || argc < 3 || argc > 2 + MAX_COOKIES) {
        errno = EINVAL;
        fail("the listener link helper requires root, a cgroup descriptor, and listener cookies");
    }
    int group = number(argv[1], 10, INT_MAX);
    struct statfs filesystem;
    if (fstatfs(group, &filesystem) < 0)
        fail("verify the listener cgroup");
    if (filesystem.f_type != CGROUP2_SUPER_MAGIC) {
        errno = EINVAL;
        fail("the listener is outside cgroup v2");
    }
    unsigned count = argc - 2;
    uint64_t cookies[MAX_COOKIES];
    for (unsigned index = 0; index < count; index++) {
        cookies[index] = number(argv[index + 2], 16, UINT64_MAX - 1);
        if (!cookies[index]) {
            errno = EINVAL;
            fail("invalid listener cookie");
        }
    }
    int program = load_program(cookies, count);
    union bpf_attr config = { .link_create = {
        .prog_fd = program, .target_fd = group, .attach_type = BPF_CGROUP_INET_INGRESS,
    } };
    int link = syscall(SYS_bpf, BPF_LINK_CREATE, &config, sizeof(config));
    if (link < 0)
        fail("attach the listener block");
    close(program);
    close(group);

    puts("ready");
    if (fflush(stdout) < 0)
        fail("report the listener block");
    /* The parent owns the writer. EOF releases the link even if the parent dies. */
    char unused;
    ssize_t result;
    do {
        result = read(STDIN_FILENO, &unused, sizeof(unused));
    } while (result < 0 && errno == EINTR);
    close(link);
    return result < 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
