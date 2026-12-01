/* Load and pin one generation of the TLS relay's kernel guards. */
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "tls-relay-policy.h"

struct pins {
    int directory;
    const char *names[12];
    size_t count;
};

static int put_pin(struct pins *pins, int fd, const char *name)
{
    char filename[128];
    int length = snprintf(filename, sizeof(filename), "/proc/self/fd/%d/%s", pins->directory, name);
    if (fd < 0 || length < 1 || (size_t)length >= sizeof(filename) ||
        pins->count == sizeof(pins->names) / sizeof(pins->names[0])) {
        errno = EINVAL;
        return -1;
    }
    if (bpf_obj_pin(fd, filename))
        return -1;
    pins->names[pins->count++] = name;
    return 0;
}

static int unsigned_number(const char *text, unsigned long minimum, unsigned long maximum, __u32 *output)
{
    if (!*text || text[strspn(text, "0123456789")])
        return -1;
    errno = 0;
    unsigned long value = strtoul(text, NULL, 10);
    if (errno || value < minimum || value > maximum)
        return -1;
    *output = value;
    return 0;
}

static int configure(struct bpf_object *object, int argc, char **argv)
{
    struct tls_relay_config config = {};
    if (unsigned_number(argv[4], 1024, 65535, &config.port)) {
        errno = EINVAL;
        return -1;
    }
    int reference = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (reference < 0)
        return -1;
    socklen_t length = sizeof(config.netns_cookie);
    int found = getsockopt(reference, SOL_SOCKET, SO_NETNS_COOKIE, &config.netns_cookie, &length);
    int error = errno;
    close(reference);
    if (found || length != sizeof(config.netns_cookie) || !config.netns_cookie) {
        errno = found ? error : EINVAL;
        return -1;
    }
    int settings = bpf_object__find_map_fd_by_name(object, "relay_config");
    int routes = bpf_object__find_map_fd_by_name(object, "tls_routes");
    __u32 zero = 0;
    if (settings < 0 || routes < 0 || bpf_map_update_elem(settings, &zero, &config, BPF_ANY))
        return -1;
    for (int index = 5; index < argc; index += 3) {
        struct tls_route_key route = {};
        __u32 uid;
        route.family = strchr(argv[index], ':') ? AF_INET6 : AF_INET;
        if (inet_pton(route.family, argv[index], route.address) != 1 ||
            unsigned_number(argv[index + 1], 1, 65535, &route.port) ||
            unsigned_number(argv[index + 2], 0, UINT32_MAX - 1, &uid)) {
            errno = EINVAL;
            return -1;
        }
        if (bpf_map_update_elem(routes, &route, &uid, BPF_NOEXIST))
            return -1;
    }
    return bpf_map_freeze(settings) || bpf_map_freeze(routes) ? -1 : 0;
}

static int load_guards(int cgroup, struct pins *pins, int argc, char **argv)
{
    struct bpf_object *object = bpf_object__open_file(argv[1], NULL);
    if (!object)
        return -1;
    int result = -1;
    if (bpf_object__load(object) || configure(object, argc, argv))
        goto done;

    static const struct { const char *map, *pin; } maps[] = {
        {"connection_evidence", "connect-evidence"},
        {"relay_handshakes", "relay-handshakes"},
        {"write_grants", "write-grants"},
    };
    for (size_t index = 0; index < sizeof(maps) / sizeof(maps[0]); ++index) {
        if (put_pin(pins, bpf_object__find_map_fd_by_name(object, maps[index].map), maps[index].pin))
            goto done;
    }
    struct bpf_program *program;
    bpf_object__for_each_program(program, object) {
        enum bpf_prog_type type = bpf_program__type(program);
        if (type == BPF_PROG_TYPE_TRACING) {
            if (put_pin(pins, bpf_program__fd(program), "measure-live-task"))
                goto done;
            continue;
        }
        struct bpf_link *link = type == BPF_PROG_TYPE_LSM ? bpf_program__attach_lsm(program)
                                                         : bpf_program__attach_cgroup(program, cgroup);
        if (!link)
            goto done;
        int pinned = put_pin(pins, bpf_link__fd(link), bpf_program__name(program));
        bpf_link__destroy(link);
        if (pinned)
            goto done;
    }
    result = 0;
done:
    if (result) {
        int error = errno;
        while (pins->count)
            unlinkat(pins->directory, pins->names[--pins->count], 0);
        errno = error;
    }
    bpf_object__close(object);
    return result;
}

int main(int argc, char **argv)
{
    if (geteuid() != 0 || argc < 8 || (argc - 5) % 3 || (argc - 5) / 3 > TLS_RELAY_MAX_ROUTES) {
        fputs("Usage as root: tls-relay-load OBJECT BPFFS_DIRECTORY CGROUP RELAY_PORT IP PORT UID [...]\n", stderr);
        return 2;
    }
    umask(0077);
    struct pins pins = {.directory = open(argv[2], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
    int cgroup = open(argv[3], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct statfs fs;
    struct stat info;
    int result = 1;
    if (pins.directory < 0 || cgroup < 0 || fstat(pins.directory, &info) || info.st_uid ||
        (info.st_mode & 07777) != 0700 || fstatfs(pins.directory, &fs) || fs.f_type != BPF_FS_MAGIC ||
        fstatfs(cgroup, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC) {
        fputs("Use a private root-owned BPF filesystem directory and a cgroup v2 directory.\n", stderr);
    } else if (load_guards(cgroup, &pins, argc, argv)) {
        perror("Installing TLS relay guards");
    } else {
        result = 0;
    }
    if (cgroup >= 0)
        close(cgroup);
    if (pins.directory >= 0)
        close(pins.directory);
    return result;
}
