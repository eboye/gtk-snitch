#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fsverity.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include "launch-provenance.h"

#define WIRE_VERSION 1
#define SOCKET_NAME "observer.sock"

enum verification {
    VERIFIED,
    UNVERIFIED,
    ERROR,
};

struct query {
    __u32 version;
    __u8 launcher[LAUNCH_SHA256_BYTES];
    __u8 helper[LAUNCH_SHA256_BYTES];
};

struct reply {
    __u32 version, result;
    __u32 uid, creator_tgid, parent_at_fork, helper_tgid;
};

static volatile sig_atomic_t stopping;

static void stop_observer(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static int runtime_directory(const char *name, struct sockaddr_un *address)
{
    int fd = open(name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat info;
    if (fstat(fd, &info) < 0) {
        close(fd);
        return -1;
    }
    if (info.st_uid != 0 || (info.st_mode & 07777) != 0700) {
        close(fd);
        errno = EACCES;
        return -1;
    }

    /* Use the checked directory even if its name changes after open(). */
    *address = (struct sockaddr_un){.sun_family = AF_UNIX};
    snprintf(address->sun_path, sizeof(address->sun_path), "/proc/self/fd/%d/" SOCKET_NAME, fd);
    return fd;
}

static int positive_id(const char *text, unsigned long max, __u32 *result)
{
    if (!*text || text[strspn(text, "0123456789")])
        return 0;
    errno = 0;
    unsigned long value = strtoul(text, NULL, 10);
    if (errno || !value || value > max)
        return 0;
    *result = value;
    return 1;
}

static int hex_digit(char letter)
{
    if (letter >= '0' && letter <= '9')
        return letter - '0';
    if (letter >= 'a' && letter <= 'f')
        return letter - 'a' + 10;
    if (letter >= 'A' && letter <= 'F')
        return letter - 'A' + 10;
    return -1;
}

static int parse_digest(const char *text, __u8 digest[LAUNCH_SHA256_BYTES])
{
    if (strlen(text) != 2 * LAUNCH_SHA256_BYTES)
        return 0;
    for (int i = 0; i < LAUNCH_SHA256_BYTES; i++) {
        int high = hex_digit(text[2 * i]);
        int low = hex_digit(text[2 * i + 1]);
        if (high < 0 || low < 0)
            return 0;
        digest[i] = (high << 4) | low;
    }
    return 1;
}

static int root_peer(int connection)
{
    struct ucred peer;
    socklen_t size = sizeof(peer);
    return getsockopt(connection, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 &&
           size == sizeof(peer) && peer.uid == 0;
}

static int set_timeout(int connection)
{
    const struct timeval timeout = {.tv_sec = 2};
    return setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
           setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0;
}

static int receive_query(int connection, struct query *query)
{
    union {
        struct cmsghdr alignment;
        char bytes[CMSG_SPACE(sizeof(int))];
    } ancillary;
    struct iovec packet = {.iov_base = query, .iov_len = sizeof(*query)};
    struct msghdr message = {
        .msg_iov = &packet, .msg_iovlen = 1,
        .msg_control = ancillary.bytes, .msg_controllen = sizeof(ancillary.bytes),
    };
    ssize_t bytes = recvmsg(connection, &message, MSG_CMSG_CLOEXEC);
    if (bytes < 0)
        return -1;

    int pidfd = -1;
    size_t descriptors = 0;
    for (struct cmsghdr *item = CMSG_FIRSTHDR(&message); item; item = CMSG_NXTHDR(&message, item)) {
        if (item->cmsg_level != SOL_SOCKET || item->cmsg_type != SCM_RIGHTS ||
            item->cmsg_len < CMSG_LEN(0))
            continue;
        size_t count = (item->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int fd;
            memcpy(&fd, CMSG_DATA(item) + i * sizeof(fd), sizeof(fd));
            if (++descriptors == 1)
                pidfd = fd;
            else
                close(fd);
        }
    }
    if (bytes == sizeof(*query) && !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
        query->version == WIRE_VERSION && descriptors == 1)
        return pidfd;
    if (pidfd >= 0)
        close(pidfd);
    return -1;
}

static int digest_matches(const struct launch_digest *image, const __u8 expected[LAUNCH_SHA256_BYTES])
{
    return image->algorithm == FS_VERITY_HASH_ALG_SHA256 && image->size == LAUNCH_SHA256_BYTES &&
           memcmp(image->bytes, expected, LAUNCH_SHA256_BYTES) == 0;
}

static int compare_launch(int map, int pidfd, __u32 uid, const struct query *query, struct reply *reply)
{
    struct pollfd process = {.fd = pidfd, .events = POLLIN};
    struct launch_record launch, latest;

    int ready = poll(&process, 1, 0);
    if (ready != 0)
        return ready > 0 ? UNVERIFIED : ERROR;
    if (bpf_map_lookup_elem(map, &pidfd, &launch) != 0)
        return errno == ENOENT || errno == ESRCH ? UNVERIFIED : ERROR;
    if (launch.state != LAUNCH_VERIFIED || launch.uid != uid ||
        !digest_matches(&launch.launcher, query->launcher) ||
        !digest_matches(&launch.helper, query->helper))
        return UNVERIFIED;

    /* Refuse a proof invalidated during the lookup, including an exec of the same inode. */
    if (bpf_map_lookup_elem(map, &pidfd, &latest) != 0)
        return errno == ENOENT || errno == ESRCH ? UNVERIFIED : ERROR;
    ready = poll(&process, 1, 0);
    if (ready < 0)
        return ERROR;
    if (ready || memcmp(&launch, &latest, sizeof(launch)))
        return UNVERIFIED;

    reply->uid = launch.uid;
    reply->creator_tgid = launch.creator_tgid;
    reply->parent_at_fork = launch.parent_at_fork;
    reply->helper_tgid = launch.helper_tgid;
    return VERIFIED;
}

static void serve_query(int connection, int map, __u32 uid)
{
    if (!root_peer(connection) || !set_timeout(connection))
        return;

    struct query query;
    struct reply reply = {.version = WIRE_VERSION, .result = ERROR};
    int pidfd = receive_query(connection, &query);
    if (pidfd >= 0) {
        reply.result = compare_launch(map, pidfd, uid, &query, &reply);
        close(pidfd);
    }
    send(connection, &reply, sizeof(reply), MSG_NOSIGNAL);
}

static int serve(int listener, int map, __u32 uid)
{
    struct pollfd ready = {.fd = listener, .events = POLLIN};
    while (!stopping) {
        int count = poll(&ready, 1, 500);
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0 || (count > 0 && !(ready.revents & POLLIN))) {
            fputs("Observer listener failed.\n", stderr);
            return ERROR;
        }
        if (!count || stopping)
            continue;

        int connection = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (connection < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            perror("Accepting observer query");
            return ERROR;
        }
        serve_query(connection, map, uid);
        close(connection);
    }
    return VERIFIED;
}

static int observe(int directory, const struct sockaddr_un *address, __u32 uid, const char *object_path)
{
    const struct sigaction stop = {.sa_handler = stop_observer};
    if (sigaction(SIGINT, &stop, NULL) || sigaction(SIGTERM, &stop, NULL)) {
        perror("Installing observer signal handlers");
        return ERROR;
    }
    umask(0077);
    int listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listener < 0) {
        perror("Opening observer listener");
        return ERROR;
    }
    if (bind(listener, (const struct sockaddr *)address, sizeof(*address))) {
        perror("Binding observer socket");
        close(listener);
        return ERROR;
    }

    /* Fork is last so no launch is published before the exec hooks are active. */
    const char *const names[] = {"record_input", "commit_image", "record_exec", "record_fork"};
    struct bpf_link *links[sizeof(names) / sizeof(names[0])] = {0};
    int result = ERROR;
    struct bpf_object *object = bpf_object__open_file(object_path, NULL);
    if (!object || bpf_object__load(object)) {
        fputs("Cannot load launch provenance BPF hooks.\n", stderr);
        goto cleanup;
    }

    int uid_map = bpf_object__find_map_fd_by_name(object, "watched_uid");
    int launches = bpf_object__find_map_fd_by_name(object, "launches");
    int key = 0;
    if (uid_map < 0 || launches < 0 ||
        bpf_map_update_elem(uid_map, &key, &uid, BPF_ANY) || bpf_map_freeze(uid_map)) {
        fputs("Cannot set up private launch provenance maps.\n", stderr);
        goto cleanup;
    }
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        struct bpf_program *program = bpf_object__find_program_by_name(object, names[i]);
        links[i] = program ? bpf_program__attach(program) : NULL;
        if (!links[i]) {
            fprintf(stderr, "Cannot attach launch provenance hook %s.\n", names[i]);
            goto cleanup;
        }
    }
    if (listen(listener, 4)) {
        perror("Listening for observer queries");
        goto cleanup;
    }
    printf("Observing native exec and fork for host UID %u.\n", uid);
    fflush(stdout);
    result = serve(listener, launches, uid);

cleanup:
    close(listener);
    for (size_t i = sizeof(links) / sizeof(links[0]); i > 0; i--)
        bpf_link__destroy(links[i - 1]);
    bpf_object__close(object);
    if (unlinkat(directory, SOCKET_NAME, 0) && errno != ENOENT) {
        perror("Removing observer socket");
        result = ERROR;
    }
    return result;
}

static int query_observer(const struct sockaddr_un *address, int pidfd, const struct query *query, struct reply *reply)
{
    int connection = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (connection < 0)
        return 0;

    int received = 0;
    if (!set_timeout(connection) ||
        connect(connection, (const struct sockaddr *)address, sizeof(*address)) || !root_peer(connection))
        goto done;

    union {
        struct cmsghdr alignment;
        char bytes[CMSG_SPACE(sizeof(int))];
    } ancillary = {0};
    struct iovec packet = {.iov_base = (void *)query, .iov_len = sizeof(*query)};
    struct msghdr request = {
        .msg_iov = &packet, .msg_iovlen = 1,
        .msg_control = ancillary.bytes, .msg_controllen = sizeof(ancillary.bytes),
    };
    struct cmsghdr *descriptor = CMSG_FIRSTHDR(&request);
    descriptor->cmsg_level = SOL_SOCKET;
    descriptor->cmsg_type = SCM_RIGHTS;
    descriptor->cmsg_len = CMSG_LEN(sizeof(pidfd));
    memcpy(CMSG_DATA(descriptor), &pidfd, sizeof(pidfd));

    received = sendmsg(connection, &request, MSG_NOSIGNAL) == sizeof(*query) &&
               recv(connection, reply, sizeof(*reply), MSG_TRUNC) == sizeof(*reply) &&
               reply->version == WIRE_VERSION && reply->result <= ERROR;

done:
    close(connection);
    return received;
}

static int verify(const struct sockaddr_un *address, __u32 pid, const struct query *query)
{
    int pidfd = syscall(SYS_pidfd_open, (pid_t)pid, 0);
    if (pidfd < 0) {
        if (errno == ESRCH) {
            fprintf(stderr, "No live task at PID %u.\n", pid);
            return UNVERIFIED;
        }
        perror("Opening target pidfd");
        return ERROR;
    }

    struct reply reply;
    int received = query_observer(address, pidfd, query, &reply);
    struct pollfd target = {.fd = pidfd, .events = POLLIN};
    int ready = poll(&target, 1, 0);
    close(pidfd);
    if (!received || ready < 0 || reply.result == ERROR) {
        fputs("Cannot query the privileged launch observer.\n", stderr);
        return ERROR;
    }
    if (ready || reply.result != VERIFIED || reply.helper_tgid != pid) {
        fprintf(stderr, "No matching live launch proof for PID %u.\n", pid);
        return UNVERIFIED;
    }
    printf("Verified launch for host PID %u and UID %u. Creator PID %u, wait parent at fork %u.\n",
           reply.helper_tgid, reply.uid, reply.creator_tgid, reply.parent_at_fork);
    return VERIFIED;
}

int main(int argc, char **argv)
{
    if (getuid() || geteuid()) {
        fputs("Launch provenance requires the host administrator.\n", stderr);
        return ERROR;
    }

    __u32 id;
    struct query query = {.version = WIRE_VERSION};
    int observing = argc == 5 && !strcmp(argv[1], "observe") &&
                    positive_id(argv[3], UINT_MAX - 1UL, &id);
    int verifying = argc == 6 && !strcmp(argv[1], "verify") && positive_id(argv[3], INT_MAX, &id) &&
                    parse_digest(argv[4], query.launcher) && parse_digest(argv[5], query.helper);
    if (!observing && !verifying) {
        fprintf(stderr,
                "Usage: %s observe RUNTIME_DIR HOST_UID BPF_OBJECT\n"
                "       %s verify RUNTIME_DIR HOST_PID LAUNCHER_FSVERITY_SHA256 HELPER_FSVERITY_SHA256\n",
                argv[0], argv[0]);
        return ERROR;
    }

    struct sockaddr_un address;
    int directory = runtime_directory(argv[2], &address);
    if (directory < 0) {
        perror("Opening root-owned 0700 observer directory");
        return ERROR;
    }
    int result = observing ? observe(directory, &address, id, argv[4]) : verify(&address, id, &query);
    close(directory);
    return result;
}
