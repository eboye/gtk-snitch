#include <linux/bpf.h>
#include <linux/tcp.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include "tls-relay-policy.h"

struct super_block {
    __u32 s_dev;
} __attribute__((preserve_access_index));

struct inode {
    unsigned long i_ino;
    struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct file {
    struct inode *f_inode;
} __attribute__((preserve_access_index));

struct mm_struct {
    struct file *exe_file;
} __attribute__((preserve_access_index));

struct task_struct {
    int pid;
    int tgid;
    struct task_struct *group_leader;
    struct mm_struct *mm;
    __u64 start_boottime;
    __u64 self_exec_id;
} __attribute__((preserve_access_index));

struct seq_file;
struct bpf_iter_meta {
    struct seq_file *seq;
} __attribute__((preserve_access_index));

struct bpf_iter__task {
    struct bpf_iter_meta *meta;
    struct task_struct *task;
} __attribute__((preserve_access_index));

struct sock_common {
    unsigned short skc_family;
} __attribute__((preserve_access_index));

struct sock {
    struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct socket {
    struct sock *sk;
} __attribute__((preserve_access_index));

struct msghdr;

struct task_evidence {
    __u64 start_ns;
    __u64 exe_inode;
    __u64 exec_id;
    __u32 exe_device;
    __u32 pid;
};

struct handshake_evidence {
    __u64 observed_ns;
    __u32 client_next;
    __u32 relay_next;
};

struct write_grant {
    struct task_evidence task;
    __u64 started_ns;
    __u32 uid;
    __u32 padding;
};

struct connection_evidence {
    __u32 pid;
    __u32 uid;
    __u32 family;
    __u32 port;
    __u32 address[4];
    struct task_evidence task;
    __u64 started_ns;
    __u32 local_address[4];
    __u32 local_port;
    __u32 padding;
    struct handshake_evidence handshake;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);
    __type(value, struct connection_evidence);
} connection_evidence SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);
    __type(value, struct handshake_evidence);
} relay_handshakes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u64);
    __type(value, struct write_grant);
} write_grants SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct write_grant);
} socket_bindings SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tls_relay_config);
} relay_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, TLS_RELAY_MAX_ROUTES);
    __type(key, struct tls_route_key);
    __type(value, __u32);
} tls_routes SEC(".maps");

static __always_inline struct tls_relay_config *relay_settings(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&relay_config, &key);
}

static __always_inline int measure(struct task_struct *task, struct task_evidence *result)
{
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    struct inode *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
    if (!leader || !inode)
        return 0;
    result->pid = BPF_CORE_READ(leader, pid);
    result->start_ns = BPF_CORE_READ(leader, start_boottime);
    result->exec_id = BPF_CORE_READ(leader, self_exec_id);
    result->exe_inode = BPF_CORE_READ(inode, i_ino);
    result->exe_device = BPF_CORE_READ(inode, i_sb, s_dev);
    return result->pid && result->start_ns && result->exe_inode && result->exe_device;
}

static __always_inline int verify_io_caller(struct socket *socket)
{
    struct sock *sk = socket->sk;
    if (!sk)
        return 0;
    unsigned short family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != 2 && family != 10)
        return 0;
    const struct write_grant *grant = bpf_sk_storage_get(&socket_bindings, sk, 0, 0);
    if (!grant)
        return 0;

    struct task_evidence caller = {};
    if ((__u32)bpf_get_current_uid_gid() != grant->uid ||
        !measure(bpf_get_current_task_btf(), &caller) ||
        caller.pid != grant->task.pid ||
        caller.start_ns != grant->task.start_ns ||
        caller.exec_id != grant->task.exec_id ||
        caller.exe_inode != grant->task.exe_inode ||
        caller.exe_device != grant->task.exe_device)
        return -13; /* EACCES */
    return 0;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(verify_write_caller, struct socket *socket, struct msghdr *message, int size, int ret)
{
    (void)ctx;
    (void)message;
    (void)size;
    return ret ? ret : verify_io_caller(socket);
}

SEC("lsm/socket_recvmsg")
int BPF_PROG(verify_read_caller, struct socket *socket, struct msghdr *message, int size, int flags, int ret)
{
    (void)ctx;
    (void)message;
    (void)size;
    (void)flags;
    return ret ? ret : verify_io_caller(socket);
}

SEC("lsm/file_permission")
int BPF_PROG(verify_socket_file_caller, struct file *file, int mask, int ret)
{
    (void)ctx;
    if (ret)
        return ret;
    enum { MAY_WRITE = 2, MAY_READ = 4 };
    if (!(mask & (MAY_READ | MAY_WRITE)))
        return 0;
    struct socket *socket = bpf_sock_from_file(file);
    return socket ? verify_io_caller(socket) : 0;
}

SEC("iter/task")
int measure_live_task(struct bpf_iter__task *ctx)
{
    struct task_struct *task = ctx->task;
    if (!task || BPF_CORE_READ(task, pid) != BPF_CORE_READ(task, tgid))
        return 0;
    struct task_evidence evidence = {};
    if (measure(task, &evidence))
        bpf_seq_write(ctx->meta->seq, &evidence, sizeof(evidence));
    return 0;
}

static __always_inline void record_handshake(struct bpf_sock_ops *ctx, bool active, __u32 port)
{
    if (!active && ctx->local_port != port)
        return;
    enum { SYN = 2, RST = 4, ACK = 16 };
    __u32 flags = ctx->skb_tcp_flags & (SYN | RST | ACK);
    if (!active && flags == SYN) {
        struct handshake_evidence pending = {};
        __u64 cookie = bpf_get_socket_cookie(ctx);
        if (cookie && !bpf_map_update_elem(&relay_handshakes, &cookie, &pending, BPF_NOEXIST))
            bpf_sock_ops_cb_flags_set(ctx, ctx->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG);
        return;
    }
    if (flags != (active ? SYN | ACK : ACK))
        return;
    struct tcphdr *header = ctx->skb_data;
    if ((void *)(header + 1) > ctx->skb_data_end)
        return;
    __u32 seq = bpf_ntohl(header->seq);
    __u32 ack = bpf_ntohl(header->ack_seq);
    __u64 cookie = bpf_get_socket_cookie(ctx);
    if (!cookie)
        return;
    struct handshake_evidence evidence = {
        .observed_ns = bpf_ktime_get_ns(),
        .client_next = active ? ack : seq,
        .relay_next = active ? seq + 1 : ack,
    };
    if (!active) {
        bpf_map_update_elem(&relay_handshakes, &cookie, &evidence, BPF_NOEXIST);
        return;
    }
    const struct connection_evidence *pending = bpf_map_lookup_elem(&connection_evidence, &cookie);
    if (pending && !pending->handshake.observed_ns) {
        struct connection_evidence entry = *pending;
        entry.handshake = evidence;
        bpf_map_update_elem(&connection_evidence, &cookie, &entry, BPF_EXIST);
    }
}

static __always_inline void complete_fastopen(struct bpf_sock_ops *ctx, __u32 port)
{
    if (ctx->local_port != port || ctx->args[1] != BPF_TCP_ESTABLISHED)
        return;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    const struct handshake_evidence *pending = bpf_map_lookup_elem(&relay_handshakes, &cookie);
    if (!pending || pending->observed_ns)
        return;
    struct handshake_evidence evidence = {
        .observed_ns = bpf_ktime_get_ns(),
        .client_next = ctx->rcv_nxt,
        .relay_next = ctx->snd_una,
    };
    bpf_map_update_elem(&relay_handshakes, &cookie, &evidence, BPF_EXIST);
}

SEC("sockops")
int record_connect(struct bpf_sock_ops *ctx)
{
    const struct tls_relay_config *settings = relay_settings();
    if (!settings || bpf_get_netns_cookie(ctx) != settings->netns_cookie)
        return 1;
    if (ctx->op == BPF_SOCK_OPS_STATE_CB) {
        if (ctx->args[1] == BPF_TCP_CLOSE) {
            __u64 cookie = bpf_get_socket_cookie(ctx);
            if (cookie) {
                bpf_map_delete_elem(&write_grants, &cookie);
                bpf_map_delete_elem(&connection_evidence, &cookie);
            }
        } else {
            complete_fastopen(ctx, settings->port);
        }
        return 1;
    }
    if (ctx->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB ||
        ctx->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) {
        record_handshake(ctx, ctx->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB, settings->port);
        return 1;
    }
    if (ctx->op != BPF_SOCK_OPS_TCP_CONNECT_CB)
        return 1;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    if (!cookie)
        return 1;
    bpf_map_delete_elem(&connection_evidence, &cookie);
    bpf_map_delete_elem(&write_grants, &cookie);
    struct bpf_sock *sk = ctx->sk;
    if (!sk)
        return 1;
    bpf_sk_storage_delete(&socket_bindings, sk);
    __u32 remote_port = bpf_ntohl(ctx->remote_port);
    struct tls_route_key route = {.family = ctx->family, .port = remote_port};
    if (route.family == 2) {
        route.address[0] = ctx->remote_ip4;
    } else if (route.family == 10) {
        #pragma unroll
        for (int index = 0; index < 4; ++index)
            route.address[index] = ctx->remote_ip6[index];
    } else {
        return 1;
    }
    const __u32 *uid = bpf_map_lookup_elem(&tls_routes, &route);
    if (!uid || *uid != (__u32)bpf_get_current_uid_gid())
        return 1;
    if (bpf_sock_ops_cb_flags_set(ctx, ctx->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG))
        return 1;
    struct connection_evidence entry = {
        .pid = bpf_get_current_pid_tgid() >> 32,
        .uid = (__u32)bpf_get_current_uid_gid(),
        .family = ctx->family,
        .port = remote_port,
        .started_ns = bpf_ktime_get_ns(),
        .local_port = ctx->local_port,
    };
    if (!measure(bpf_get_current_task_btf(), &entry.task) || entry.task.pid != entry.pid)
        return 1;
    if (entry.family == 10) {
        #pragma unroll
        for (int index = 0; index < 4; ++index) {
            entry.address[index] = ctx->remote_ip6[index];
            entry.local_address[index] = ctx->local_ip6[index];
        }
    } else if (entry.family == 2) {
        entry.address[0] = ctx->remote_ip4;
        entry.local_address[0] = ctx->local_ip4;
    } else {
        return 1;
    }
    struct write_grant grant = {
        .task = entry.task,
        .started_ns = entry.started_ns,
        .uid = entry.uid,
    };
    if (!bpf_sk_storage_get(&socket_bindings, sk, &grant, BPF_LOCAL_STORAGE_GET_F_CREATE))
        return 1;
    if (!bpf_map_update_elem(&write_grants, &cookie, &grant, BPF_NOEXIST) &&
        bpf_map_update_elem(&connection_evidence, &cookie, &entry, BPF_ANY))
        bpf_map_delete_elem(&write_grants, &cookie);
    return 1;
}

#include "tls-relay-egress.bpf.h"

char LICENSE[] SEC("license") = "GPL";
