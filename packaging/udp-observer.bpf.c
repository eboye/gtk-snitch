// Account IP bytes at the socket that actually sent or received the datagram.
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "udp-creator.h"
#include "udp-ancestry.h"

struct flow_key {
    __u64 cookie;
    __u32 uid;
    __u16 local_port, peer_port;
    __u8 local[16], peer[16];
};

struct flow_value {
    __u64 sent, received, first_seen, last_seen;
    struct udp_creator creator;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} host_netns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct flow_key);
    __type(value, struct flow_value);
} udp_peers SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct udp_ancestry);
} ancestry_scratch SEC(".maps");

static __always_inline void record_ancestry(__u64 cookie, struct task_struct *ancestor)
{
    __u32 index = 0;
    struct udp_ancestry *tree = bpf_map_lookup_elem(&ancestry_scratch, &index);
    if (!tree)
        return;
    tree->count = 0;
    tree->complete = 0;
    for (int depth = 0; depth < MAX_UDP_ANCESTORS; depth++) {
        struct udp_ancestor entry = {};
        if (!ancestor || BPF_CORE_READ_INTO(&entry.pid, ancestor, tgid))
            break;
        if (!entry.pid) {
            tree->complete = 1;
            break;
        }
        if (BPF_CORE_READ_INTO(&entry.uid, ancestor, real_cred, uid.val))
            break;
        BPF_CORE_READ_INTO(&entry.start_time, ancestor, start_time);
        bpf_core_read_str(entry.name, sizeof(entry.name), &ancestor->comm);
        tree->entries[depth] = entry;
        tree->count = depth + 1;
        if (entry.pid == 1) {
            tree->complete = 1;
            break;
        }
        struct task_struct *parent = BPF_CORE_READ(ancestor, real_parent, group_leader);
        if (parent == ancestor)
            break;
        ancestor = parent;
    }
    if (tree->count)
        bpf_map_update_elem(&udp_ancestries, &cookie, tree, BPF_ANY);
}

SEC("cgroup/sock_create")
int udp_create(struct bpf_sock *sk)
{
    if (sk->protocol != IPPROTO_UDP)
        return 1;
    __u32 config_key = 0;
    __u64 *netns = bpf_map_lookup_elem(&host_netns, &config_key);
    if (!netns || *netns != bpf_get_netns_cookie(sk))
        return 1;

    __u64 cookie = bpf_get_socket_cookie(sk);
    struct udp_creator creator = {
        .pid = bpf_get_current_pid_tgid() >> 32,
        .uid = bpf_get_current_uid_gid(),
    };
    if (!cookie || !creator.pid)
        return 1;
    struct task_struct *task = bpf_get_current_task_btf();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader || bpf_core_read_str(creator.name, sizeof(creator.name), &leader->comm) <= 0)
        bpf_get_current_comm(creator.name, sizeof(creator.name));
    struct task_struct *parent = BPF_CORE_READ(task, real_parent, group_leader);
    if (parent && !BPF_CORE_READ_INTO(&creator.parent_uid, parent, real_cred, uid.val)
        && !BPF_CORE_READ_INTO(&creator.parent_pid, parent, tgid) && creator.parent_pid) {
        bpf_core_read_str(creator.parent_name, sizeof(creator.parent_name), &parent->comm);
        record_ancestry(cookie, parent);
    }
    bpf_map_update_elem(&udp_creators, &cookie, &creator, BPF_ANY);
    return 1;
}

static __always_inline int parse_ipv4(struct __sk_buff *skb, struct flow_key *key, int outgoing)
{
    struct iphdr ip;
    if (bpf_skb_load_bytes_relative(skb, 0, &ip, sizeof(ip), BPF_HDR_START_NET)
        || ip.version != 4 || ip.ihl < 5 || ip.protocol != IPPROTO_UDP
        || (ip.frag_off & bpf_htons(0x1fff)))
        return 0;
    // Represent IPv4 in the same 16-byte fields as IPv6.
    key->local[10] = key->local[11] = key->peer[10] = key->peer[11] = 0xff;
    __be32 local = outgoing ? ip.saddr : ip.daddr;
    __be32 peer = outgoing ? ip.daddr : ip.saddr;
    __builtin_memcpy(key->local + 12, &local, sizeof(local));
    __builtin_memcpy(key->peer + 12, &peer, sizeof(peer));
    return ip.ihl * 4;
}

static __always_inline int parse_ipv6(struct __sk_buff *skb, struct flow_key *key, int outgoing)
{
    struct ipv6hdr ip;
    if (bpf_skb_load_bytes_relative(skb, 0, &ip, sizeof(ip), BPF_HDR_START_NET) || ip.version != 6)
        return 0;
    if (outgoing) {
        __builtin_memcpy(key->local, &ip.saddr, 16);
        __builtin_memcpy(key->peer, &ip.daddr, 16);
    } else {
        __builtin_memcpy(key->local, &ip.daddr, 16);
        __builtin_memcpy(key->peer, &ip.saddr, 16);
    }

    __u32 offset = sizeof(ip);
    __u8 next = ip.nexthdr;
    for (int header = 0; header < 8 && next != IPPROTO_UDP; header++) {
        __u8 extension[4];
        if (bpf_skb_load_bytes_relative(skb, offset, &extension, sizeof(extension), BPF_HDR_START_NET))
            return 0;
        switch (next) {
        case IPPROTO_HOPOPTS:
        case IPPROTO_ROUTING:
        case IPPROTO_DSTOPTS:
            offset += (extension[1] + 1) * 8;
            break;
        case IPPROTO_AH:
            offset += (extension[1] + 2) * 4;
            break;
        case IPPROTO_FRAGMENT:
            if (extension[2] || (extension[3] & 0xf8))
                return 0;
            offset += 8;
            break;
        default:
            return 0;
        }
        next = extension[0];
    }
    return next == IPPROTO_UDP ? offset : 0;
}

static __always_inline int observe(struct __sk_buff *skb, int outgoing)
{
    struct bpf_sock *sk = skb->sk;
    if (!sk)
        return 1;
    sk = bpf_sk_fullsock(sk);
    if (!sk || sk->protocol != IPPROTO_UDP)
        return 1;  // Always let the packet continue through the existing policy.

    __u32 config_key = 0;
    __u64 *netns = bpf_map_lookup_elem(&host_netns, &config_key);
    if (!netns || *netns != bpf_get_netns_cookie(skb))
        return 1;

    struct flow_key key = {};
    __u8 version;
    if (bpf_skb_load_bytes_relative(skb, 0, &version, sizeof(version), BPF_HDR_START_NET))
        return 1;
    int offset = version >> 4 == 4 ? parse_ipv4(skb, &key, outgoing) : parse_ipv6(skb, &key, outgoing);
    struct udphdr udp;
    if (!offset || bpf_skb_load_bytes_relative(skb, offset, &udp, sizeof(udp), BPF_HDR_START_NET))
        return 1;
    key.local_port = bpf_ntohs(outgoing ? udp.source : udp.dest);
    key.peer_port = bpf_ntohs(outgoing ? udp.dest : udp.source);
    key.cookie = bpf_get_socket_cookie(skb);
    key.uid = bpf_get_socket_uid(skb);
    if (!key.cookie || !key.local_port || !key.peer_port)
        return 1;

    __u64 now = bpf_ktime_get_ns();
    struct flow_value *value = bpf_map_lookup_elem(&udp_peers, &key);
    if (!value) {
        struct flow_value initial = { .first_seen = now, .last_seen = now };
        struct udp_creator *creator = bpf_map_lookup_elem(&udp_creators, &key.cookie);
        if (creator)
            initial.creator = *creator;
        bpf_map_update_elem(&udp_peers, &key, &initial, BPF_NOEXIST);
        value = bpf_map_lookup_elem(&udp_peers, &key);
    }
    if (value) {
        if (outgoing)
            __sync_fetch_and_add(&value->sent, skb->len);
        else
            __sync_fetch_and_add(&value->received, skb->len);
        value->last_seen = now;
    }
    return 1;
}

SEC("cgroup_skb/ingress")
int udp_ingress(struct __sk_buff *skb)
{
    return observe(skb, 0);
}

SEC("cgroup_skb/egress")
int udp_egress(struct __sk_buff *skb)
{
    return observe(skb, 1);
}

char LICENSE[] SEC("license") = "GPL";
