/* Guard the original and effective TCP endpoints even without nftables. */
#include <linux/in.h>

struct packet_destination {
    __be32 address[4];
    int version;
    int protocol;
    int port;
};

static __always_inline struct packet_destination parse_destination(struct __sk_buff *packet)
{
    struct packet_destination dest = { .port = -1, .protocol = -1 };
    __u8 first;
    if (bpf_skb_load_bytes(packet, 0, &first, sizeof(first)))
        return dest;
    unsigned offset;
    __u8 protocol;
    if ((first >> 4) == 4) {
        if (bpf_skb_load_bytes(packet, 16, dest.address, 4))
            return dest;
        dest.version = 4;
        offset = (first & 15) * 4;
        __be16 fragment;
        if (offset < 20 || bpf_skb_load_bytes(packet, 9, &protocol, 1) ||
            bpf_skb_load_bytes(packet, 6, &fragment, 2))
            return dest;
        dest.protocol = protocol;
        if (bpf_ntohs(fragment) & 0x1fff)
            return dest;
    } else if ((first >> 4) == 6) {
        if (bpf_skb_load_bytes(packet, 24, dest.address, 16))
            return dest;
        dest.version = 6;
        if (bpf_skb_load_bytes(packet, 6, &protocol, 1))
            return dest;
        offset = 40;
        for (int i = 0; i < 8; i++) {
            if (protocol != 0 && protocol != 43 && protocol != 44 &&
                protocol != 51 && protocol != 60)
                break;
            __u8 extension[4];
            if (bpf_skb_load_bytes(packet, offset, extension, sizeof(extension)))
                return dest;
            if (protocol == 44) {
                if (extension[2] || (extension[3] & 0xf8))
                    return dest;
                offset += 8;
            } else if (protocol == 51) {
                offset += (extension[1] + 2) * 4;
            } else {
                offset += (extension[1] + 1) * 8;
            }
            protocol = extension[0];
        }
        if (protocol == 0 || protocol == 43 || protocol == 44 || protocol == 51 || protocol == 60)
            return dest;
        dest.protocol = protocol;
    } else {
        return dest;
    }
    __be16 port;
    if (protocol == IPPROTO_TCP && !bpf_skb_load_bytes(packet, offset + 2, &port, 2))
        dest.port = bpf_ntohs(port);
    return dest;
}

static __always_inline int matched_uid(const struct tls_route_key *key, __u32 uid)
{
    const __u32 *configured = bpf_map_lookup_elem(&tls_routes, key);
    return configured && *configured == uid;
}

static __always_inline int protected_socket(struct __sk_buff *packet, __u32 uid)
{
    struct bpf_sock *sock = packet->sk;
    if (!sock || !(sock = bpf_sk_fullsock(sock)) || sock->protocol != IPPROTO_TCP)
        return 0;
    struct tls_route_key key = {.family = packet->family, .port = bpf_ntohl(packet->remote_port)};
    if (key.family == 2) {
        key.address[0] = packet->remote_ip4;
    } else if (key.family == 10) {
        #pragma unroll
        for (int index = 0; index < 4; ++index)
            key.address[index] = packet->remote_ip6[index];
    } else {
        return 0;
    }
    if (key.family == 10 && !key.address[0] && !key.address[1] &&
        key.address[2] == bpf_htonl(0xffff)) {
        __be32 ipv4 = key.address[3];
        key = (struct tls_route_key){.family = 2, .port = key.port, .address = {ipv4}};
    }
    return matched_uid(&key, uid);
}

SEC("cgroup_skb/egress")
int enforce_tls_redirect(struct __sk_buff *packet)
{
    const struct tls_relay_config *settings = relay_settings();
    if (!settings || bpf_get_netns_cookie(packet) != settings->netns_cookie)
        return 1;
    struct packet_destination parsed = parse_destination(packet);
    __u32 uid = bpf_get_socket_uid(packet);
    int original = protected_socket(packet, uid);
    int tcp = parsed.protocol == IPPROTO_TCP && parsed.port > 0;
    if (tcp) {
        struct tls_route_key key = {.family = parsed.version == 4 ? 2 : 10, .port = parsed.port};
        __builtin_memcpy(key.address, parsed.address, sizeof(key.address));
        if (matched_uid(&key, uid))
            return 0;
    }
    if (!original)
        return 1;

    /* A protected socket may send only to its exact redirected loopback port. */
    if (!tcp || (__u32)parsed.port != settings->port)
        return 0;
    if (parsed.version == 4)
        return parsed.address[0] == bpf_htonl(0x7f000001);
    return parsed.version == 6 && !parsed.address[0] && !parsed.address[1] &&
           !parsed.address[2] && parsed.address[3] == bpf_htonl(1);
}
