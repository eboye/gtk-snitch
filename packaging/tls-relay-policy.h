#ifndef GTK_SNITCH_TLS_RELAY_POLICY_H
#define GTK_SNITCH_TLS_RELAY_POLICY_H

#include <linux/types.h>

struct tls_relay_config {
    __u64 netns_cookie;
    __u32 port;
    __u32 padding;
};

struct tls_route_key {
    __u32 family;
    __u32 port;
    __be32 address[4];
};

#define TLS_RELAY_MAX_ROUTES 16

#endif
