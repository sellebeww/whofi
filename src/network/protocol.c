#include "packet.h"

#include <stdio.h>
#include <string.h>

const char *protocol_to_string(PacketProtocol proto) {
    switch (proto) {
        case PROTO_TCP:     return "TCP";
        case PROTO_UDP:     return "UDP";
        case PROTO_ICMP:    return "ICMP";
        case PROTO_ICMPV6:  return "ICMPv6";
        case PROTO_ARP:     return "ARP";
        case PROTO_DNS:     return "DNS";
        case PROTO_HTTP:    return "HTTP";
        case PROTO_HTTPS:   return "HTTPS";
        case PROTO_SSH:     return "SSH";
        case PROTO_MDNS:    return "mDNS";
        case PROTO_UNKNOWN:
        default:            return "OTHER";
    }
}

const char *direction_to_string(PacketDirection dir) {
    switch (dir) {
        case DIR_INBOUND:  return "INBOUND";
        case DIR_OUTBOUND: return "OUTBOUND";
        case DIR_LOCAL:    return "LOCAL";
        case DIR_UNKNOWN:
        default:           return "OBSERVED";
    }
}

void tcp_flags_to_string(uint8_t flags, char *buf, size_t len) {
    if (!buf || len == 0) return;
    buf[0] = '\0';
    if (flags == 0) {
        snprintf(buf, len, "-");
        return;
    }

    struct FlagMap {
        uint8_t bit;
        char ch;
    };
    static const struct FlagMap map[] = {
        {WHOFI_TCP_SYN, 'S'},
        {WHOFI_TCP_ACK, 'A'},
        {WHOFI_TCP_FIN, 'F'},
        {WHOFI_TCP_RST, 'R'},
        {WHOFI_TCP_PSH, 'P'},
        {WHOFI_TCP_URG, 'U'}
    };

    size_t pos = 0;
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if ((flags & map[i].bit) && pos + 1 < len) {
            buf[pos++] = map[i].ch;
        }
    }
    buf[pos] = '\0';
}

PacketProtocol packet_refine_app_protocol(PacketProtocol l4, uint16_t src_port, uint16_t dst_port) {
    if (l4 == PROTO_UDP) {
        if (src_port == 53 || dst_port == 53) return PROTO_DNS;
        if (src_port == 5353 || dst_port == 5353) return PROTO_MDNS;
        return PROTO_UDP;
    }
    if (l4 == PROTO_TCP) {
        if (src_port == 53 || dst_port == 53) return PROTO_DNS;
        if (src_port == 80 || dst_port == 80 || src_port == 8080 || dst_port == 8080) return PROTO_HTTP;
        if (src_port == 443 || dst_port == 443) return PROTO_HTTPS;
        if (src_port == 22 || dst_port == 22) return PROTO_SSH;
        return PROTO_TCP;
    }
    return l4;
}

PacketDirection packet_infer_direction(const char *src_ip, const char *dst_ip,
                                       const char *local_ipv4, const char *local_ipv6) {
    if (!src_ip || !dst_ip) return DIR_UNKNOWN;

    bool src_is_local = (local_ipv4 && *local_ipv4 && strcmp(src_ip, local_ipv4) == 0) ||
                        (local_ipv6 && *local_ipv6 && strcmp(src_ip, local_ipv6) == 0);
    bool dst_is_local = (local_ipv4 && *local_ipv4 && strcmp(dst_ip, local_ipv4) == 0) ||
                        (local_ipv6 && *local_ipv6 && strcmp(dst_ip, local_ipv6) == 0);

    if (src_is_local && dst_is_local) return DIR_LOCAL;
    if (src_is_local) return DIR_OUTBOUND;
    if (dst_is_local) return DIR_INBOUND;
    return DIR_UNKNOWN;
}
