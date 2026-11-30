#include "simulator.h"

#include <stdio.h>
#include <string.h>

uint32_t sim_rand_next(uint32_t *state) {
    uint32_t x = *state;
    if (x == 0) x = 0x9e3779b9u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

void sim_build_packet_event(PacketEvent *ev,
                            time_t ts_sec,
                            uint32_t ts_offset_ms,
                            const char *src_ip,
                            const char *dst_ip,
                            const char *src_mac,
                            uint16_t src_port,
                            uint16_t dst_port,
                            PacketProtocol l4,
                            uint32_t pkt_len,
                            uint8_t tcp_flags,
                            PacketDirection dir) {
    if (!ev) return;
    memset(ev, 0, sizeof(*ev));
    ev->timestamp_sec = ts_sec;
    ev->timestamp_ms = (uint64_t)ts_sec * 1000ULL + (uint64_t)(ts_offset_ms % 1000u);
    if (src_ip) snprintf(ev->src_ip, sizeof(ev->src_ip), "%s", src_ip);
    if (dst_ip) snprintf(ev->dst_ip, sizeof(ev->dst_ip), "%s", dst_ip);
    if (src_mac && *src_mac) {
        snprintf(ev->src_mac, sizeof(ev->src_mac), "%s", src_mac);
        ev->has_src_mac = true;
    }
    ev->src_port = src_port;
    ev->dst_port = dst_port;
    ev->transport_proto = l4;
    ev->protocol = packet_refine_app_protocol(l4, src_port, dst_port);
    ev->packet_len = pkt_len;
    ev->captured_len = (pkt_len < 128) ? pkt_len : 128;
    ev->tcp_flags = tcp_flags;
    ev->ip_version = (src_ip && strchr(src_ip, ':')) ? 6 : 4;
    ev->is_simulation = true;
    ev->direction = dir;
    snprintf(ev->interface_name, sizeof(ev->interface_name), "simulated0");
}
