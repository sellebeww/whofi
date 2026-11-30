#ifndef WHOFI_PACKET_H
#define WHOFI_PACKET_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define WHOFI_MAX_IFACE_LEN 32

typedef enum {
    PROTO_UNKNOWN = 0,
    PROTO_TCP,
    PROTO_UDP,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_ARP,
    PROTO_DNS,
    PROTO_HTTP,
    PROTO_HTTPS,
    PROTO_SSH,
    PROTO_MDNS,
    PROTO_COUNT
} PacketProtocol;

typedef enum {
    DIR_UNKNOWN = 0,
    DIR_INBOUND,
    DIR_OUTBOUND,
    DIR_LOCAL
} PacketDirection;

typedef enum {
    DLT_TYPE_ETHERNET = 1,
    DLT_TYPE_NULL = 0,     /* BSD loopback (macOS lo0) */
    DLT_TYPE_RAW = 12      /* Raw IP */
} PacketDataLink;

enum {
    WHOFI_TCP_FIN = 0x01,
    WHOFI_TCP_SYN = 0x02,
    WHOFI_TCP_RST = 0x04,
    WHOFI_TCP_PSH = 0x08,
    WHOFI_TCP_ACK = 0x10,
    WHOFI_TCP_URG = 0x20
};

typedef struct {
    uint64_t timestamp_ms;
    time_t timestamp_sec;
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    char src_mac[18];
    char dst_mac[18];
    uint16_t src_port;
    uint16_t dst_port;
    PacketProtocol protocol;
    PacketProtocol transport_proto; /* Underlying L4: TCP/UDP/ICMP/ARP */
    uint32_t packet_len;
    uint32_t captured_len;
    uint8_t tcp_flags;
    uint8_t ip_version; /* 4, 6, or 0 (ARP/other) */
    bool has_src_mac;
    bool has_dst_mac;
    bool is_malformed;
    bool is_truncated;
    bool is_simulation;
    PacketDirection direction;
    char interface_name[WHOFI_MAX_IFACE_LEN];
} PacketEvent;

/**
 * Parse raw link-layer packet bytes safely into a PacketEvent.
 * Never reads beyond caplen. Never retains raw payload bytes.
 * Returns 0 if parsed (even if marked malformed/truncated), -1 on invalid args.
 */
int packet_parse_link(const uint8_t *data,
                      size_t caplen,
                      uint32_t wirelen,
                      int dlt_type,
                      const char *iface_name,
                      const char *local_ipv4,
                      const char *local_ipv6,
                      uint64_t timestamp_ms,
                      PacketEvent *out);

int packet_parse_ethernet(const uint8_t *data, size_t caplen, PacketEvent *out);
int packet_parse_ipv4(const uint8_t *data, size_t len, PacketEvent *out);
int packet_parse_ipv6(const uint8_t *data, size_t len, PacketEvent *out);

const char *protocol_to_string(PacketProtocol proto);
const char *direction_to_string(PacketDirection dir);
void tcp_flags_to_string(uint8_t flags, char *buf, size_t len);
PacketProtocol packet_refine_app_protocol(PacketProtocol l4, uint16_t src_port, uint16_t dst_port);
PacketDirection packet_infer_direction(const char *src_ip, const char *dst_ip,
                                       const char *local_ipv4, const char *local_ipv6);

#endif /* WHOFI_PACKET_H */
