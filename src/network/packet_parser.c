#include "packet.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void format_mac(const uint8_t *mac, char *out, size_t out_len) {
    snprintf(out, out_len, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void parse_l4_payload(uint8_t ip_proto, const uint8_t *l4, size_t l4_len, PacketEvent *out) {
    if (ip_proto == 6) {
        /* TCP */
        out->transport_proto = PROTO_TCP;
        out->protocol = PROTO_TCP;
        if (l4_len < 20) {
            out->is_truncated = true;
            return;
        }
        uint8_t data_offset_words = (uint8_t)((l4[12] >> 4) & 0x0F);
        size_t tcp_hdr_len = (size_t)data_offset_words * 4u;
        if (data_offset_words < 5) {
            out->is_malformed = true;
            return;
        }
        if (l4_len < tcp_hdr_len) {
            out->is_truncated = true;
        }
        out->src_port = read_u16_be(l4);
        out->dst_port = read_u16_be(l4 + 2);
        out->tcp_flags = (uint8_t)(l4[13] & 0x3F);
        out->protocol = packet_refine_app_protocol(PROTO_TCP, out->src_port, out->dst_port);
    } else if (ip_proto == 17) {
        /* UDP */
        out->transport_proto = PROTO_UDP;
        out->protocol = PROTO_UDP;
        if (l4_len < 8) {
            out->is_truncated = true;
            return;
        }
        uint16_t udp_len = read_u16_be(l4 + 4);
        if (udp_len < 8) {
            out->is_malformed = true;
            return;
        }
        out->src_port = read_u16_be(l4);
        out->dst_port = read_u16_be(l4 + 2);
        out->protocol = packet_refine_app_protocol(PROTO_UDP, out->src_port, out->dst_port);
    } else if (ip_proto == 1) {
        out->transport_proto = PROTO_ICMP;
        out->protocol = PROTO_ICMP;
        if (l4_len < 4) {
            out->is_truncated = true;
        }
    } else if (ip_proto == 58) {
        out->transport_proto = PROTO_ICMPV6;
        out->protocol = PROTO_ICMPV6;
        if (l4_len < 4) {
            out->is_truncated = true;
        }
    } else {
        out->transport_proto = PROTO_UNKNOWN;
        out->protocol = PROTO_UNKNOWN;
    }
}

static int parse_arp(const uint8_t *data, size_t len, PacketEvent *out) {
    out->transport_proto = PROTO_ARP;
    out->protocol = PROTO_ARP;
    if (len < 28) {
        out->is_truncated = true;
        return 0;
    }
    uint16_t htype = read_u16_be(data);
    uint16_t ptype = read_u16_be(data + 2);
    uint8_t hlen = data[4];
    uint8_t plen = data[5];
    if (htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4) {
        return 0;
    }
    format_mac(data + 8, out->src_mac, sizeof(out->src_mac));
    out->has_src_mac = true;
    inet_ntop(AF_INET, data + 14, out->src_ip, sizeof(out->src_ip));

    format_mac(data + 18, out->dst_mac, sizeof(out->dst_mac));
    out->has_dst_mac = true;
    inet_ntop(AF_INET, data + 24, out->dst_ip, sizeof(out->dst_ip));
    return 0;
}

int packet_parse_ipv4(const uint8_t *data, size_t len, PacketEvent *out) {
    if (!data || !out) return -1;
    if (len < 20) {
        out->is_truncated = true;
        return 0;
    }

    uint8_t ver = (uint8_t)((data[0] >> 4) & 0x0F);
    uint8_t ihl = (uint8_t)(data[0] & 0x0F);
    if (ver != 4 || ihl < 5) {
        out->is_malformed = true;
        return 0;
    }

    size_t hdr_len = (size_t)ihl * 4u;
    if (len < hdr_len) {
        out->is_truncated = true;
        return 0;
    }

    uint16_t total_len = read_u16_be(data + 2);
    if (total_len < hdr_len) {
        out->is_malformed = true;
        return 0;
    }
    if (total_len > len) {
        out->is_truncated = true;
    }

    out->ip_version = 4;
    if (!inet_ntop(AF_INET, data + 12, out->src_ip, sizeof(out->src_ip)) ||
        !inet_ntop(AF_INET, data + 16, out->dst_ip, sizeof(out->dst_ip))) {
        out->is_malformed = true;
        return 0;
    }

    uint16_t frag_field = read_u16_be(data + 6);
    uint16_t frag_offset = (uint16_t)(frag_field & 0x1FFFu);
    uint8_t ip_proto = data[9];

    size_t avail_l4 = (total_len <= len) ? (total_len - hdr_len) : (len - hdr_len);
    if (frag_offset == 0) {
        parse_l4_payload(ip_proto, data + hdr_len, avail_l4, out);
    } else {
        /* Non-initial fragment: do not read L4 ports */
        out->transport_proto = (ip_proto == 6) ? PROTO_TCP : (ip_proto == 17 ? PROTO_UDP : PROTO_UNKNOWN);
        out->protocol = out->transport_proto;
    }
    return 0;
}

int packet_parse_ipv6(const uint8_t *data, size_t len, PacketEvent *out) {
    if (!data || !out) return -1;
    if (len < 40) {
        out->is_truncated = true;
        return 0;
    }

    uint8_t ver = (uint8_t)((data[0] >> 4) & 0x0F);
    if (ver != 6) {
        out->is_malformed = true;
        return 0;
    }

    out->ip_version = 6;
    if (!inet_ntop(AF_INET6, data + 8, out->src_ip, sizeof(out->src_ip)) ||
        !inet_ntop(AF_INET6, data + 24, out->dst_ip, sizeof(out->dst_ip))) {
        out->is_malformed = true;
        return 0;
    }

    uint16_t payload_len = read_u16_be(data + 4);
    size_t packet_len = 40u + (size_t)payload_len;
    if (packet_len > len) {
        out->is_truncated = true;
    } else {
        len = packet_len;
    }

    uint8_t next_hdr = data[6];
    size_t offset = 40;

    /* Walk bounded IPv6 extension headers safely */
    for (int hop = 0; hop < 6; hop++) {
        if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
            if (offset + 2 > len) {
                out->is_truncated = true;
                return 0;
            }
            uint8_t nh = data[offset];
            size_t ext_len = ((size_t)data[offset + 1] + 1u) * 8u;
            if (offset + ext_len > len) {
                out->is_truncated = true;
                return 0;
            }
            offset += ext_len;
            next_hdr = nh;
        } else if (next_hdr == 44) {
            /* Fragment header is fixed 8 bytes */
            if (offset + 8 > len) {
                out->is_truncated = true;
                return 0;
            }
            uint8_t nh = data[offset];
            uint16_t frag_off = (uint16_t)(read_u16_be(data + offset + 2) & 0xFFF8u);
            offset += 8;
            next_hdr = nh;
            if (frag_off != 0) {
                out->protocol = PROTO_UNKNOWN;
                return 0;
            }
        } else {
            break;
        }
    }

    size_t avail_l4 = len - offset;
    parse_l4_payload(next_hdr, data + offset, avail_l4, out);
    return 0;
}

int packet_parse_ethernet(const uint8_t *data, size_t caplen, PacketEvent *out) {
    if (!data || !out) return -1;
    if (caplen < 14) {
        out->is_truncated = true;
        return 0;
    }

    format_mac(data, out->dst_mac, sizeof(out->dst_mac));
    out->has_dst_mac = true;
    format_mac(data + 6, out->src_mac, sizeof(out->src_mac));
    out->has_src_mac = true;

    uint16_t ethertype = read_u16_be(data + 12);
    size_t offset = 14;

    /* Handle optional 802.1Q / QinQ VLAN tag (max 2 tags) */
    for (int tags = 0; tags < 2 && (ethertype == 0x8100 || ethertype == 0x88A8); tags++) {
        if (offset + 4 > caplen) {
            out->is_truncated = true;
            return 0;
        }
        ethertype = read_u16_be(data + offset + 2);
        offset += 4;
    }

    if (ethertype == 0x0800) {
        return packet_parse_ipv4(data + offset, caplen - offset, out);
    } else if (ethertype == 0x86DD) {
        return packet_parse_ipv6(data + offset, caplen - offset, out);
    } else if (ethertype == 0x0806) {
        return parse_arp(data + offset, caplen - offset, out);
    } else if (ethertype <= 1500) {
        /* IEEE 802.3 length frame */
        out->protocol = PROTO_UNKNOWN;
        return 0;
    }

    out->protocol = PROTO_UNKNOWN;
    return 0;
}

int packet_parse_link(const uint8_t *data,
                      size_t caplen,
                      uint32_t wirelen,
                      int dlt_type,
                      const char *iface_name,
                      const char *local_ipv4,
                      const char *local_ipv6,
                      uint64_t timestamp_ms,
                      PacketEvent *out) {
    if (!data || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->timestamp_ms = timestamp_ms;
    out->timestamp_sec = (time_t)(timestamp_ms / 1000u);
    out->packet_len = wirelen;
    out->captured_len = (uint32_t)caplen;
    if (iface_name && *iface_name) {
        snprintf(out->interface_name, sizeof(out->interface_name), "%s", iface_name);
    }

    int rc = 0;
    if (dlt_type == DLT_TYPE_ETHERNET) {
        rc = packet_parse_ethernet(data, caplen, out);
    } else if (dlt_type == DLT_TYPE_NULL) {
        if (caplen < 4) {
            out->is_truncated = true;
            return 0;
        }
        uint32_t fam_host = 0;
        memcpy(&fam_host, data, sizeof(uint32_t));
        uint32_t fam_be = read_u32_be(data);
        if (fam_host == AF_INET || fam_be == AF_INET || fam_host == 2 || fam_be == 2) {
            rc = packet_parse_ipv4(data + 4, caplen - 4, out);
        } else if (fam_host == AF_INET6 || fam_be == AF_INET6 || fam_host == 30 || fam_be == 30 || fam_host == 10 || fam_be == 10) {
            rc = packet_parse_ipv6(data + 4, caplen - 4, out);
        } else {
            out->protocol = PROTO_UNKNOWN;
        }
    } else if (dlt_type == DLT_TYPE_RAW) {
        if (caplen < 1) {
            out->is_truncated = true;
            return 0;
        }
        uint8_t ver = (uint8_t)((data[0] >> 4) & 0x0F);
        if (ver == 4) rc = packet_parse_ipv4(data, caplen, out);
        else if (ver == 6) rc = packet_parse_ipv6(data, caplen, out);
        else out->is_malformed = true;
    } else {
        /* Fallback: attempt Ethernet parse */
        rc = packet_parse_ethernet(data, caplen, out);
    }

    if (out->src_ip[0] != '\0' && out->dst_ip[0] != '\0') {
        out->direction = packet_infer_direction(out->src_ip, out->dst_ip, local_ipv4, local_ipv6);
    }
    return rc;
}
