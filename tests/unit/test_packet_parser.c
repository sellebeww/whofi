#include "packet.h"
#include "../fixtures/packet_fixtures.h"
#include "../test_framework.h"

#include <string.h>

static void test_parse_eth_ipv4_tcp(TestSummary *s) {
    PacketEvent ev;
    int rc = packet_parse_link(FIXTURE_ETH_IPV4_TCP, sizeof(FIXTURE_ETH_IPV4_TCP),
                               sizeof(FIXTURE_ETH_IPV4_TCP), DLT_TYPE_ETHERNET,
                               "en0", "192.168.1.10", NULL, 1700000000123ULL, &ev);
    ASSERT_EQ_INT(s, rc, 0);
    ASSERT_TRUE(s, !ev.is_malformed);
    ASSERT_TRUE(s, !ev.is_truncated);
    ASSERT_EQ_INT(s, ev.ip_version, 4);
    ASSERT_EQ_STR(s, ev.src_ip, "192.168.1.50");
    ASSERT_EQ_STR(s, ev.dst_ip, "192.168.1.10");
    ASSERT_EQ_INT(s, ev.src_port, 443);
    ASSERT_EQ_INT(s, ev.dst_port, 52341);
    ASSERT_EQ_INT(s, ev.transport_proto, PROTO_TCP);
    ASSERT_EQ_INT(s, ev.protocol, PROTO_HTTPS);
    ASSERT_EQ_INT(s, ev.tcp_flags, WHOFI_TCP_SYN | WHOFI_TCP_ACK);
    ASSERT_EQ_INT(s, ev.direction, DIR_INBOUND);
    ASSERT_EQ_STR(s, ev.src_mac, "aa:bb:cc:dd:ee:ff");
}

static void test_parse_eth_vlan_ipv4_options_udp_dns(TestSummary *s) {
    PacketEvent ev;
    int rc = packet_parse_link(FIXTURE_ETH_VLAN_IPV4_OPT_UDP_DNS,
                               sizeof(FIXTURE_ETH_VLAN_IPV4_OPT_UDP_DNS),
                               sizeof(FIXTURE_ETH_VLAN_IPV4_OPT_UDP_DNS),
                               DLT_TYPE_ETHERNET, "en0", "192.168.1.10", NULL, 1000, &ev);
    ASSERT_EQ_INT(s, rc, 0);
    ASSERT_TRUE(s, !ev.is_malformed);
    ASSERT_EQ_STR(s, ev.src_ip, "192.168.1.10");
    ASSERT_EQ_STR(s, ev.dst_ip, "8.8.8.8");
    ASSERT_EQ_INT(s, ev.src_port, 54321);
    ASSERT_EQ_INT(s, ev.dst_port, 53);
    ASSERT_EQ_INT(s, ev.protocol, PROTO_DNS);
    ASSERT_EQ_INT(s, ev.direction, DIR_OUTBOUND);
}

static void test_parse_eth_ipv6_udp(TestSummary *s) {
    PacketEvent ev;
    int rc = packet_parse_link(FIXTURE_ETH_IPV6_UDP, sizeof(FIXTURE_ETH_IPV6_UDP),
                               sizeof(FIXTURE_ETH_IPV6_UDP), DLT_TYPE_ETHERNET,
                               "en0", NULL, "fe80::1", 2000, &ev);
    ASSERT_EQ_INT(s, rc, 0);
    ASSERT_TRUE(s, !ev.is_malformed);
    ASSERT_EQ_INT(s, ev.ip_version, 6);
    ASSERT_EQ_STR(s, ev.src_ip, "fe80::1");
    ASSERT_EQ_STR(s, ev.dst_ip, "ff02::fb");
    ASSERT_EQ_INT(s, ev.protocol, PROTO_MDNS);
    ASSERT_EQ_INT(s, ev.direction, DIR_OUTBOUND);
}

static void test_ipv6_ignores_trailing_frame_bytes(TestSummary *s) {
    uint8_t frame[sizeof(FIXTURE_ETH_IPV6_UDP)];
    memcpy(frame, FIXTURE_ETH_IPV6_UDP, sizeof(frame));
    frame[14 + 4] = 0;
    frame[14 + 5] = 0;

    PacketEvent ev;
    ASSERT_EQ_INT(s, packet_parse_link(frame, sizeof(frame), sizeof(frame), DLT_TYPE_ETHERNET,
                                       "en0", NULL, NULL, 2000, &ev), 0);
    ASSERT_TRUE(s, ev.is_truncated);
    ASSERT_EQ_INT(s, ev.src_port, 0);
    ASSERT_EQ_INT(s, ev.dst_port, 0);
}

static void test_parse_eth_arp(TestSummary *s) {
    PacketEvent ev;
    int rc = packet_parse_link(FIXTURE_ETH_ARP, sizeof(FIXTURE_ETH_ARP),
                               sizeof(FIXTURE_ETH_ARP), DLT_TYPE_ETHERNET,
                               "en0", "192.168.1.10", NULL, 3000, &ev);
    ASSERT_EQ_INT(s, rc, 0);
    ASSERT_TRUE(s, !ev.is_malformed);
    ASSERT_EQ_INT(s, ev.protocol, PROTO_ARP);
    ASSERT_EQ_STR(s, ev.src_ip, "192.168.1.10");
    ASSERT_EQ_STR(s, ev.dst_ip, "192.168.1.1");
}

static void test_parse_malformed_and_truncated(TestSummary *s) {
    PacketEvent ev;

    /* Truncated Ethernet (< 14 bytes) */
    ASSERT_EQ_INT(s, packet_parse_link(FIXTURE_ETH_IPV4_TCP, 8, 54, DLT_TYPE_ETHERNET,
                                       "en0", NULL, NULL, 1000, &ev), 0);
    ASSERT_TRUE(s, ev.is_truncated);

    /* Truncated IPv4/TCP */
    ASSERT_EQ_INT(s, packet_parse_link(FIXTURE_ETH_IPV4_TCP, 30, 54, DLT_TYPE_ETHERNET,
                                       "en0", NULL, NULL, 1000, &ev), 0);
    ASSERT_TRUE(s, ev.is_truncated);

    /* Malformed IPv4 IHL */
    ASSERT_EQ_INT(s, packet_parse_link(FIXTURE_MALFORMED_IPV4_IHL, sizeof(FIXTURE_MALFORMED_IPV4_IHL),
                                       sizeof(FIXTURE_MALFORMED_IPV4_IHL), DLT_TYPE_ETHERNET,
                                       "en0", NULL, NULL, 1000, &ev), 0);
    ASSERT_TRUE(s, ev.is_malformed);

    /* Malformed TCP data offset */
    ASSERT_EQ_INT(s, packet_parse_link(FIXTURE_MALFORMED_TCP_OFFSET, sizeof(FIXTURE_MALFORMED_TCP_OFFSET),
                                       sizeof(FIXTURE_MALFORMED_TCP_OFFSET), DLT_TYPE_ETHERNET,
                                       "en0", NULL, NULL, 1000, &ev), 0);
    ASSERT_TRUE(s, ev.is_malformed);
}

void run_packet_parser_tests(TestSummary *s) {
    printf("Packet Parser Tests:\n");
    RUN_TEST(s, test_parse_eth_ipv4_tcp);
    RUN_TEST(s, test_parse_eth_vlan_ipv4_options_udp_dns);
    RUN_TEST(s, test_parse_eth_ipv6_udp);
    RUN_TEST(s, test_ipv6_ignores_trailing_frame_bytes);
    RUN_TEST(s, test_parse_eth_arp);
    RUN_TEST(s, test_parse_malformed_and_truncated);
}
