#include "statistics.h"
#include "../test_framework.h"

#include <string.h>

static PacketEvent make_pkt(time_t sec, uint32_t len, PacketProtocol proto, PacketDirection dir) {
    PacketEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_sec = sec;
    ev.timestamp_ms = (uint64_t)sec * 1000ULL;
    ev.packet_len = len;
    ev.protocol = proto;
    ev.transport_proto = PROTO_TCP;
    ev.direction = dir;
    return ev;
}

static void test_stats_aggregation_and_baseline(TestSummary *s) {
    TrafficStats *st = stats_create(30, 1000);
    ASSERT_TRUE(s, st != NULL);

    /* Feed 6 seconds of known traffic: 1000, 2000, 3000, 4000, 5000, 6000 bytes */
    for (int i = 0; i < 6; i++) {
        PacketEvent ev = make_pkt(1000 + i, (uint32_t)((i + 1) * 1000), PROTO_HTTPS, DIR_INBOUND);
        stats_record_packet(st, &ev);
    }

    ASSERT_EQ_INT(s, st->total_packets, 6);
    ASSERT_EQ_INT(s, st->total_bytes, 21000);
    ASSERT_EQ_INT(s, st->bytes_inbound, 21000);
    ASSERT_NEAR(s, st->avg_packet_size, 3500.0, 0.01);
    ASSERT_NEAR(s, st->peak_bps, 6000.0, 0.01);

    /* Baseline prior to sec=1005 includes 1000, 2000, 3000, 4000, 5000 => mean=3000, stddev=sqrt(2000000)=1414.21 */
    double mean = 0.0, stddev = 0.0;
    int count = stats_compute_bandwidth_baseline(st, 1005, &mean, &stddev);
    ASSERT_EQ_INT(s, count, 5);
    ASSERT_NEAR(s, mean, 3000.0, 0.1);
    ASSERT_NEAR(s, stddev, 1414.2135, 1.0);

    BandwidthSample hist[10];
    size_t hn = stats_get_history(st, hist, 10);
    ASSERT_EQ_INT(s, hn, 5);
    ASSERT_NEAR(s, hist[0].bytes_per_sec, 1000.0, 0.1);
    ASSERT_NEAR(s, hist[4].bytes_per_sec, 5000.0, 0.1);

    stats_destroy(st);
}

static void test_stats_uses_original_second_for_late_packets(TestSummary *s) {
    TrafficStats *st = stats_create(5, 1000);
    ASSERT_TRUE(s, st != NULL);

    PacketEvent newest = make_pkt(1002, 300, PROTO_TCP, DIR_INBOUND);
    stats_record_packet(st, &newest);
    PacketEvent late = make_pkt(1001, 200, PROTO_UDP, DIR_OUTBOUND);
    stats_record_packet(st, &late);
    stats_record_new_flow(st, 1001);
    PacketEvent expired = make_pkt(990, 100, PROTO_TCP, DIR_INBOUND);
    stats_record_packet(st, &expired);

    ASSERT_EQ_INT(s, stats_get_second_bytes(st, 1001), 200);
    ASSERT_EQ_INT(s, stats_get_second_flows(st, 1001), 1);
    ASSERT_EQ_INT(s, stats_get_second_bytes(st, 1002), 300);
    ASSERT_NEAR(s, st->current_bps, 300.0, 0.1);
    ASSERT_EQ_INT(s, st->total_bytes, 600);
    BandwidthSample history[2];
    ASSERT_EQ_INT(s, stats_get_history(st, history, 2), 2);
    ASSERT_NEAR(s, history[1].bytes_per_sec, 200.0, 0.1);
    stats_destroy(st);
}

void run_statistics_tests(TestSummary *s) {
    printf("Statistics & Rolling Window Tests:\n");
    RUN_TEST(s, test_stats_aggregation_and_baseline);
    RUN_TEST(s, test_stats_uses_original_second_for_late_packets);
}
