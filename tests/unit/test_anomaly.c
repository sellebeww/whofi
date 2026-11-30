#include "anomaly.h"
#include "analyzer.h"
#include "../test_framework.h"

#include <stdio.h>
#include <string.h>

static PacketEvent make_flow_pkt(time_t sec, const char *src, const char *dst,
                                 uint16_t sport, uint16_t dport, uint32_t len, uint8_t flags) {
    PacketEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.timestamp_sec = sec;
    ev.timestamp_ms = (uint64_t)sec * 1000ULL;
    snprintf(ev.src_ip, sizeof(ev.src_ip), "%s", src);
    snprintf(ev.dst_ip, sizeof(ev.dst_ip), "%s", dst);
    ev.src_port = sport;
    ev.dst_port = dport;
    ev.transport_proto = PROTO_TCP;
    ev.protocol = packet_refine_app_protocol(PROTO_TCP, sport, dport);
    ev.packet_len = len;
    ev.tcp_flags = flags;
    return ev;
}

static void test_bandwidth_spike_and_cooldown(TestSummary *s) {
    AppConfig cfg;
    config_init_defaults(&cfg);
    cfg.bandwidth_min_baseline_samples = 5;
    cfg.bandwidth_min_bps_floor = 10000.0;
    cfg.alert_cooldown_seconds = 10;

    TrafficStats *st = stats_create(30, 1000);
    AnomalyEngine *eng = anomaly_engine_create(&cfg);

    /* 6 seconds of steady ~5 KB/s baseline */
    for (int t = 0; t < 6; t++) {
        for (int p = 0; p < 5; p++) {
            PacketEvent ev = make_flow_pkt(1000 + t, "192.168.1.20", "93.184.216.34",
                                           (uint16_t)(40000 + p), 443, 1000, WHOFI_TCP_ACK);
            stats_record_packet(st, &ev);
            AnomalyAlert alerts[4];
            int n = anomaly_engine_evaluate(eng, &ev, st, false, alerts, 4);
            ASSERT_EQ_INT(s, n, 0);
        }
    }

    /* Spike at t=1006: 60 KB/s (12x baseline) */
    int total_emitted = 0;
    for (int p = 0; p < 40; p++) {
        PacketEvent ev = make_flow_pkt(1006, "192.168.1.99", "198.51.100.10",
                                       51000, 443, 1500, WHOFI_TCP_ACK);
        stats_record_packet(st, &ev);
        AnomalyAlert alerts[4];
        total_emitted += anomaly_engine_evaluate(eng, &ev, st, false, alerts, 4);
    }

    /* Cooldown must suppress duplicates within the same second */
    ASSERT_EQ_INT(s, total_emitted, 1);
    ASSERT_EQ_INT(s, eng->alert_count, 1);
    ASSERT_EQ_STR(s, eng->alerts[0].category, "BANDWIDTH_SPIKE");
    ASSERT_EQ_STR(s, eng->alerts[0].source_ip, "192.168.1.99");
    ASSERT_TRUE(s, eng->total_suppressed > 0);

    anomaly_engine_destroy(eng);
    stats_destroy(st);
}

static void test_connection_burst_detector(TestSummary *s) {
    AppConfig cfg;
    config_init_defaults(&cfg);
    cfg.connection_burst_max_flows_per_sec = 15.0;
    cfg.connection_burst_min_flows = 10;

    TrafficStats *st = stats_create(30, 2000);
    ConnectionTracker *ct = connection_tracker_create(60);
    AnomalyEngine *eng = anomaly_engine_create(&cfg);

    int emitted = 0;
    for (int i = 0; i < 20; i++) {
        PacketEvent ev = make_flow_pkt(2000, "192.168.1.44", "203.0.113.5",
                                       (uint16_t)(30000 + i), 80, 64, WHOFI_TCP_SYN);
        bool is_new = false;
        connection_tracker_update(ct, &ev, &is_new);
        stats_record_packet(st, &ev);
        if (is_new) stats_record_new_flow(st, ev.timestamp_sec);
        AnomalyAlert alerts[4];
        emitted += anomaly_engine_evaluate(eng, &ev, st, is_new, alerts, 4);
    }

    ASSERT_EQ_INT(s, emitted, 1);
    ASSERT_EQ_STR(s, eng->alerts[0].category, "CONNECTION_BURST");

    anomaly_engine_destroy(eng);
    connection_tracker_destroy(ct);
    stats_destroy(st);
}

static void test_unusual_destination_and_port_detectors(TestSummary *s) {
    AppConfig cfg;
    config_init_defaults(&cfg);
    cfg.unusual_dest_unique_threshold = 8;
    cfg.unusual_dest_risk_threshold = 5.0;
    cfg.unusual_port_packet_threshold = 3;

    TrafficStats *st = stats_create(30, 3000);
    AnomalyEngine *eng = anomaly_engine_create(&cfg);

    int dest_alerts = 0;
    for (int i = 1; i <= 10; i++) {
        char dst[32];
        snprintf(dst, sizeof(dst), "192.168.1.%d", 100 + i);
        PacketEvent ev = make_flow_pkt(3000, "192.168.1.77", dst,
                                       (uint16_t)(41000 + i), (uint16_t)(8000 + i), 60, WHOFI_TCP_SYN);
        stats_record_packet(st, &ev);
        AnomalyAlert alerts[4];
        int n = anomaly_engine_evaluate(eng, &ev, st, true, alerts, 4);
        for (int k = 0; k < n; k++) {
            if (strcmp(alerts[k].category, "UNUSUAL_DESTINATION") == 0) dest_alerts++;
        }
    }
    ASSERT_EQ_INT(s, dest_alerts, 1);

    /* Watched port 4444 repeated 3 times */
    int port_alerts = 0;
    for (int i = 0; i < 4; i++) {
        PacketEvent ev = make_flow_pkt(3001, "192.168.1.88", "198.51.100.42",
                                       (uint16_t)(52000 + i), 4444, 128, WHOFI_TCP_SYN);
        stats_record_packet(st, &ev);
        AnomalyAlert alerts[4];
        int n = anomaly_engine_evaluate(eng, &ev, st, true, alerts, 4);
        for (int k = 0; k < n; k++) {
            if (strcmp(alerts[k].category, "UNUSUAL_PORT") == 0) port_alerts++;
        }
    }
    ASSERT_EQ_INT(s, port_alerts, 1);

    anomaly_engine_destroy(eng);
    stats_destroy(st);
}

static void test_alert_cooldown_survives_history_eviction(TestSummary *s) {
    AppConfig cfg;
    config_init_defaults(&cfg);
    cfg.enable_bandwidth_detector = false;
    cfg.enable_connection_detector = false;
    cfg.enable_endpoint_detector = false;
    cfg.unusual_port_packet_threshold = 1;

    TrafficStats *st = stats_create(30, 4000);
    AnomalyEngine *eng = anomaly_engine_create(&cfg);
    ASSERT_TRUE(s, st != NULL && eng != NULL);

    eng->alert_count = WHOFI_MAX_ALERTS - 1;
    PacketEvent first = make_flow_pkt(4000, "192.0.2.10", "192.0.2.20",
                                      52000, 4444, 128, WHOFI_TCP_SYN);
    PacketEvent second = make_flow_pkt(4000, "192.0.2.11", "192.0.2.20",
                                       52000, 4444, 128, WHOFI_TCP_SYN);
    ASSERT_EQ_INT(s, anomaly_engine_evaluate(eng, &first, st, false, NULL, 0), 1);
    ASSERT_EQ_INT(s, anomaly_engine_evaluate(eng, &second, st, false, NULL, 0), 1);
    ASSERT_EQ_INT(s, anomaly_engine_evaluate(eng, &first, st, false, NULL, 0), 0);

    AnomalyAlert recent[2];
    ASSERT_EQ_INT(s, anomaly_engine_get_recent(eng, recent, 2), 2);
    ASSERT_EQ_STR(s, recent[1].source_ip, first.src_ip);
    ASSERT_EQ_INT(s, recent[1].suppressed_count, 1);
    ASSERT_EQ_INT(s, recent[0].suppressed_count, 0);
    anomaly_engine_destroy(eng);
    stats_destroy(st);
}

void run_anomaly_tests(TestSummary *s) {
    printf("Anomaly Engine Tests:\n");
    RUN_TEST(s, test_bandwidth_spike_and_cooldown);
    RUN_TEST(s, test_alert_cooldown_survives_history_eviction);
    RUN_TEST(s, test_connection_burst_detector);
    RUN_TEST(s, test_unusual_destination_and_port_detectors);
}
