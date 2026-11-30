#ifndef WHOFI_STATISTICS_H
#define WHOFI_STATISTICS_H

#include "packet.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define WHOFI_MAX_ROLLING_WINDOW 300
#define WHOFI_MAX_HISTORY_POINTS 120

typedef struct {
    time_t sec;
    uint64_t packets;
    uint64_t bytes;
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint32_t new_flows;
} RollingBucket;

typedef struct {
    time_t timestamp;
    double bytes_per_sec;
    double packets_per_sec;
} BandwidthSample;

typedef struct TrafficStats {
    time_t start_time;
    time_t last_update_time;

    uint64_t total_packets;
    uint64_t total_bytes;
    uint64_t bytes_inbound;
    uint64_t bytes_outbound;
    uint64_t bytes_unknown_dir;
    uint64_t malformed_packets;
    uint64_t truncated_packets;
    uint64_t dropped_events;

    uint64_t proto_packets[PROTO_COUNT];
    uint64_t proto_bytes[PROTO_COUNT];

    double current_bps;
    double current_in_bps;
    double current_out_bps;
    double current_pps;
    double peak_bps;
    double avg_packet_size;

    /* Rolling window */
    int window_seconds;
    RollingBucket buckets[WHOFI_MAX_ROLLING_WINDOW];
    size_t bucket_head;
    time_t current_bucket_sec;

    /* Historical samples (1 per second when advancing) */
    BandwidthSample history[WHOFI_MAX_HISTORY_POINTS];
    size_t history_count;
    size_t history_head;
} TrafficStats;

TrafficStats *stats_create(int window_seconds, time_t start_time);
void stats_destroy(TrafficStats *stats);

void stats_record_packet(TrafficStats *stats, const PacketEvent *ev);
void stats_record_new_flow(TrafficStats *stats, time_t now);
void stats_advance_time(TrafficStats *stats, time_t now);
void stats_set_dropped(TrafficStats *stats, uint64_t dropped);

/**
 * Compute rolling mean and population/sample standard deviation of bytes/sec
 * over completed buckets prior to `exclude_current_sec`.
 * Returns number of valid samples included.
 */
int stats_compute_bandwidth_baseline(const TrafficStats *stats,
                                     time_t exclude_sec,
                                     double *out_mean_bps,
                                     double *out_stddev_bps);

int stats_compute_flow_baseline(const TrafficStats *stats,
                                time_t exclude_sec,
                                double *out_mean_fps,
                                double *out_stddev_fps);

/**
 * Get current 1-second bucket bytes and flows for time `sec`.
 */
uint64_t stats_get_second_bytes(const TrafficStats *stats, time_t sec);
uint32_t stats_get_second_flows(const TrafficStats *stats, time_t sec);

/**
 * Copy recent history samples in chronological order (oldest first).
 */
size_t stats_get_history(const TrafficStats *stats, BandwidthSample *out, size_t max_out);

#endif /* WHOFI_STATISTICS_H */
