#include "statistics.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

TrafficStats *stats_create(int window_seconds, time_t start_time) {
    TrafficStats *st = calloc(1, sizeof(TrafficStats));
    if (!st) return NULL;
    if (window_seconds < 5) window_seconds = 5;
    if (window_seconds > WHOFI_MAX_ROLLING_WINDOW) window_seconds = WHOFI_MAX_ROLLING_WINDOW;
    st->window_seconds = window_seconds;
    st->start_time = start_time;
    st->last_update_time = start_time;
    st->current_bucket_sec = start_time;
    st->buckets[0].sec = start_time;
    return st;
}

void stats_destroy(TrafficStats *stats) {
    free(stats);
}

static void push_history_point(TrafficStats *stats, const RollingBucket *b) {
    if (!stats || !b || b->sec <= 0) return;
    BandwidthSample s;
    s.timestamp = b->sec;
    s.bytes_per_sec = (double)b->bytes;
    s.packets_per_sec = (double)b->packets;

    size_t idx = (stats->history_head + stats->history_count) % WHOFI_MAX_HISTORY_POINTS;
    if (stats->history_count == WHOFI_MAX_HISTORY_POINTS) {
        stats->history[stats->history_head] = s;
        stats->history_head = (stats->history_head + 1) % WHOFI_MAX_HISTORY_POINTS;
    } else {
        stats->history[idx] = s;
        stats->history_count++;
    }
}

void stats_advance_time(TrafficStats *stats, time_t now) {
    if (!stats || now <= 0) return;
    if (stats->current_bucket_sec == 0) {
        stats->current_bucket_sec = now;
        stats->buckets[stats->bucket_head].sec = now;
        stats->start_time = now;
        stats->last_update_time = now;
        return;
    }

    if (now <= stats->current_bucket_sec) {
        return;
    }

    time_t delta = now - stats->current_bucket_sec;
    if (delta >= stats->window_seconds) {
        /* Push last active bucket then reset rolling array */
        push_history_point(stats, &stats->buckets[stats->bucket_head]);
        memset(stats->buckets, 0, sizeof(stats->buckets));
        stats->bucket_head = 0;
        stats->current_bucket_sec = now;
        stats->buckets[0].sec = now;
        stats->current_bps = 0.0;
        stats->current_in_bps = 0.0;
        stats->current_out_bps = 0.0;
        stats->current_pps = 0.0;
    } else {
        for (time_t t = stats->current_bucket_sec + 1; t <= now; t++) {
            const RollingBucket *prev = &stats->buckets[stats->bucket_head];
            push_history_point(stats, prev);
            if (t == now) {
                /* Keep last completed rate visible until new second accumulates */
                stats->current_bps = (double)prev->bytes;
                stats->current_in_bps = (double)prev->bytes_in;
                stats->current_out_bps = (double)prev->bytes_out;
                stats->current_pps = (double)prev->packets;
            }
            stats->bucket_head = (stats->bucket_head + 1) % (size_t)stats->window_seconds;
            memset(&stats->buckets[stats->bucket_head], 0, sizeof(RollingBucket));
            stats->buckets[stats->bucket_head].sec = t;
        }
        stats->current_bucket_sec = now;
    }
    stats->last_update_time = now;
}

static RollingBucket *bucket_for_time(TrafficStats *stats, time_t sec) {
    if (sec <= 0 || sec == stats->current_bucket_sec) {
        return &stats->buckets[stats->bucket_head];
    }
    time_t age = stats->current_bucket_sec - sec;
    if (age < 0 || age >= stats->window_seconds) return NULL;

    size_t window = (size_t)stats->window_seconds;
    size_t idx = (stats->bucket_head + window - (size_t)age) % window;
    return stats->buckets[idx].sec == sec ? &stats->buckets[idx] : NULL;
}

void stats_record_packet(TrafficStats *stats, const PacketEvent *ev) {
    if (!stats || !ev) return;

    time_t sec = ev->timestamp_sec;
    if (sec > 0) {
        stats_advance_time(stats, sec);
    }

    stats->total_packets++;
    stats->total_bytes += ev->packet_len;

    if (ev->direction == DIR_INBOUND) {
        stats->bytes_inbound += ev->packet_len;
    } else if (ev->direction == DIR_OUTBOUND) {
        stats->bytes_outbound += ev->packet_len;
    } else {
        stats->bytes_unknown_dir += ev->packet_len;
    }

    if (ev->is_malformed) stats->malformed_packets++;
    if (ev->is_truncated) stats->truncated_packets++;

    if (ev->protocol >= 0 && ev->protocol < PROTO_COUNT) {
        stats->proto_packets[ev->protocol]++;
        stats->proto_bytes[ev->protocol] += ev->packet_len;
    }

    stats->avg_packet_size = (stats->total_packets > 0)
                             ? ((double)stats->total_bytes / (double)stats->total_packets)
                             : 0.0;

    RollingBucket *b = bucket_for_time(stats, sec);
    if (!b) return;
    b->packets++;
    b->bytes += ev->packet_len;
    if (ev->direction == DIR_INBOUND) {
        b->bytes_in += ev->packet_len;
    } else if (ev->direction == DIR_OUTBOUND) {
        b->bytes_out += ev->packet_len;
    }

    if (b == &stats->buckets[stats->bucket_head]) {
        stats->current_bps = (double)b->bytes;
        stats->current_in_bps = (double)b->bytes_in;
        stats->current_out_bps = (double)b->bytes_out;
        stats->current_pps = (double)b->packets;
    } else if (stats->history_count > 0) {
        size_t last_idx = (stats->history_head + stats->history_count - 1) % WHOFI_MAX_HISTORY_POINTS;
        time_t age = stats->history[last_idx].timestamp - b->sec;
        if (age >= 0 && (size_t)age < stats->history_count) {
            size_t idx = (last_idx + WHOFI_MAX_HISTORY_POINTS - (size_t)age) % WHOFI_MAX_HISTORY_POINTS;
            if (stats->history[idx].timestamp == b->sec) {
                stats->history[idx].bytes_per_sec = (double)b->bytes;
                stats->history[idx].packets_per_sec = (double)b->packets;
            }
        }
    }
    if ((double)b->bytes > stats->peak_bps) {
        stats->peak_bps = (double)b->bytes;
    }
}

void stats_record_new_flow(TrafficStats *stats, time_t now) {
    if (!stats) return;
    if (now > 0) {
        stats_advance_time(stats, now);
    }
    RollingBucket *b = bucket_for_time(stats, now);
    if (b) b->new_flows++;
}

void stats_set_dropped(TrafficStats *stats, uint64_t dropped) {
    if (stats) stats->dropped_events = dropped;
}

int stats_compute_bandwidth_baseline(const TrafficStats *stats,
                                     time_t exclude_sec,
                                     double *out_mean_bps,
                                     double *out_stddev_bps) {
    if (!stats || !out_mean_bps || !out_stddev_bps) return 0;

    double vals[WHOFI_MAX_ROLLING_WINDOW];
    int count = 0;
    double sum = 0.0;

    for (int i = 0; i < stats->window_seconds; i++) {
        const RollingBucket *b = &stats->buckets[i];
        if (b->sec > 0 && b->sec < exclude_sec &&
            (exclude_sec - b->sec) <= stats->window_seconds) {
            vals[count] = (double)b->bytes;
            sum += vals[count];
            count++;
        }
    }

    if (count == 0) {
        *out_mean_bps = 0.0;
        *out_stddev_bps = 0.0;
        return 0;
    }

    double mean = sum / (double)count;
    double var_sum = 0.0;
    for (int i = 0; i < count; i++) {
        double diff = vals[i] - mean;
        var_sum += diff * diff;
    }
    double stddev = (count > 1) ? sqrt(var_sum / (double)count) : 0.0;

    *out_mean_bps = mean;
    *out_stddev_bps = stddev;
    return count;
}

int stats_compute_flow_baseline(const TrafficStats *stats,
                                time_t exclude_sec,
                                double *out_mean_fps,
                                double *out_stddev_fps) {
    if (!stats || !out_mean_fps || !out_stddev_fps) return 0;

    double vals[WHOFI_MAX_ROLLING_WINDOW];
    int count = 0;
    double sum = 0.0;

    for (int i = 0; i < stats->window_seconds; i++) {
        const RollingBucket *b = &stats->buckets[i];
        if (b->sec > 0 && b->sec < exclude_sec &&
            (exclude_sec - b->sec) <= stats->window_seconds) {
            vals[count] = (double)b->new_flows;
            sum += vals[count];
            count++;
        }
    }

    if (count == 0) {
        *out_mean_fps = 0.0;
        *out_stddev_fps = 0.0;
        return 0;
    }

    double mean = sum / (double)count;
    double var_sum = 0.0;
    for (int i = 0; i < count; i++) {
        double diff = vals[i] - mean;
        var_sum += diff * diff;
    }
    double stddev = (count > 1) ? sqrt(var_sum / (double)count) : 0.0;

    *out_mean_fps = mean;
    *out_stddev_fps = stddev;
    return count;
}

uint64_t stats_get_second_bytes(const TrafficStats *stats, time_t sec) {
    if (!stats) return 0;
    for (int i = 0; i < stats->window_seconds; i++) {
        if (stats->buckets[i].sec == sec) {
            return stats->buckets[i].bytes;
        }
    }
    return 0;
}

uint32_t stats_get_second_flows(const TrafficStats *stats, time_t sec) {
    if (!stats) return 0;
    for (int i = 0; i < stats->window_seconds; i++) {
        if (stats->buckets[i].sec == sec) {
            return stats->buckets[i].new_flows;
        }
    }
    return 0;
}

size_t stats_get_history(const TrafficStats *stats, BandwidthSample *out, size_t max_out) {
    if (!stats || !out || max_out == 0 || stats->history_count == 0) return 0;
    size_t n = (stats->history_count < max_out) ? stats->history_count : max_out;
    size_t skip = stats->history_count - n;
    for (size_t i = 0; i < n; i++) {
        size_t idx = (stats->history_head + skip + i) % WHOFI_MAX_HISTORY_POINTS;
        out[i] = stats->history[idx];
    }
    return n;
}
