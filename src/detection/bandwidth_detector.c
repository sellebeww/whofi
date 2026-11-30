#include "anomaly.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static void update_bw_contributor(AnomalyEngine *engine, const PacketEvent *ev) {
    time_t sec = ev->timestamp_sec;
    if (engine->bw_sec != sec) {
        engine->bw_sec = sec;
        engine->bw_src_count = 0;
        engine->bw_top_bytes = 0;
        engine->bw_top_src[0] = '\0';
    }
    if (ev->src_ip[0] == '\0') return;

    size_t idx = engine->bw_src_count;
    for (size_t i = 0; i < engine->bw_src_count; i++) {
        if (strcmp(engine->bw_srcs[i], ev->src_ip) == 0) {
            idx = i;
            break;
        }
    }
    if (idx == engine->bw_src_count) {
        if (engine->bw_src_count < 32) {
            snprintf(engine->bw_srcs[idx], sizeof(engine->bw_srcs[idx]), "%s", ev->src_ip);
            engine->bw_src_bytes[idx] = 0;
            engine->bw_src_count++;
        } else {
            return;
        }
    }
    engine->bw_src_bytes[idx] += ev->packet_len;
    if (engine->bw_src_bytes[idx] > engine->bw_top_bytes) {
        engine->bw_top_bytes = engine->bw_src_bytes[idx];
        snprintf(engine->bw_top_src, sizeof(engine->bw_top_src), "%s", ev->src_ip);
    }
}

bool detect_bandwidth_spike(AnomalyEngine *engine,
                            const PacketEvent *ev,
                            const TrafficStats *stats,
                            AnomalyAlert *candidate) {
    if (!engine || !ev || !stats || !candidate) return false;
    if (!engine->config.enable_bandwidth_detector) return false;

    update_bw_contributor(engine, ev);

    time_t sec = ev->timestamp_sec;
    double mean_bps = 0.0;
    double stddev_bps = 0.0;
    int samples = stats_compute_bandwidth_baseline(stats, sec, &mean_bps, &stddev_bps);
    if (samples < engine->config.bandwidth_min_baseline_samples) {
        return false;
    }

    double current_bps = (double)stats_get_second_bytes(stats, sec);
    if (current_bps < engine->config.bandwidth_min_bps_floor) {
        return false;
    }

    double stat_thresh = mean_bps + engine->config.bandwidth_z_threshold * stddev_bps;
    double mult_thresh = mean_bps * engine->config.bandwidth_multiplier;
    double effective_thresh = fmax(stat_thresh, mult_thresh);
    if (effective_thresh < engine->config.bandwidth_min_bps_floor) {
        effective_thresh = engine->config.bandwidth_min_bps_floor;
    }

    if (current_bps <= effective_thresh) {
        return false;
    }

    double ratio = (mean_bps > 1.0) ? (current_bps / mean_bps) : (current_bps / effective_thresh);
    double z_score = (stddev_bps > 1.0) ? ((current_bps - mean_bps) / stddev_bps) : ratio;

    memset(candidate, 0, sizeof(*candidate));
    candidate->timestamp = sec;
    snprintf(candidate->category, sizeof(candidate->category), "BANDWIDTH_SPIKE");
    snprintf(candidate->source_ip, sizeof(candidate->source_ip), "%s",
             engine->bw_top_src[0] ? engine->bw_top_src : ev->src_ip);
    snprintf(candidate->destination_ip, sizeof(candidate->destination_ip), "%s", ev->dst_ip);
    candidate->observed_value = current_bps;
    candidate->threshold_value = effective_thresh;

    if (ratio >= 5.0 || z_score >= 6.0) {
        candidate->severity = ALERT_CRITICAL;
    } else if (ratio >= 3.5 || z_score >= 4.0) {
        candidate->severity = ALERT_HIGH;
    } else {
        candidate->severity = ALERT_MEDIUM;
    }

    double conf = 0.55 + 0.10 * fmin(ratio, 4.5);
    candidate->confidence = fmin(0.99, conf);
    candidate->is_simulation = ev->is_simulation;

    snprintf(candidate->description, sizeof(candidate->description),
             "Bandwidth spike: %.1f KB/s is %.1fx above rolling baseline (%.1f KB/s, z=%.1f)",
             current_bps / 1024.0, ratio, mean_bps / 1024.0, z_score);
    return true;
}
