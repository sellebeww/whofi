#include "anomaly.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static void update_flow_contributor(AnomalyEngine *engine, const PacketEvent *ev) {
    time_t sec = ev->timestamp_sec;
    FlowBurstWindow *fw = &engine->flow_window;
    if (fw->sec != sec) {
        fw->sec = sec;
        fw->src_count = 0;
        fw->top_src_flows = 0;
        fw->top_src_ip[0] = '\0';
    }
    if (ev->src_ip[0] == '\0') return;

    size_t idx = fw->src_count;
    for (size_t i = 0; i < fw->src_count; i++) {
        if (strcmp(fw->src_ips[i], ev->src_ip) == 0) {
            idx = i;
            break;
        }
    }
    if (idx == fw->src_count) {
        if (fw->src_count < 32) {
            snprintf(fw->src_ips[idx], sizeof(fw->src_ips[idx]), "%s", ev->src_ip);
            fw->src_flows[idx] = 0;
            fw->src_count++;
        } else {
            return;
        }
    }
    fw->src_flows[idx]++;
    if (fw->src_flows[idx] > fw->top_src_flows) {
        fw->top_src_flows = fw->src_flows[idx];
        snprintf(fw->top_src_ip, sizeof(fw->top_src_ip), "%s", ev->src_ip);
    }
}

bool detect_connection_burst(AnomalyEngine *engine,
                             const PacketEvent *ev,
                             const TrafficStats *stats,
                             bool is_new_flow,
                             AnomalyAlert *candidate) {
    if (!engine || !ev || !stats || !candidate) return false;
    if (!engine->config.enable_connection_detector || !is_new_flow) return false;

    update_flow_contributor(engine, ev);

    time_t sec = ev->timestamp_sec;
    uint32_t current_flows = stats_get_second_flows(stats, sec);
    if ((int)current_flows < engine->config.connection_burst_min_flows) {
        return false;
    }

    double mean_fps = 0.0;
    double stddev_fps = 0.0;
    int samples = stats_compute_flow_baseline(stats, sec, &mean_fps, &stddev_fps);

    double dyn_thresh = (samples >= 3)
                        ? fmax(mean_fps * engine->config.connection_burst_multiplier,
                               mean_fps + 2.5 * stddev_fps)
                        : engine->config.connection_burst_max_flows_per_sec;
    double abs_thresh = engine->config.connection_burst_max_flows_per_sec;

    /* Trigger if absolute max flows/sec exceeded OR statistically significant burst over baseline */
    bool triggered = ((double)current_flows >= abs_thresh) ||
                     (samples >= 3 && (double)current_flows > dyn_thresh &&
                      (int)current_flows >= engine->config.connection_burst_min_flows);
    if (!triggered) {
        return false;
    }

    double eff_thresh = (samples >= 3) ? fmin(abs_thresh, dyn_thresh) : abs_thresh;
    if (eff_thresh < (double)engine->config.connection_burst_min_flows) {
        eff_thresh = (double)engine->config.connection_burst_min_flows;
    }

    memset(candidate, 0, sizeof(*candidate));
    candidate->timestamp = sec;
    snprintf(candidate->category, sizeof(candidate->category), "CONNECTION_BURST");
    snprintf(candidate->source_ip, sizeof(candidate->source_ip), "%s",
             engine->flow_window.top_src_ip[0] ? engine->flow_window.top_src_ip : ev->src_ip);
    snprintf(candidate->destination_ip, sizeof(candidate->destination_ip), "%s", ev->dst_ip);
    candidate->observed_value = (double)current_flows;
    candidate->threshold_value = eff_thresh;

    double ratio = (eff_thresh > 0.1) ? ((double)current_flows / eff_thresh) : 1.0;
    candidate->severity = (ratio >= 2.5) ? ALERT_HIGH : ALERT_MEDIUM;
    candidate->confidence = fmin(0.95, 0.50 + 0.18 * ratio);
    candidate->is_simulation = ev->is_simulation;

    snprintf(candidate->description, sizeof(candidate->description),
             "Connection burst: %u new flows/s from %s (baseline %.1f/s, threshold %.1f/s)",
             current_flows,
             candidate->source_ip[0] ? candidate->source_ip : "unknown",
             mean_fps,
             eff_thresh);
    return true;
}
