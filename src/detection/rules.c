#include "anomaly.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static bool is_watched_port(const AppConfig *cfg, uint16_t port) {
    if (port == 0) return false;
    for (size_t i = 0; i < cfg->watched_ports_count; i++) {
        if (cfg->watched_ports[i] == port) return true;
    }
    return false;
}

static PortWatchEntry *get_port_tracker(AnomalyEngine *engine, const char *src_ip, uint16_t port, time_t now) {
    int free_idx = -1;
    int oldest_idx = 0;
    time_t oldest_time = now + 1;

    for (int i = 0; i < WHOFI_MAX_PORT_TRACKERS; i++) {
        PortWatchEntry *e = &engine->port_watchers[i];
        if (!e->active) {
            if (free_idx < 0) free_idx = i;
            continue;
        }
        if (now >= e->window_start && (now - e->window_start) > engine->config.rolling_window_seconds) {
            e->active = false;
            if (free_idx < 0) free_idx = i;
            continue;
        }
        if (e->port == port && strcmp(e->src_ip, src_ip) == 0) {
            return e;
        }
        if (e->window_start < oldest_time) {
            oldest_time = e->window_start;
            oldest_idx = i;
        }
    }

    int target = (free_idx >= 0) ? free_idx : oldest_idx;
    PortWatchEntry *e = &engine->port_watchers[target];
    memset(e, 0, sizeof(*e));
    snprintf(e->src_ip, sizeof(e->src_ip), "%s", src_ip);
    e->port = port;
    e->window_start = now;
    e->active = true;
    return e;
}

bool detect_protocol_or_port_anomaly(AnomalyEngine *engine,
                                     const PacketEvent *ev,
                                     AnomalyAlert *candidate) {
    if (!engine || !ev || !candidate) return false;
    if (!engine->config.enable_protocol_detector) return false;

    if (ev->is_malformed) {
        memset(candidate, 0, sizeof(*candidate));
        candidate->timestamp = ev->timestamp_sec;
        snprintf(candidate->category, sizeof(candidate->category), "MALFORMED_PACKET");
        snprintf(candidate->source_ip, sizeof(candidate->source_ip), "%s", ev->src_ip);
        snprintf(candidate->destination_ip, sizeof(candidate->destination_ip), "%s", ev->dst_ip);
        candidate->observed_value = 1.0;
        candidate->threshold_value = 1.0;
        candidate->severity = ALERT_LOW;
        candidate->confidence = 0.90;
        candidate->is_simulation = ev->is_simulation;
        snprintf(candidate->description, sizeof(candidate->description),
                 "Malformed packet header observed on %s (%s -> %s)",
                 ev->interface_name[0] ? ev->interface_name : "interface",
                 ev->src_ip[0] ? ev->src_ip : "unknown",
                 ev->dst_ip[0] ? ev->dst_ip : "unknown");
        return true;
    }

    uint16_t flagged_port = 0;
    if (is_watched_port(&engine->config, ev->dst_port)) {
        flagged_port = ev->dst_port;
    } else if (is_watched_port(&engine->config, ev->src_port)) {
        flagged_port = ev->src_port;
    }

    if (flagged_port == 0 || ev->src_ip[0] == '\0') {
        return false;
    }

    PortWatchEntry *pw = get_port_tracker(engine, ev->src_ip, flagged_port, ev->timestamp_sec);
    pw->hit_count++;

    if ((int)pw->hit_count < engine->config.unusual_port_packet_threshold) {
        return false;
    }

    memset(candidate, 0, sizeof(*candidate));
    candidate->timestamp = ev->timestamp_sec;
    snprintf(candidate->category, sizeof(candidate->category), "UNUSUAL_PORT");
    snprintf(candidate->source_ip, sizeof(candidate->source_ip), "%s", ev->src_ip);
    snprintf(candidate->destination_ip, sizeof(candidate->destination_ip), "%s", ev->dst_ip);
    candidate->observed_value = (double)pw->hit_count;
    candidate->threshold_value = (double)engine->config.unusual_port_packet_threshold;

    bool high_risk_port = (flagged_port == 23 || flagged_port == 4444 || flagged_port == 31337 || flagged_port == 445);
    candidate->severity = high_risk_port ? ALERT_HIGH : ALERT_MEDIUM;
    candidate->confidence = fmin(0.92, 0.60 + 0.05 * (double)pw->hit_count);
    candidate->is_simulation = ev->is_simulation;

    snprintf(candidate->description, sizeof(candidate->description),
             "Watched port %u (%s) activity from %s (%u packets in window)",
             flagged_port,
             protocol_to_string(ev->protocol),
             ev->src_ip,
             pw->hit_count);
    return true;
}
