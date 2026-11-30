#include "anomaly.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static bool is_rfc1918_or_local(const char *ip) {
    if (!ip) return false;
    return strncmp(ip, "10.", 3) == 0 ||
           strncmp(ip, "192.168.", 8) == 0 ||
           strncmp(ip, "127.", 4) == 0 ||
           strncmp(ip, "169.254.", 8) == 0 ||
           strncmp(ip, "fe80:", 5) == 0 ||
           strcmp(ip, "::1") == 0;
}

static EndpointSourceWindow *get_source_window(AnomalyEngine *engine, const char *src_ip, time_t now) {
    int free_idx = -1;
    int oldest_idx = 0;
    time_t oldest_time = now + 1;

    for (int i = 0; i < WHOFI_MAX_TRACKED_SOURCES; i++) {
        EndpointSourceWindow *w = &engine->endpoint_windows[i];
        if (!w->active) {
            if (free_idx < 0) free_idx = i;
            continue;
        }
        if (now >= w->window_start && (now - w->window_start) > engine->config.rolling_window_seconds) {
            w->active = false;
            if (free_idx < 0) free_idx = i;
            continue;
        }
        if (strcmp(w->src_ip, src_ip) == 0) {
            return w;
        }
        if (w->window_start < oldest_time) {
            oldest_time = w->window_start;
            oldest_idx = i;
        }
    }

    int target = (free_idx >= 0) ? free_idx : oldest_idx;
    EndpointSourceWindow *w = &engine->endpoint_windows[target];
    memset(w, 0, sizeof(*w));
    snprintf(w->src_ip, sizeof(w->src_ip), "%s", src_ip);
    w->window_start = now;
    w->active = true;
    return w;
}

bool detect_unusual_destination(AnomalyEngine *engine,
                                const PacketEvent *ev,
                                AnomalyAlert *candidate) {
    if (!engine || !ev || !candidate) return false;
    if (!engine->config.enable_endpoint_detector) return false;
    if (ev->src_ip[0] == '\0' || ev->dst_ip[0] == '\0') return false;

    time_t now = ev->timestamp_sec;
    EndpointSourceWindow *w = get_source_window(engine, ev->src_ip, now);
    w->packet_count++;

    if (ev->transport_proto == PROTO_TCP &&
        (ev->tcp_flags & WHOFI_TCP_SYN) &&
        !(ev->tcp_flags & WHOFI_TCP_ACK)) {
        w->syn_only_count++;
    }

    bool seen_dst = false;
    for (size_t i = 0; i < w->dest_count; i++) {
        if (strcmp(w->destinations[i], ev->dst_ip) == 0) {
            seen_dst = true;
            break;
        }
    }
    if (!seen_dst && w->dest_count < WHOFI_MAX_DEST_PER_SOURCE) {
        snprintf(w->destinations[w->dest_count++], INET6_ADDRSTRLEN, "%s", ev->dst_ip);
    }

    if (ev->dst_port > 0) {
        bool seen_port = false;
        for (size_t i = 0; i < w->unique_port_count; i++) {
            if (w->ports[i] == ev->dst_port) {
                seen_port = true;
                break;
            }
        }
        if (!seen_port && w->unique_port_count < WHOFI_MAX_DEST_PER_SOURCE) {
            w->ports[w->unique_port_count++] = ev->dst_port;
        }
    }

    if ((int)w->dest_count < engine->config.unusual_dest_unique_threshold) {
        return false;
    }

    /* Context-aware risk score (0.0 .. 10.0) so a single benign browser session does not look extreme */
    double dest_factor = ((double)w->dest_count / (double)engine->config.unusual_dest_unique_threshold) * 4.0;
    double port_factor = (w->unique_port_count >= 5) ? 2.0 : ((double)w->unique_port_count * 0.3);
    double syn_ratio = (w->packet_count > 0) ? ((double)w->syn_only_count / (double)w->packet_count) : 0.0;
    double syn_factor = (syn_ratio > 0.5) ? 2.5 : (syn_ratio * 2.0);
    double scope_factor = is_rfc1918_or_local(ev->dst_ip) ? 1.5 : 0.5; /* Lateral LAN fanout weighs higher */
    double risk_score = fmin(10.0, dest_factor + port_factor + syn_factor + scope_factor);

    if (risk_score < engine->config.unusual_dest_risk_threshold) {
        return false;
    }

    memset(candidate, 0, sizeof(*candidate));
    candidate->timestamp = now;
    snprintf(candidate->category, sizeof(candidate->category), "UNUSUAL_DESTINATION");
    snprintf(candidate->source_ip, sizeof(candidate->source_ip), "%s", ev->src_ip);
    snprintf(candidate->destination_ip, sizeof(candidate->destination_ip), "%s", ev->dst_ip);
    candidate->observed_value = (double)w->dest_count;
    candidate->threshold_value = (double)engine->config.unusual_dest_unique_threshold;
    candidate->severity = (risk_score >= 8.0) ? ALERT_HIGH : ALERT_MEDIUM;
    candidate->confidence = fmin(0.95, risk_score / 10.0);
    candidate->is_simulation = ev->is_simulation;

    snprintf(candidate->description, sizeof(candidate->description),
             "Host %s contacted %zu unique destinations across %zu ports in %ds (risk %.1f/10)",
             ev->src_ip, w->dest_count, w->unique_port_count,
             engine->config.rolling_window_seconds, risk_score);
    return true;
}
