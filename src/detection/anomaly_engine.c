#include "anomaly.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

AnomalyEngine *anomaly_engine_create(const AppConfig *cfg) {
    AnomalyEngine *eng = calloc(1, sizeof(AnomalyEngine));
    if (!eng) return NULL;
    if (cfg) {
        eng->config = *cfg;
    } else {
        config_init_defaults(&eng->config);
    }
    eng->next_alert_id = 1;
    return eng;
}

void anomaly_engine_destroy(AnomalyEngine *engine) {
    free(engine);
}

static bool should_suppress_alert(AnomalyEngine *engine, const AnomalyAlert *cand) {
    time_t now = cand->timestamp;
    int free_idx = -1;
    int oldest_idx = 0;
    time_t oldest_time = now + 1;

    for (int i = 0; i < WHOFI_MAX_COOLDOWN_ENTRIES; i++) {
        AlertCooldownEntry *c = &engine->cooldowns[i];
        if (!c->active) {
            if (free_idx < 0) free_idx = i;
            continue;
        }
        if (strcmp(c->category, cand->category) == 0 &&
            strcmp(c->source_ip, cand->source_ip) == 0) {
            if (now >= c->last_alert_time &&
                (now - c->last_alert_time) < engine->config.alert_cooldown_seconds) {
                c->suppressed_since_last++;
                engine->total_suppressed++;
                if (c->last_alert_index >= 0 && (size_t)c->last_alert_index < engine->alert_count) {
                    engine->alerts[c->last_alert_index].suppressed_count++;
                }
                return true;
            }
            /* Cooldown expired: allow emission and reset timestamp */
            c->last_alert_time = now;
            c->suppressed_since_last = 0;
            return false;
        }
        if (c->last_alert_time < oldest_time) {
            oldest_time = c->last_alert_time;
            oldest_idx = i;
        }
    }

    int target = (free_idx >= 0) ? free_idx : oldest_idx;
    AlertCooldownEntry *c = &engine->cooldowns[target];
    memset(c, 0, sizeof(*c));
    snprintf(c->category, sizeof(c->category), "%s", cand->category);
    snprintf(c->source_ip, sizeof(c->source_ip), "%s", cand->source_ip);
    c->last_alert_time = now;
    c->last_alert_index = -1;
    c->active = true;
    return false;
}

static bool record_alert(AnomalyEngine *engine, AnomalyAlert *cand, AnomalyAlert *out_slot) {
    if (should_suppress_alert(engine, cand)) {
        return false;
    }

    cand->id = engine->next_alert_id++;
    cand->acknowledged = false;

    size_t write_idx = engine->alert_count;
    if (engine->alert_count < WHOFI_MAX_ALERTS) {
        engine->alerts[write_idx] = *cand;
        engine->alert_count++;
    } else {
        /* Shift left by 1 to keep most recent alerts */
        memmove(&engine->alerts[0], &engine->alerts[1], (WHOFI_MAX_ALERTS - 1) * sizeof(AnomalyAlert));
        for (int i = 0; i < WHOFI_MAX_COOLDOWN_ENTRIES; i++) {
            if (engine->cooldowns[i].last_alert_index >= 0) {
                engine->cooldowns[i].last_alert_index--;
            }
        }
        write_idx = WHOFI_MAX_ALERTS - 1;
        engine->alerts[write_idx] = *cand;
    }

    /* Link cooldown entry to stored alert index */
    for (int i = 0; i < WHOFI_MAX_COOLDOWN_ENTRIES; i++) {
        AlertCooldownEntry *c = &engine->cooldowns[i];
        if (c->active &&
            strcmp(c->category, cand->category) == 0 &&
            strcmp(c->source_ip, cand->source_ip) == 0) {
            c->last_alert_index = (int)write_idx;
            break;
        }
    }

    if (cand->severity >= ALERT_INFO && cand->severity <= ALERT_CRITICAL) {
        engine->severity_counts[cand->severity]++;
    }
    if (out_slot) {
        *out_slot = *cand;
    }
    return true;
}

int anomaly_engine_evaluate(AnomalyEngine *engine,
                            const PacketEvent *ev,
                            const TrafficStats *stats,
                            bool is_new_flow,
                            AnomalyAlert *out_alerts,
                            size_t max_out) {
    if (!engine || !ev || !stats) return 0;

    int emitted = 0;
    AnomalyAlert cand;

    if (detect_bandwidth_spike(engine, ev, stats, &cand)) {
        AnomalyAlert *slot = (out_alerts && (size_t)emitted < max_out) ? &out_alerts[emitted] : NULL;
        if (record_alert(engine, &cand, slot)) emitted++;
    }

    if (detect_connection_burst(engine, ev, stats, is_new_flow, &cand)) {
        AnomalyAlert *slot = (out_alerts && (size_t)emitted < max_out) ? &out_alerts[emitted] : NULL;
        if (record_alert(engine, &cand, slot)) emitted++;
    }

    if (detect_unusual_destination(engine, ev, &cand)) {
        AnomalyAlert *slot = (out_alerts && (size_t)emitted < max_out) ? &out_alerts[emitted] : NULL;
        if (record_alert(engine, &cand, slot)) emitted++;
    }

    if (detect_protocol_or_port_anomaly(engine, ev, &cand)) {
        AnomalyAlert *slot = (out_alerts && (size_t)emitted < max_out) ? &out_alerts[emitted] : NULL;
        if (record_alert(engine, &cand, slot)) emitted++;
    }

    return emitted;
}

bool anomaly_engine_acknowledge(AnomalyEngine *engine, int alert_id) {
    if (!engine) return false;
    for (size_t i = 0; i < engine->alert_count; i++) {
        if (engine->alerts[i].id == alert_id) {
            engine->alerts[i].acknowledged = true;
            return true;
        }
    }
    return false;
}

size_t anomaly_engine_get_recent(const AnomalyEngine *engine, AnomalyAlert *out, size_t max_out) {
    if (!engine || !out || max_out == 0 || engine->alert_count == 0) return 0;
    size_t n = (engine->alert_count < max_out) ? engine->alert_count : max_out;
    /* Most recent first */
    for (size_t i = 0; i < n; i++) {
        out[i] = engine->alerts[engine->alert_count - 1 - i];
    }
    return n;
}

const char *alert_severity_to_string(AlertSeverity sev) {
    switch (sev) {
        case ALERT_INFO:     return "INFO";
        case ALERT_LOW:      return "LOW";
        case ALERT_MEDIUM:   return "MEDIUM";
        case ALERT_HIGH:     return "HIGH";
        case ALERT_CRITICAL: return "CRITICAL";
        default:             return "UNKNOWN";
    }
}
