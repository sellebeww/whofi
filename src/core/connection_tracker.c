#include "analyzer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

ConnectionTracker *connection_tracker_create(int timeout_seconds) {
    ConnectionTracker *ct = calloc(1, sizeof(ConnectionTracker));
    if (!ct) return NULL;
    ct->flow_timeout_seconds = (timeout_seconds > 0) ? timeout_seconds : 60;
    return ct;
}

void connection_tracker_destroy(ConnectionTracker *ct) {
    free(ct);
}

static bool flow_keys_equal(const FlowKey *a, const FlowKey *b) {
    return a->l4_proto == b->l4_proto &&
           a->src_port == b->src_port &&
           a->dst_port == b->dst_port &&
           strcmp(a->src_ip, b->src_ip) == 0 &&
           strcmp(a->dst_ip, b->dst_ip) == 0;
}

size_t connection_tracker_expire(ConnectionTracker *ct, time_t now) {
    if (!ct) return 0;
    size_t expired = 0;
    for (size_t i = 0; i < WHOFI_MAX_FLOWS; i++) {
        if (ct->flows[i].active &&
            now >= ct->flows[i].last_seen &&
            (now - ct->flows[i].last_seen) > ct->flow_timeout_seconds) {
            ct->flows[i].active = false;
            if (ct->active_count > 0) ct->active_count--;
            expired++;
        }
    }
    return expired;
}

int connection_tracker_update(ConnectionTracker *ct,
                              const PacketEvent *ev,
                              bool *is_new_flow) {
    if (!ct || !ev) return -1;
    if (is_new_flow) *is_new_flow = false;

    if (ev->src_ip[0] == '\0' || ev->dst_ip[0] == '\0') {
        return 0;
    }

    FlowKey key;
    memset(&key, 0, sizeof(key));
    snprintf(key.src_ip, sizeof(key.src_ip), "%s", ev->src_ip);
    snprintf(key.dst_ip, sizeof(key.dst_ip), "%s", ev->dst_ip);
    key.src_port = ev->src_port;
    key.dst_port = ev->dst_port;
    key.l4_proto = ev->transport_proto;

    time_t now = ev->timestamp_sec;
    ssize_t free_idx = -1;

    for (size_t i = 0; i < WHOFI_MAX_FLOWS; i++) {
        FlowRecord *f = &ct->flows[i];
        if (!f->active) {
            if (free_idx < 0) free_idx = (ssize_t)i;
            continue;
        }
        if (flow_keys_equal(&f->key, &key)) {
            if (now >= f->last_seen && (now - f->last_seen) > ct->flow_timeout_seconds) {
                /* Flow expired: re-open as a new flow */
                f->first_seen = now;
                f->last_seen = now;
                f->packet_count = 1;
                f->byte_count = ev->packet_len;
                ct->total_flows_created++;
                if (is_new_flow) *is_new_flow = true;
            } else {
                if (now > f->last_seen) f->last_seen = now;
                f->packet_count++;
                f->byte_count += ev->packet_len;
            }
            return 0;
        }
    }

    if (free_idx < 0) {
        connection_tracker_expire(ct, now);
        for (size_t i = 0; i < WHOFI_MAX_FLOWS; i++) {
            if (!ct->flows[i].active) {
                free_idx = (ssize_t)i;
                break;
            }
        }
    }

    if (free_idx < 0) {
        return -1;
    }

    FlowRecord *nf = &ct->flows[free_idx];
    memset(nf, 0, sizeof(*nf));
    nf->key = key;
    nf->first_seen = now;
    nf->last_seen = now;
    nf->packet_count = 1;
    nf->byte_count = ev->packet_len;
    nf->active = true;
    ct->active_count++;
    ct->total_flows_created++;
    if (is_new_flow) *is_new_flow = true;
    return 0;
}
