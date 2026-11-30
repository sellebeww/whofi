#include "analyzer.h"
#include "anomaly.h"
#include "device.h"
#include "logger.h"
#include "ring_buffer.h"
#include "statistics.h"

#include <stdio.h>
#include <string.h>

void analyzer_process_event(AppContext *app, const PacketEvent *ev) {
    if (!app || !ev) return;

    pthread_mutex_lock(&app->state_mutex);

    time_t now = ev->timestamp_sec;
    bool is_new_flow = false;

    if (app->connection_tracker) {
        connection_tracker_update(app->connection_tracker, ev, &is_new_flow);
    }

    if (app->traffic_stats) {
        stats_record_packet(app->traffic_stats, ev);
        if (is_new_flow) {
            stats_record_new_flow(app->traffic_stats, now);
        }
        if (app->ring_buffer) {
            RingBufferStats rbs;
            ring_buffer_get_stats(app->ring_buffer, &rbs);
            stats_set_dropped(app->traffic_stats, rbs.dropped_events);
        }
    }

    if (app->device_manager && ev->src_ip[0] != '\0') {
        device_manager_record_packet(app->device_manager,
                                     ev->src_ip,
                                     ev->src_mac,
                                     ev->has_src_mac,
                                     ev->protocol,
                                     ev->packet_len,
                                     ev->direction,
                                     now);
        if (is_new_flow) {
            device_manager_increment_connection(app->device_manager, ev->src_ip);
        }
        device_manager_refresh_statuses(app->device_manager, now);
    }

    AnomalyAlert emitted_alerts[4];
    int alert_count = 0;
    if (app->anomaly_engine && app->traffic_stats) {
        alert_count = anomaly_engine_evaluate(app->anomaly_engine,
                                              ev,
                                              app->traffic_stats,
                                              is_new_flow,
                                              emitted_alerts,
                                              4);
    }

    pthread_mutex_unlock(&app->state_mutex);

    if (app->logger) {
        /* Log malformed events and sampled metadata + all emitted alerts */
        if (ev->is_malformed || ev->is_truncated || is_new_flow) {
            logger_log_packet_metadata(app->logger, ev);
        }
        for (int i = 0; i < alert_count; i++) {
            logger_log_alert(app->logger, &emitted_alerts[i]);
        }
    }
}

static void *analyzer_thread_fn(void *arg) {
    TrafficAnalyzer *ta = (TrafficAnalyzer *)arg;
    AppContext *app = ta->app;

    PacketEvent ev;
    while (true) {
        int rc = ring_buffer_pop_timed(app->ring_buffer, &ev, 100);
        if (rc == 0) {
            analyzer_process_event(app, &ev);
        } else if (rc == 1) {
            /* Closed and drained */
            break;
        } else if (rc == 2) {
            /* Advance live statistics during idle periods. Simulation uses event time. */
            pthread_mutex_lock(&app->state_mutex);
            if (!app->is_simulation) {
                time_t now = time(NULL);
                stats_advance_time(app->traffic_stats, now);
                device_manager_refresh_statuses(app->device_manager, now);
            }
            pthread_mutex_unlock(&app->state_mutex);
            if (app_should_stop(app)) {
                RingBufferStats rbs;
                ring_buffer_get_stats(app->ring_buffer, &rbs);
                if (rbs.closed && rbs.count == 0) break;
            }
        } else {
            break;
        }
    }
    return NULL;
}

int analyzer_start(TrafficAnalyzer *ta, AppContext *app) {
    if (!ta || !app || !app->ring_buffer) return -1;
    memset(ta, 0, sizeof(*ta));
    ta->app = app;
    if (pthread_create(&ta->thread, NULL, analyzer_thread_fn, ta) != 0) {
        return -1;
    }
    ta->thread_started = true;
    return 0;
}

void analyzer_stop(TrafficAnalyzer *ta) {
    if (!ta) return;
    if (ta->app && ta->app->ring_buffer) {
        ring_buffer_close(ta->app->ring_buffer);
    }
    if (ta->thread_started) {
        pthread_join(ta->thread, NULL);
        ta->thread_started = false;
    }
}
