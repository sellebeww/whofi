#ifndef WHOFI_ANALYZER_H
#define WHOFI_ANALYZER_H

#include "app.h"
#include "packet.h"

#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define WHOFI_MAX_FLOWS 2048

typedef struct {
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    uint16_t src_port;
    uint16_t dst_port;
    PacketProtocol l4_proto;
} FlowKey;

typedef struct {
    FlowKey key;
    time_t first_seen;
    time_t last_seen;
    uint64_t packet_count;
    uint64_t byte_count;
    bool active;
} FlowRecord;

typedef struct ConnectionTracker {
    FlowRecord flows[WHOFI_MAX_FLOWS];
    size_t active_count;
    uint64_t total_flows_created;
    int flow_timeout_seconds;
} ConnectionTracker;

typedef struct {
    AppContext *app;
    pthread_t thread;
    bool thread_started;
} TrafficAnalyzer;

ConnectionTracker *connection_tracker_create(int timeout_seconds);
void connection_tracker_destroy(ConnectionTracker *ct);

/**
 * Track packet in flow table. Sets *is_new_flow = true if a new flow was created.
 * Returns 0 on success, -1 if table is full after expiration sweep.
 */
int connection_tracker_update(ConnectionTracker *ct,
                              const PacketEvent *ev,
                              bool *is_new_flow);

size_t connection_tracker_expire(ConnectionTracker *ct, time_t now);

/**
 * Process a single PacketEvent synchronously through DeviceManager, ConnectionTracker,
 * TrafficStats, AnomalyEngine, and Logger (thread-safe via app->state_mutex).
 */
void analyzer_process_event(AppContext *app, const PacketEvent *ev);

/**
 * Start and stop the background analyzer consumer thread.
 */
int analyzer_start(TrafficAnalyzer *ta, AppContext *app);
void analyzer_stop(TrafficAnalyzer *ta);

#endif /* WHOFI_ANALYZER_H */
