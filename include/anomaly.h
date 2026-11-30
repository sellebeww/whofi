#ifndef WHOFI_ANOMALY_H
#define WHOFI_ANOMALY_H

#include "config.h"
#include "packet.h"
#include "statistics.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define WHOFI_MAX_ALERTS 512
#define WHOFI_MAX_TRACKED_SOURCES 128
#define WHOFI_MAX_DEST_PER_SOURCE 64
#define WHOFI_MAX_PORT_TRACKERS 128
#define WHOFI_MAX_COOLDOWN_ENTRIES 128

typedef enum {
    ALERT_INFO = 0,
    ALERT_LOW,
    ALERT_MEDIUM,
    ALERT_HIGH,
    ALERT_CRITICAL
} AlertSeverity;

typedef struct {
    int id;
    time_t timestamp;
    AlertSeverity severity;
    char category[64];
    char description[256];
    char source_ip[INET6_ADDRSTRLEN];
    char destination_ip[INET6_ADDRSTRLEN];
    double observed_value;
    double threshold_value;
    double confidence;
    uint32_t suppressed_count;
    bool acknowledged;
    bool is_simulation;
} AnomalyAlert;

typedef struct {
    char src_ip[INET6_ADDRSTRLEN];
    char destinations[WHOFI_MAX_DEST_PER_SOURCE][INET6_ADDRSTRLEN];
    uint16_t ports[WHOFI_MAX_DEST_PER_SOURCE];
    size_t dest_count;
    size_t unique_port_count;
    uint32_t syn_only_count;
    uint32_t packet_count;
    time_t window_start;
    bool active;
} EndpointSourceWindow;

typedef struct {
    char src_ip[INET6_ADDRSTRLEN];
    uint16_t port;
    uint32_t hit_count;
    time_t window_start;
    bool active;
} PortWatchEntry;

typedef struct {
    char category[64];
    char source_ip[INET6_ADDRSTRLEN];
    time_t last_alert_time;
    int last_alert_index;
    uint32_t suppressed_since_last;
    bool active;
} AlertCooldownEntry;

typedef struct {
    time_t sec;
    char top_src_ip[INET6_ADDRSTRLEN];
    uint32_t top_src_flows;
    char src_ips[32][INET6_ADDRSTRLEN];
    uint32_t src_flows[32];
    size_t src_count;
} FlowBurstWindow;

typedef struct AnomalyEngine {
    AppConfig config;
    AnomalyAlert alerts[WHOFI_MAX_ALERTS];
    size_t alert_count;
    int next_alert_id;
    uint64_t severity_counts[5];
    uint64_t total_suppressed;

    /* Per-detector internal state */
    EndpointSourceWindow endpoint_windows[WHOFI_MAX_TRACKED_SOURCES];
    PortWatchEntry port_watchers[WHOFI_MAX_PORT_TRACKERS];
    AlertCooldownEntry cooldowns[WHOFI_MAX_COOLDOWN_ENTRIES];
    FlowBurstWindow flow_window;

    /* Track current second's primary bandwidth contributor */
    time_t bw_sec;
    char bw_top_src[INET6_ADDRSTRLEN];
    uint64_t bw_top_bytes;
    char bw_srcs[32][INET6_ADDRSTRLEN];
    uint64_t bw_src_bytes[32];
    size_t bw_src_count;
} AnomalyEngine;

AnomalyEngine *anomaly_engine_create(const AppConfig *cfg);
void anomaly_engine_destroy(AnomalyEngine *engine);

/**
 * Evaluate a newly processed PacketEvent against statistics and all enabled detectors.
 * Returns number of new alerts emitted during this call.
 */
int anomaly_engine_evaluate(AnomalyEngine *engine,
                            const PacketEvent *ev,
                            const TrafficStats *stats,
                            bool is_new_flow,
                            AnomalyAlert *out_alerts,
                            size_t max_out);

bool anomaly_engine_acknowledge(AnomalyEngine *engine, int alert_id);
size_t anomaly_engine_get_recent(const AnomalyEngine *engine, AnomalyAlert *out, size_t max_out);

const char *alert_severity_to_string(AlertSeverity sev);

/* Individual detector entry points (exposed for unit testing and modularity) */
bool detect_bandwidth_spike(AnomalyEngine *engine,
                            const PacketEvent *ev,
                            const TrafficStats *stats,
                            AnomalyAlert *candidate);

bool detect_connection_burst(AnomalyEngine *engine,
                             const PacketEvent *ev,
                             const TrafficStats *stats,
                             bool is_new_flow,
                             AnomalyAlert *candidate);

bool detect_unusual_destination(AnomalyEngine *engine,
                                const PacketEvent *ev,
                                AnomalyAlert *candidate);

bool detect_protocol_or_port_anomaly(AnomalyEngine *engine,
                                     const PacketEvent *ev,
                                     AnomalyAlert *candidate);

#endif /* WHOFI_ANOMALY_H */
