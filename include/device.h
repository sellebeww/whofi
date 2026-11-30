#ifndef WHOFI_DEVICE_H
#define WHOFI_DEVICE_H

#include "packet.h"

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define WHOFI_MAX_DEVICES 512

typedef enum {
    DEVICE_ACTIVE = 0,
    DEVICE_RECENTLY_SEEN,
    DEVICE_IDLE
} DeviceStatus;

typedef struct {
    char ip[INET6_ADDRSTRLEN];
    char mac[18];
    bool has_mac;
    bool is_ipv6;
    time_t first_seen;
    time_t last_seen;
    uint64_t total_packets;
    uint64_t total_bytes;
    uint64_t bytes_inbound;
    uint64_t bytes_outbound;
    uint64_t proto_packets[PROTO_COUNT];
    uint32_t observed_connections;
    PacketProtocol top_protocol;
    DeviceStatus status;
} ObservedDevice;

typedef struct DeviceManager {
    ObservedDevice devices[WHOFI_MAX_DEVICES];
    size_t count;
    int active_threshold_sec;
    int recent_threshold_sec;
} DeviceManager;

DeviceManager *device_manager_create(int active_sec, int recent_sec);
void device_manager_destroy(DeviceManager *dm);

/**
 * Record an observed packet event for a host IP (merging MAC if present).
 * Returns pointer to the ObservedDevice or NULL if table is full.
 */
ObservedDevice *device_manager_record_packet(DeviceManager *dm,
                                             const char *ip,
                                             const char *mac,
                                             bool has_mac,
                                             PacketProtocol proto,
                                             uint32_t bytes,
                                             PacketDirection dir,
                                             time_t now);

void device_manager_increment_connection(DeviceManager *dm, const char *ip);
void device_manager_refresh_statuses(DeviceManager *dm, time_t now);
size_t device_manager_count_active(const DeviceManager *dm);

/**
 * Copy up to max_out devices sorted by total_bytes descending.
 */
size_t device_manager_get_top(const DeviceManager *dm, ObservedDevice *out, size_t max_out);

const char *device_status_to_string(DeviceStatus status);

#endif /* WHOFI_DEVICE_H */
