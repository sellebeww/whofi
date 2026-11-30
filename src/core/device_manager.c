#include "device.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DeviceManager *device_manager_create(int active_sec, int recent_sec) {
    DeviceManager *dm = calloc(1, sizeof(DeviceManager));
    if (!dm) return NULL;
    dm->active_threshold_sec = (active_sec > 0) ? active_sec : 15;
    dm->recent_threshold_sec = (recent_sec >= dm->active_threshold_sec) ? recent_sec : 60;
    return dm;
}

void device_manager_destroy(DeviceManager *dm) {
    free(dm);
}

static ObservedDevice *find_device_by_ip(DeviceManager *dm, const char *ip) {
    for (size_t i = 0; i < dm->count; i++) {
        if (strcmp(dm->devices[i].ip, ip) == 0) {
            return &dm->devices[i];
        }
    }
    return NULL;
}

static ObservedDevice *allocate_or_evict_idle(DeviceManager *dm, time_t now) {
    if (dm->count < WHOFI_MAX_DEVICES) {
        ObservedDevice *d = &dm->devices[dm->count++];
        memset(d, 0, sizeof(*d));
        return d;
    }

    /* Evict oldest idle device */
    size_t best_idx = WHOFI_MAX_DEVICES;
    time_t oldest_seen = now + 1;
    for (size_t i = 0; i < dm->count; i++) {
        if (dm->devices[i].status == DEVICE_IDLE && dm->devices[i].last_seen < oldest_seen) {
            oldest_seen = dm->devices[i].last_seen;
            best_idx = i;
        }
    }
    if (best_idx < WHOFI_MAX_DEVICES) {
        ObservedDevice *d = &dm->devices[best_idx];
        memset(d, 0, sizeof(*d));
        return d;
    }
    return NULL;
}

static PacketProtocol compute_top_protocol(const ObservedDevice *dev) {
    PacketProtocol best = PROTO_UNKNOWN;
    uint64_t max_count = 0;
    for (int p = 1; p < PROTO_COUNT; p++) {
        if (dev->proto_packets[p] > max_count) {
            max_count = dev->proto_packets[p];
            best = (PacketProtocol)p;
        }
    }
    return best;
}

static DeviceStatus classify_status(const DeviceManager *dm, time_t last_seen, time_t now) {
    time_t age = (now >= last_seen) ? (now - last_seen) : 0;
    if (age <= dm->active_threshold_sec) return DEVICE_ACTIVE;
    if (age <= dm->recent_threshold_sec) return DEVICE_RECENTLY_SEEN;
    return DEVICE_IDLE;
}

ObservedDevice *device_manager_record_packet(DeviceManager *dm,
                                             const char *ip,
                                             const char *mac,
                                             bool has_mac,
                                             PacketProtocol proto,
                                             uint32_t bytes,
                                             PacketDirection dir,
                                             time_t now) {
    if (!dm || !ip || ip[0] == '\0') return NULL;

    ObservedDevice *dev = find_device_by_ip(dm, ip);
    if (!dev) {
        dev = allocate_or_evict_idle(dm, now);
        if (!dev) return NULL;
        snprintf(dev->ip, sizeof(dev->ip), "%s", ip);
        dev->is_ipv6 = (strchr(ip, ':') != NULL);
        dev->first_seen = now;
    }

    if (has_mac && mac && mac[0] != '\0' && !dev->has_mac) {
        snprintf(dev->mac, sizeof(dev->mac), "%s", mac);
        dev->has_mac = true;
    }

    if (now > dev->last_seen) dev->last_seen = now;
    dev->total_packets++;
    dev->total_bytes += bytes;
    if (dir == DIR_INBOUND) {
        dev->bytes_inbound += bytes;
    } else if (dir == DIR_OUTBOUND) {
        dev->bytes_outbound += bytes;
    }

    if (proto >= 0 && proto < PROTO_COUNT) {
        dev->proto_packets[proto]++;
    }
    dev->top_protocol = compute_top_protocol(dev);
    dev->status = classify_status(dm, dev->last_seen, now);
    return dev;
}

void device_manager_increment_connection(DeviceManager *dm, const char *ip) {
    if (!dm || !ip || ip[0] == '\0') return;
    ObservedDevice *dev = find_device_by_ip(dm, ip);
    if (dev) {
        dev->observed_connections++;
    }
}

void device_manager_refresh_statuses(DeviceManager *dm, time_t now) {
    if (!dm) return;
    for (size_t i = 0; i < dm->count; i++) {
        dm->devices[i].status = classify_status(dm, dm->devices[i].last_seen, now);
    }
}

size_t device_manager_count_active(const DeviceManager *dm) {
    if (!dm) return 0;
    size_t count = 0;
    for (size_t i = 0; i < dm->count; i++) {
        if (dm->devices[i].status == DEVICE_ACTIVE) count++;
    }
    return count;
}

static int compare_devices_desc(const void *a, const void *b) {
    const ObservedDevice *da = (const ObservedDevice *)a;
    const ObservedDevice *db = (const ObservedDevice *)b;
    if (db->total_bytes > da->total_bytes) return 1;
    if (db->total_bytes < da->total_bytes) return -1;
    if (db->total_packets > da->total_packets) return 1;
    if (db->total_packets < da->total_packets) return -1;
    return 0;
}

size_t device_manager_get_top(const DeviceManager *dm, ObservedDevice *out, size_t max_out) {
    if (!dm || !out || max_out == 0 || dm->count == 0) return 0;

    ObservedDevice *tmp = malloc(dm->count * sizeof(ObservedDevice));
    if (!tmp) return 0;
    memcpy(tmp, dm->devices, dm->count * sizeof(ObservedDevice));
    qsort(tmp, dm->count, sizeof(ObservedDevice), compare_devices_desc);

    size_t n = (dm->count < max_out) ? dm->count : max_out;
    memcpy(out, tmp, n * sizeof(ObservedDevice));
    free(tmp);
    return n;
}

const char *device_status_to_string(DeviceStatus status) {
    switch (status) {
        case DEVICE_ACTIVE: return "ACTIVE";
        case DEVICE_RECENTLY_SEEN: return "RECENT";
        case DEVICE_IDLE: return "IDLE";
        default: return "UNKNOWN";
    }
}
