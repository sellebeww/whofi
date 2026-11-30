#ifndef WHOFI_LOGGER_H
#define WHOFI_LOGGER_H

#include "anomaly.h"
#include "packet.h"

#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>

typedef struct JsonlLogger {
    FILE *fp;
    char path[512];
    pthread_mutex_t mutex;
    uint64_t events_logged;
    uint64_t alerts_logged;
    bool is_open;
    bool write_failed;
} JsonlLogger;

JsonlLogger *logger_open(const char *path);
int logger_close(JsonlLogger *logger);

int logger_log_packet_metadata(JsonlLogger *logger, const PacketEvent *ev);
int logger_log_alert(JsonlLogger *logger, const AnomalyAlert *alert);
int logger_log_session_marker(JsonlLogger *logger,
                              const char *event_type,
                              const char *mode,
                              const char *iface,
                              const char *description);

#endif /* WHOFI_LOGGER_H */
