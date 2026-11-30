#ifndef WHOFI_APP_H
#define WHOFI_APP_H

#include "config.h"
#include "network.h"

#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <time.h>

/* Subsystem forward declarations */
typedef struct RingBuffer RingBuffer;
typedef struct DeviceManager DeviceManager;
typedef struct TrafficStats TrafficStats;
typedef struct ConnectionTracker ConnectionTracker;
typedef struct AnomalyEngine AnomalyEngine;
typedef struct JsonlLogger JsonlLogger;

typedef enum {
    RUN_STATE_IDLE = 0,
    RUN_STATE_RUNNING,
    RUN_STATE_PAUSED,
    RUN_STATE_STOPPING,
    RUN_STATE_ERROR
} RunState;

typedef struct {
    AppConfig config;
    CliOptions options;
    InterfaceList interfaces;

    atomic_bool stop_requested;
    bool state_mutex_initialized;
    RunState state;
    bool is_simulation;
    bool report_from_sampled_log;
    char active_interface[WHOFI_IFNAME_MAX];
    char status_message[256];
    time_t session_start;
    time_t session_end;

    /* Shared synchronization for UI and stats snapshots */
    pthread_mutex_t state_mutex;

    /* Subsystems */
    RingBuffer *ring_buffer;
    DeviceManager *device_manager;
    TrafficStats *traffic_stats;
    ConnectionTracker *connection_tracker;
    AnomalyEngine *anomaly_engine;
    JsonlLogger *logger;

    char jsonl_path[WHOFI_PATH_MAX];
    char csv_path[WHOFI_PATH_MAX];
    char report_path[WHOFI_PATH_MAX];
} AppContext;

/**
 * Global signal flag setter (async-signal-safe only).
 */
void app_install_signal_handlers(AppContext *ctx);
bool app_should_stop(const AppContext *ctx);
void app_request_stop(AppContext *ctx);

int app_init(AppContext *ctx, int argc, char *const argv[]);
int app_run(AppContext *ctx);
void app_destroy(AppContext *ctx);

#endif /* WHOFI_APP_H */
