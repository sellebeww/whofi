#ifndef WHOFI_CONFIG_H
#define WHOFI_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WHOFI_VERSION "1.0.0"
#define WHOFI_MAX_WATCHED_PORTS 32
#define WHOFI_PATH_MAX 512
#define WHOFI_IFNAME_MAX 64

typedef enum {
    APP_MODE_NONE = 0,
    APP_MODE_HELP,
    APP_MODE_VERSION,
    APP_MODE_LIST_INTERFACES,
    APP_MODE_SIMULATE,
    APP_MODE_MONITOR,
    APP_MODE_REPORT,
    APP_MODE_EXPORT_CSV
} AppMode;

typedef enum {
    SIM_SCENARIO_NORMAL = 0,
    SIM_SCENARIO_BANDWIDTH_SPIKE,
    SIM_SCENARIO_CONNECTION_BURST,
    SIM_SCENARIO_UNUSUAL_DESTINATION,
    SIM_SCENARIO_UNUSUAL_PORT,
    SIM_SCENARIO_MIXED
} SimScenario;

typedef struct {
    /* General */
    size_t ring_buffer_capacity;
    int rolling_window_seconds;
    int flow_timeout_seconds;
    int device_active_seconds;
    int device_recent_seconds;

    /* Detectors enable flags */
    bool enable_bandwidth_detector;
    bool enable_connection_detector;
    bool enable_endpoint_detector;
    bool enable_protocol_detector;

    /* Bandwidth spike detector */
    int bandwidth_min_baseline_samples;
    double bandwidth_z_threshold;
    double bandwidth_multiplier;
    double bandwidth_min_bps_floor;

    /* Connection burst detector */
    double connection_burst_max_flows_per_sec;
    double connection_burst_multiplier;
    int connection_burst_min_flows;

    /* Unusual destination detector */
    int unusual_dest_unique_threshold;
    double unusual_dest_risk_threshold;

    /* Protocol / port anomaly detector */
    uint16_t watched_ports[WHOFI_MAX_WATCHED_PORTS];
    size_t watched_ports_count;
    int unusual_port_packet_threshold;

    /* Alert suppression */
    int alert_cooldown_seconds;
    int suppression_window_seconds;

    /* Storage */
    char output_dir[WHOFI_PATH_MAX];
    bool enable_jsonl_log;
} AppConfig;

typedef struct {
    AppMode mode;
    SimScenario scenario;
    char interface_name[WHOFI_IFNAME_MAX];
    char config_path[WHOFI_PATH_MAX];
    char output_path[WHOFI_PATH_MAX];
    int duration_seconds;
    int event_limit;
    uint32_t seed;
    bool seed_provided;
    bool no_tui;
    bool ascii_only;
    bool verbose;
} CliOptions;

/**
 * Initialize AppConfig with safe default thresholds and settings.
 */
void config_init_defaults(AppConfig *cfg);

/**
 * Load configuration from a key=value INI-style file.
 * Returns 0 on success, -1 on I/O or validation error (writes reason to errbuf).
 */
int config_load_file(const char *path, AppConfig *cfg, char *errbuf, size_t errlen);

/**
 * Validate all numeric bounds and settings in cfg.
 * Returns 0 if valid, -1 otherwise (writes reason to errbuf).
 */
int config_validate(const AppConfig *cfg, char *errbuf, size_t errlen);

/**
 * Parse command-line arguments into CliOptions.
 * Returns 0 on success, -1 on invalid/conflicting arguments.
 */
int cli_parse_args(int argc, char *const argv[], CliOptions *opts, char *errbuf, size_t errlen);

void cli_print_help(const char *prog_name);
void cli_print_version(void);

const char *sim_scenario_to_string(SimScenario scenario);
int sim_scenario_from_string(const char *str, SimScenario *out);

#endif /* WHOFI_CONFIG_H */
