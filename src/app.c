#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#elif !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif

#include "app.h"
#include "analyzer.h"
#include "anomaly.h"
#include "capture.h"
#include "device.h"
#include "logger.h"
#include "network.h"
#include "report.h"
#include "ring_buffer.h"
#include "simulator.h"
#include "statistics.h"
#include "ui.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "Signal handlers require lock-free atomic bool");
static atomic_bool g_signal_stop = false;

static void whofi_signal_handler(int sig) {
    (void)sig;
    g_signal_stop = true;
}

void app_install_signal_handlers(AppContext *ctx) {
    (void)ctx;
    g_signal_stop = false;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = whofi_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

bool app_should_stop(const AppContext *ctx) {
    if (g_signal_stop) return true;
    if (ctx && ctx->stop_requested) return true;
    return false;
}

void app_request_stop(AppContext *ctx) {
    if (ctx) ctx->stop_requested = true;
}

int app_init(AppContext *ctx, int argc, char *const argv[]) {
    if (!ctx) return -1;
    memset(ctx, 0, sizeof(*ctx));
    atomic_init(&ctx->stop_requested, false);
    int mutex_error = pthread_mutex_init(&ctx->state_mutex, NULL);
    if (mutex_error != 0) {
        fprintf(stderr, "Cannot initialize session state: %s\n", strerror(mutex_error));
        return -1;
    }
    ctx->state_mutex_initialized = true;

    config_init_defaults(&ctx->config);

    char errbuf[512] = {0};
    if (cli_parse_args(argc, argv, &ctx->options, errbuf, sizeof(errbuf)) != 0) {
        fprintf(stderr, "Error: %s\n", errbuf);
        cli_print_help("whofi");
        return -1;
    }

    if (ctx->options.mode != APP_MODE_SIMULATE && ctx->options.mode != APP_MODE_MONITOR) {
        return 0;
    }

    /* Load config file */
    if (access(ctx->options.config_path, F_OK) == 0) {
        if (config_load_file(ctx->options.config_path, &ctx->config, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "Configuration error: %s\n", errbuf);
            return -1;
        }
    } else if (strcmp(ctx->options.config_path, "config/anomaly_rules.conf") != 0) {
        fprintf(stderr, "Configuration error: '%s' not found\n", ctx->options.config_path);
        return -1;
    }

    /* Apply CLI overrides */
    if (ctx->options.output_path[0]) {
        snprintf(ctx->config.output_dir, sizeof(ctx->config.output_dir), "%s", ctx->options.output_path);
    }

    if (mkdir(ctx->config.output_dir, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "Cannot create output directory '%s': %s\n",
                ctx->config.output_dir, strerror(errno));
        return -1;
    }
    struct stat st_out;
    if (stat(ctx->config.output_dir, &st_out) != 0 || !S_ISDIR(st_out.st_mode)) {
        fprintf(stderr, "Invalid output directory '%s'\n", ctx->config.output_dir);
        return -1;
    }

    ctx->state = RUN_STATE_IDLE;
    return 0;
}

static int alloc_subsystems(AppContext *ctx) {
    time_t now = time(NULL);

    ctx->ring_buffer = ring_buffer_create(ctx->config.ring_buffer_capacity);
    if (!ctx->ring_buffer) {
        fprintf(stderr, "Fatal: failed to allocate ring buffer (%zu slots)\n",
                ctx->config.ring_buffer_capacity);
        return -1;
    }

    ctx->device_manager = device_manager_create(ctx->config.device_active_seconds,
                                                ctx->config.device_recent_seconds);
    if (!ctx->device_manager) { fprintf(stderr, "Fatal: device_manager alloc\n"); return -1; }

    ctx->traffic_stats = stats_create(ctx->config.rolling_window_seconds, now);
    if (!ctx->traffic_stats) { fprintf(stderr, "Fatal: traffic_stats alloc\n"); return -1; }

    ctx->connection_tracker = connection_tracker_create(ctx->config.flow_timeout_seconds);
    if (!ctx->connection_tracker) { fprintf(stderr, "Fatal: connection_tracker alloc\n"); return -1; }

    ctx->anomaly_engine = anomaly_engine_create(&ctx->config);
    if (!ctx->anomaly_engine) { fprintf(stderr, "Fatal: anomaly_engine alloc\n"); return -1; }

    return 0;
}

static void free_subsystems(AppContext *ctx) {
    if (ctx->ring_buffer)       { ring_buffer_destroy(ctx->ring_buffer);           ctx->ring_buffer = NULL; }
    if (ctx->device_manager)    { device_manager_destroy(ctx->device_manager);     ctx->device_manager = NULL; }
    if (ctx->traffic_stats)     { stats_destroy(ctx->traffic_stats);               ctx->traffic_stats = NULL; }
    if (ctx->connection_tracker){ connection_tracker_destroy(ctx->connection_tracker); ctx->connection_tracker = NULL; }
    if (ctx->anomaly_engine)    { anomaly_engine_destroy(ctx->anomaly_engine);     ctx->anomaly_engine = NULL; }
    if (ctx->logger)            { logger_close(ctx->logger);                       ctx->logger = NULL; }
}

static int prepare_session_paths(AppContext *ctx, char csv_path[WHOFI_PATH_MAX]) {
    struct timespec start;
    if (clock_gettime(CLOCK_REALTIME, &start) != 0) {
        perror("Cannot read session start time");
        return -1;
    }
    ctx->session_start = start.tv_sec;

    char id[80];
    snprintf(id, sizeof(id), "%lld_%09ld_%ld",
             (long long)start.tv_sec, start.tv_nsec, (long)getpid());
    const char *prefix = ctx->is_simulation ? "whofi_session" : "whofi_capture";
    int csv_len = snprintf(csv_path, WHOFI_PATH_MAX, "%s/%s_%s.csv",
                           ctx->config.output_dir, prefix, id);
    int log_len = snprintf(ctx->jsonl_path, sizeof(ctx->jsonl_path), "%s/whofi_session_%s.jsonl",
                           ctx->config.output_dir, id);
    if (csv_len < 0 || (size_t)csv_len >= WHOFI_PATH_MAX ||
        (ctx->config.enable_jsonl_log &&
         (log_len < 0 || (size_t)log_len >= sizeof(ctx->jsonl_path)))) {
        fprintf(stderr, "Output directory path is too long for session files\n");
        return -1;
    }
    if (!ctx->config.enable_jsonl_log) ctx->jsonl_path[0] = '\0';
    return 0;
}

static void open_logger(AppContext *ctx, const char *mode_tag) {
    if (!ctx->jsonl_path[0]) return;
    ctx->logger = logger_open(ctx->jsonl_path);
    if (!ctx->logger) {
        fprintf(stderr, "Cannot open JSONL log '%s': %s\n", ctx->jsonl_path, strerror(errno));
        ctx->jsonl_path[0] = '\0';
        return;
    }
    char desc[128];
    snprintf(desc, sizeof(desc), "WHOFi v%s session started", WHOFI_VERSION);
    logger_log_session_marker(ctx->logger, "SESSION_START", mode_tag,
                              ctx->active_interface, desc);
}

static int finalize_session(AppContext *ctx, const char *csv_path) {
    ctx->session_end = time(NULL);
    ctx->state = RUN_STATE_IDLE;

    RingBufferStats buffer_stats;
    ring_buffer_get_stats(ctx->ring_buffer, &buffer_stats);
    stats_set_dropped(ctx->traffic_stats, buffer_stats.dropped_events);

    int rc = 0;
    if (ctx->logger) {
        char desc[128];
        snprintf(desc, sizeof(desc), "Session ended. %llu packets processed.",
                 (unsigned long long)ctx->traffic_stats->total_packets);
        int marker_rc = logger_log_session_marker(ctx->logger, "SESSION_END",
                                                   ctx->is_simulation ? "SIMULATION" : "LIVE_MONITORING",
                                                   ctx->active_interface, desc);
        int close_rc = logger_close(ctx->logger);
        ctx->logger = NULL;
        if (marker_rc == 0 && close_rc == 0) {
            printf("JSONL log saved to %s\n", ctx->jsonl_path);
        } else {
            fprintf(stderr, "Error writing JSONL log '%s'\n", ctx->jsonl_path);
            rc = 1;
        }
    } else if (ctx->config.enable_jsonl_log) {
        rc = 1;
    }

    printf("\n");
    if (report_print_summary(ctx, stdout) != 0 || fflush(stdout) != 0) {
        fprintf(stderr, "Cannot write session summary\n");
        rc = 1;
    }

    char errbuf[256] = {0};
    if (report_export_csv(ctx, csv_path, errbuf, sizeof(errbuf)) == 0) {
        snprintf(ctx->csv_path, sizeof(ctx->csv_path), "%s", csv_path);
        printf("\nCSV saved to %s\n", csv_path);
    } else {
        fprintf(stderr, "CSV export failed: %s\n", errbuf);
        rc = 1;
    }
    return rc;
}

/* ── Simulate Mode ── */
static int run_simulate(AppContext *ctx) {
    printf("WHOFi Simulation Mode\n");
    printf("  Scenario : %s\n", sim_scenario_to_string(ctx->options.scenario));
    printf("  Duration : %d seconds\n", ctx->options.duration_seconds);
    printf("  Seed     : %u\n", ctx->options.seed);
    printf("  Config   : %s\n\n", ctx->options.config_path);

    if (alloc_subsystems(ctx) != 0) return 1;

    ctx->is_simulation = true;
    snprintf(ctx->active_interface, sizeof(ctx->active_interface), "simulated0");
    char csv_path[WHOFI_PATH_MAX];
    if (prepare_session_paths(ctx, csv_path) != 0) return 1;
    SimulatorContext sim;
    if (simulator_init(&sim, ctx, ctx->options.scenario, ctx->options.seed,
                       ctx->options.duration_seconds, ctx->options.event_limit) != 0) {
        fprintf(stderr, "Fatal: failed to initialize simulator\n");
        return 1;
    }
    open_logger(ctx, "SIMULATION");

    /* Detect terminal capabilities */
    TerminalCaps term;
    ui_detect_terminal(&term, ctx->options.no_tui, ctx->options.ascii_only);

    TrafficAnalyzer analyzer;
    memset(&analyzer, 0, sizeof(analyzer));
    if (analyzer_start(&analyzer, ctx) != 0) {
        fprintf(stderr, "Fatal: failed to start analyzer thread\n");
        simulator_destroy(&sim);
        return 1;
    }

    if (simulator_start(&sim) != 0) {
        fprintf(stderr, "Fatal: failed to start simulator thread\n");
        analyzer_stop(&analyzer);
        simulator_destroy(&sim);
        return 1;
    }

    ctx->state = RUN_STATE_RUNNING;

    if (term.is_tty && term.supports_ansi && !ctx->options.no_tui) {
        ui_run_interactive(ctx, &sim, &term);
    } else {
        ui_run_non_interactive(ctx, &sim);
    }

    simulator_stop(&sim);
    analyzer_stop(&analyzer);
    simulator_destroy(&sim);

    return finalize_session(ctx, csv_path);
}

/* ── Monitor Mode ── */
static int run_monitor(AppContext *ctx) {
    printf("WHOFi Live Monitor Mode\n");
    printf("  Interface : %s\n", ctx->options.interface_name);
    printf("  Duration  : %d seconds\n", ctx->options.duration_seconds);
    printf("  Config    : %s\n\n", ctx->options.config_path);

    char errbuf[512] = {0};
    if (network_discover_interfaces(&ctx->interfaces, errbuf, sizeof(errbuf)) != 0) {
        fprintf(stderr, "Interface discovery error: %s\n", errbuf);
        return 1;
    }
    const InterfaceInfo *iface = network_find_interface(&ctx->interfaces, ctx->options.interface_name);
    if (!iface) {
        fprintf(stderr, "Error: interface '%s' not found. Run --interfaces to list available interfaces.\n",
                ctx->options.interface_name);
        return 1;
    }
    if (!iface->capture_supported) {
        fprintf(stderr, "Error: cannot capture on '%s': %s\n", iface->name, iface->capture_note);
        fprintf(stderr, "Tip: Use --simulate <scenario> to run analysis without capture privileges.\n");
        return 1;
    }

    if (alloc_subsystems(ctx) != 0) return 1;

    ctx->is_simulation = false;
    snprintf(ctx->active_interface, sizeof(ctx->active_interface), "%s", iface->name);
    char csv_path[WHOFI_PATH_MAX];
    if (prepare_session_paths(ctx, csv_path) != 0) return 1;

    TerminalCaps term;
    ui_detect_terminal(&term, ctx->options.no_tui, ctx->options.ascii_only);

    CaptureContext cap;
    if (capture_init(&cap, ctx, iface, ctx->options.duration_seconds, errbuf, sizeof(errbuf)) != 0) {
        fprintf(stderr, "Capture error: %s\n", errbuf);
        return 1;
    }

    open_logger(ctx, "LIVE_MONITORING");
    TrafficAnalyzer analyzer;
    if (analyzer_start(&analyzer, ctx) != 0) {
        fprintf(stderr, "Fatal: failed to start analyzer thread\n");
        capture_destroy(&cap);
        return 1;
    }
    if (capture_start(&cap) != 0) {
        fprintf(stderr, "Fatal: failed to start capture thread\n");
        capture_destroy(&cap);
        analyzer_stop(&analyzer);
        free_subsystems(ctx);
        return 1;
    }

    ctx->state = RUN_STATE_RUNNING;
    if (term.is_tty && term.supports_ansi && !ctx->options.no_tui) {
        ui_run_interactive(ctx, NULL, &term);
    } else {
        ui_run_non_interactive(ctx, NULL);
    }

    capture_stop(&cap);
    capture_destroy(&cap);
    analyzer_stop(&analyzer);

    int rc = finalize_session(ctx, csv_path);
    printf("\nCapture stats: %llu packets received, %llu dropped by kernel.\n",
           (unsigned long long)cap.packets_captured,
           (unsigned long long)cap.packets_dropped_kernel);
    if (cap.error_message[0]) {
        fprintf(stderr, "Capture error: %s\n", cap.error_message);
        return 1;
    }
    return rc;
}

/* ── Report / CSV-only modes ── */
static int find_latest_log(const char *dir, char *path, size_t path_len) {
    DIR *entries = opendir(dir);
    if (!entries) return -1;

    struct timespec latest = {0};
    path[0] = '\0';
    struct dirent *entry;
    while ((entry = readdir(entries)) != NULL) {
        const char prefix[] = "whofi_session_";
        size_t name_len = strlen(entry->d_name);
        if (name_len <= sizeof(prefix) - 1 + strlen(".jsonl") ||
            strncmp(entry->d_name, prefix, sizeof(prefix) - 1) != 0 ||
            strcmp(entry->d_name + name_len - strlen(".jsonl"), ".jsonl") != 0) {
            continue;
        }

        char candidate[WHOFI_PATH_MAX];
        int len = snprintf(candidate, sizeof(candidate), "%s/%s", dir, entry->d_name);
        if (len < 0 || (size_t)len >= sizeof(candidate) || (size_t)len >= path_len) continue;

        struct stat st;
        if (stat(candidate, &st) != 0 || !S_ISREG(st.st_mode)) continue;
#ifdef __APPLE__
        struct timespec modified = st.st_mtimespec;
#else
        struct timespec modified = st.st_mtim;
#endif
        if (!path[0] || modified.tv_sec > latest.tv_sec ||
            (modified.tv_sec == latest.tv_sec && modified.tv_nsec > latest.tv_nsec) ||
            (modified.tv_sec == latest.tv_sec && modified.tv_nsec == latest.tv_nsec &&
             strcmp(candidate, path) > 0)) {
            memcpy(path, candidate, (size_t)len + 1);
            latest = modified;
        }
    }
    closedir(entries);
    return path[0] ? 0 : -1;
}

static int run_report_or_csv(AppContext *ctx, bool export_csv) {
    char jsonl_path[WHOFI_PATH_MAX];
    if (strcmp(ctx->options.config_path, "config/anomaly_rules.conf") != 0) {
        snprintf(jsonl_path, sizeof(jsonl_path), "%s", ctx->options.config_path);
    } else {
        const char *default_config = ctx->options.config_path;
        char config_error[256] = {0};
        if (access(default_config, F_OK) == 0 &&
            config_load_file(default_config, &ctx->config, config_error, sizeof(config_error)) != 0) {
            fprintf(stderr, "Configuration error: %s\n", config_error);
            return 1;
        }
        if (find_latest_log(ctx->config.output_dir, jsonl_path, sizeof(jsonl_path)) != 0) {
            fprintf(stderr, "No session log found in '%s'. Specify a JSONL log via --config <path>.\n",
                    ctx->config.output_dir);
            return 1;
        }
    }

    char out_path[WHOFI_PATH_MAX] = {0};
    if (ctx->options.output_path[0]) {
        snprintf(out_path, sizeof(out_path), "%s", ctx->options.output_path);
    } else if (export_csv) {
        snprintf(out_path, sizeof(out_path), "%s/whofi_export_%ld.csv",
                 ctx->config.output_dir, (long)time(NULL));
    }

    char errbuf[256] = {0};
    int rc = report_from_jsonl_file(jsonl_path, out_path[0] ? out_path : NULL, export_csv, errbuf, sizeof(errbuf));
    if (rc != 0) {
        fprintf(stderr, "Report error: %s\n", errbuf);
        return 1;
    }
    if (out_path[0]) {
        printf("%s saved to %s\n", export_csv ? "CSV" : "Report", out_path);
    }
    return 0;
}

int app_run(AppContext *ctx) {
    if (!ctx) return 1;

    switch (ctx->options.mode) {
        case APP_MODE_HELP:
            cli_print_help("whofi");
            return 0;
        case APP_MODE_VERSION:
            cli_print_version();
            return 0;
        case APP_MODE_LIST_INTERFACES: {
            char errbuf[256] = {0};
            if (network_discover_interfaces(&ctx->interfaces, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "Interface discovery error: %s\n", errbuf);
                return 1;
            }
            network_print_interfaces(&ctx->interfaces);
            return 0;
        }
        case APP_MODE_SIMULATE:
            return run_simulate(ctx);
        case APP_MODE_MONITOR:
            return run_monitor(ctx);
        case APP_MODE_REPORT:
            return run_report_or_csv(ctx, false);
        case APP_MODE_EXPORT_CSV:
            return run_report_or_csv(ctx, true);
        default:
            fprintf(stderr, "Unknown mode.\n");
            return 1;
    }
}

void app_destroy(AppContext *ctx) {
    if (!ctx) return;
    free_subsystems(ctx);
    if (ctx->state_mutex_initialized) pthread_mutex_destroy(&ctx->state_mutex);
}
