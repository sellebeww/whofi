#define _POSIX_C_SOURCE 200809L
#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *trim_whitespace(char *s) {
    if (!s) return s;
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static int parse_bool(const char *val, bool *out) {
    if (!val || !out) return -1;
    if (strcmp(val, "true") == 0 || strcmp(val, "1") == 0 || strcmp(val, "yes") == 0) {
        *out = true;
        return 0;
    }
    if (strcmp(val, "false") == 0 || strcmp(val, "0") == 0 || strcmp(val, "no") == 0) {
        *out = false;
        return 0;
    }
    return -1;
}

static int parse_int_strict(const char *val, int *out) {
    if (!val || *val == '\0') return -1;
    errno = 0;
    char *end = NULL;
    long v = strtol(val, &end, 10);
    if (errno != 0 || end == val || *end != '\0') return -1;
    if (v < INT_MIN || v > INT_MAX) return -1;
    *out = (int)v;
    return 0;
}

static int parse_double_strict(const char *val, double *out) {
    if (!val || *val == '\0') return -1;
    errno = 0;
    char *end = NULL;
    double v = strtod(val, &end);
    if (errno != 0 || end == val || *end != '\0' || !isfinite(v)) return -1;
    *out = v;
    return 0;
}

static int parse_watched_ports(const char *val, uint16_t *ports, size_t *count) {
    if (!val || !ports || !count) return -1;
    char buf[512];
    if (strlen(val) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", val);

    size_t n = 0;
    char *saveptr = NULL;
    char *tok = strtok_r(buf, ",", &saveptr);
    while (tok != NULL) {
        char *trimmed = trim_whitespace(tok);
        if (*trimmed != '\0') {
            int p = 0;
            if (parse_int_strict(trimmed, &p) != 0 || p < 1 || p > 65535) {
                return -1;
            }
            if (n >= WHOFI_MAX_WATCHED_PORTS) {
                return -1;
            }
            ports[n++] = (uint16_t)p;
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
    *count = n;
    return 0;
}

void config_init_defaults(AppConfig *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));

    cfg->ring_buffer_capacity = 4096;
    cfg->rolling_window_seconds = 30;
    cfg->flow_timeout_seconds = 60;
    cfg->device_active_seconds = 15;
    cfg->device_recent_seconds = 60;

    cfg->enable_bandwidth_detector = true;
    cfg->enable_connection_detector = true;
    cfg->enable_endpoint_detector = true;
    cfg->enable_protocol_detector = true;

    cfg->bandwidth_min_baseline_samples = 5;
    cfg->bandwidth_z_threshold = 2.5;
    cfg->bandwidth_multiplier = 2.2;
    cfg->bandwidth_min_bps_floor = 16384.0;

    cfg->connection_burst_max_flows_per_sec = 20.0;
    cfg->connection_burst_multiplier = 2.5;
    cfg->connection_burst_min_flows = 10;

    cfg->unusual_dest_unique_threshold = 15;
    cfg->unusual_dest_risk_threshold = 5.0;

    static const uint16_t default_ports[] = {
        23, 445, 1433, 3389, 4444, 5555, 6667, 8081, 9001, 31337
    };
    cfg->watched_ports_count = sizeof(default_ports) / sizeof(default_ports[0]);
    memcpy(cfg->watched_ports, default_ports, sizeof(default_ports));
    cfg->unusual_port_packet_threshold = 3;

    cfg->alert_cooldown_seconds = 15;
    cfg->suppression_window_seconds = 30;

    snprintf(cfg->output_dir, sizeof(cfg->output_dir), "data");
    cfg->enable_jsonl_log = true;
}

int config_validate(const AppConfig *cfg, char *errbuf, size_t errlen) {
    if (!cfg) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Null configuration");
        return -1;
    }

    if (cfg->ring_buffer_capacity < 64 || cfg->ring_buffer_capacity > 65536) {
        snprintf(errbuf, errlen, "ring_buffer_capacity must be in [64, 65536]");
        return -1;
    }
    if (cfg->rolling_window_seconds < 5 || cfg->rolling_window_seconds > 300) {
        snprintf(errbuf, errlen, "rolling_window_seconds must be in [5, 300]");
        return -1;
    }
    if (cfg->flow_timeout_seconds < 5 || cfg->flow_timeout_seconds > 600) {
        snprintf(errbuf, errlen, "flow_timeout_seconds must be in [5, 600]");
        return -1;
    }
    if (cfg->device_active_seconds < 1 || cfg->device_active_seconds > 300) {
        snprintf(errbuf, errlen, "device_active_seconds must be in [1, 300]");
        return -1;
    }
    if (cfg->device_recent_seconds < cfg->device_active_seconds || cfg->device_recent_seconds > 3600) {
        snprintf(errbuf, errlen, "device_recent_seconds must be >= device_active_seconds and <= 3600");
        return -1;
    }
    if (cfg->bandwidth_min_baseline_samples < 3 || cfg->bandwidth_min_baseline_samples > 120) {
        snprintf(errbuf, errlen, "bandwidth_min_baseline_samples must be in [3, 120]");
        return -1;
    }
    if (!(cfg->bandwidth_z_threshold >= 0.5 && cfg->bandwidth_z_threshold <= 20.0)) {
        snprintf(errbuf, errlen, "bandwidth_z_threshold must be in [0.5, 20.0]");
        return -1;
    }
    if (!(cfg->bandwidth_multiplier >= 1.1 && cfg->bandwidth_multiplier <= 100.0)) {
        snprintf(errbuf, errlen, "bandwidth_multiplier must be in [1.1, 100.0]");
        return -1;
    }
    if (!(cfg->bandwidth_min_bps_floor >= 64.0 && cfg->bandwidth_min_bps_floor <= 1073741824.0)) {
        snprintf(errbuf, errlen, "bandwidth_min_bps_floor must be in [64, 1073741824]");
        return -1;
    }
    if (!(cfg->connection_burst_max_flows_per_sec >= 1.0 && cfg->connection_burst_max_flows_per_sec <= 100000.0)) {
        snprintf(errbuf, errlen, "connection_burst_max_flows_per_sec must be in [1.0, 100000.0]");
        return -1;
    }
    if (!(cfg->connection_burst_multiplier >= 1.1 && cfg->connection_burst_multiplier <= 100.0)) {
        snprintf(errbuf, errlen, "connection_burst_multiplier must be in [1.1, 100.0]");
        return -1;
    }
    if (cfg->connection_burst_min_flows < 2 || cfg->connection_burst_min_flows > 10000) {
        snprintf(errbuf, errlen, "connection_burst_min_flows must be in [2, 10000]");
        return -1;
    }
    if (cfg->unusual_dest_unique_threshold < 2 || cfg->unusual_dest_unique_threshold > 10000) {
        snprintf(errbuf, errlen, "unusual_dest_unique_threshold must be in [2, 10000]");
        return -1;
    }
    if (!(cfg->unusual_dest_risk_threshold >= 0.5 && cfg->unusual_dest_risk_threshold <= 10.0)) {
        snprintf(errbuf, errlen, "unusual_dest_risk_threshold must be in [0.5, 10.0]");
        return -1;
    }
    if (cfg->unusual_port_packet_threshold < 1 || cfg->unusual_port_packet_threshold > 10000) {
        snprintf(errbuf, errlen, "unusual_port_packet_threshold must be in [1, 10000]");
        return -1;
    }
    if (cfg->alert_cooldown_seconds < 1 || cfg->alert_cooldown_seconds > 3600) {
        snprintf(errbuf, errlen, "alert_cooldown_seconds must be in [1, 3600]");
        return -1;
    }
    if (cfg->suppression_window_seconds < 1 || cfg->suppression_window_seconds > 3600) {
        snprintf(errbuf, errlen, "suppression_window_seconds must be in [1, 3600]");
        return -1;
    }
    if (cfg->output_dir[0] == '\0') {
        snprintf(errbuf, errlen, "output_dir cannot be empty");
        return -1;
    }

    return 0;
}

int config_load_file(const char *path, AppConfig *cfg, char *errbuf, size_t errlen) {
    if (!path || !cfg) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Invalid argument to config_load_file");
        return -1;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        snprintf(errbuf, errlen, "Cannot open config file '%s': %s", path, strerror(errno));
        return -1;
    }

    char line[1024];
    int lineno = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        lineno++;
        if (strlen(line) == sizeof(line) - 1 && strchr(line, '\n') == NULL) {
            snprintf(errbuf, errlen, "Config line %d: line too long", lineno);
            fclose(fp);
            return -1;
        }
        char *trimmed = trim_whitespace(line);
        if (*trimmed == '\0' || *trimmed == '#' || *trimmed == ';') {
            continue;
        }
        if (*trimmed == '[') {
            size_t len = strlen(trimmed);
            if (trimmed[len - 1] != ']') {
                snprintf(errbuf, errlen, "Config line %d: malformed section header", lineno);
                fclose(fp);
                return -1;
            }
            continue;
        }

        char *eq = strchr(trimmed, '=');
        if (!eq) {
            snprintf(errbuf, errlen, "Config line %d: expected key = value", lineno);
            fclose(fp);
            return -1;
        }

        *eq = '\0';
        char *key = trim_whitespace(trimmed);
        char *val = trim_whitespace(eq + 1);

        int int_val = 0;
        double dbl_val = 0.0;
        bool bool_val = false;

        if (strcmp(key, "ring_buffer_capacity") == 0) {
            if (parse_int_strict(val, &int_val) != 0 || int_val <= 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid ring_buffer_capacity '%s'", lineno, val);
                fclose(fp);
                return -1;
            }
            cfg->ring_buffer_capacity = (size_t)int_val;
        } else if (strcmp(key, "rolling_window_seconds") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid rolling_window_seconds", lineno);
                fclose(fp);
                return -1;
            }
            cfg->rolling_window_seconds = int_val;
        } else if (strcmp(key, "flow_timeout_seconds") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid flow_timeout_seconds", lineno);
                fclose(fp);
                return -1;
            }
            cfg->flow_timeout_seconds = int_val;
        } else if (strcmp(key, "device_active_seconds") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid device_active_seconds", lineno);
                fclose(fp);
                return -1;
            }
            cfg->device_active_seconds = int_val;
        } else if (strcmp(key, "device_recent_seconds") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid device_recent_seconds", lineno);
                fclose(fp);
                return -1;
            }
            cfg->device_recent_seconds = int_val;
        } else if (strcmp(key, "enable_bandwidth_detector") == 0) {
            if (parse_bool(val, &bool_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid boolean '%s'", lineno, val);
                fclose(fp);
                return -1;
            }
            cfg->enable_bandwidth_detector = bool_val;
        } else if (strcmp(key, "enable_connection_detector") == 0) {
            if (parse_bool(val, &bool_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid boolean '%s'", lineno, val);
                fclose(fp);
                return -1;
            }
            cfg->enable_connection_detector = bool_val;
        } else if (strcmp(key, "enable_endpoint_detector") == 0) {
            if (parse_bool(val, &bool_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid boolean '%s'", lineno, val);
                fclose(fp);
                return -1;
            }
            cfg->enable_endpoint_detector = bool_val;
        } else if (strcmp(key, "enable_protocol_detector") == 0) {
            if (parse_bool(val, &bool_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid boolean '%s'", lineno, val);
                fclose(fp);
                return -1;
            }
            cfg->enable_protocol_detector = bool_val;
        } else if (strcmp(key, "bandwidth_min_baseline_samples") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid bandwidth_min_baseline_samples", lineno);
                fclose(fp);
                return -1;
            }
            cfg->bandwidth_min_baseline_samples = int_val;
        } else if (strcmp(key, "bandwidth_z_threshold") == 0) {
            if (parse_double_strict(val, &dbl_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid bandwidth_z_threshold", lineno);
                fclose(fp);
                return -1;
            }
            cfg->bandwidth_z_threshold = dbl_val;
        } else if (strcmp(key, "bandwidth_multiplier") == 0) {
            if (parse_double_strict(val, &dbl_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid bandwidth_multiplier", lineno);
                fclose(fp);
                return -1;
            }
            cfg->bandwidth_multiplier = dbl_val;
        } else if (strcmp(key, "bandwidth_min_bps_floor") == 0) {
            if (parse_double_strict(val, &dbl_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid bandwidth_min_bps_floor", lineno);
                fclose(fp);
                return -1;
            }
            cfg->bandwidth_min_bps_floor = dbl_val;
        } else if (strcmp(key, "connection_burst_max_flows_per_sec") == 0) {
            if (parse_double_strict(val, &dbl_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid connection_burst_max_flows_per_sec", lineno);
                fclose(fp);
                return -1;
            }
            cfg->connection_burst_max_flows_per_sec = dbl_val;
        } else if (strcmp(key, "connection_burst_multiplier") == 0) {
            if (parse_double_strict(val, &dbl_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid connection_burst_multiplier", lineno);
                fclose(fp);
                return -1;
            }
            cfg->connection_burst_multiplier = dbl_val;
        } else if (strcmp(key, "connection_burst_min_flows") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid connection_burst_min_flows", lineno);
                fclose(fp);
                return -1;
            }
            cfg->connection_burst_min_flows = int_val;
        } else if (strcmp(key, "unusual_dest_unique_threshold") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid unusual_dest_unique_threshold", lineno);
                fclose(fp);
                return -1;
            }
            cfg->unusual_dest_unique_threshold = int_val;
        } else if (strcmp(key, "unusual_dest_risk_threshold") == 0) {
            if (parse_double_strict(val, &dbl_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid unusual_dest_risk_threshold", lineno);
                fclose(fp);
                return -1;
            }
            cfg->unusual_dest_risk_threshold = dbl_val;
        } else if (strcmp(key, "watched_ports") == 0) {
            if (parse_watched_ports(val, cfg->watched_ports, &cfg->watched_ports_count) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid watched_ports '%s'", lineno, val);
                fclose(fp);
                return -1;
            }
        } else if (strcmp(key, "unusual_port_packet_threshold") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid unusual_port_packet_threshold", lineno);
                fclose(fp);
                return -1;
            }
            cfg->unusual_port_packet_threshold = int_val;
        } else if (strcmp(key, "alert_cooldown_seconds") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid alert_cooldown_seconds", lineno);
                fclose(fp);
                return -1;
            }
            cfg->alert_cooldown_seconds = int_val;
        } else if (strcmp(key, "suppression_window_seconds") == 0) {
            if (parse_int_strict(val, &int_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid suppression_window_seconds", lineno);
                fclose(fp);
                return -1;
            }
            cfg->suppression_window_seconds = int_val;
        } else if (strcmp(key, "output_dir") == 0) {
            if (strlen(val) >= sizeof(cfg->output_dir) || *val == '\0') {
                snprintf(errbuf, errlen, "Config line %d: invalid output_dir", lineno);
                fclose(fp);
                return -1;
            }
            snprintf(cfg->output_dir, sizeof(cfg->output_dir), "%s", val);
        } else if (strcmp(key, "enable_jsonl_log") == 0) {
            if (parse_bool(val, &bool_val) != 0) {
                snprintf(errbuf, errlen, "Config line %d: invalid boolean '%s'", lineno, val);
                fclose(fp);
                return -1;
            }
            cfg->enable_jsonl_log = bool_val;
        } else {
            snprintf(errbuf, errlen, "Config line %d: unknown field '%s'", lineno, key);
            fclose(fp);
            return -1;
        }
    }

    int read_error = ferror(fp);
    fclose(fp);
    if (read_error) {
        snprintf(errbuf, errlen, "Cannot read config file '%s'", path);
        return -1;
    }
    return config_validate(cfg, errbuf, errlen);
}

const char *sim_scenario_to_string(SimScenario scenario) {
    switch (scenario) {
        case SIM_SCENARIO_NORMAL: return "normal";
        case SIM_SCENARIO_BANDWIDTH_SPIKE: return "bandwidth_spike";
        case SIM_SCENARIO_CONNECTION_BURST: return "connection_burst";
        case SIM_SCENARIO_UNUSUAL_DESTINATION: return "unusual_destination";
        case SIM_SCENARIO_UNUSUAL_PORT: return "unusual_port";
        case SIM_SCENARIO_MIXED: return "mixed";
        default: return "unknown";
    }
}

int sim_scenario_from_string(const char *str, SimScenario *out) {
    if (!str || !out) return -1;
    if (strcmp(str, "normal") == 0) { *out = SIM_SCENARIO_NORMAL; return 0; }
    if (strcmp(str, "bandwidth_spike") == 0) { *out = SIM_SCENARIO_BANDWIDTH_SPIKE; return 0; }
    if (strcmp(str, "connection_burst") == 0) { *out = SIM_SCENARIO_CONNECTION_BURST; return 0; }
    if (strcmp(str, "unusual_destination") == 0) { *out = SIM_SCENARIO_UNUSUAL_DESTINATION; return 0; }
    if (strcmp(str, "unusual_port") == 0) { *out = SIM_SCENARIO_UNUSUAL_PORT; return 0; }
    if (strcmp(str, "mixed") == 0) { *out = SIM_SCENARIO_MIXED; return 0; }
    return -1;
}

static int set_mode_checked(CliOptions *opts, AppMode next_mode, char *errbuf, size_t errlen) {
    if (opts->mode != APP_MODE_NONE && opts->mode != next_mode) {
        snprintf(errbuf, errlen, "Conflicting operational modes specified. Choose only one mode.");
        return -1;
    }
    opts->mode = next_mode;
    return 0;
}

int cli_parse_args(int argc, char *const argv[], CliOptions *opts, char *errbuf, size_t errlen) {
    if (!opts) return -1;
    memset(opts, 0, sizeof(*opts));
    opts->mode = APP_MODE_NONE;
    opts->scenario = SIM_SCENARIO_NORMAL;
    snprintf(opts->config_path, sizeof(opts->config_path), "config/anomaly_rules.conf");
    opts->duration_seconds = 15;
    opts->event_limit = 0; /* 0 = time-bounded */
    opts->seed = 1337u;

    static const struct option long_opts[] = {
        {"help",       no_argument,       NULL, 'h'},
        {"version",    no_argument,       NULL, 'V'},
        {"interfaces", no_argument,       NULL, 'l'},
        {"simulate",   required_argument, NULL, 's'},
        {"interface",  required_argument, NULL, 'i'},
        {"monitor",    no_argument,       NULL, 'm'},
        {"duration",   required_argument, NULL, 'd'},
        {"events",     required_argument, NULL, 'e'},
        {"seed",       required_argument, NULL, 'r'},
        {"config",     required_argument, NULL, 'c'},
        {"output",     required_argument, NULL, 'o'},
        {"report",     no_argument,       NULL, 'R'},
        {"export-csv", no_argument,       NULL, 'X'},
        {"no-tui",     no_argument,       NULL, 'n'},
        {"ascii",      no_argument,       NULL, 'a'},
        {"verbose",    no_argument,       NULL, 'v'},
        {NULL,         0,                 NULL,  0 }
    };

    /* Reset getopt for repeatable unit testing */
    optind = 1;
#ifdef __APPLE__
    optreset = 1;
#endif

    int ch;
    opterr = 0;
    while ((ch = getopt_long(argc, argv, "hVls:i:md:e:r:c:o:RXnav", long_opts, NULL)) != -1) {
        switch (ch) {
            case 'h':
                if (set_mode_checked(opts, APP_MODE_HELP, errbuf, errlen) != 0) return -1;
                break;
            case 'V':
                if (set_mode_checked(opts, APP_MODE_VERSION, errbuf, errlen) != 0) return -1;
                break;
            case 'l':
                if (set_mode_checked(opts, APP_MODE_LIST_INTERFACES, errbuf, errlen) != 0) return -1;
                break;
            case 's':
                if (set_mode_checked(opts, APP_MODE_SIMULATE, errbuf, errlen) != 0) return -1;
                if (sim_scenario_from_string(optarg, &opts->scenario) != 0) {
                    snprintf(errbuf, errlen,
                             "Unknown simulation scenario '%s'. Valid: normal, bandwidth_spike, connection_burst, unusual_destination, unusual_port, mixed",
                             optarg);
                    return -1;
                }
                break;
            case 'i':
                if (strlen(optarg) >= sizeof(opts->interface_name) || optarg[0] == '\0') {
                    snprintf(errbuf, errlen, "Invalid interface name");
                    return -1;
                }
                snprintf(opts->interface_name, sizeof(opts->interface_name), "%s", optarg);
                break;
            case 'm':
                if (set_mode_checked(opts, APP_MODE_MONITOR, errbuf, errlen) != 0) return -1;
                break;
            case 'd': {
                int dur = 0;
                if (parse_int_strict(optarg, &dur) != 0 || dur < 1 || dur > 86400) {
                    snprintf(errbuf, errlen, "Invalid --duration '%s' (must be 1..86400 seconds)", optarg);
                    return -1;
                }
                opts->duration_seconds = dur;
                break;
            }
            case 'e': {
                int ev = 0;
                if (parse_int_strict(optarg, &ev) != 0 || ev < 1 || ev > 1000000) {
                    snprintf(errbuf, errlen, "Invalid --events '%s' (must be 1..1000000)", optarg);
                    return -1;
                }
                opts->event_limit = ev;
                break;
            }
            case 'r': {
                errno = 0;
                char *end = NULL;
                unsigned long sd = strtoul(optarg, &end, 10);
                if (!isdigit((unsigned char)optarg[0]) || errno != 0 || end == optarg || *end != '\0' || sd > UINT32_MAX) {
                    snprintf(errbuf, errlen, "Invalid --seed '%s' (must be 0..4294967295)", optarg);
                    return -1;
                }
                opts->seed = (uint32_t)sd;
                opts->seed_provided = true;
                break;
            }
            case 'c':
                if (strlen(optarg) >= sizeof(opts->config_path) || optarg[0] == '\0') {
                    snprintf(errbuf, errlen, "Invalid --config path");
                    return -1;
                }
                snprintf(opts->config_path, sizeof(opts->config_path), "%s", optarg);
                break;
            case 'o':
                if (strlen(optarg) >= sizeof(opts->output_path) || optarg[0] == '\0') {
                    snprintf(errbuf, errlen, "Invalid --output path");
                    return -1;
                }
                snprintf(opts->output_path, sizeof(opts->output_path), "%s", optarg);
                break;
            case 'R':
                if (set_mode_checked(opts, APP_MODE_REPORT, errbuf, errlen) != 0) return -1;
                break;
            case 'X':
                if (set_mode_checked(opts, APP_MODE_EXPORT_CSV, errbuf, errlen) != 0) return -1;
                break;
            case 'n':
                opts->no_tui = true;
                break;
            case 'a':
                opts->ascii_only = true;
                break;
            case 'v':
                opts->verbose = true;
                break;
            case '?':
            default:
                snprintf(errbuf, errlen, "Unknown or incomplete CLI option '%s'. Try --help.",
                         (optind > 0 && optind <= argc && argv[optind - 1]) ? argv[optind - 1] : "?");
                return -1;
        }
    }

    if (optind < argc) {
        snprintf(errbuf, errlen, "Unexpected positional argument '%s'. Try --help.", argv[optind]);
        return -1;
    }

    if (opts->mode == APP_MODE_NONE) {
        opts->mode = APP_MODE_HELP;
    }

    if (opts->mode == APP_MODE_MONITOR && opts->interface_name[0] == '\0') {
        snprintf(errbuf, errlen,
                 "Live monitoring (--monitor) requires an explicit --interface <name>. Run --interfaces first.");
        return -1;
    }

    if (opts->mode == APP_MODE_SIMULATE && opts->interface_name[0] != '\0') {
        snprintf(errbuf, errlen,
                 "Cannot combine --simulate with --interface (simulation uses virtual interface simulated0).");
        return -1;
    }

    return 0;
}

void cli_print_version(void) {
    printf("WHOFi v%s — Who's Really on Your Network?\n", WHOFI_VERSION);
    printf("Defensive Network Intrusion & Anomaly Detection Simulator\n");
#ifdef HAVE_LIBPCAP
    printf("Capabilities: Simulation Mode [ENABLED], Live Capture (libpcap) [COMPILED]\n");
#else
    printf("Capabilities: Simulation Mode [ENABLED], Live Capture (libpcap) [NOT AVAILABLE]\n");
#endif
}

void cli_print_help(const char *prog_name) {
    const char *bin = (prog_name && *prog_name) ? prog_name : "whofi";
    printf("WHOFi v%s — Who's Really on Your Network?\n", WHOFI_VERSION);
    printf("Tagline: Wi-Fi kos makin lambat. Jangan-jangan ada yang sedang menjalankan NASA dari kamar sebelah.\n\n");
    printf("USAGE:\n");
    printf("  %s [OPTIONS]\n\n", bin);
    printf("MODES (choose one):\n");
    printf("  -h, --help                 Show this help message and exit\n");
    printf("  -V, --version              Show version and build capabilities\n");
    printf("  -l, --interfaces           Discover and list local network interfaces\n");
    printf("  -s, --simulate <scenario>  Run safe local traffic simulation\n");
    printf("                             Scenarios: normal, bandwidth_spike, connection_burst,\n");
    printf("                                        unusual_destination, unusual_port, mixed\n");
    printf("  -m, --monitor              Run live metadata monitoring (requires --interface)\n");
    printf("  -R, --report               Generate a session summary report from recent/simulated data\n");
    printf("  -X, --export-csv           Export session device & alert data to CSV\n\n");
    printf("OPTIONS:\n");
    printf("  -i, --interface <name>     Explicit network interface for --monitor (e.g. en0)\n");
    printf("  -d, --duration <sec>       Duration in seconds for simulate/monitor (default: 15)\n");
    printf("  -e, --events <count>       Stop after N synthetic events (simulation mode)\n");
    printf("  -r, --seed <num>           Deterministic PRNG seed for simulation (default: 1337)\n");
    printf("  -c, --config <path>        Rules config, or input JSONL for --report / --export-csv\n");
    printf("  -o, --output <path>        Session output directory, or report/CSV destination file\n");
    printf("  -n, --no-tui               Disable interactive ANSI dashboard (plain status output)\n");
    printf("  -a, --ascii                Force ASCII borders/bars instead of Unicode box drawing\n");
    printf("  -v, --verbose              Print detailed diagnostic output\n\n");
    printf("EXAMPLES:\n");
    printf("  %s --interfaces\n", bin);
    printf("  %s --simulate normal --duration 10\n", bin);
    printf("  %s --simulate bandwidth_spike --seed 42 --duration 20\n", bin);
    printf("  %s --simulate mixed --duration 30 --no-tui\n", bin);
    printf("  %s --interface en0 --monitor --duration 30\n", bin);
    printf("  %s --report\n", bin);
    printf("  %s --export-csv\n\n", bin);
    printf("PRIVACY & SAFETY:\n");
    printf("  WHOFi inspects packet metadata only (IPs, ports, protocols, lengths, TCP flags).\n");
    printf("  It stores packet metadata only and uses non-promiscuous capture,\n");
    printf("  and never transmits attack traffic.\n");
}
