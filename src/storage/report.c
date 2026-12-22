#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700 /* glibc declares strptime() only with this */
#endif
#include "analyzer.h"
#include "anomaly.h"
#include "device.h"
#include "report.h"
#include "statistics.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void format_bytes_human(uint64_t bytes, char *buf, size_t len) {
    if (!buf || len == 0) return;
    if (bytes >= 1073741824ULL) {
        snprintf(buf, len, "%.2f GB", (double)bytes / 1073741824.0);
    } else if (bytes >= 1048576ULL) {
        snprintf(buf, len, "%.2f MB", (double)bytes / 1048576.0);
    } else if (bytes >= 1024ULL) {
        snprintf(buf, len, "%.2f KB", (double)bytes / 1024.0);
    } else {
        snprintf(buf, len, "%llu B", (unsigned long long)bytes);
    }
}

void format_rate_human(double bps, char *buf, size_t len) {
    if (!buf || len == 0) return;
    if (bps >= 1048576.0) {
        snprintf(buf, len, "%.2f MB/s", bps / 1048576.0);
    } else if (bps >= 1024.0) {
        snprintf(buf, len, "%.2f KB/s", bps / 1024.0);
    } else {
        snprintf(buf, len, "%.0f B/s", bps);
    }
}

static void format_utc_str(time_t t, char *buf, size_t len) {
    if (t <= 0) {
        snprintf(buf, len, "-");
        return;
    }
    struct tm tm_utc;
    if (!gmtime_r(&t, &tm_utc) ||
        strftime(buf, len, "%Y-%m-%d %H:%M:%S UTC", &tm_utc) == 0) {
        snprintf(buf, len, "-");
    }
}

int report_print_summary(const AppContext *app, FILE *out) {
    if (!app || !out) return -1;

    ObservedDevice *top_devs = calloc(15, sizeof(ObservedDevice));
    AnomalyAlert *alerts = calloc(WHOFI_MAX_ALERTS, sizeof(AnomalyAlert));
    if (!top_devs || !alerts) {
        free(top_devs);
        free(alerts);
        return -1;
    }

    pthread_mutex_lock((pthread_mutex_t *)&app->state_mutex);

    TrafficStats stats_snap;
    memset(&stats_snap, 0, sizeof(stats_snap));
    if (app->traffic_stats) {
        stats_snap = *app->traffic_stats;
    }

    size_t dev_total = app->device_manager ? app->device_manager->count : 0;
    size_t dev_active = app->device_manager ? device_manager_count_active(app->device_manager) : 0;
    size_t dev_n = app->device_manager ? device_manager_get_top(app->device_manager, top_devs, 15) : 0;

    size_t alert_n = 0;
    uint64_t sev_counts[5] = {0};
    uint64_t suppressed = 0;
    if (app->anomaly_engine) {
        alert_n = anomaly_engine_get_recent(app->anomaly_engine, alerts, WHOFI_MAX_ALERTS);
        memcpy(sev_counts, app->anomaly_engine->severity_counts, sizeof(sev_counts));
        suppressed = app->anomaly_engine->total_suppressed;
    }

    uint64_t total_flows = app->connection_tracker ? app->connection_tracker->total_flows_created : 0;
    bool is_sim = app->is_simulation;
    char iface[WHOFI_IFNAME_MAX];
    snprintf(iface, sizeof(iface), "%s", app->active_interface[0] ? app->active_interface : "-");
    time_t t_start = app->session_start;
    time_t t_end = app->session_end ? app->session_end : time(NULL);

    pthread_mutex_unlock((pthread_mutex_t *)&app->state_mutex);

    char start_str[40], end_str[40], total_str[32], in_str[32], out_str[32], peak_str[32];
    format_utc_str(t_start, start_str, sizeof(start_str));
    format_utc_str(t_end, end_str, sizeof(end_str));
    format_bytes_human(stats_snap.total_bytes, total_str, sizeof(total_str));
    format_bytes_human(stats_snap.bytes_inbound, in_str, sizeof(in_str));
    format_bytes_human(stats_snap.bytes_outbound, out_str, sizeof(out_str));
    format_rate_human(stats_snap.peak_bps, peak_str, sizeof(peak_str));

    long dur = (t_end >= t_start && t_start > 0) ? (long)(t_end - t_start) : 0;

    fprintf(out, "========================================================================\n");
    fprintf(out, "               WHOFi — SESSION SUMMARY & ANOMALY REPORT                 \n");
    fprintf(out, "         Who's Really on Your Network? (Defensive Monitor v%s)       \n", WHOFI_VERSION);
    fprintf(out, "========================================================================\n\n");
    fprintf(out, "Data Source      : %s\n", is_sim ? "SIMULATION (synthetic local metadata)" : "LIVE CAPTURE (observed metadata)");
    fprintf(out, "Interface        : %s\n", iface);
    fprintf(out, "Session Start    : %s\n", start_str);
    fprintf(out, "Session End      : %s\n", end_str);
    fprintf(out, "Duration         : %ld seconds\n\n", dur);

    if (app->report_from_sampled_log) {
        fprintf(out, "Traffic, bandwidth and host totals reflect the sampled packet records in the JSONL log.\n\n");
    }
    fprintf(out, "--- TRAFFIC OVERVIEW ---\n");
    fprintf(out, "Packets Observed : %llu\n", (unsigned long long)stats_snap.total_packets);
    fprintf(out, "Total Traffic    : %s (%llu bytes)\n", total_str, (unsigned long long)stats_snap.total_bytes);
    fprintf(out, "Inbound / Out    : %s / %s\n", in_str, out_str);
    fprintf(out, "Peak Bandwidth   : %s\n", peak_str);
    fprintf(out, "Avg Packet Size  : %.1f bytes\n", stats_snap.avg_packet_size);
    if (!app->report_from_sampled_log) {
        fprintf(out, "Flows Observed   : %llu\n", (unsigned long long)total_flows);
        fprintf(out, "Dropped Events   : %llu\n", (unsigned long long)stats_snap.dropped_events);
    }
    fprintf(out, "Malformed/Trunc  : %llu / %llu\n\n",
            (unsigned long long)stats_snap.malformed_packets,
            (unsigned long long)stats_snap.truncated_packets);

    fprintf(out, "--- TOP PROTOCOLS ---\n");
    for (int p = 1; p < PROTO_COUNT; p++) {
        if (stats_snap.proto_packets[p] > 0) {
            char pb[32];
            format_bytes_human(stats_snap.proto_bytes[p], pb, sizeof(pb));
            fprintf(out, "  %-8s : %8llu packets | %s\n",
                    protocol_to_string((PacketProtocol)p),
                    (unsigned long long)stats_snap.proto_packets[p],
                    pb);
        }
    }
    fprintf(out, "\n");

    fprintf(out, "--- TOP OBSERVED HOSTS / IPs (%zu total, %zu active) ---\n", dev_total, dev_active);
    fprintf(out, "Note: Observed IP addresses do not guarantee 1:1 physical devices (NAT/DHCP/random MACs).\n");
    fprintf(out, "  %-18s %-17s %-7s %-10s %-12s %-8s\n",
            "IP ADDRESS", "MAC", "STATUS", "PACKETS", "BYTES", "TOP PROTO");
    for (size_t i = 0; i < dev_n; i++) {
        const ObservedDevice *d = &top_devs[i];
        char db[32];
        format_bytes_human(d->total_bytes, db, sizeof(db));
        fprintf(out, "  %-18s %-17s %-7s %-10llu %-12s %-8s\n",
                d->ip,
                d->has_mac ? d->mac : "-",
                device_status_to_string(d->status),
                (unsigned long long)d->total_packets,
                db,
                protocol_to_string(d->top_protocol));
    }
    fprintf(out, "\n");

    fprintf(out, "--- ANOMALY SUMMARY ---\n");
    fprintf(out, "Alerts Emitted   : INFO=%llu LOW=%llu MEDIUM=%llu HIGH=%llu CRITICAL=%llu",
            (unsigned long long)sev_counts[ALERT_INFO],
            (unsigned long long)sev_counts[ALERT_LOW],
            (unsigned long long)sev_counts[ALERT_MEDIUM],
            (unsigned long long)sev_counts[ALERT_HIGH],
            (unsigned long long)sev_counts[ALERT_CRITICAL]);
    if (!app->report_from_sampled_log) {
        fprintf(out, " (Suppressed=%llu)", (unsigned long long)suppressed);
    }
    fprintf(out, "\n\n");

    if (alert_n == 0) {
        fprintf(out, "  No suspicious anomalies flagged during this session.\n");
    } else {
        fprintf(out, "--- ALERT HISTORY (most recent first) ---\n");
        for (size_t i = 0; i < alert_n; i++) {
            const AnomalyAlert *a = &alerts[i];
            char atime[40];
            format_utc_str(a->timestamp, atime, sizeof(atime));
            fprintf(out, "  #%d [%s] %s (%s) src=%s -> %s (conf=%.0f%%, suppressed=%u)\n",
                    a->id,
                    alert_severity_to_string(a->severity),
                    a->category,
                    atime,
                    a->source_ip[0] ? a->source_ip : "-",
                    a->destination_ip[0] ? a->destination_ip : "-",
                    a->confidence * 100.0,
                    a->suppressed_count);
            fprintf(out, "      Reason: %s\n", a->description);
        }
    }
    fprintf(out, "\n========================================================================\n");

    free(top_devs);
    free(alerts);
    return ferror(out) ? -1 : 0;
}

int report_write_summary(const AppContext *app, const char *path, char *errbuf, size_t errlen) {
    if (!app || !path || path[0] == '\0') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Invalid arguments for report write");
        return -1;
    }
    FILE *fp = fopen(path, "w");
    if (!fp) {
        if (errbuf && errlen) {
            snprintf(errbuf, errlen, "Cannot open report file '%s': %s", path, strerror(errno));
        }
        return -1;
    }
    int err = report_print_summary(app, fp);
    if (fclose(fp) != 0) err = -1;
    if (err) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Error writing report '%s'", path);
        return -1;
    }
    return 0;
}

/* Lightweight JSON string field extractor for standalone --report / --export-csv */
static bool json_extract_str(const char *line, const char *key, char *out, size_t out_len) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(line, pat);
    if (!p) return false;
    p += strlen(pat);
    size_t idx = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && *(p + 1) != '\0') {
            p++;
        }
        if (idx + 1 < out_len) out[idx++] = *p;
        p++;
    }
    out[idx] = '\0';
    return *p == '"';
}

static bool json_extract_double(const char *line, const char *key, double *out) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(line, pat);
    if (!p) return false;
    p += strlen(pat);
    char *end = NULL;
    double v = strtod(p, &end);
    if (end == p || !isfinite(v) || (*end != ',' && *end != '}')) return false;
    *out = v;
    return true;
}

static time_t json_extract_timestamp(const char *line) {
    char iso[32];
    struct tm utc = {0};
    if (!json_extract_str(line, "timestamp", iso, sizeof(iso)) || strlen(iso) != 20) return 0;
    char *end = strptime(iso, "%Y-%m-%dT%H:%M:%SZ", &utc);
    if (!end || *end != '\0') return 0;
    time_t t = timegm(&utc);
    return t > 0 ? t : 0;
}

static bool json_extract_true(const char *line, const char *key) {
    char pattern[40];
    snprintf(pattern, sizeof(pattern), "\"%s\":true", key);
    return strstr(line, pattern) != NULL;
}

static PacketDirection direction_from_str(const char *s) {
    for (int i = DIR_INBOUND; i <= DIR_LOCAL; i++) {
        if (strcmp(s, direction_to_string((PacketDirection)i)) == 0) return (PacketDirection)i;
    }
    return DIR_UNKNOWN;
}

static AlertSeverity severity_from_str(const char *s) {
    if (strcmp(s, "CRITICAL") == 0) return ALERT_CRITICAL;
    if (strcmp(s, "HIGH") == 0) return ALERT_HIGH;
    if (strcmp(s, "MEDIUM") == 0) return ALERT_MEDIUM;
    if (strcmp(s, "LOW") == 0) return ALERT_LOW;
    return ALERT_INFO;
}

static PacketProtocol proto_from_str(const char *s) {
    for (int p = 1; p < PROTO_COUNT; p++) {
        if (strcmp(s, protocol_to_string((PacketProtocol)p)) == 0) {
            return (PacketProtocol)p;
        }
    }
    return PROTO_UNKNOWN;
}

/* Reads one line. A line longer than the buffer is consumed and returned empty. */
static bool read_record(FILE *fp, char *buf, size_t len) {
    size_t n = 0;
    int c;
    while ((c = getc(fp)) != EOF && c != '\n') {
        if (n < len) buf[n++] = (char)c;
    }
    buf[n < len ? n : 0] = '\0';
    return c != EOF || n > 0;
}

int report_from_jsonl_file(const char *jsonl_path,
                           const char *out_path,
                           bool export_csv,
                           char *errbuf,
                           size_t errlen) {
    if (!jsonl_path || jsonl_path[0] == '\0') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Invalid arguments for session report");
        return -1;
    }
    FILE *fp = fopen(jsonl_path, "r");
    if (!fp) {
        if (errbuf && errlen) {
            snprintf(errbuf, errlen,
                     "No session log found at '%s' (%s). Run --simulate or --monitor first.",
                     jsonl_path, strerror(errno));
        }
        return -1;
    }

    if (out_path && out_path[0]) {
        struct stat input, output;
        if (fstat(fileno(fp), &input) == 0 && stat(out_path, &output) == 0 &&
            input.st_dev == output.st_dev && input.st_ino == output.st_ino) {
            if (errbuf && errlen) snprintf(errbuf, errlen, "Output path refers to the input JSONL log");
            fclose(fp);
            return -1;
        }
    }

    AppContext tmp = {0};
    if (pthread_mutex_init(&tmp.state_mutex, NULL) != 0) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Cannot initialize report state");
        fclose(fp);
        return -1;
    }
    tmp.state_mutex_initialized = true;
    tmp.report_from_sampled_log = true;
    config_init_defaults(&tmp.config);
    tmp.device_manager = device_manager_create(tmp.config.device_active_seconds, tmp.config.device_recent_seconds);
    tmp.traffic_stats = stats_create(tmp.config.rolling_window_seconds, 0);
    tmp.anomaly_engine = anomaly_engine_create(&tmp.config);

    int rc = -1;
    char line[16384]; /* far above the longest record logger.c can write */
    if (!tmp.device_manager || !tmp.traffic_stats || !tmp.anomaly_engine) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Out of memory building report");
        goto cleanup;
    }

    bool found_records = false;
    time_t start = 0;
    time_t end = 0;
    while (read_record(fp, line, sizeof(line))) {
        char ev_type[64] = {0};
        if (!json_extract_str(line, "event_type", ev_type, sizeof(ev_type))) continue;
        bool packet = strcmp(ev_type, "PACKET_METADATA") == 0;
        bool alert = strcmp(ev_type, "ANOMALY_ALERT") == 0;
        bool session_start = strcmp(ev_type, "SESSION_START") == 0;
        bool session_end = strcmp(ev_type, "SESSION_END") == 0;
        if (!packet && !alert && !session_start && !session_end) continue;

        time_t timestamp = json_extract_timestamp(line);
        if (!timestamp) continue;
        found_records = true;
        if (!start || timestamp < start) start = timestamp;
        if (timestamp > end) end = timestamp;
        if (session_start && !tmp.session_start) tmp.session_start = timestamp;
        if (session_end) tmp.session_end = timestamp;

        char source[32] = {0};
        json_extract_str(line, "source", source, sizeof(source));
        if (strcmp(source, "SIMULATION") == 0) tmp.is_simulation = true;

        char iface[WHOFI_IFNAME_MAX] = {0};
        if (json_extract_str(line, "interface", iface, sizeof(iface)) && iface[0] && strcmp(iface, "-") != 0) {
            snprintf(tmp.active_interface, sizeof(tmp.active_interface), "%s", iface);
        }

        if (packet) {
            double bytes = 0.0;
            if (!json_extract_double(line, "bytes", &bytes) || bytes < 0 ||
                bytes > UINT32_MAX || floor(bytes) != bytes) continue;

            PacketEvent ev = {0};
            ev.timestamp_sec = timestamp;
            ev.packet_len = (uint32_t)bytes;
            ev.is_malformed = json_extract_true(line, "malformed");
            ev.is_truncated = json_extract_true(line, "truncated");
            json_extract_str(line, "src_ip", ev.src_ip, sizeof(ev.src_ip));
            json_extract_str(line, "dst_ip", ev.dst_ip, sizeof(ev.dst_ip));
            char field[32] = {0};
            json_extract_str(line, "protocol", field, sizeof(field));
            ev.protocol = proto_from_str(field);
            if (json_extract_str(line, "direction", field, sizeof(field))) {
                ev.direction = direction_from_str(field);
            }
            stats_record_packet(tmp.traffic_stats, &ev);
            device_manager_record_packet(tmp.device_manager, ev.src_ip, NULL, false,
                                         ev.protocol, ev.packet_len, ev.direction, timestamp);
        } else if (alert) {
            AnomalyEngine *engine = tmp.anomaly_engine;
            if (engine->alert_count == WHOFI_MAX_ALERTS) {
                memmove(engine->alerts, engine->alerts + 1,
                        (WHOFI_MAX_ALERTS - 1) * sizeof(*engine->alerts));
                engine->alert_count--;
            }
            AnomalyAlert *a = &engine->alerts[engine->alert_count++];
            memset(a, 0, sizeof(*a));
            double id = 0.0;
            json_extract_double(line, "id", &id);
            a->id = (id >= 1 && id <= INT_MAX && floor(id) == id) ? (int)id : 0;
            a->timestamp = timestamp;
            char severity[32] = {0};
            json_extract_str(line, "severity", severity, sizeof(severity));
            a->severity = severity_from_str(severity);
            json_extract_str(line, "category", a->category, sizeof(a->category));
            json_extract_str(line, "src_ip", a->source_ip, sizeof(a->source_ip));
            json_extract_str(line, "dst_ip", a->destination_ip, sizeof(a->destination_ip));
            json_extract_str(line, "description", a->description, sizeof(a->description));
            json_extract_double(line, "observed_value", &a->observed_value);
            json_extract_double(line, "threshold_value", &a->threshold_value);
            json_extract_double(line, "confidence", &a->confidence);
            a->is_simulation = tmp.is_simulation;
            engine->severity_counts[a->severity]++;
        }
    }

    if (ferror(fp) || !feof(fp) || !found_records) {
        if (errbuf && errlen) {
            snprintf(errbuf, errlen, "Cannot read session records from '%s'", jsonl_path);
        }
        goto cleanup;
    }

    if (!tmp.session_start) tmp.session_start = start;
    if (!tmp.session_end) tmp.session_end = end;
    device_manager_refresh_statuses(tmp.device_manager, tmp.session_end);

    if (export_csv) {
        rc = report_export_csv(&tmp, out_path, errbuf, errlen);
    } else if (out_path && out_path[0]) {
        rc = report_write_summary(&tmp, out_path, errbuf, errlen);
    } else {
        rc = report_print_summary(&tmp, stdout);
        if (fflush(stdout) != 0) rc = -1;
        if (rc != 0 && errbuf && errlen) snprintf(errbuf, errlen, "Cannot write summary");
    }

cleanup:
    fclose(fp);
    app_destroy(&tmp);
    return rc;
}
