#define _POSIX_C_SOURCE 200809L
#include "anomaly.h"
#include "device.h"
#include "report.h"
#include "statistics.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void csv_write_field(FILE *fp, const char *s) {
    if (!fp) return;
    if (!s) {
        fputs("\"\"", fp);
        return;
    }
    bool needs_quote = false;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p == ',' || *p == '"' || *p == '\n' || *p == '\r') {
            needs_quote = true;
            break;
        }
    }
    if (!needs_quote) {
        fputs(s, fp);
        return;
    }
    fputc('"', fp);
    for (const char *p = s; *p != '\0'; p++) {
        if (*p == '"') fputc('"', fp);
        fputc(*p, fp);
    }
    fputc('"', fp);
}

static void format_utc_time(time_t t, char *buf, size_t len) {
    struct tm tm_utc;
    if (t <= 0) {
        snprintf(buf, len, "-");
        return;
    }
    if (!gmtime_r(&t, &tm_utc) ||
        strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0) {
        snprintf(buf, len, "-");
    }
}

int report_export_csv(const AppContext *app, const char *path, char *errbuf, size_t errlen) {
    if (!app || !path || path[0] == '\0') {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Invalid arguments for CSV export");
        return -1;
    }

    /* Take thread-safe snapshot under mutex */
    ObservedDevice *devices = calloc(WHOFI_MAX_DEVICES, sizeof(ObservedDevice));
    AnomalyAlert *alerts = calloc(WHOFI_MAX_ALERTS, sizeof(AnomalyAlert));
    size_t dev_count = 0;
    size_t alert_count = 0;
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    double peak_bps = 0.0;
    bool is_sim = app->is_simulation;
    char iface[WHOFI_IFNAME_MAX];
    snprintf(iface, sizeof(iface), "%s", app->active_interface);
    time_t s_start = app->session_start;

    if (!devices || !alerts) {
        free(devices);
        free(alerts);
        if (errbuf && errlen) snprintf(errbuf, errlen, "Out of memory during CSV export");
        return -1;
    }

    pthread_mutex_lock((pthread_mutex_t *)&app->state_mutex);
    if (app->device_manager) {
        dev_count = device_manager_get_top(app->device_manager, devices, WHOFI_MAX_DEVICES);
    }
    if (app->anomaly_engine) {
        alert_count = anomaly_engine_get_recent(app->anomaly_engine, alerts, WHOFI_MAX_ALERTS);
    }
    if (app->traffic_stats) {
        total_packets = app->traffic_stats->total_packets;
        total_bytes = app->traffic_stats->total_bytes;
        peak_bps = app->traffic_stats->peak_bps;
    }
    pthread_mutex_unlock((pthread_mutex_t *)&app->state_mutex);

    FILE *fp = fopen(path, "w");
    if (!fp) {
        free(devices);
        free(alerts);
        if (errbuf && errlen) {
            snprintf(errbuf, errlen, "Cannot open CSV file '%s': %s", path, strerror(errno));
        }
        return -1;
    }

    fprintf(fp, "RECORD_TYPE,TIMESTAMP,SOURCE_IP,DEST_IP,MAC,PROTOCOL_OR_CATEGORY,STATUS_OR_SEVERITY,PACKETS_OR_OBSERVED,BYTES_OR_THRESHOLD,DESCRIPTION\n");

    char ts_buf[32];
    format_utc_time(s_start, ts_buf, sizeof(ts_buf));
    char desc_buf[256];
    snprintf(desc_buf, sizeof(desc_buf), "Mode=%s Interface=%s PeakBps=%.2f%s",
             is_sim ? "SIMULATION" : "LIVE_MONITORING",
             iface[0] ? iface : "-",
             peak_bps, app->report_from_sampled_log ? " PacketRecords=sampled" : "");

    fprintf(fp, "SESSION_SUMMARY,");
    csv_write_field(fp, ts_buf);
    fprintf(fp, ",-,-,-,WHOFI,");
    csv_write_field(fp, is_sim ? "SIMULATION" : "LIVE");
    fprintf(fp, ",%llu,%llu,",
            (unsigned long long)total_packets,
            (unsigned long long)total_bytes);
    csv_write_field(fp, desc_buf);
    fputc('\n', fp);

    for (size_t i = 0; i < dev_count; i++) {
        const ObservedDevice *d = &devices[i];
        format_utc_time(d->last_seen, ts_buf, sizeof(ts_buf));
        char dev_desc[128];
        snprintf(dev_desc, sizeof(dev_desc), "ObservedIP connections=%u (not guaranteed physical device)",
                 d->observed_connections);

        fprintf(fp, "DEVICE,");
        csv_write_field(fp, ts_buf);
        fputc(',', fp);
        csv_write_field(fp, d->ip);
        fprintf(fp, ",-,");
        csv_write_field(fp, d->has_mac ? d->mac : "-");
        fputc(',', fp);
        csv_write_field(fp, protocol_to_string(d->top_protocol));
        fputc(',', fp);
        csv_write_field(fp, device_status_to_string(d->status));
        fprintf(fp, ",%llu,%llu,",
                (unsigned long long)d->total_packets,
                (unsigned long long)d->total_bytes);
        csv_write_field(fp, dev_desc);
        fputc('\n', fp);
    }

    for (size_t i = 0; i < alert_count; i++) {
        const AnomalyAlert *a = &alerts[i];
        format_utc_time(a->timestamp, ts_buf, sizeof(ts_buf));
        fprintf(fp, "ALERT,");
        csv_write_field(fp, ts_buf);
        fputc(',', fp);
        csv_write_field(fp, a->source_ip[0] ? a->source_ip : "-");
        fputc(',', fp);
        csv_write_field(fp, a->destination_ip[0] ? a->destination_ip : "-");
        fprintf(fp, ",-,");
        csv_write_field(fp, a->category);
        fputc(',', fp);
        csv_write_field(fp, alert_severity_to_string(a->severity));
        fprintf(fp, ",%.2f,%.2f,", a->observed_value, a->threshold_value);
        csv_write_field(fp, a->description);
        fputc('\n', fp);
    }

    int write_err = ferror(fp);
    if (fclose(fp) != 0) write_err = 1;
    free(devices);
    free(alerts);

    if (write_err) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Error writing CSV file '%s'", path);
        return -1;
    }
    return 0;
}
