#define _POSIX_C_SOURCE 200809L
#include "logger.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void json_write_escaped(FILE *fp, const char *s) {
    if (!fp) return;
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
            unsigned char c = *p;
            switch (c) {
                case '"':  fputs("\\\"", fp); break;
                case '\\': fputs("\\\\", fp); break;
                case '\b': fputs("\\b", fp); break;
                case '\f': fputs("\\f", fp); break;
                case '\n': fputs("\\n", fp); break;
                case '\r': fputs("\\r", fp); break;
                case '\t': fputs("\\t", fp); break;
                default:
                    if (c < 0x20) {
                        fprintf(fp, "\\u%04x", (unsigned int)c);
                    } else {
                        fputc((int)c, fp);
                    }
                    break;
            }
        }
    }
    fputc('"', fp);
}

static void format_iso_utc(time_t t, char *buf, size_t len) {
    struct tm tm_utc;
    if (t <= 0) t = time(NULL);
    gmtime_r(&t, &tm_utc);
    strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
}

JsonlLogger *logger_open(const char *path) {
    if (!path || path[0] == '\0') return NULL;
    JsonlLogger *logger = calloc(1, sizeof(JsonlLogger));
    if (!logger) return NULL;
    int mutex_error = pthread_mutex_init(&logger->mutex, NULL);
    if (mutex_error != 0) {
        free(logger);
        errno = mutex_error;
        return NULL;
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    FILE *fp = fd >= 0 ? fdopen(fd, "w") : NULL;
    if (!fp) {
        int saved_error = errno;
        if (fd >= 0) {
            close(fd);
            unlink(path);
        }
        pthread_mutex_destroy(&logger->mutex);
        free(logger);
        errno = saved_error;
        return NULL;
    }

    logger->fp = fp;
    snprintf(logger->path, sizeof(logger->path), "%s", path);
    logger->is_open = true;
    return logger;
}

int logger_close(JsonlLogger *logger) {
    if (!logger) return -1;
    int rc = logger->write_failed ? -1 : 0;
    if (fclose(logger->fp) != 0) rc = -1;
    pthread_mutex_destroy(&logger->mutex);
    free(logger);
    return rc;
}

static int finish_record(JsonlLogger *logger, bool flush) {
    if ((flush && fflush(logger->fp) != 0) || ferror(logger->fp)) {
        logger->write_failed = true;
    }
    int rc = logger->write_failed ? -1 : 0;
    pthread_mutex_unlock(&logger->mutex);
    return rc;
}

int logger_log_packet_metadata(JsonlLogger *logger, const PacketEvent *ev) {
    if (!logger || !ev) return -1;
    pthread_mutex_lock(&logger->mutex);
    if (!logger->is_open || !logger->fp) {
        pthread_mutex_unlock(&logger->mutex);
        return -1;
    }

    char iso[32];
    format_iso_utc(ev->timestamp_sec, iso, sizeof(iso));
    char flags[16];
    tcp_flags_to_string(ev->tcp_flags, flags, sizeof(flags));

    fprintf(logger->fp, "{\"timestamp\":");
    json_write_escaped(logger->fp, iso);
    fprintf(logger->fp, ",\"event_type\":\"PACKET_METADATA\",\"source\":");
    json_write_escaped(logger->fp, ev->is_simulation ? "SIMULATION" : "LIVE_CAPTURE");
    fprintf(logger->fp, ",\"interface\":");
    json_write_escaped(logger->fp, ev->interface_name);
    fprintf(logger->fp, ",\"src_ip\":");
    json_write_escaped(logger->fp, ev->src_ip);
    fprintf(logger->fp, ",\"dst_ip\":");
    json_write_escaped(logger->fp, ev->dst_ip);
    fprintf(logger->fp, ",\"src_port\":%u,\"dst_port\":%u,\"protocol\":",
            ev->src_port, ev->dst_port);
    json_write_escaped(logger->fp, protocol_to_string(ev->protocol));
    fprintf(logger->fp, ",\"bytes\":%u,\"tcp_flags\":", ev->packet_len);
    json_write_escaped(logger->fp, flags);
    fprintf(logger->fp, ",\"direction\":");
    json_write_escaped(logger->fp, direction_to_string(ev->direction));
    fprintf(logger->fp, ",\"malformed\":%s,\"truncated\":%s}\n",
            ev->is_malformed ? "true" : "false", ev->is_truncated ? "true" : "false");

    logger->events_logged++;
    return finish_record(logger, logger->events_logged % 50 == 0);
}

int logger_log_alert(JsonlLogger *logger, const AnomalyAlert *alert) {
    if (!logger || !alert) return -1;
    pthread_mutex_lock(&logger->mutex);
    if (!logger->is_open || !logger->fp) {
        pthread_mutex_unlock(&logger->mutex);
        return -1;
    }

    char iso[32];
    format_iso_utc(alert->timestamp, iso, sizeof(iso));

    fprintf(logger->fp, "{\"timestamp\":");
    json_write_escaped(logger->fp, iso);
    fprintf(logger->fp, ",\"event_type\":\"ANOMALY_ALERT\",\"id\":%d,\"source\":", alert->id);
    json_write_escaped(logger->fp, alert->is_simulation ? "SIMULATION" : "LIVE_CAPTURE");
    fprintf(logger->fp, ",\"severity\":");
    json_write_escaped(logger->fp, alert_severity_to_string(alert->severity));
    fprintf(logger->fp, ",\"category\":");
    json_write_escaped(logger->fp, alert->category);
    fprintf(logger->fp, ",\"src_ip\":");
    json_write_escaped(logger->fp, alert->source_ip);
    fprintf(logger->fp, ",\"dst_ip\":");
    json_write_escaped(logger->fp, alert->destination_ip);
    fprintf(logger->fp, ",\"observed_value\":%.2f,\"threshold_value\":%.2f,\"confidence\":%.2f,\"description\":",
            alert->observed_value, alert->threshold_value, alert->confidence);
    json_write_escaped(logger->fp, alert->description);
    fprintf(logger->fp, "}\n");
    logger->alerts_logged++;
    return finish_record(logger, true);
}

int logger_log_session_marker(JsonlLogger *logger,
                              const char *event_type,
                              const char *mode,
                              const char *iface,
                              const char *description) {
    if (!logger) return -1;
    pthread_mutex_lock(&logger->mutex);
    if (!logger->is_open || !logger->fp) {
        pthread_mutex_unlock(&logger->mutex);
        return -1;
    }

    char iso[32];
    format_iso_utc(time(NULL), iso, sizeof(iso));

    fprintf(logger->fp, "{\"timestamp\":");
    json_write_escaped(logger->fp, iso);
    fprintf(logger->fp, ",\"event_type\":");
    json_write_escaped(logger->fp, event_type ? event_type : "SESSION");
    fprintf(logger->fp, ",\"source\":");
    json_write_escaped(logger->fp, mode ? mode : "WHOFI");
    fprintf(logger->fp, ",\"interface\":");
    json_write_escaped(logger->fp, iface ? iface : "-");
    fprintf(logger->fp, ",\"description\":");
    json_write_escaped(logger->fp, description ? description : "");
    fprintf(logger->fp, "}\n");
    return finish_record(logger, true);
}
