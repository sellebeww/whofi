#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#elif !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif

#include "capture.h"
#include "packet.h"
#include "ring_buffer.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef HAVE_LIBPCAP
#include <pcap.h>
#endif

bool capture_is_compiled_in(void) {
#ifdef HAVE_LIBPCAP
    return true;
#else
    return false;
#endif
}

#ifdef HAVE_LIBPCAP
static int map_pcap_dlt(int pcap_dlt) {
    switch (pcap_dlt) {
        case DLT_EN10MB:
            return DLT_TYPE_ETHERNET;
        case DLT_NULL:
#ifdef DLT_LOOP
        case DLT_LOOP:
#endif
            return DLT_TYPE_NULL;
        case DLT_RAW:
            return DLT_TYPE_RAW;
        default:
            return -1;
    }
}

static void pcap_packet_cb(u_char *user, const struct pcap_pkthdr *hdr, const u_char *bytes) {
    CaptureContext *cap = (CaptureContext *)user;
    if (!cap || !cap->app || !cap->app->ring_buffer || !hdr || !bytes) return;

    uint64_t ts_ms = (uint64_t)hdr->ts.tv_sec * 1000ULL + (uint64_t)(hdr->ts.tv_usec / 1000);
    PacketEvent ev;
    if (packet_parse_link(bytes,
                          hdr->caplen,
                          hdr->len,
                          cap->dlt_type,
                          cap->iface.name,
                          cap->iface.has_ipv4 ? cap->iface.ipv4 : NULL,
                          cap->iface.has_ipv6 ? cap->iface.ipv6 : NULL,
                          ts_ms,
                          &ev) == 0) {
        ring_buffer_push(cap->app->ring_buffer, &ev);
        cap->packets_captured++;
    }
}

static void *capture_thread_fn(void *arg) {
    CaptureContext *cap = (CaptureContext *)arg;
    pcap_t *handle = (pcap_t *)cap->pcap_handle;
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        snprintf(cap->error_message, sizeof(cap->error_message), "Cannot read capture clock");
        app_request_stop(cap->app);
        return NULL;
    }

    while (cap->running && !app_should_stop(cap->app)) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            snprintf(cap->error_message, sizeof(cap->error_message), "Cannot read capture clock");
            break;
        }
        time_t elapsed = now.tv_sec - start.tv_sec - (now.tv_nsec < start.tv_nsec);
        if (cap->duration_seconds > 0 && elapsed >= cap->duration_seconds) break;
        int rc = pcap_dispatch(handle, 64, pcap_packet_cb, (u_char *)cap);
        if (rc == -1) {
            snprintf(cap->error_message, sizeof(cap->error_message),
                     "pcap_dispatch error: %s", pcap_geterr(handle));
            break;
        } else if (rc == -2) {
            break;
        } else if (rc == 0) {
            const struct timespec idle = {0, 20000000L};
            nanosleep(&idle, NULL);
        }
    }

    struct pcap_stat ps;
    if (pcap_stats(handle, &ps) == 0) {
        cap->packets_dropped_kernel = ps.ps_drop;
    }

    cap->running = false;
    app_request_stop(cap->app);
    return NULL;
}
#endif

int capture_init(CaptureContext *cap,
                 AppContext *app,
                 const InterfaceInfo *iface,
                 int duration_seconds,
                 char *errbuf,
                 size_t errlen) {
    if (!cap || !app || !iface) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Invalid capture arguments");
        return -1;
    }
    memset(cap, 0, sizeof(*cap));
    atomic_init(&cap->running, false);
    cap->app = app;
    cap->iface = *iface;
    cap->duration_seconds = duration_seconds;

#ifdef HAVE_LIBPCAP
    char pcap_err[PCAP_ERRBUF_SIZE];
    pcap_err[0] = '\0';

    pcap_t *handle = pcap_create(iface->name, pcap_err);
    if (!handle) {
        snprintf(errbuf, errlen, "pcap_create('%s') failed: %s", iface->name, pcap_err);
        return -1;
    }

    /* Privacy & Safety: metadata-only snaplen (128B), non-promiscuous mode by default */
    pcap_set_snaplen(handle, 128);
    pcap_set_promisc(handle, 0);
    pcap_set_timeout(handle, 200);

    int rc = pcap_activate(handle);
    if (rc < 0) {
        if (rc == PCAP_ERROR_PERM_DENIED) {
            snprintf(errbuf, errlen,
                     "Permission denied capturing on '%s' (%s). Try running with capture privileges (e.g. ChmodBPF / sudo) or use --simulate.",
                     iface->name, pcap_geterr(handle));
        } else {
            snprintf(errbuf, errlen,
                     "Cannot activate capture on '%s': %s. Use --simulate for safe local simulation.",
                     iface->name, pcap_geterr(handle));
        }
        pcap_close(handle);
        return -1;
    }

    int link_type = pcap_datalink(handle);
    cap->dlt_type = map_pcap_dlt(link_type);
    if (cap->dlt_type < 0) {
        snprintf(errbuf, errlen, "Unsupported data-link type %d on '%s'", link_type, iface->name);
        pcap_close(handle);
        return -1;
    }

    /* Use non-blocking dispatch so idle interfaces honor stop and duration. */
    if (pcap_setnonblock(handle, 1, pcap_err) != 0) {
        snprintf(errbuf, errlen, "Cannot configure non-blocking capture: %s", pcap_err);
        pcap_close(handle);
        return -1;
    }

    struct bpf_program filter;
    if (pcap_compile(handle, &filter, "ip or ip6 or arp", 1, PCAP_NETMASK_UNKNOWN) != 0) {
        snprintf(errbuf, errlen, "Cannot compile capture filter: %s", pcap_geterr(handle));
        pcap_close(handle);
        return -1;
    }
    rc = pcap_setfilter(handle, &filter);
    pcap_freecode(&filter);
    if (rc != 0) {
        snprintf(errbuf, errlen, "Cannot install capture filter: %s", pcap_geterr(handle));
        pcap_close(handle);
        return -1;
    }

    cap->pcap_handle = handle;
    return 0;
#else
    snprintf(errbuf, errlen,
             "Live packet capture is unavailable (libpcap was not found at build time). Use --simulate <scenario>.");
    return -1;
#endif
}

int capture_start(CaptureContext *cap) {
    if (!cap) return -1;
#ifdef HAVE_LIBPCAP
    if (!cap->pcap_handle) return -1;
    cap->running = true;
    if (pthread_create(&cap->thread, NULL, capture_thread_fn, cap) != 0) {
        cap->running = false;
        return -1;
    }
    cap->thread_started = true;
    return 0;
#else
    return -1;
#endif
}

void capture_stop(CaptureContext *cap) {
    if (!cap) return;
    cap->running = false;
#ifdef HAVE_LIBPCAP
    if (cap->pcap_handle) {
        pcap_breakloop((pcap_t *)cap->pcap_handle);
    }
#endif
    if (cap->thread_started) {
        pthread_join(cap->thread, NULL);
        cap->thread_started = false;
    }
}

void capture_destroy(CaptureContext *cap) {
    if (!cap) return;
#ifdef HAVE_LIBPCAP
    if (cap->pcap_handle) {
        pcap_close((pcap_t *)cap->pcap_handle);
        cap->pcap_handle = NULL;
    }
#endif
}
