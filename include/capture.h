#ifndef WHOFI_CAPTURE_H
#define WHOFI_CAPTURE_H

#include "app.h"
#include "network.h"

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct CaptureContext {
    AppContext *app;
    InterfaceInfo iface;
    int duration_seconds;
    int dlt_type;
    uint64_t packets_captured;
    uint64_t packets_dropped_kernel;
    char error_message[256];
    atomic_bool running;
    bool thread_started;
    pthread_t thread;
    void *pcap_handle; /* Opaque pcap_t* when HAVE_LIBPCAP is enabled */
} CaptureContext;

bool capture_is_compiled_in(void);

int capture_init(CaptureContext *cap,
                 AppContext *app,
                 const InterfaceInfo *iface,
                 int duration_seconds,
                 char *errbuf,
                 size_t errlen);

int capture_start(CaptureContext *cap);
void capture_stop(CaptureContext *cap);
void capture_destroy(CaptureContext *cap);

#endif /* WHOFI_CAPTURE_H */
