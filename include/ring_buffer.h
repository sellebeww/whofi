#ifndef WHOFI_RING_BUFFER_H
#define WHOFI_RING_BUFFER_H

#include "packet.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    size_t capacity;
    size_t count;
    size_t head;
    size_t tail;
    uint64_t total_pushed;
    uint64_t total_popped;
    uint64_t dropped_events;
    bool closed;
} RingBufferStats;

typedef struct RingBuffer {
    PacketEvent *items;
    size_t capacity;
    size_t count;
    size_t head;
    size_t tail;
    uint64_t total_pushed;
    uint64_t total_popped;
    uint64_t dropped_events;
    bool closed;
    pthread_mutex_t mutex;
    pthread_cond_t not_empty;
} RingBuffer;

RingBuffer *ring_buffer_create(size_t capacity);
void ring_buffer_destroy(RingBuffer *rb);

/**
 * Push a PacketEvent using drop-newest policy when full.
 * Returns 0 on success, -1 if buffer is full (increments dropped_events) or closed.
 */
int ring_buffer_push(RingBuffer *rb, const PacketEvent *ev);

/**
 * Pop next PacketEvent, blocking until available or closed.
 * Returns 0 on success, 1 if closed and empty, -1 on error.
 */
int ring_buffer_pop(RingBuffer *rb, PacketEvent *out);

/**
 * Pop next PacketEvent with a timeout in milliseconds.
 * Returns 0 on success, 1 if closed and empty, 2 on timeout, -1 on error.
 */
int ring_buffer_pop_timed(RingBuffer *rb, PacketEvent *out, int timeout_ms);

/**
 * Try to pop without blocking.
 * Returns 0 on success, 1 if empty/closed.
 */
int ring_buffer_try_pop(RingBuffer *rb, PacketEvent *out);

/**
 * Signal all waiting consumers to drain remaining items and exit.
 */
void ring_buffer_close(RingBuffer *rb);

void ring_buffer_get_stats(RingBuffer *rb, RingBufferStats *out);

#endif /* WHOFI_RING_BUFFER_H */
