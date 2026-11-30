#define _POSIX_C_SOURCE 200809L
#include "ring_buffer.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

RingBuffer *ring_buffer_create(size_t capacity) {
    if (capacity == 0) return NULL;
    RingBuffer *rb = calloc(1, sizeof(RingBuffer));
    if (!rb) return NULL;

    rb->items = calloc(capacity, sizeof(PacketEvent));
    if (!rb->items) {
        free(rb);
        return NULL;
    }

    rb->capacity = capacity;
    if (pthread_mutex_init(&rb->mutex, NULL) != 0) {
        free(rb->items);
        free(rb);
        return NULL;
    }
    if (pthread_cond_init(&rb->not_empty, NULL) != 0) {
        pthread_mutex_destroy(&rb->mutex);
        free(rb->items);
        free(rb);
        return NULL;
    }
    return rb;
}

void ring_buffer_destroy(RingBuffer *rb) {
    if (!rb) return;
    pthread_cond_destroy(&rb->not_empty);
    pthread_mutex_destroy(&rb->mutex);
    free(rb->items);
    free(rb);
}

int ring_buffer_push(RingBuffer *rb, const PacketEvent *ev) {
    if (!rb || !ev) return -1;

    pthread_mutex_lock(&rb->mutex);
    if (rb->closed) {
        pthread_mutex_unlock(&rb->mutex);
        return -1;
    }
    if (rb->count >= rb->capacity) {
        /* Drop-newest policy under backpressure */
        rb->dropped_events++;
        pthread_mutex_unlock(&rb->mutex);
        return -1;
    }

    rb->items[rb->head] = *ev;
    rb->head = (rb->head + 1) % rb->capacity;
    rb->count++;
    rb->total_pushed++;
    pthread_cond_signal(&rb->not_empty);
    pthread_mutex_unlock(&rb->mutex);
    return 0;
}

int ring_buffer_pop(RingBuffer *rb, PacketEvent *out) {
    if (!rb || !out) return -1;

    pthread_mutex_lock(&rb->mutex);
    while (rb->count == 0 && !rb->closed) {
        pthread_cond_wait(&rb->not_empty, &rb->mutex);
    }
    if (rb->count == 0 && rb->closed) {
        pthread_mutex_unlock(&rb->mutex);
        return 1;
    }

    *out = rb->items[rb->tail];
    rb->tail = (rb->tail + 1) % rb->capacity;
    rb->count--;
    rb->total_popped++;
    pthread_mutex_unlock(&rb->mutex);
    return 0;
}

int ring_buffer_pop_timed(RingBuffer *rb, PacketEvent *out, int timeout_ms) {
    if (!rb || !out) return -1;
    if (timeout_ms <= 0) {
        return ring_buffer_try_pop(rb, out);
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&rb->mutex);
    while (rb->count == 0 && !rb->closed) {
        int rc = pthread_cond_timedwait(&rb->not_empty, &rb->mutex, &ts);
        if (rc == ETIMEDOUT) {
            break;
        }
    }
    if (rb->count == 0) {
        int closed = rb->closed ? 1 : 2;
        pthread_mutex_unlock(&rb->mutex);
        return closed;
    }

    *out = rb->items[rb->tail];
    rb->tail = (rb->tail + 1) % rb->capacity;
    rb->count--;
    rb->total_popped++;
    pthread_mutex_unlock(&rb->mutex);
    return 0;
}

int ring_buffer_try_pop(RingBuffer *rb, PacketEvent *out) {
    if (!rb || !out) return -1;

    pthread_mutex_lock(&rb->mutex);
    if (rb->count == 0) {
        pthread_mutex_unlock(&rb->mutex);
        return 1;
    }
    *out = rb->items[rb->tail];
    rb->tail = (rb->tail + 1) % rb->capacity;
    rb->count--;
    rb->total_popped++;
    pthread_mutex_unlock(&rb->mutex);
    return 0;
}

void ring_buffer_close(RingBuffer *rb) {
    if (!rb) return;
    pthread_mutex_lock(&rb->mutex);
    rb->closed = true;
    pthread_cond_broadcast(&rb->not_empty);
    pthread_mutex_unlock(&rb->mutex);
}

void ring_buffer_get_stats(RingBuffer *rb, RingBufferStats *out) {
    if (!rb || !out) return;
    pthread_mutex_lock(&rb->mutex);
    out->capacity = rb->capacity;
    out->count = rb->count;
    out->head = rb->head;
    out->tail = rb->tail;
    out->total_pushed = rb->total_pushed;
    out->total_popped = rb->total_popped;
    out->dropped_events = rb->dropped_events;
    out->closed = rb->closed;
    pthread_mutex_unlock(&rb->mutex);
}
