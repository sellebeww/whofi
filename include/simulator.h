#ifndef WHOFI_SIMULATOR_H
#define WHOFI_SIMULATOR_H

#include "app.h"
#include "config.h"
#include "packet.h"

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

typedef struct {
    AppContext *app;
    SimScenario scenario;
    uint32_t rng_state;
    int duration_seconds;
    int event_limit;
    int interval_ms;
    uint64_t generated_events;
    time_t base_time;
    int current_sim_second;
    bool paused;
    bool running;
    bool thread_started;
    pthread_t thread;
    pthread_mutex_t ctrl_mutex;
    pthread_cond_t ctrl_cond;
} SimulatorContext;

int simulator_init(SimulatorContext *sim,
                    AppContext *app,
                    SimScenario scenario,
                    uint32_t seed,
                    int duration_seconds,
                    int event_limit);

void simulator_destroy(SimulatorContext *sim);

int simulator_start(SimulatorContext *sim);
void simulator_pause(SimulatorContext *sim);
void simulator_resume(SimulatorContext *sim);
bool simulator_is_paused(SimulatorContext *sim);
void simulator_stop(SimulatorContext *sim);

/**
 * Deterministic PRNG helper (xorshift32, never returns 0 state).
 */
uint32_t sim_rand_next(uint32_t *state);

/**
 * Generate events for a single simulated second `sim_sec` at timestamp `ts_sec`,
 * pushing them into `app->ring_buffer`. Returns number of events pushed.
 */
int simulator_generate_second(SimulatorContext *sim, time_t ts_sec, int sim_sec);

/**
 * Generate a single synthetic PacketEvent using generator primitives.
 */
void sim_build_packet_event(PacketEvent *ev,
                            time_t ts_sec,
                            uint32_t ts_offset_ms,
                            const char *src_ip,
                            const char *dst_ip,
                            const char *src_mac,
                            uint16_t src_port,
                            uint16_t dst_port,
                            PacketProtocol l4,
                            uint32_t pkt_len,
                            uint8_t tcp_flags,
                            PacketDirection dir);

#endif /* WHOFI_SIMULATOR_H */
