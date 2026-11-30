#define _POSIX_C_SOURCE 200809L
#include "simulator.h"
#include "ring_buffer.h"

#include <string.h>
#include <time.h>

static void sleep_ms(int ms) {
    if (ms <= 0) return;
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

int simulator_init(SimulatorContext *sim,
                    AppContext *app,
                    SimScenario scenario,
                    uint32_t seed,
                    int duration_seconds,
                    int event_limit) {
    if (!sim || !app) return -1;
    memset(sim, 0, sizeof(*sim));
    sim->app = app;
    sim->scenario = scenario;
    sim->rng_state = seed;
    sim->duration_seconds = (duration_seconds > 0) ? duration_seconds : 15;
    sim->event_limit = event_limit;
    sim->interval_ms = 250; /* Check pause/stop every 250ms, generate once per second */
    sim->base_time = time(NULL);
    if (pthread_mutex_init(&sim->ctrl_mutex, NULL) != 0) return -1;
    if (pthread_cond_init(&sim->ctrl_cond, NULL) != 0) {
        pthread_mutex_destroy(&sim->ctrl_mutex);
        return -1;
    }
    return 0;
}

void simulator_destroy(SimulatorContext *sim) {
    if (!sim) return;
    pthread_cond_destroy(&sim->ctrl_cond);
    pthread_mutex_destroy(&sim->ctrl_mutex);
}

void simulator_pause(SimulatorContext *sim) {
    if (!sim) return;
    pthread_mutex_lock(&sim->ctrl_mutex);
    sim->paused = true;
    pthread_mutex_unlock(&sim->ctrl_mutex);
}

void simulator_resume(SimulatorContext *sim) {
    if (!sim) return;
    pthread_mutex_lock(&sim->ctrl_mutex);
    sim->paused = false;
    pthread_cond_broadcast(&sim->ctrl_cond);
    pthread_mutex_unlock(&sim->ctrl_mutex);
}

bool simulator_is_paused(SimulatorContext *sim) {
    if (!sim) return false;
    pthread_mutex_lock(&sim->ctrl_mutex);
    bool p = sim->paused;
    pthread_mutex_unlock(&sim->ctrl_mutex);
    return p;
}

static void *simulator_thread_fn(void *arg) {
    SimulatorContext *sim = (SimulatorContext *)arg;
    AppContext *app = sim->app;

    for (int sec = 0; sec < sim->duration_seconds; sec++) {
        if (app_should_stop(app)) break;

        pthread_mutex_lock(&sim->ctrl_mutex);
        while (sim->paused && !app_should_stop(app) && sim->running) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 200000000L;
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            pthread_cond_timedwait(&sim->ctrl_cond, &sim->ctrl_mutex, &ts);
        }
        bool keep_running = sim->running;
        pthread_mutex_unlock(&sim->ctrl_mutex);

        if (!keep_running || app_should_stop(app)) break;

        sim->current_sim_second = sec;
        simulator_generate_second(sim, sim->base_time + sec, sec);

        if (sim->event_limit > 0 && (int)sim->generated_events >= sim->event_limit) {
            break;
        }

        /* Sleep 1 second in 200ms slices so shutdown is crisp */
        for (int s = 0; s < 5; s++) {
            if (app_should_stop(app)) break;
            pthread_mutex_lock(&sim->ctrl_mutex);
            bool still_running = sim->running;
            pthread_mutex_unlock(&sim->ctrl_mutex);
            if (!still_running) break;
            sleep_ms(200);
        }
    }

    pthread_mutex_lock(&sim->ctrl_mutex);
    sim->running = false;
    pthread_mutex_unlock(&sim->ctrl_mutex);
    app_request_stop(app);
    return NULL;
}

int simulator_start(SimulatorContext *sim) {
    if (!sim || !sim->app) return -1;
    pthread_mutex_lock(&sim->ctrl_mutex);
    sim->running = true;
    pthread_mutex_unlock(&sim->ctrl_mutex);

    if (pthread_create(&sim->thread, NULL, simulator_thread_fn, sim) != 0) {
        pthread_mutex_lock(&sim->ctrl_mutex);
        sim->running = false;
        pthread_mutex_unlock(&sim->ctrl_mutex);
        return -1;
    }
    sim->thread_started = true;
    return 0;
}

void simulator_stop(SimulatorContext *sim) {
    if (!sim) return;
    pthread_mutex_lock(&sim->ctrl_mutex);
    sim->running = false;
    sim->paused = false;
    pthread_cond_broadcast(&sim->ctrl_cond);
    pthread_mutex_unlock(&sim->ctrl_mutex);

    if (sim->thread_started) {
        pthread_join(sim->thread, NULL);
        sim->thread_started = false;
    }
}
