#include "ring_buffer.h"
#include "simulator.h"

#include <stdio.h>

typedef struct {
    const char *ip;
    const char *mac;
} VirtualHost;

static const VirtualHost SIM_HOSTS[] = {
    {"192.168.100.10", "02:57:48:00:00:10"},
    {"192.168.100.11", "02:57:48:00:00:11"},
    {"192.168.100.12", "02:57:48:00:00:12"},
    {"192.168.100.13", "02:57:48:00:00:13"},
    {"192.168.100.14", "02:57:48:00:00:14"},
    {"192.168.100.15", "02:57:48:00:00:15"}
};

static const char *SIM_EXT_SERVERS[] = {
    "93.184.216.34",
    "142.250.190.78",
    "151.101.1.69",
    "172.217.194.100",
    "1.1.1.1",
    "8.8.8.8"
};

static int emit_event(SimulatorContext *sim, const PacketEvent *ev) {
    if (sim->event_limit > 0 && (int)sim->generated_events >= sim->event_limit) {
        return 0;
    }
    if (ring_buffer_push(sim->app->ring_buffer, ev) == 0) {
        sim->generated_events++;
        return 1;
    }
    return 0;
}

static int generate_baseline_second(SimulatorContext *sim, time_t ts_sec, int count) {
    int emitted = 0;
    size_t nhosts = sizeof(SIM_HOSTS) / sizeof(SIM_HOSTS[0]);
    size_t nexts = sizeof(SIM_EXT_SERVERS) / sizeof(SIM_EXT_SERVERS[0]);

    for (int i = 0; i < count; i++) {
        uint32_t r1 = sim_rand_next(&sim->rng_state);
        uint32_t r2 = sim_rand_next(&sim->rng_state);
        const VirtualHost *h = &SIM_HOSTS[r1 % nhosts];
        const char *dst = SIM_EXT_SERVERS[r2 % nexts];

        bool is_dns = (r2 % 5 == 0);
        PacketProtocol l4 = is_dns ? PROTO_UDP : PROTO_TCP;
        uint16_t dport = is_dns ? 53 : ((r1 % 3 == 0) ? 80 : 443);
        uint16_t sport = (uint16_t)(40000 + (r1 % 10));
        uint32_t len = is_dns ? (72 + (r2 % 60)) : (600 + (r2 % 700));
        uint8_t flags = is_dns ? 0 : (WHOFI_TCP_ACK | WHOFI_TCP_PSH);
        PacketDirection dir = (r1 % 2 == 0) ? DIR_OUTBOUND : DIR_INBOUND;

        PacketEvent ev;
        sim_build_packet_event(&ev, ts_sec, (uint32_t)(i * 60),
                               h->ip, dst, h->mac,
                               sport, dport, l4, len, flags, dir);
        emitted += emit_event(sim, &ev);
    }
    return emitted;
}

static int inject_bandwidth_spike(SimulatorContext *sim, time_t ts_sec) {
    int emitted = 0;
    const VirtualHost *heavy = &SIM_HOSTS[3]; /* 192.168.100.13 */
    for (int i = 0; i < 65; i++) {
        uint32_t r = sim_rand_next(&sim->rng_state);
        PacketEvent ev;
        sim_build_packet_event(&ev, ts_sec, (uint32_t)(i * 12),
                               heavy->ip, "198.51.100.88", heavy->mac,
                               51234, 443, PROTO_TCP,
                               1400 + (r % 100),
                               WHOFI_TCP_ACK | WHOFI_TCP_PSH,
                               DIR_OUTBOUND);
        emitted += emit_event(sim, &ev);
    }
    return emitted;
}

static int inject_connection_burst(SimulatorContext *sim, time_t ts_sec, int sim_sec) {
    int emitted = 0;
    const VirtualHost *burst_host = &SIM_HOSTS[4]; /* 192.168.100.14 */
    for (int i = 0; i < 28; i++) {
        uint16_t sport = (uint16_t)(30000 + ((sim_sec * 30 + i) % 20000));
        PacketEvent ev;
        sim_build_packet_event(&ev, ts_sec, (uint32_t)(i * 25),
                               burst_host->ip, "203.0.113.50", burst_host->mac,
                               sport, (uint16_t)(8000 + (i % 4)), PROTO_TCP,
                               64, WHOFI_TCP_SYN, DIR_OUTBOUND);
        emitted += emit_event(sim, &ev);
    }
    return emitted;
}

static int inject_unusual_destination(SimulatorContext *sim, time_t ts_sec, int sim_sec) {
    int emitted = 0;
    const VirtualHost *scanner = &SIM_HOSTS[5]; /* 192.168.100.15 */
    for (int i = 0; i < 20; i++) {
        char dst[32];
        snprintf(dst, sizeof(dst), "192.168.100.%d", 50 + ((sim_sec * 5 + i) % 150));
        PacketEvent ev;
        sim_build_packet_event(&ev, ts_sec, (uint32_t)(i * 35),
                               scanner->ip, dst, scanner->mac,
                               (uint16_t)(45000 + i), (uint16_t)(20 + i),
                               PROTO_TCP, 64, WHOFI_TCP_SYN, DIR_LOCAL);
        emitted += emit_event(sim, &ev);
    }
    return emitted;
}

static int inject_unusual_port(SimulatorContext *sim, time_t ts_sec) {
    int emitted = 0;
    const VirtualHost *odd_host = &SIM_HOSTS[2]; /* 192.168.100.12 */
    static const uint16_t ports[] = {4444, 31337, 23, 445};
    for (int i = 0; i < 6; i++) {
        uint16_t port = ports[i % 4];
        PacketEvent ev;
        sim_build_packet_event(&ev, ts_sec, (uint32_t)(i * 80),
                               odd_host->ip, "198.51.100.42", odd_host->mac,
                               (uint16_t)(54000 + i), port,
                               PROTO_TCP, 128, WHOFI_TCP_SYN | WHOFI_TCP_PSH, DIR_OUTBOUND);
        emitted += emit_event(sim, &ev);
    }
    return emitted;
}

int simulator_generate_second(SimulatorContext *sim, time_t ts_sec, int sim_sec) {
    if (!sim || !sim->app || !sim->app->ring_buffer) return 0;

    int emitted = generate_baseline_second(sim, ts_sec, 10);

    switch (sim->scenario) {
        case SIM_SCENARIO_NORMAL:
            break;
        case SIM_SCENARIO_BANDWIDTH_SPIKE:
            if (sim_sec >= 6) {
                emitted += inject_bandwidth_spike(sim, ts_sec);
            }
            break;
        case SIM_SCENARIO_CONNECTION_BURST:
            if (sim_sec >= 4) {
                emitted += inject_connection_burst(sim, ts_sec, sim_sec);
            }
            break;
        case SIM_SCENARIO_UNUSUAL_DESTINATION:
            if (sim_sec >= 3) {
                emitted += inject_unusual_destination(sim, ts_sec, sim_sec);
            }
            break;
        case SIM_SCENARIO_UNUSUAL_PORT:
            if (sim_sec >= 3) {
                emitted += inject_unusual_port(sim, ts_sec);
            }
            break;
        case SIM_SCENARIO_MIXED:
            if (sim_sec >= 6 && (sim_sec % 4 == 2 || sim_sec % 4 == 3)) {
                emitted += inject_bandwidth_spike(sim, ts_sec);
            }
            if (sim_sec >= 5 && (sim_sec % 3 == 0)) {
                emitted += inject_connection_burst(sim, ts_sec, sim_sec);
            }
            if (sim_sec >= 4 && (sim_sec % 3 == 1)) {
                emitted += inject_unusual_destination(sim, ts_sec, sim_sec);
            }
            if (sim_sec >= 3 && (sim_sec % 2 == 1)) {
                emitted += inject_unusual_port(sim, ts_sec);
            }
            break;
    }

    return emitted;
}
