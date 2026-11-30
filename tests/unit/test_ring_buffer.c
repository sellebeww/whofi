#include "ring_buffer.h"
#include "../test_framework.h"

#include <string.h>

static PacketEvent make_ev(uint32_t len, uint16_t port) {
    PacketEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.packet_len = len;
    ev.dst_port = port;
    return ev;
}

static void test_ring_buffer_push_pop(TestSummary *s) {
    RingBuffer *rb = ring_buffer_create(4);
    ASSERT_TRUE(s, rb != NULL);

    PacketEvent e1 = make_ev(100, 80);
    PacketEvent e2 = make_ev(200, 443);
    ASSERT_EQ_INT(s, ring_buffer_push(rb, &e1), 0);
    ASSERT_EQ_INT(s, ring_buffer_push(rb, &e2), 0);

    PacketEvent out;
    ASSERT_EQ_INT(s, ring_buffer_pop(rb, &out), 0);
    ASSERT_EQ_INT(s, out.packet_len, 100);
    ASSERT_EQ_INT(s, out.dst_port, 80);

    ASSERT_EQ_INT(s, ring_buffer_pop(rb, &out), 0);
    ASSERT_EQ_INT(s, out.packet_len, 200);
    ASSERT_EQ_INT(s, out.dst_port, 443);

    ring_buffer_destroy(rb);
}

static void test_ring_buffer_full_drop_newest(TestSummary *s) {
    RingBuffer *rb = ring_buffer_create(3);
    ASSERT_TRUE(s, rb != NULL);

    for (uint32_t i = 0; i < 3; i++) {
        PacketEvent e = make_ev(100 + i, (uint16_t)(1000 + i));
        ASSERT_EQ_INT(s, ring_buffer_push(rb, &e), 0);
    }
    PacketEvent overflow = make_ev(999, 9999);
    ASSERT_EQ_INT(s, ring_buffer_push(rb, &overflow), -1);

    RingBufferStats st;
    ring_buffer_get_stats(rb, &st);
    ASSERT_EQ_INT(s, st.dropped_events, 1);
    ASSERT_EQ_INT(s, st.count, 3);

    ring_buffer_destroy(rb);
}

static void test_ring_buffer_wraparound(TestSummary *s) {
    RingBuffer *rb = ring_buffer_create(3);
    PacketEvent out;

    for (int round = 0; round < 5; round++) {
        PacketEvent e1 = make_ev((uint32_t)(round * 10 + 1), 1);
        PacketEvent e2 = make_ev((uint32_t)(round * 10 + 2), 2);
        ASSERT_EQ_INT(s, ring_buffer_push(rb, &e1), 0);
        ASSERT_EQ_INT(s, ring_buffer_push(rb, &e2), 0);
        ASSERT_EQ_INT(s, ring_buffer_pop(rb, &out), 0);
        ASSERT_EQ_INT(s, out.packet_len, round * 10 + 1);
        ASSERT_EQ_INT(s, ring_buffer_pop(rb, &out), 0);
        ASSERT_EQ_INT(s, out.packet_len, round * 10 + 2);
    }

    ring_buffer_close(rb);
    ASSERT_EQ_INT(s, ring_buffer_pop(rb, &out), 1);
    ring_buffer_destroy(rb);
}

void run_ring_buffer_tests(TestSummary *s) {
    printf("Ring Buffer Tests:\n");
    RUN_TEST(s, test_ring_buffer_push_pop);
    RUN_TEST(s, test_ring_buffer_full_drop_newest);
    RUN_TEST(s, test_ring_buffer_wraparound);
}
