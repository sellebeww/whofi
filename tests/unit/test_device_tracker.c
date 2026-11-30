#include "device.h"
#include "../test_framework.h"

static void test_device_merge_and_status(TestSummary *s) {
    DeviceManager *dm = device_manager_create(10, 30);
    ASSERT_TRUE(s, dm != NULL);

    ObservedDevice *d1 = device_manager_record_packet(dm, "192.168.1.25", "aa:bb:cc:dd:ee:01", true,
                                                      PROTO_HTTPS, 1200, DIR_OUTBOUND, 1000);
    ObservedDevice *d2 = device_manager_record_packet(dm, "192.168.1.25", NULL, false,
                                                      PROTO_HTTPS, 800, DIR_INBOUND, 1005);
    ASSERT_TRUE(s, d1 != NULL);
    ASSERT_TRUE(s, d1 == d2);
    ASSERT_EQ_INT(s, dm->count, 1);
    ASSERT_EQ_INT(s, d1->total_packets, 2);
    ASSERT_EQ_INT(s, d1->total_bytes, 2000);
    ASSERT_EQ_STR(s, d1->mac, "aa:bb:cc:dd:ee:01");
    ASSERT_EQ_INT(s, d1->status, DEVICE_ACTIVE);

    device_manager_refresh_statuses(dm, 1020); /* 15s since last_seen -> RECENT */
    ASSERT_EQ_INT(s, d1->status, DEVICE_RECENTLY_SEEN);

    device_manager_refresh_statuses(dm, 1040); /* 35s since last_seen -> IDLE */
    ASSERT_EQ_INT(s, d1->status, DEVICE_IDLE);

    device_manager_destroy(dm);
}

void run_device_tracker_tests(TestSummary *s) {
    printf("Device Tracker Tests:\n");
    RUN_TEST(s, test_device_merge_and_status);
}
