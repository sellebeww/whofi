#include "test_framework.h"

#include <stdio.h>

void run_config_tests(TestSummary *s);
void run_ring_buffer_tests(TestSummary *s);
void run_packet_parser_tests(TestSummary *s);
void run_device_tracker_tests(TestSummary *s);
void run_statistics_tests(TestSummary *s);
void run_anomaly_tests(TestSummary *s);
void run_report_tests(TestSummary *s);

int main(void) {
    TestSummary summary = {0, 0};

    printf("=== WHOFi Test Suite ===\n\n");
    run_config_tests(&summary);
    printf("\n");
    run_ring_buffer_tests(&summary);
    printf("\n");
    run_packet_parser_tests(&summary);
    printf("\n");
    run_device_tracker_tests(&summary);
    printf("\n");
    run_statistics_tests(&summary);
    printf("\n");
    run_anomaly_tests(&summary);
    printf("\n");
    run_report_tests(&summary);

    printf("\n=== Summary: %d passed, %d failed ===\n", summary.passed, summary.failed);
    return (summary.failed == 0) ? 0 : 1;
}
