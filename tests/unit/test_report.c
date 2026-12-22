#define _POSIX_C_SOURCE 200809L
#include "report.h"
#include "../test_framework.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define PACKET(ts, bytes) \
    "{\"timestamp\":\"" ts "\",\"event_type\":\"PACKET_METADATA\"," \
    "\"src_ip\":\"192.0.2.15\",\"bytes\":" bytes "}\n"
#define VALID_PACKET PACKET("2024-03-01T09:00:01Z", "100")

typedef struct {
    char log[40];
    char csv[40];
    FILE *fp;
} Session;

static bool session_open(Session *t) {
    snprintf(t->log, sizeof(t->log), "/tmp/whofi_report_log_XXXXXX");
    snprintf(t->csv, sizeof(t->csv), "/tmp/whofi_report_csv_XXXXXX");
    int log_fd = mkstemp(t->log);
    int csv_fd = mkstemp(t->csv);
    if (csv_fd >= 0) close(csv_fd);
    t->fp = log_fd >= 0 ? fdopen(log_fd, "w") : NULL;
    return t->fp && csv_fd >= 0;
}

/* Exports the log to CSV, copies the SESSION_SUMMARY row, and removes both files. */
static int session_export(Session *t, char *summary, size_t len, char *err, size_t errlen) {
    summary[0] = '\0';
    err[0] = '\0';
    int rc = fclose(t->fp) == 0 ? report_from_jsonl_file(t->log, t->csv, true, err, errlen) : -2;
    FILE *csv = fopen(t->csv, "r");
    if (csv) {
        /* The first row is the header. */
        if (!fgets(summary, (int)len, csv) || !fgets(summary, (int)len, csv)) summary[0] = '\0';
        fclose(csv);
    }
    unlink(t->log);
    unlink(t->csv);
    return rc;
}

static void expect_export(TestSummary *s, Session *t, const char *expected_summary) {
    char summary[512], err[256];
    ASSERT_EQ_INT(s, session_export(t, summary, sizeof(summary), err, sizeof(err)), 0);
    summary[strcspn(summary, "\n")] = '\0';
    ASSERT_EQ_STR(s, summary, expected_summary);
}

static void expect_rejected(TestSummary *s, Session *t) {
    char summary[512], err[256];
    ASSERT_EQ_INT(s, session_export(t, summary, sizeof(summary), err, sizeof(err)), -1);
    ASSERT_TRUE(s, strstr(err, "Cannot read session records") != NULL);
}

#define SUMMARY(packets, bytes, peak) \
    "SESSION_SUMMARY,2024-03-01T09:00:01Z,-,-,-,WHOFI,LIVE," packets "," bytes \
    ",Mode=LIVE_MONITORING Interface=- PeakBps=" peak " PacketRecords=sampled"

/* Regression: strptime() was undeclared on glibc and its pointer was truncated. */
static void test_report_parses_timestamp(TestSummary *s) {
    Session t;
    ASSERT_TRUE(s, session_open(&t));
    if (!t.fp) return;
    fputs(VALID_PACKET, t.fp);
    expect_export(s, &t, SUMMARY("1", "100", "100.00"));
}

static void test_report_rejects_empty_log(TestSummary *s) {
    Session t;
    ASSERT_TRUE(s, session_open(&t));
    if (!t.fp) return;
    expect_rejected(s, &t);
}

static void write_corrupt_records(FILE *fp) {
    static const char binary[] = "\x00\xff\x01{\"timestamp\":\"\n";
    fwrite(binary, 1, sizeof(binary) - 1, fp);
    fputs("not json\n\n{\"event_type\":\"PACKET_METADATA\"}\n", fp);
    fputs(PACKET("2024-13-01T09:00:01Z", "100"), fp);
    fputs(PACKET("2024-03-01 09:00:01Z", "100"), fp);
    fputs(PACKET("2024-03-01T09:00:01Z and more", "100"), fp);
    fputs(PACKET("", "100"), fp);
}

static void test_report_rejects_corrupt_log(TestSummary *s) {
    Session t;
    ASSERT_TRUE(s, session_open(&t));
    if (!t.fp) return;
    write_corrupt_records(t.fp);
    expect_rejected(s, &t);
}

static void test_report_skips_corrupt_records(TestSummary *s) {
    Session t;
    ASSERT_TRUE(s, session_open(&t));
    if (!t.fp) return;
    write_corrupt_records(t.fp);
    fputs(VALID_PACKET, t.fp);
    fputs(PACKET("2024-03-01T09:00:01Z", "-1"), t.fp);
    /* A record cut off by an interrupted write */
    fputs("{\"timestamp\":\"2024-03-01T09:0", t.fp);
    expect_export(s, &t, SUMMARY("1", "100", "100.00"));
}

static void test_report_skips_oversized_record(TestSummary *s) {
    Session t;
    ASSERT_TRUE(s, session_open(&t));
    if (!t.fp) return;
    fprintf(t.fp, "%*s", 1024 * 1024, "");
    fputs(VALID_PACKET, t.fp);
    fputs(VALID_PACKET, t.fp);
    expect_export(s, &t, SUMMARY("1", "100", "100.00"));
}

static void test_report_handles_very_large_log(TestSummary *s) {
    Session t;
    ASSERT_TRUE(s, session_open(&t));
    if (!t.fp) return;
    for (int i = 0; i < 100000; i++) fputs(VALID_PACKET, t.fp);
    expect_export(s, &t, SUMMARY("100000", "10000000", "10000000.00"));
}

static void test_report_rejects_missing_path(TestSummary *s) {
    char err[256] = {0};
    ASSERT_EQ_INT(s, report_from_jsonl_file("", NULL, false, err, sizeof(err)), -1);
    ASSERT_EQ_INT(s, report_from_jsonl_file(NULL, NULL, false, err, sizeof(err)), -1);
    ASSERT_EQ_STR(s, err, "Invalid arguments for session report");
}

void run_report_tests(TestSummary *s) {
    printf("Session Report Tests:\n");
    RUN_TEST(s, test_report_parses_timestamp);
    RUN_TEST(s, test_report_rejects_empty_log);
    RUN_TEST(s, test_report_rejects_corrupt_log);
    RUN_TEST(s, test_report_skips_corrupt_records);
    RUN_TEST(s, test_report_skips_oversized_record);
    RUN_TEST(s, test_report_handles_very_large_log);
    RUN_TEST(s, test_report_rejects_missing_path);
}
