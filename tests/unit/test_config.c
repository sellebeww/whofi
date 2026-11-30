#define _POSIX_C_SOURCE 200809L
#include "config.h"
#include "../test_framework.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void test_config_defaults_valid(TestSummary *s) {
    AppConfig cfg;
    config_init_defaults(&cfg);
    char err[256] = {0};
    ASSERT_EQ_INT(s, config_validate(&cfg, err, sizeof(err)), 0);
    ASSERT_TRUE(s, cfg.ring_buffer_capacity == 4096);
    ASSERT_TRUE(s, cfg.enable_bandwidth_detector);
}

static void test_config_load_repo_file(TestSummary *s) {
    AppConfig cfg;
    config_init_defaults(&cfg);
    char err[256] = {0};
    /* When run from repo root or build/, check relative path */
    const char *path = (access("config/anomaly_rules.conf", F_OK) == 0)
                       ? "config/anomaly_rules.conf"
                       : "../config/anomaly_rules.conf";
    ASSERT_EQ_INT(s, config_load_file(path, &cfg, err, sizeof(err)), 0);
    ASSERT_NEAR(s, cfg.bandwidth_z_threshold, 2.5, 0.001);
}

static void test_config_invalid_file(TestSummary *s) {
    char tmp_path[] = "/tmp/whofi_bad_test_XXXXXX";
    int fd = mkstemp(tmp_path);
    ASSERT_TRUE(s, fd >= 0);
    if (fd < 0) return;
    const char contents[] = "bandwidth_z_threshold = nan\n";
    ssize_t written = write(fd, contents, sizeof(contents) - 1);
    close(fd);
    if (written != sizeof(contents) - 1) {
        unlink(tmp_path);
        ASSERT_TRUE(s, false);
        return;
    }

    AppConfig cfg;
    config_init_defaults(&cfg);
    char err[256] = {0};
    int rc = config_load_file(tmp_path, &cfg, err, sizeof(err));
    unlink(tmp_path);
    ASSERT_EQ_INT(s, rc, -1);
    cfg.bandwidth_z_threshold = NAN;
    ASSERT_EQ_INT(s, config_validate(&cfg, err, sizeof(err)), -1);
}

static void test_cli_validation(TestSummary *s) {
    CliOptions opts;
    char err[256] = {0};

    char *argv_sim[] = {"whofi", "--simulate", "bandwidth_spike", "--seed", "42", "--duration", "10"};
    ASSERT_EQ_INT(s, cli_parse_args(7, argv_sim, &opts, err, sizeof(err)), 0);
    ASSERT_EQ_INT(s, opts.mode, APP_MODE_SIMULATE);
    ASSERT_EQ_INT(s, opts.scenario, SIM_SCENARIO_BANDWIDTH_SPIKE);
    ASSERT_EQ_INT(s, opts.seed, 42);
    ASSERT_EQ_INT(s, opts.duration_seconds, 10);

    char *argv_negative_seed[] = {"whofi", "--simulate", "normal", "--seed", "-0"};
    ASSERT_EQ_INT(s, cli_parse_args(5, argv_negative_seed, &opts, err, sizeof(err)), -1);

    /* Conflicting modes must fail */
    char *argv_conflict[] = {"whofi", "--simulate", "normal", "--interfaces"};
    ASSERT_EQ_INT(s, cli_parse_args(4, argv_conflict, &opts, err, sizeof(err)), -1);

    /* Monitor without interface must fail */
    char *argv_no_if[] = {"whofi", "--monitor"};
    ASSERT_EQ_INT(s, cli_parse_args(2, argv_no_if, &opts, err, sizeof(err)), -1);
}

void run_config_tests(TestSummary *s) {
    printf("Config & CLI Tests:\n");
    RUN_TEST(s, test_config_defaults_valid);
    RUN_TEST(s, test_config_load_repo_file);
    RUN_TEST(s, test_config_invalid_file);
    RUN_TEST(s, test_cli_validation);
}
