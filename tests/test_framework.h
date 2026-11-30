#ifndef WHOFI_TEST_FRAMEWORK_H
#define WHOFI_TEST_FRAMEWORK_H

#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int passed;
    int failed;
} TestSummary;

static inline void test_record_pass(TestSummary *s) {
    s->passed++;
}

static inline void test_record_fail(TestSummary *s, const char *file, int line, const char *expr) {
    s->failed++;
    fprintf(stderr, "  [FAIL] %s:%d: assertion failed: %s\n", file, line, expr);
}

#define ASSERT_TRUE(summary, expr) do { \
    if (expr) { test_record_pass(summary); } \
    else { test_record_fail((summary), __FILE__, __LINE__, #expr); } \
} while (0)

#define ASSERT_EQ_INT(summary, actual, expected) do { \
    long long _a = (long long)(actual); \
    long long _e = (long long)(expected); \
    if (_a == _e) { test_record_pass(summary); } \
    else { \
        fprintf(stderr, "  [FAIL] %s:%d: %s == %lld (expected %lld)\n", \
                __FILE__, __LINE__, #actual, _a, _e); \
        (summary)->failed++; \
    } \
} while (0)

#define ASSERT_EQ_STR(summary, actual, expected) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a && _e && strcmp(_a, _e) == 0) { test_record_pass(summary); } \
    else { \
        fprintf(stderr, "  [FAIL] %s:%d: %s == '%s' (expected '%s')\n", \
                __FILE__, __LINE__, #actual, _a ? _a : "(null)", _e ? _e : "(null)"); \
        (summary)->failed++; \
    } \
} while (0)

#define ASSERT_NEAR(summary, actual, expected, tol) do { \
    double _a = (double)(actual); \
    double _e = (double)(expected); \
    double _t = (double)(tol); \
    if (fabs(_a - _e) <= _t) { test_record_pass(summary); } \
    else { \
        fprintf(stderr, "  [FAIL] %s:%d: %s == %.6f (expected %.6f +/- %.6f)\n", \
                __FILE__, __LINE__, #actual, _a, _e, _t); \
        (summary)->failed++; \
    } \
} while (0)

#define RUN_TEST(summary, fn) do { \
    int _before = (summary)->failed; \
    fn(summary); \
    printf("  %-42s %s\n", #fn, ((summary)->failed == _before) ? "PASS" : "FAIL"); \
} while (0)

#endif /* WHOFI_TEST_FRAMEWORK_H */
