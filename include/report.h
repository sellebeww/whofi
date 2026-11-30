#ifndef WHOFI_REPORT_H
#define WHOFI_REPORT_H

#include "app.h"

#include <stdio.h>

/**
 * Export observed devices, session summary, and anomaly alerts to RFC-4180 CSV.
 * Returns 0 on success, -1 on failure.
 */
int report_export_csv(const AppContext *app, const char *path, char *errbuf, size_t errlen);

/**
 * Write a human-readable session summary report to `path`.
 * Returns 0 on success, -1 on failure.
 */
int report_write_summary(const AppContext *app, const char *path, char *errbuf, size_t errlen);

/**
 * Print a formatted session summary report to an open FILE* stream.
 */
int report_print_summary(const AppContext *app, FILE *out);

/**
 * Generate a report or CSV directly from an existing JSONL session log file
 * (used by standalone `--report` and `--export-csv` CLI commands).
 */
int report_from_jsonl_file(const char *jsonl_path,
                           const char *out_path,
                           bool export_csv,
                           char *errbuf,
                           size_t errlen);

void format_bytes_human(uint64_t bytes, char *buf, size_t len);
void format_rate_human(double bps, char *buf, size_t len);

#endif /* WHOFI_REPORT_H */
