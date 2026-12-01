#ifndef ANALYZER_H
#define ANALYZER_H

#include <stdbool.h>
#include <stddef.h>

#include "log_parser.h"

typedef struct {
    const char *level_filter;
    const char *ip_filter;
    int brute_force_threshold;
} AnalysisOptions;

typedef struct {
    char ip_address[46];
    int failed_attempts;
    bool alert_fired;
} FailureRecord;

typedef struct {
    FailureRecord *records;
    size_t count;
    size_t capacity;
    int threshold;
} FailureTracker;

bool is_valid_log_level(const char *level);
bool entry_matches_filters(const LogEntry *entry, const AnalysisOptions *options);
bool print_log_summary(const LogStore *store, const AnalysisOptions *options);

bool init_failure_tracker(FailureTracker *tracker, int threshold);
void free_failure_tracker(FailureTracker *tracker);
bool record_failed_authentication(FailureTracker *tracker, const LogEntry *entry,
                                  bool *threshold_crossed, int *failed_attempts);
void print_brute_force_suspects(const FailureTracker *tracker);
bool export_csv_reports(const LogStore *store, const AnalysisOptions *options,
                        const FailureTracker *tracker);

#endif
