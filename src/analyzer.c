#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "analyzer.h"

#define INITIAL_TRACKER_CAPACITY 16U

static bool grow_failure_tracker(FailureTracker *tracker) {
    FailureRecord *expanded_records;
    size_t expanded_capacity;

    if (tracker->count < tracker->capacity) {
        return true;
    }

    expanded_capacity = tracker->capacity == 0U ? INITIAL_TRACKER_CAPACITY : tracker->capacity * 2U;
    if (expanded_capacity < tracker->capacity ||
        expanded_capacity > SIZE_MAX / sizeof(*tracker->records)) {
        return false;
    }
    expanded_records = realloc(tracker->records, expanded_capacity * sizeof(*tracker->records));
    if (expanded_records == NULL) {
        return false;
    }
    tracker->records = expanded_records;
    tracker->capacity = expanded_capacity;
    return true;
}

static FailureRecord *find_failure_record(FailureTracker *tracker, const char *ip_address) {
    size_t index;

    for (index = 0U; index < tracker->count; index++) {
        if (strcmp(tracker->records[index].ip_address, ip_address) == 0) {
            return &tracker->records[index];
        }
    }
    return NULL;
}

static bool add_unique_ip(char (**unique_ips)[46], size_t *unique_count, size_t *unique_capacity,
                          const char *ip_address) {
    size_t index;
    char (*expanded_ips)[46];
    size_t expanded_capacity;

    for (index = 0U; index < *unique_count; index++) {
        if (strcmp((*unique_ips)[index], ip_address) == 0) {
            return true;
        }
    }

    if (*unique_count == *unique_capacity) {
        expanded_capacity = *unique_capacity == 0U ? INITIAL_TRACKER_CAPACITY : *unique_capacity * 2U;
        if (expanded_capacity < *unique_capacity ||
            expanded_capacity > SIZE_MAX / sizeof(**unique_ips)) {
            return false;
        }
        expanded_ips = realloc(*unique_ips, expanded_capacity * sizeof(**unique_ips));
        if (expanded_ips == NULL) {
            return false;
        }
        *unique_ips = expanded_ips;
        *unique_capacity = expanded_capacity;
    }

    memcpy((*unique_ips)[*unique_count], ip_address, 46U);
    (*unique_count)++;
    return true;
}

static bool write_csv_field(FILE *file, const char *value) {
    const unsigned char *character = (const unsigned char *)value;

    if (fputc('"', file) == EOF) {
        return false;
    }
    while (*character != '\0') {
        if (*character == '"' && fputc('"', file) == EOF) {
            return false;
        }
        if (fputc(*character, file) == EOF) {
            return false;
        }
        character++;
    }
    return fputc('"', file) != EOF;
}

bool is_valid_log_level(const char *level) {
    return level != NULL &&
           (strcmp(level, "INFO") == 0 || strcmp(level, "WARN") == 0 ||
            strcmp(level, "ERROR") == 0 || strcmp(level, "CRITICAL") == 0);
}

bool entry_matches_filters(const LogEntry *entry, const AnalysisOptions *options) {
    if (entry == NULL || options == NULL) {
        return false;
    }
    if (options->level_filter != NULL && strcmp(entry->level, options->level_filter) != 0) {
        return false;
    }
    if (options->ip_filter != NULL && strcmp(entry->ip_address, options->ip_filter) != 0) {
        return false;
    }
    return true;
}

bool print_log_summary(const LogStore *store, const AnalysisOptions *options) {
    size_t status_counts[600] = {0U};
    size_t severity_info = 0U;
    size_t severity_warn = 0U;
    size_t severity_error = 0U;
    size_t severity_critical = 0U;
    size_t matching_events = 0U;
    size_t error_events = 0U;
    size_t unique_count = 0U;
    size_t unique_capacity = 0U;
    char (*unique_ips)[46] = NULL;
    size_t index;

    if (store == NULL || options == NULL) {
        return false;
    }

    for (index = 0U; index < store->count; index++) {
        const LogEntry *entry = &store->entries[index];

        if (!entry_matches_filters(entry, options)) {
            continue;
        }
        matching_events++;
        status_counts[entry->status_code]++;
        if (entry->status_code >= 400) {
            error_events++;
        }
        if (strcmp(entry->level, "INFO") == 0) {
            severity_info++;
        } else if (strcmp(entry->level, "WARN") == 0) {
            severity_warn++;
        } else if (strcmp(entry->level, "ERROR") == 0) {
            severity_error++;
        } else if (strcmp(entry->level, "CRITICAL") == 0) {
            severity_critical++;
        }
        if (!add_unique_ip(&unique_ips, &unique_count, &unique_capacity, entry->ip_address)) {
            fprintf(stderr, "Error: out of memory while calculating unique IPs.\n");
            free(unique_ips);
            return false;
        }
    }

    printf("\nLogPulse Summary\n");
    printf("================\n");
    if (options->level_filter != NULL || options->ip_filter != NULL) {
        printf("Applied filters: level=%s, ip=%s\n",
               options->level_filter == NULL ? "any" : options->level_filter,
               options->ip_filter == NULL ? "any" : options->ip_filter);
    }
    printf("Total parsed events: %zu\n", matching_events);
    printf("Severity counts: INFO=%zu WARN=%zu ERROR=%zu CRITICAL=%zu\n", severity_info,
           severity_warn, severity_error, severity_critical);
    printf("HTTP status distribution:\n");
    for (index = 100U; index < 600U; index++) {
        if (status_counts[index] > 0U) {
            printf("  %zu: %zu\n", index, status_counts[index]);
        }
    }
    printf("Unique IP count: %zu\n", unique_count);
    printf("Overall error rate: %.2f%%\n",
           matching_events == 0U ? 0.0 : (100.0 * (double)error_events / (double)matching_events));

    free(unique_ips);
    return true;
}

bool init_failure_tracker(FailureTracker *tracker, int threshold) {
    if (tracker == NULL || threshold < 1) {
        return false;
    }

    tracker->records = malloc(INITIAL_TRACKER_CAPACITY * sizeof(*tracker->records));
    if (tracker->records == NULL) {
        tracker->count = 0U;
        tracker->capacity = 0U;
        tracker->threshold = 0;
        return false;
    }
    tracker->count = 0U;
    tracker->capacity = INITIAL_TRACKER_CAPACITY;
    tracker->threshold = threshold;
    return true;
}

void free_failure_tracker(FailureTracker *tracker) {
    if (tracker == NULL) {
        return;
    }
    free(tracker->records);
    tracker->records = NULL;
    tracker->count = 0U;
    tracker->capacity = 0U;
    tracker->threshold = 0;
}

bool record_failed_authentication(FailureTracker *tracker, const LogEntry *entry,
                                  bool *threshold_crossed, int *failed_attempts) {
    FailureRecord *record;

    if (threshold_crossed != NULL) {
        *threshold_crossed = false;
    }
    if (failed_attempts != NULL) {
        *failed_attempts = 0;
    }
    if (tracker == NULL || entry == NULL) {
        return false;
    }
    if (entry->status_code != 401 && entry->status_code != 403) {
        return true;
    }

    record = find_failure_record(tracker, entry->ip_address);
    if (record == NULL) {
        if (!grow_failure_tracker(tracker)) {
            return false;
        }
        record = &tracker->records[tracker->count];
        memset(record, 0, sizeof(*record));
        memcpy(record->ip_address, entry->ip_address, sizeof(record->ip_address));
        tracker->count++;
    }

    if (record->failed_attempts == INT_MAX) {
        return false;
    }
    record->failed_attempts++;
    if (failed_attempts != NULL) {
        *failed_attempts = record->failed_attempts;
    }
    if (record->failed_attempts >= tracker->threshold && !record->alert_fired) {
        record->alert_fired = true;
        if (threshold_crossed != NULL) {
            *threshold_crossed = true;
        }
    }
    return true;
}

void print_brute_force_suspects(const FailureTracker *tracker) {
    size_t index;
    bool found_suspect = false;

    if (tracker == NULL) {
        return;
    }
    for (index = 0U; index < tracker->count; index++) {
        const FailureRecord *record = &tracker->records[index];

        if (record->failed_attempts >= tracker->threshold) {
            if (!found_suspect) {
                printf("\nIntrusion detection:\n");
                found_suspect = true;
            }
            printf("  BRUTE_FORCE_SUSPECT ip=%s failed_attempts=%d severity=CRITICAL\n",
                   record->ip_address, record->failed_attempts);
        }
    }
    if (!found_suspect) {
        printf("\nIntrusion detection: no brute-force suspects found.\n");
    }
}

bool export_csv_reports(const LogStore *store, const AnalysisOptions *options,
                        const FailureTracker *tracker) {
    FILE *events_file;
    FILE *alerts_file;
    size_t index;

    if (store == NULL || options == NULL || tracker == NULL) {
        return false;
    }

    events_file = fopen("reports/events.csv", "w");
    if (events_file == NULL) {
        fprintf(stderr, "Error: unable to write reports/events.csv.\n");
        return false;
    }
    alerts_file = fopen("reports/alerts.csv", "w");
    if (alerts_file == NULL) {
        fprintf(stderr, "Error: unable to write reports/alerts.csv.\n");
        (void)fclose(events_file);
        return false;
    }

    (void)fprintf(events_file, "timestamp,ip_address,level,status_code,endpoint\n");
    for (index = 0U; index < store->count; index++) {
        const LogEntry *entry = &store->entries[index];

        if (entry_matches_filters(entry, options)) {
            if (!write_csv_field(events_file, entry->timestamp) || fputc(',', events_file) == EOF ||
                !write_csv_field(events_file, entry->ip_address) || fputc(',', events_file) == EOF ||
                !write_csv_field(events_file, entry->level) ||
                fprintf(events_file, ",%d,", entry->status_code) < 0 ||
                !write_csv_field(events_file, entry->endpoint) || fputc('\n', events_file) == EOF) {
                fprintf(stderr, "Error: failed while writing reports/events.csv.\n");
                (void)fclose(events_file);
                (void)fclose(alerts_file);
                return false;
            }
        }
    }

    (void)fprintf(alerts_file, "ip_address,failed_attempts,severity,status\n");
    for (index = 0U; index < tracker->count; index++) {
        const FailureRecord *record = &tracker->records[index];

        if (record->failed_attempts >= tracker->threshold) {
            if (!write_csv_field(alerts_file, record->ip_address) ||
                fprintf(alerts_file, ",%d,CRITICAL,BRUTE_FORCE_SUSPECT\n",
                        record->failed_attempts) < 0) {
                fprintf(stderr, "Error: failed while writing reports/alerts.csv.\n");
                (void)fclose(events_file);
                (void)fclose(alerts_file);
                return false;
            }
        }
    }

    {
        int events_close_result = fclose(events_file);
        int alerts_close_result = fclose(alerts_file);

        if (events_close_result != 0 || alerts_close_result != 0) {
            fprintf(stderr, "Error: failed while finalizing CSV telemetry.\n");
            return false;
        }
    }
    printf("Saved CSV telemetry to reports/events.csv and reports/alerts.csv.\n");
    return true;
}
