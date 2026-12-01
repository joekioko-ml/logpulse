#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "analyzer.h"
#include "log_parser.h"
#include "platform.h"

#define WATCH_BUFFER_SIZE 512U

static volatile sig_atomic_t keep_watching = 1;

static void handle_sigint(int signal_number) {
    (void)signal_number;
    keep_watching = 0;
}

static void print_usage(const char *program_name) {
    printf("Usage: %s -f <path> [options]\n", program_name);
    printf("\nRequired:\n");
    printf("  -f, --file <path>              Log file to parse\n");
    printf("\nOptions:\n");
    printf("  --level <INFO|WARN|ERROR|CRITICAL>  Filter summary and event CSV by severity\n");
    printf("  --ip <ip_address>               Filter summary and event CSV by source IP\n");
    printf("  --threshold <int>               Failed-authentication threshold (default: 5)\n");
    printf("  --report                        Export CSV telemetry and run Base-R charts if available\n");
    printf("  --watch                         Poll for appended log lines every 2 seconds\n");
    printf("  -h, --help                      Show this help text\n");
}

static bool parse_positive_integer(const char *text, int *value) {
    char *end_pointer;
    long parsed_value;

    if (text == NULL || value == NULL || *text == '\0') {
        return false;
    }
    errno = 0;
    parsed_value = strtol(text, &end_pointer, 10);
    if (errno != 0 || *end_pointer != '\0' || parsed_value < 1L || parsed_value > INT_MAX) {
        return false;
    }
    *value = (int)parsed_value;
    return true;
}

static bool initialize_tracker_from_store(FailureTracker *tracker, const LogStore *store) {
    size_t index;

    for (index = 0U; index < store->count; index++) {
        if (!record_failed_authentication(tracker, &store->entries[index], NULL, NULL)) {
            fprintf(stderr, "Error: out of memory while tracking failed authentications.\n");
            return false;
        }
    }
    return true;
}

static bool process_watched_line(const char *line, LogStore *store, FailureTracker *tracker,
                                 size_t line_number) {
    LogEntry entry;
    bool threshold_crossed;
    int failed_attempts;

    if (!parse_log_line(line, &entry)) {
        fprintf(stderr, "Warning: malformed watched log line %zu ignored.\n", line_number);
        return true;
    }
    if (!append_log_entry(store, &entry)) {
        fprintf(stderr, "Error: out of memory while storing watched log line %zu.\n", line_number);
        return false;
    }
    if (!record_failed_authentication(tracker, &entry, &threshold_crossed, &failed_attempts)) {
        fprintf(stderr, "Error: out of memory while tracking watched log line %zu.\n", line_number);
        return false;
    }
    if (threshold_crossed) {
        printf("\nBRUTE_FORCE_SUSPECT ip=%s failed_attempts=%d\n", entry.ip_address,
               failed_attempts);
        trigger_os_alert(entry.ip_address, failed_attempts);
    }
    return true;
}

static bool watch_log_file(const char *path, LogStore *store, FailureTracker *tracker) {
    FILE *file;
    char line[WATCH_BUFFER_SIZE];
    size_t watched_line_number = 0U;

    file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "Error: unable to watch log file '%s'.\n", path);
        return false;
    }
    if (fseek(file, 0L, SEEK_END) != 0) {
        fprintf(stderr, "Error: unable to seek to end of log file '%s'.\n", path);
        (void)fclose(file);
        return false;
    }

    printf("Watching '%s' for appended events. Press Ctrl+C to stop.\n", path);
    while (keep_watching != 0) {
        bool processed_event = false;

        clearerr(file);
        while (fgets(line, sizeof(line), file) != NULL) {
            size_t line_length = strlen(line);

            watched_line_number++;
            if (strchr(line, '\n') == NULL && strchr(line, '\r') == NULL && feof(file) != 0) {
                if (fseek(file, -(long)line_length, SEEK_CUR) != 0) {
                    fprintf(stderr, "Warning: unable to defer incomplete watched log line.\n");
                }
                clearerr(file);
                watched_line_number--;
                break;
            }
            line[strcspn(line, "\r\n")] = '\0';
            if (!process_watched_line(line, store, tracker, watched_line_number)) {
                (void)fclose(file);
                return false;
            }
            processed_event = true;
        }
        if (ferror(file) != 0) {
            fprintf(stderr, "Error: read failure while watching '%s'.\n", path);
            (void)fclose(file);
            return false;
        }
        if (processed_event) {
            printf("[watch] processed appended log event(s).\n");
        }
        platform_sleep_ms(2000U);
    }

    (void)fclose(file);
    printf("\nWatch stopped cleanly.\n");
    return true;
}

int main(int argc, char *argv[]) {
    const char *file_path = NULL;
    AnalysisOptions options = {NULL, NULL, 5};
    bool create_report = false;
    bool watch_mode = false;
    LogStore store;
    FailureTracker tracker;
    int argument_index;
    int exit_status = EXIT_FAILURE;

    memset(&store, 0, sizeof(store));
    memset(&tracker, 0, sizeof(tracker));

    for (argument_index = 1; argument_index < argc; argument_index++) {
        const char *argument = argv[argument_index];

        if (strcmp(argument, "-h") == 0 || strcmp(argument, "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        }
        if (strcmp(argument, "-f") == 0 || strcmp(argument, "--file") == 0) {
            if (++argument_index >= argc) {
                fprintf(stderr, "Error: %s requires a path.\n", argument);
                print_usage(argv[0]);
                return EXIT_FAILURE;
            }
            file_path = argv[argument_index];
        } else if (strcmp(argument, "--level") == 0) {
            if (++argument_index >= argc || !is_valid_log_level(argv[argument_index])) {
                fprintf(stderr, "Error: --level requires INFO, WARN, ERROR, or CRITICAL.\n");
                return EXIT_FAILURE;
            }
            options.level_filter = argv[argument_index];
        } else if (strcmp(argument, "--ip") == 0) {
            if (++argument_index >= argc || argv[argument_index][0] == '\0') {
                fprintf(stderr, "Error: --ip requires a non-empty address.\n");
                return EXIT_FAILURE;
            }
            options.ip_filter = argv[argument_index];
        } else if (strcmp(argument, "--threshold") == 0) {
            if (++argument_index >= argc || !parse_positive_integer(argv[argument_index],
                                                                      &options.brute_force_threshold)) {
                fprintf(stderr, "Error: --threshold requires a positive integer.\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argument, "--report") == 0) {
            create_report = true;
        } else if (strcmp(argument, "--watch") == 0) {
            watch_mode = true;
        } else {
            fprintf(stderr, "Error: unrecognized option '%s'.\n", argument);
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (file_path == NULL) {
        fprintf(stderr, "Error: a log file is required.\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
    if (!init_log_store(&store)) {
        fprintf(stderr, "Error: unable to allocate the log store.\n");
        goto cleanup;
    }
    if (!parse_log_file(file_path, &store)) {
        goto cleanup;
    }
    if (!init_failure_tracker(&tracker, options.brute_force_threshold)) {
        fprintf(stderr, "Error: unable to allocate the intrusion tracker.\n");
        goto cleanup;
    }
    if (!initialize_tracker_from_store(&tracker, &store)) {
        goto cleanup;
    }

    if (!print_log_summary(&store, &options)) {
        goto cleanup;
    }
    print_brute_force_suspects(&tracker);

    if (watch_mode) {
        if (signal(SIGINT, handle_sigint) == SIG_ERR) {
            fprintf(stderr, "Error: unable to register SIGINT handler.\n");
            goto cleanup;
        }
        if (!watch_log_file(file_path, &store, &tracker)) {
            goto cleanup;
        }
        if (!print_log_summary(&store, &options)) {
            goto cleanup;
        }
        print_brute_force_suspects(&tracker);
    }

    if (create_report) {
        if (!export_csv_reports(&store, &options, &tracker)) {
            goto cleanup;
        }
        if (platform_rscript_available()) {
            printf("Running Base-R statistical report...\n");
            (void)fflush(stdout);
            if (!platform_run_report_script()) {
                fprintf(stderr, "Warning: Rscript failed; CSV telemetry remains available in reports/.\n");
            }
        } else {
            printf("Rscript is unavailable; CSV telemetry was saved to reports/ and PNG chart generation was skipped.\n");
        }
    }

    exit_status = EXIT_SUCCESS;

cleanup:
    free_failure_tracker(&tracker);
    free_log_store(&store);
    return exit_status;
}
