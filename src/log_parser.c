#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "analyzer.h"
#include "log_parser.h"

#define INITIAL_LOG_CAPACITY 16U
#define LOG_LINE_BUFFER_SIZE 512U

bool init_log_store(LogStore *store) {
    if (store == NULL) {
        return false;
    }

    store->entries = malloc(INITIAL_LOG_CAPACITY * sizeof(*store->entries));
    if (store->entries == NULL) {
        store->count = 0U;
        store->capacity = 0U;
        return false;
    }

    store->count = 0U;
    store->capacity = INITIAL_LOG_CAPACITY;
    return true;
}

bool append_log_entry(LogStore *store, const LogEntry *entry) {
    LogEntry *expanded_entries;
    size_t expanded_capacity;

    if (store == NULL || entry == NULL) {
        return false;
    }

    if (store->count == store->capacity) {
        expanded_capacity = store->capacity == 0U ? INITIAL_LOG_CAPACITY : store->capacity * 2U;
        if (expanded_capacity < store->capacity ||
            expanded_capacity > SIZE_MAX / sizeof(*store->entries)) {
            return false;
        }
        expanded_entries = realloc(store->entries, expanded_capacity * sizeof(*store->entries));
        if (expanded_entries == NULL) {
            return false;
        }
        store->entries = expanded_entries;
        store->capacity = expanded_capacity;
    }

    store->entries[store->count] = *entry;
    store->count++;
    return true;
}

bool parse_log_line(const char *line, LogEntry *entry) {
    char timestamp[32];
    char ip_address[46];
    char level[16];
    char method[16];
    char endpoint[128];
    char trailing_character;
    int status_code;
    int matched_fields;

    if (line == NULL || entry == NULL) {
        return false;
    }

    matched_fields = sscanf(line, "%31s %45s %15s %d %15s %127s %c", timestamp, ip_address,
                            level, &status_code, method, endpoint, &trailing_character);
    if (matched_fields != 6 || !is_valid_log_level(level) || status_code < 100 ||
        status_code > 599) {
        return false;
    }

    memset(entry, 0, sizeof(*entry));
    strcpy(entry->timestamp, timestamp);
    strcpy(entry->ip_address, ip_address);
    strcpy(entry->level, level);
    entry->status_code = status_code;
    strcpy(entry->endpoint, endpoint);
    return true;
}

bool parse_log_file(const char *path, LogStore *store) {
    FILE *file;
    char line[LOG_LINE_BUFFER_SIZE];
    size_t line_number = 0U;
    bool success = true;

    if (path == NULL || store == NULL) {
        return false;
    }

    file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "Error: unable to open log file '%s'.\n", path);
        return false;
    }

    while (fgets(line, sizeof(line), file) != NULL) {
        LogEntry entry;
        bool line_is_complete;

        line_number++;
        line_is_complete = strchr(line, '\n') != NULL || strchr(line, '\r') != NULL || feof(file) != 0;
        if (!line_is_complete) {
            int character;

            while ((character = fgetc(file)) != '\n' && character != EOF) {
                /* Consume a line that exceeds the fixed input buffer. */
            }
            fprintf(stderr, "Warning: malformed log line %zu ignored (line is too long).\n", line_number);
            continue;
        }

        line[strcspn(line, "\r\n")] = '\0';
        if (!parse_log_line(line, &entry)) {
            fprintf(stderr, "Warning: malformed log line %zu ignored.\n", line_number);
            continue;
        }
        if (!append_log_entry(store, &entry)) {
            fprintf(stderr, "Error: out of memory while storing log line %zu.\n", line_number);
            success = false;
            break;
        }
    }

    if (ferror(file) != 0) {
        fprintf(stderr, "Error: failed while reading log file '%s'.\n", path);
        success = false;
    }
    (void)fclose(file);
    return success;
}

void free_log_store(LogStore *store) {
    if (store == NULL) {
        return;
    }
    free(store->entries);
    store->entries = NULL;
    store->count = 0U;
    store->capacity = 0U;
}
