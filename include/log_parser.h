#ifndef LOG_PARSER_H
#define LOG_PARSER_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    char timestamp[32];
    char ip_address[46];
    char level[16];
    int status_code;
    char endpoint[128];
} LogEntry;

typedef struct {
    LogEntry *entries;
    size_t count;
    size_t capacity;
} LogStore;

bool init_log_store(LogStore *store);
bool parse_log_line(const char *line, LogEntry *entry);
bool append_log_entry(LogStore *store, const LogEntry *entry);
bool parse_log_file(const char *path, LogStore *store);
void free_log_store(LogStore *store);

#endif
