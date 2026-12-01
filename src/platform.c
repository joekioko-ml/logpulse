#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "platform.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <time.h>
#endif

#if defined(__linux__) || defined(__APPLE__)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static bool is_safe_ip_address(const char *ip) {
    size_t index;
    size_t length;

    if (ip == NULL) {
        return false;
    }
    length = strlen(ip);
    if (length == 0U || length > 45U) {
        return false;
    }
    for (index = 0U; index < length; index++) {
        unsigned char character = (unsigned char)ip[index];

        if (!(isdigit(character) != 0 || (character >= 'a' && character <= 'f') ||
              (character >= 'A' && character <= 'F') || character == '.' || character == ':')) {
            return false;
        }
    }
    return true;
}

static void print_console_alert(const char *ip, int failed_attempts) {
    fprintf(stderr, "\a[CRITICAL ALERT] BRUTE_FORCE_SUSPECT: %s reached %d failed authentication attempts.\n",
            ip, failed_attempts);
}

void trigger_os_alert(const char *ip, int failed_attempts) {
    char message[128];

    if (!is_safe_ip_address(ip) || failed_attempts < 1) {
        fprintf(stderr, "[CRITICAL ALERT] Refused to send notification with invalid alert data.\n");
        return;
    }
    (void)snprintf(message, sizeof(message), "IP %s reached %d failed authentication attempts.", ip,
                   failed_attempts);

#ifdef __linux__
    {
        pid_t child = fork();
        int child_status;

        if (child == 0) {
            execlp("notify-send", "notify-send", "LogPulse security alert", message, (char *)NULL);
            _exit(EXIT_FAILURE);
        }
        if (child > 0) {
            if (waitpid(child, &child_status, 0) >= 0 && WIFEXITED(child_status) != 0 &&
                WEXITSTATUS(child_status) == EXIT_SUCCESS) {
                return;
            }
        }
    }
    print_console_alert(ip, failed_attempts);
#elif defined(__APPLE__)
    {
        pid_t child = fork();
        int child_status;

        if (child == 0) {
            execlp("osascript", "osascript", "-e", "on run argv", "-e",
                   "display notification (item 1 of argv) with title \"LogPulse security alert\"", "-e",
                   "end run", message, (char *)NULL);
            _exit(EXIT_FAILURE);
        }
        if (child > 0) {
            if (waitpid(child, &child_status, 0) >= 0 && WIFEXITED(child_status) != 0 &&
                WEXITSTATUS(child_status) == EXIT_SUCCESS) {
                return;
            }
        }
    }
    print_console_alert(ip, failed_attempts);
#else
    print_console_alert(ip, failed_attempts);
#endif
}

void platform_sleep_ms(unsigned int milliseconds) {
#ifdef _WIN32
    Sleep(milliseconds);
#else
    struct timespec delay;

    delay.tv_sec = (time_t)(milliseconds / 1000U);
    delay.tv_nsec = (long)(milliseconds % 1000U) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
        /* Resume an interrupted sleep with the remaining interval. */
    }
#endif
}

bool platform_rscript_available(void) {
#ifdef _WIN32
    return system("Rscript --version > NUL 2>&1") == 0;
#else
    return system("Rscript --version > /dev/null 2>&1") == 0;
#endif
}

bool platform_run_report_script(void) {
#ifdef _WIN32
    return system("Rscript scripts\\analyze.R") == 0;
#else
    return system("Rscript scripts/analyze.R") == 0;
#endif
}
