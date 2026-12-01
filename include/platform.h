#ifndef PLATFORM_H
#define PLATFORM_H

#include <stdbool.h>

void trigger_os_alert(const char *ip, int failed_attempts);
void platform_sleep_ms(unsigned int milliseconds);
bool platform_rscript_available(void);
bool platform_run_report_script(void);

#endif
