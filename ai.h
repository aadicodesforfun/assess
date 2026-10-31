#ifndef AI_H
#define AI_H

#include "common.h"

/* Analyze a failed command (or, in MODE_ASK, a natural-language request),
 * print a suggested fix, and optionally run it after confirmation. */
void get_ai_suggestion(const char *error_log, const char *full_command,
                       AppMode mode, const char *model, int retry_depth);

#endif /* AI_H */
