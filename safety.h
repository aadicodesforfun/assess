#ifndef SAFETY_H
#define SAFETY_H

typedef enum {
    SAFETY_SAFE,
    SAFETY_SOFT_WARN,
    SAFETY_HARD_BLOCK,
} SafetyVerdict;

typedef struct {
    SafetyVerdict verdict;
    char reason[128];
    char url[512];
} SafetyResult;

/* Classify a command string. Pure logic, no I/O. */
SafetyResult check_safety(const char *cmd);

/* Returns 1 if the command is not hard-blocked, 0 otherwise.
 * Prints a message to stderr when blocking. */
int is_command_safe(const char *cmd);

#endif /* SAFETY_H */
