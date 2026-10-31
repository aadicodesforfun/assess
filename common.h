#ifndef COMMON_H
#define COMMON_H

/* Feature-test macros. common.h must be the FIRST include in every .c file
 * so these are defined before any system header is pulled in. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

typedef enum { MODE_FIX, MODE_EXPLAIN, MODE_DRY_RUN, MODE_ASK } AppMode;

#define MAX_ERR_SIZE      8192
#define MAX_RESPONSE_SIZE 65536
#define MAX_CMD_LEN       4096
#define HISTORY_FILE      ".assess_history"
#define AUDIT_FILE        ".assess_audit"
#define DEFAULT_MODEL     "llama-3.1-8b-instant"

#endif /* COMMON_H */
