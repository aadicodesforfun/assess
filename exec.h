#ifndef EXEC_H
#define EXEC_H

#include <stddef.h>

/* Returns 1 if cmd contains shell syntax (pipes, globs, redirects, ...)
 * outside of quotes, so it must be run via /bin/sh -c. */
int needs_shell(const char *cmd);

/* Runs cmd, capturing stderr into *err_out (a caller-owned buffer of
 * err_out_sz bytes). err_out may be NULL. Returns the exit code,
 * 128+signal if killed by a signal, or -1 on internal failure. */
int execute_command(const char *cmd, char **err_out, size_t err_out_sz);

/* Joins argv[start_idx..] into one command string, quoting as needed. */
void reconstruct_command(char *output, size_t out_size,
                         char **argv, int start_idx);

/* Wraps `in` in single quotes, escaping embedded single quotes. */
void shell_escape_single(const char *in, char *out, size_t out_sz);

#endif /* EXEC_H */
