#include "common.h"
#include "exec.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <errno.h>
#include <poll.h>
#include <wordexp.h>

static int tokenize_shell(const char *cmd, wordexp_t *we) {
    int rc = wordexp(cmd, we, WRDE_NOCMD | WRDE_SHOWERR);
    if (rc != 0) {
        if (rc == WRDE_NOSPACE) wordfree(we);
        return -1;
    }
    return 0;
}

int needs_shell(const char *cmd) {
    if (!cmd) return 0;
    int in_single = 0, in_double = 0;
    for (const char *p = cmd; *p; p++) {
        char c = *p;
        if (c == '\\' && !in_single) { p++; continue; }
        if (c == '\'' && !in_double) { in_single = !in_single; continue; }
        if (c == '"'  && !in_single) { in_double  = !in_double;  continue; }
        if (in_single || in_double) continue;

        if (c == ';' || c == '|' || c == '&' || c == '>' || c == '<' ||
            c == '(' || c == ')' || c == '`' || c == '\n' || c == '*' ||
            c == '?' || c == '[' || c == ']' || c == '{' || c == '}' ||
            c == '~' || c == '$') {

            if (c == '$') {
                char next = p[1];
                if (next == '\0' || next == ' ' || next == '\t') continue;
            }
            return 1;
        }
    }
    return 0;
}

int execute_command(const char *cmd, char **err_out, size_t err_out_sz) {
    char *err_buf = (err_out && *err_out) ? *err_out : NULL;

    int use_shell = needs_shell(cmd);
    wordexp_t we;
    char **argv = NULL;
    int we_valid = 0;

    if (!use_shell) {
        if (tokenize_shell(cmd, &we) != 0) {
            if (err_buf && err_out_sz > 0)
                snprintf(err_buf, err_out_sz,
                         "assess: failed to parse command (quoting?)");
            return -1;
        }
        we_valid = 1;
        if (we.we_wordc == 0) {
            wordfree(&we);
            if (err_buf && err_out_sz > 0)
                snprintf(err_buf, err_out_sz, "assess: empty command");
            return -1;
        }
        argv = we.we_wordv;
    }

    int pipefd[2];
    if (pipe(pipefd) == -1) {
        if (we_valid) wordfree(&we);
        if (err_buf && err_out_sz > 0)
            snprintf(err_buf, err_out_sz, "pipe: %s", strerror(errno));
        return -1;
    }

    pid_t pid = fork();
    if (pid == 0) {

        close(pipefd[0]);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        if (use_shell) {

            execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        } else {
            execvp(argv[0], argv);
        }
        char err_msg[256];
        snprintf(err_msg, sizeof(err_msg), "exec: %s", strerror(errno));
        write(STDERR_FILENO, err_msg, strlen(err_msg));
        _exit(127);
    } else if (pid > 0) {
        close(pipefd[1]);
        if (we_valid) wordfree(&we);

        size_t total = 0;
        char  *buf   = err_buf;
        size_t sz    = err_out_sz;

        struct pollfd pfd = { .fd = pipefd[0], .events = POLLIN };
        for (;;) {
            int pr = poll(&pfd, 1, 100);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP))) {
                ssize_t r = read(pipefd[0],
                                 buf ? buf + total : NULL,
                                 buf ? (sz > total ? sz - total - 1 : 0) : 0);
                if (r > 0) {
                    total += (size_t)r;
                } else if (r == 0) {
                    break;
                } else {
                    if (errno == EINTR || errno == EAGAIN) continue;
                    break;
                }
            }
        }

        for (;;) {
            ssize_t r = read(pipefd[0],
                             buf ? buf + total : NULL,
                             buf ? (sz > total ? sz - total - 1 : 0) : 0);
            if (r > 0) total += (size_t)r;
            else break;
        }
        close(pipefd[0]);
        if (buf && total < sz) buf[total] = '\0';

        int status = 0;
        for (;;) {
            pid_t w = waitpid(pid, &status, 0);
            if (w == -1) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (w == pid) break;
        }
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        return -1;
    } else {
        close(pipefd[0]);
        close(pipefd[1]);
        if (we_valid) wordfree(&we);
        if (err_buf && err_out_sz > 0)
            snprintf(err_buf, err_out_sz, "fork: %s", strerror(errno));
        return -1;
    }
}

void reconstruct_command(char *output, size_t out_size,
                         char **argv, int start_idx) {
    output[0] = '\0';
    size_t total = 0;

    for (int i = start_idx; argv[i] != NULL; i++) {
        const char *arg = argv[i];
        size_t arg_len = strlen(arg);

        int has_shell_syntax = needs_shell(arg);

        int needs_quote = !has_shell_syntax &&
                          (strchr(arg, ' ')  != NULL ||
                           strchr(arg, '\t') != NULL ||
                           strchr(arg, '\'') != NULL ||
                           strchr(arg, '"')  != NULL ||
                           strchr(arg, '\\') != NULL);

        size_t need = (needs_quote ? arg_len * 2 + 2 : arg_len) + 2;
        if (total + need >= out_size) break;

        if (i > start_idx) { strncat(output, " ", out_size - total - 1); total++; }

        if (!needs_quote) {
            strncat(output, arg, out_size - total - 1);
            total += arg_len;
        } else {
            strncat(output, "\"", out_size - total - 1); total++;
            for (size_t k = 0; k < arg_len && total + 2 < out_size; k++) {
                if (arg[k] == '"' || arg[k] == '\\') {
                    strncat(output, "\\", out_size - total - 1); total++;
                }
                char one[2] = { arg[k], 0 };
                strncat(output, one, out_size - total - 1); total++;
            }
            strncat(output, "\"", out_size - total - 1); total++;
        }
    }
}

void shell_escape_single(const char *in, char *out, size_t out_sz) {
    size_t j = 0;
    if (j + 1 < out_sz) out[j++] = '\'';
    for (size_t i = 0; in[i] && j + 4 < out_sz; i++) {
        if (in[i] == '\'') {
            out[j++] = '\'';
            out[j++] = '\\';
            out[j++] = '\'';
            out[j++] = '\'';
        } else {
            out[j++] = in[i];
        }
    }
    if (j + 1 < out_sz) out[j++] = '\'';
    out[j] = '\0';
}
