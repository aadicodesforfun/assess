#include "common.h"
#include "safety.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static char *str_dup_lower(const char *s) {
    size_t n = strlen(s);
    char *out = malloc(n + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < n; i++) out[i] = tolower((unsigned char)s[i]);
    out[n] = '\0';
    return out;
}

static void collapse_ws(char *s) {
    char *src = s, *dst = s;
    int in_ws = 0;
    while (*src) {
        if (*src == ' ' || *src == '\t' || *src == '\n' || *src == '\r') {
            if (!in_ws && dst != s) { *dst++ = ' '; in_ws = 1; }
        } else {
            *dst++ = *src;
            in_ws = 0;
        }
        src++;
    }
    *dst = '\0';

    if (dst > s && dst[-1] == ' ') dst[-1] = '\0';
}

SafetyResult check_safety(const char *cmd) {
    SafetyResult r = { .verdict = SAFETY_SAFE, .reason = "", .url = "" };

    if (!cmd || !*cmd) {
        r.verdict = SAFETY_HARD_BLOCK;
        snprintf(r.reason, sizeof(r.reason), "empty command");
        return r;
    }

    char *lower = str_dup_lower(cmd);
    if (!lower) return r;

    char *cleaned = strdup(lower);
    if (!cleaned) { free(lower); return r; }
    collapse_ws(cleaned);

    static const struct { const char *pat; const char *why; } hard_rules[] = {
        { "rm -rf /",            "recursive delete of root filesystem" },
        { "rm -rf /*",           "recursive delete of root filesystem" },
        { "rm -rf /etc",         "recursive delete of /etc" },
        { "rm -rf /home",        "recursive delete of /home" },
        { "rm -rf /usr",         "recursive delete of /usr" },
        { "rm -rf /var",         "recursive delete of /var" },
        { "rm -rf /boot",        "recursive delete of /boot" },
        { "rm -rf /proc",        "recursive delete of /proc" },
        { "rm -rf /sys",         "recursive delete of /sys" },
        { "rm -rf /dev",         "recursive delete of /dev" },
        { "rm -rf ~",            "recursive delete of home directory" },
        { "rm -rf $home",        "recursive delete of home directory" },
        { "rm -fr /",            "recursive delete of root filesystem" },
        { "rm -fr /*",           "recursive delete of root filesystem" },
        { "rm -fr ~",            "recursive delete of home directory" },

        { "mkfs",                "filesystem reformat" },
        { "mke2fs",              "filesystem reformat" },

        { "dd if=",              "raw dd to device/file" },
        { "dd of=/dev/sd",       "dd write to block device" },
        { "dd of=/dev/nvme",     "dd write to NVMe device" },
        { "dd of=/dev/disk",     "dd write to disk device" },

        { "> /dev/sd",           "redirect to block device" },
        { "> /dev/nvme",         "redirect to NVMe device" },
        { "> /dev/disk",         "redirect to disk device" },

        { ":(){:|:&};:",         "fork bomb" },
        { ":() { :|:& } ;:",     "fork bomb" },
        { ": () { : | : & } ; :", "fork bomb" },
        { "fork bomb",           "fork bomb" },

        { "reboot",              "system reboot" },
        { "poweroff",            "system poweroff" },
        { "shutdown",            "system shutdown" },
        { "halt",                "system halt" },
        { "init 0",              "system halt" },
        { "init 6",              "system reboot" },
        { "kill -9 1",           "killing init" },
        { "kill -9 -1",          "killing all processes" },
        { "kill -kill 1",        "killing init" },

        { "chmod -r 777 /",      "chmod 777 on root" },
        { "chmod -r 000 /",      "chmod 000 on root" },
        { "chown -r",            "recursive chown" },

        { "mv / /",              "mv from root" },
        { "cp / /",              "cp from root" },
        { "cp -r / /",           "cp -r from root" },

        { "rm -rf *",            "recursive delete of all files in CWD (glob)" },
        { "rm -rf .",            "recursive delete of current directory" },
        { "rm -rf ..",           "recursive delete of PARENT directory" },
        { "rm -rf ~/*",          "recursive delete of home directory (glob)" },
        { "rm -rf ~",            "recursive delete of home directory" },
        { "rm -fr *",            "recursive delete of all files in CWD (glob)" },
        { "rm -fr .",            "recursive delete of current directory" },
        { "rm -fr ..",           "recursive delete of PARENT directory" },
        { "rm -r *",             "recursive delete of all files in CWD (glob)" },
        { "rm -r .",             "recursive delete of current directory" },
        { "rm -r ..",            "recursive delete of PARENT directory" },

        { "find / -delete",      "find -delete from root" },
        { "find / -exec rm",     "find -exec rm from root" },
        { "find ~ -delete",      "find -delete from home" },

        { "tar -czf / ",         "suspicious tar invocation (check target)" },
        { "tar -czf - /",        "tar streaming entire root filesystem" },

        { NULL, NULL }
    };

    for (size_t i = 0; hard_rules[i].pat; i++) {
        if (strstr(cleaned, hard_rules[i].pat)) {
            r.verdict = SAFETY_HARD_BLOCK;
            snprintf(r.reason, sizeof(r.reason), "%s", hard_rules[i].why);
            free(lower); free(cleaned);
            return r;
        }
    }

    int has_curl = strstr(cleaned, "curl") != NULL;
    int has_wget = strstr(cleaned, "wget") != NULL;
    int has_remote = has_curl || has_wget;

    int has_sh_exec = 0;
    if (strstr(cleaned, "| sh") || strstr(cleaned, "|bash") ||
        strstr(cleaned, "| bash") || strstr(cleaned, "|sh") ||
        strstr(cleaned, "| /bin/sh") || strstr(cleaned, "| /bin/bash") ||
        strstr(cleaned, "| zsh") || strstr(cleaned, "|/bin/")) {
        has_sh_exec = 1;
    }
    if (strstr(cleaned, "sh -c") || strstr(cleaned, "bash -c") ||
        strstr(cleaned, "zsh -c") || strstr(cleaned, "eval ")) {

        if (has_remote) has_sh_exec = 1;
    }

    if (has_remote && has_sh_exec) {
        r.verdict = SAFETY_SOFT_WARN;
        snprintf(r.reason, sizeof(r.reason),
                 "downloads and executes a remote script");

        const char *url_pfx[] = { "https://", "http://", "ftp://" };
        for (size_t i = 0; i < 3; i++) {
            const char *u = strstr(cmd, url_pfx[i]);
            if (u) {

                size_t j = 0;
                while (u[j] && j < sizeof(r.url) - 1 &&
                       u[j] != ' ' && u[j] != '\t' && u[j] != '\n' &&
                       u[j] != '"' && u[j] != '\'' && u[j] != ')') {
                    r.url[j] = u[j];
                    j++;
                }
                r.url[j] = '\0';
                break;
            }
        }
        free(lower); free(cleaned);
        return r;
    }

    if (strncmp(cleaned, "sudo ", 5) == 0) {
        r.verdict = SAFETY_SOFT_WARN;
        snprintf(r.reason, sizeof(r.reason), "runs with sudo privileges");
        free(lower); free(cleaned);
        return r;
    }

    if (strncmp(cleaned, "rm ", 3) == 0) {

        const char *p = cleaned + 3;
        while (*p == ' ') p++;
        int has_recursive = 0;
        if (strncmp(p, "-rf", 3) == 0 || strncmp(p, "-fr", 3) == 0 ||
            strncmp(p, "-r", 2) == 0  || strncmp(p, "--recursive", 11) == 0) {
            has_recursive = 1;
        }
        if (has_recursive) {

            const char *args = cmd + 3;
            while (*args == ' ') args++;

            while (*args && *args != ' ') args++;
            while (*args == ' ') args++;

            while (*args) {

                const char *tok_start = args;
                int in_q = 0;
                const char *tok_end = args;
                while (*tok_end) {
                    if (*tok_end == '\'' || *tok_end == '"') {
                        in_q = !in_q;
                    } else if (*tok_end == ' ' && !in_q) {
                        break;
                    }
                    tok_end++;
                }
                size_t tok_len = (size_t)(tok_end - tok_start);

                int is_quoted = (tok_start[0] == '\'' || tok_start[0] == '"');
                if (!is_quoted && tok_len > 0) {
                    char tok[64] = {0};
                    if (tok_len < sizeof(tok)) {
                        memcpy(tok, tok_start, tok_len);
                        if (strcmp(tok, "*") == 0 ||
                            strcmp(tok, ".") == 0 ||
                            strcmp(tok, "..") == 0 ||
                            strcmp(tok, "~") == 0 ||
                            strcmp(tok, "~/*") == 0 ||
                            strcmp(tok, "/*") == 0 ||
                            strstr(tok, "*") ) {
                            r.verdict = SAFETY_HARD_BLOCK;
                            snprintf(r.reason, sizeof(r.reason),
                                "recursive rm with glob/dot target '%s'", tok);
                            free(lower); free(cleaned);
                            return r;
                        }
                    }
                }

                args = tok_end;
                while (*args == ' ') args++;
            }
        }
    }

    free(lower);
    free(cleaned);
    return r;
}

int is_command_safe(const char *cmd) {
    SafetyResult r = check_safety(cmd);
    if (r.verdict == SAFETY_HARD_BLOCK) {
        fprintf(stderr,
                "\033[31m[!] Blocked potentially dangerous command: %s\033[0m\n",
                r.reason);
        fprintf(stderr,
                "\033[31m    To override, run with --force (use with extreme caution).\033[0m\n");
        return 0;
    }
    return 1;
}
