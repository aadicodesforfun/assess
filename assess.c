/*
 * assess v0.3.0 - Self-healing CLI tool
 *
 * CHANGES FROM v0.2.0:
 *  - S1: --dry-run now prevents the ORIGINAL command from executing too
 *  - S2: original command is safety-checked before exec
 *  - S3: blacklist replaced with comprehensive pattern checks
 *  - S4: clean_command no longer strips quotes (uses wordexp instead)
 *  - S5: sudo executions are logged to history with SUDO: prefix
 *  - C1: added #include <time.h>
 *  - C2: added _POSIX_C_SOURCE / _DEFAULT_SOURCE feature macros
 *  - C3: removed double JSON escaping (cJSON does it)
 *  - C4: execute_fixed_command uses wordexp(3) for proper quoting
 *  - C5: prompt buffer enlarged to fit max error + cmd
 *  - C6: fflush(stdout) before every system() call; setvbuf line-buffered
 *  - C7: confirmation prompt handles EOF correctly
 *  - C8: busy-wait replaced with poll()
 *  - C9: tolower((unsigned char)) cast
 *  - C10: arg parser rewritten as while-loop with error reporting
 *  - C11: reconstruct_command re-quotes args containing whitespace
 *  - C12: apropos input is shell-escaped
 *  - M1: strdup result checked for NULL
 *  - M2: cJSON allocations checked
 *  - M3: write_callback signals truncation via buffer flag
 *  - NEW: MODE_ASK for natural-language -> command translation
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <poll.h>
#include <wordexp.h>
#include <curl/curl.h>
#include "cJSON.h"

typedef enum { MODE_FIX, MODE_EXPLAIN, MODE_DRY_RUN, MODE_ASK } AppMode;

#define MAX_ERR_SIZE 8192
#define MAX_RESPONSE_SIZE 65536
#define MAX_CMD_LEN 4096
#define HISTORY_FILE ".assess_history"
#define AUDIT_FILE   ".assess_audit"
#define DEFAULT_MODEL "llama-3.1-8b-instant"
#define GROQ_ENDPOINT "https://api.groq.com/openai/v1/chat/completions"

typedef struct {
    char    *data;
    size_t   size;
    size_t   cap;
    int      truncated;
} CurlBuffer;

/* ---------- forward declarations ---------- */
static void add_to_history(const char *original, const char *fixed, const char *tag);
static void audit_log(const char *cmd, int exit_code);
static int  is_command_safe(const char *cmd);
static void clean_command(char *str);
static int  execute_command(const char *cmd, char **err_out, size_t err_out_sz);
static void get_ai_suggestion(const char *error_log, const char *full_command,
                              AppMode mode, const char *model, int retry_depth);
static int  needs_shell(const char *cmd);

/* =====================================================================
 *  SAFETY
 * ===================================================================== */

/* Safety verdict categories:
 *   SAFE       — no concerns
 *   SOFT_WARN  — sensitive (remote script exec, sudo, etc.) but possibly legit;
 *                caller should require EXPLICIT confirmation showing the URL/source
 *   HARD_BLOCK — truly dangerous; refuse unless --force is given
 */
typedef enum {
    SAFETY_SAFE,
    SAFETY_SOFT_WARN,
    SAFETY_HARD_BLOCK,
} SafetyVerdict;

typedef struct {
    SafetyVerdict verdict;
    char reason[128];
    char url[512];        /* extracted URL for SOFT_WARN cases (empty if N/A) */
} SafetyResult;

/* Lowercase a string into a freshly malloc'd buffer. Returns NULL on OOM. */
static char *str_dup_lower(const char *s) {
    size_t n = strlen(s);
    char *out = malloc(n + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < n; i++) out[i] = tolower((unsigned char)s[i]);
    out[n] = '\0';
    return out;
}

/* Collapse runs of whitespace into single spaces. Mutates `s` in place. */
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
    /* trim trailing space */
    if (dst > s && dst[-1] == ' ') dst[-1] = '\0';
}

/*
 * Comprehensive safety check.
 *
 * Strategy:
 *   - HARD_BLOCK: destructive ops (rm -rf /, dd to device, mkfs, fork bomb, etc.)
 *   - SOFT_WARN:  sensitive but possibly legit (curl|sh install scripts, sudo)
 *                 — caller should show the URL/source and require explicit consent
 *   - SAFE:       everything else
 *
 * The returned struct owns `reason` and `url` as static buffers (no alloc).
 */
static SafetyResult check_safety(const char *cmd) {
    SafetyResult r = { .verdict = SAFETY_SAFE, .reason = "", .url = "" };

    if (!cmd || !*cmd) {
        r.verdict = SAFETY_HARD_BLOCK;
        snprintf(r.reason, sizeof(r.reason), "empty command");
        return r;
    }

    char *lower = str_dup_lower(cmd);
    if (!lower) return r;  /* OOM - can't check, treat as safe */

    char *cleaned = strdup(lower);
    if (!cleaned) { free(lower); return r; }
    collapse_ws(cleaned);

    /* ---- HARD BLOCK rules ---- */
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

        /* GLOB-BASED DESTRUCTIVE PATTERNS
           These are dangerous because the SHELL expands the glob before rm
           sees it, so the actual command becomes "rm -rf <everything>".
           We catch them by looking for the glob character as the target. */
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

        /* find with -delete or -exec rm anywhere starting from root
           (e.g. `find / -delete` is catastrophic) */
        { "find / -delete",      "find -delete from root" },
        { "find / -exec rm",     "find -exec rm from root" },
        { "find ~ -delete",      "find -delete from home" },

        /* tar of root to a pipe or device (rare but catastrophic) */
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

    /* ---- SOFT WARN rules: remote script execution ----
       Patterns like:
         curl ... | sh
         curl ... | bash
         bash -c "$(curl ...)"
         sh -c "$(wget ...)"
         eval "$(curl ...)"
       These are LEGITIMATE for installing tools (brew, nvm, rust, etc.) but
       warrant explicit confirmation showing the URL. */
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
        /* Only treat as soft-warn if combined with curl/wget.
           A bare `bash -c 'echo hi'` is fine. */
        if (has_remote) has_sh_exec = 1;
    }

    if (has_remote && has_sh_exec) {
        r.verdict = SAFETY_SOFT_WARN;
        snprintf(r.reason, sizeof(r.reason),
                 "downloads and executes a remote script");

        /* Try to extract the URL for display. Look for http(s):// in the
           ORIGINAL command (not lowercased, in case URL has caps). */
        const char *url_pfx[] = { "https://", "http://", "ftp://" };
        for (size_t i = 0; i < 3; i++) {
            const char *u = strstr(cmd, url_pfx[i]);
            if (u) {
                /* Copy until whitespace, quote, or end */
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

    /* ---- SOFT WARN: sudo ----
       sudo itself is fine, but worth a heads-up if the AI suggested it. */
    if (strncmp(cleaned, "sudo ", 5) == 0) {
        r.verdict = SAFETY_SOFT_WARN;
        snprintf(r.reason, sizeof(r.reason), "runs with sudo privileges");
        free(lower); free(cleaned);
        return r;
    }

    /* ---- HARD BLOCK: rm with -r AND a bare glob/dot target ----
       Catch patterns the substring rules above missed, like:
         rm -rf *.txt        (deletes all .txt in CWD)
         rm -rf * backup/    (deletes everything plus backup)
         rm  -r  .           (extra spaces)
       Strategy: if cmd starts with rm + -r flag combo, scan args after the
       flags for any unquoted *, ., .., ~, or home-dir glob. */
    if (strncmp(cleaned, "rm ", 3) == 0) {
        /* Find the flag token (e.g. "-rf", "-fr", "-r", "--recursive") */
        const char *p = cleaned + 3;
        while (*p == ' ') p++;
        int has_recursive = 0;
        if (strncmp(p, "-rf", 3) == 0 || strncmp(p, "-fr", 3) == 0 ||
            strncmp(p, "-r", 2) == 0  || strncmp(p, "--recursive", 11) == 0) {
            has_recursive = 1;
        }
        if (has_recursive) {
            /* Walk the remaining args (in the ORIGINAL cmd, not lowercased,
               so we can detect quoting). For each whitespace-separated token
               that is NOT inside quotes, check if it's a bare glob or dot. */
            const char *args = cmd + 3;
            while (*args == ' ') args++;
            /* skip the flag token */
            while (*args && *args != ' ') args++;
            while (*args == ' ') args++;

            /* Now `args` points at the first real target. Scan tokens. */
            while (*args) {
                /* Find end of this token (respecting quotes) */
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

                /* If token is not quoted, check for dangerous targets */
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
                            strstr(tok, "*") /* any glob */) {
                            r.verdict = SAFETY_HARD_BLOCK;
                            snprintf(r.reason, sizeof(r.reason),
                                "recursive rm with glob/dot target '%s'", tok);
                            free(lower); free(cleaned);
                            return r;
                        }
                    }
                }

                /* Advance to next token */
                args = tok_end;
                while (*args == ' ') args++;
            }
        }
    }

    free(lower);
    free(cleaned);
    return r;
}

/* Backward-compat shim: returns 1 if NOT hard-blocked, 0 if hard-blocked.
   Used by main() to gate the ORIGINAL command before exec. */
static int is_command_safe(const char *cmd) {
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

/* =====================================================================
 *  STRING HELPERS
 * ===================================================================== */

/* Strip trailing AI explanations like "(assuming...)" and comments.
   Does NOT strip quotes (was a v0.2 bug). */
static void clean_command(char *str) {
    if (!str || !*str) return;

    /* Strip trailing AI explanations in parens.
       Only strip if the paren is the LAST thing on the line (trailing note),
       not if it appears mid-command (e.g. sed 's/(/x/'). */
    char *paren = strchr(str, '(');
    if (paren) {
        /* Only treat as trailing if everything after is whitespace/empty */
        size_t rest_len = strlen(paren);
        int only_trailing = 1;
        for (size_t i = 1; i < rest_len; i++) {
            if (!isspace((unsigned char)paren[i])) { only_trailing = 0; break; }
        }
        if (only_trailing) *paren = '\0';
    }

    /* Strip shell comments starting with # (but not URLs like http://) */
    char *hash = strchr(str, '#');
    while (hash) {
        /* Treat as comment only if preceded by whitespace or start */
        if (hash == str || isspace((unsigned char)hash[-1])) {
            *hash = '\0';
            break;
        }
        hash = strchr(hash + 1, '#');
    }

    /* Trim trailing whitespace and stray punctuation */
    char *end = str + strlen(str) - 1;
    while (end > str &&
           (*end == ' ' || *end == '\n' || *end == '\r' || *end == '\t' || *end == ':'))
        *end-- = '\0';

    /* Trim leading whitespace */
    char *dst = str;
    while (*dst == ' ' || *dst == '\t') dst++;
    if (dst != str) memmove(str, dst, strlen(dst) + 1);
}

/* Re-quote argv back into a shell-safe string.

   Strategy per arg:
     - If the arg contains shell metacharacters (&&, |, ;, >, $, etc.),
       DON'T re-quote — it's shell syntax the user typed as a single string
       (e.g. `assess "cd foo && ls"`). Let sh parse it.
     - If the arg contains whitespace but NO shell metacharacters,
       wrap in double quotes — it's a filename with spaces
       (e.g. `assess cp "my file.txt" dest`).
     - Otherwise, emit as-is. */
static void reconstruct_command(char *output, size_t out_size,
                                char **argv, int start_idx) {
    output[0] = '\0';
    size_t total = 0;

    for (int i = start_idx; argv[i] != NULL; i++) {
        const char *arg = argv[i];
        size_t arg_len = strlen(arg);

        /* If this arg contains shell metacharacters, treat it as shell syntax
           and pass through verbatim (no re-quoting). This lets users write
           `assess "cd foo && ls"` and have it work. */
        int has_shell_syntax = needs_shell(arg);

        int needs_quote = !has_shell_syntax &&
                          (strchr(arg, ' ')  != NULL ||
                           strchr(arg, '\t') != NULL ||
                           strchr(arg, '\'') != NULL ||
                           strchr(arg, '"')  != NULL ||
                           strchr(arg, '\\') != NULL);

        /* rough upper bound for one arg: 2*len + 2 quotes + space + nul */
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

/* Escape a string for safe inclusion inside single-quoted shell context.
   Used for the apropos command to prevent injection. */
static void shell_escape_single(const char *in, char *out, size_t out_sz) {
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

/* =====================================================================
 *  CONFIG / HISTORY
 * ===================================================================== */

static char *home_path(const char *suffix, char *buf, size_t buf_sz) {
    const char *home = getenv("HOME");
    if (!home) return NULL;
    snprintf(buf, buf_sz, "%s/%s", home, suffix);
    return buf;
}

static void add_to_history(const char *original, const char *fixed, const char *tag) {
    char path[512];
    if (!home_path(HISTORY_FILE, path, sizeof(path))) return;

    FILE *f = fopen(path, "a");
    if (!f) return;

    time_t now = time(NULL);
    char time_buf[64] = "unknown";
    char *ct = ctime(&now);
    if (ct) {
        strncpy(time_buf, ct, sizeof(time_buf) - 1);
        time_buf[sizeof(time_buf) - 1] = '\0';
        time_buf[strcspn(time_buf, "\n")] = '\0';
    }
    fprintf(f, "[%s]%s %s -> %s\n",
            time_buf, tag ? tag : "", original, fixed);
    fclose(f);
}

static void audit_log(const char *cmd, int exit_code) {
    char path[512];
    if (!home_path(AUDIT_FILE, path, sizeof(path))) return;

    FILE *f = fopen(path, "a");
    if (!f) return;
    time_t now = time(NULL);
    fprintf(f, "[%ld] exit=%d cmd=%s\n", (long)now, exit_code, cmd);
    fclose(f);
}

static void save_api_key(const char *key) {
    char path[512];
    if (!home_path(".assess_config", path, sizeof(path))) {
        fprintf(stderr, "HOME not set\n"); return;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd == -1) { perror("open"); return; }
    ssize_t n = write(fd, key, strlen(key));
    (void)n;
    close(fd);
    printf("\033[32m[+] API Key saved (mode 0600).\033[0m\n");
}

static void save_model(const char *model) {
    char path[512];
    if (!home_path(".assess_model", path, sizeof(path))) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "%s", model);
    fclose(f);
    printf("\033[32m[+] Default model set to: %s\033[0m\n", model);
}

static const char *get_stored_api_key(void) {
    static char key[512];
    char path[512];
    if (!home_path(".assess_config", path, sizeof(path)))
        return getenv("GROQ_API_KEY");
    FILE *f = fopen(path, "r");
    if (f) {
        if (fgets(key, sizeof(key), f)) {
            key[strcspn(key, "\n")] = 0;
            fclose(f);
            return key;
        }
        fclose(f);
    }
    return getenv("GROQ_API_KEY");
}

static const char *get_default_model(void) {
    static char model[128];
    char path[512];
    if (!home_path(".assess_model", path, sizeof(path)))
        return DEFAULT_MODEL;
    FILE *f = fopen(path, "r");
    if (f) {
        if (fgets(model, sizeof(model), f)) {
            model[strcspn(model, "\n")] = 0;
            fclose(f);
            return model;
        }
        fclose(f);
    }
    return DEFAULT_MODEL;
}

/* =====================================================================
 *  CURL CALLBACK
 * ===================================================================== */

static size_t write_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    CurlBuffer *buf = (CurlBuffer *)userp;

    if (buf->size + realsize >= buf->cap - 1) {
        size_t new_cap = buf->cap * 2;
        while (new_cap < buf->size + realsize + 1) new_cap *= 2;
        char *nd = realloc(buf->data, new_cap);
        if (!nd) {
            /* can't grow - truncate, but lie to libcurl so it keeps going */
            size_t room = buf->cap - buf->size - 1;
            if (room > 0) {
                memcpy(buf->data + buf->size, contents, room);
                buf->size += room;
                buf->data[buf->size] = '\0';
            }
            buf->truncated = 1;
            return realsize;
        }
        buf->data = nd;
        buf->cap = new_cap;
    }
    memcpy(buf->data + buf->size, contents, realsize);
    buf->size += realsize;
    buf->data[buf->size] = '\0';
    return realsize;
}

/* =====================================================================
 *  EXECUTION
 * ===================================================================== */

/* Tokenize `cmd` using wordexp (respects quoting).
   Returns 0 on success and fills *out_argv (caller frees with wordfree).
   Returns -1 on parse failure. */
static int tokenize_shell(const char *cmd, wordexp_t *we) {
    int rc = wordexp(cmd, we, WRDE_NOCMD | WRDE_SHOWERR);
    if (rc != 0) {
        if (rc == WRDE_NOSPACE) wordfree(we);
        return -1;
    }
    return 0;
}

/* Detect shell metacharacters that wordexp can't handle but /bin/sh can.
   Returns 1 if the command needs to go through sh -c, 0 otherwise.
   We deliberately skip quotes — `cmd "a & b"` should NOT be treated as a
   background operator. We scan only chars OUTSIDE quotes. */
static int needs_shell(const char *cmd) {
    if (!cmd) return 0;
    int in_single = 0, in_double = 0;
    for (const char *p = cmd; *p; p++) {
        char c = *p;
        if (c == '\\' && !in_single) { p++; continue; }  /* skip escaped */
        if (c == '\'' && !in_double) { in_single = !in_single; continue; }
        if (c == '"'  && !in_single) { in_double  = !in_double;  continue; }
        if (in_single || in_double) continue;

        /* Unquoted metacharacters */
        if (c == ';' || c == '|' || c == '&' || c == '>' || c == '<' ||
            c == '(' || c == ')' || c == '`' || c == '\n' || c == '*' ||
            c == '?' || c == '[' || c == ']' || c == '{' || c == '}' ||
            c == '~' || c == '$') {
            /* $ is only a metachar if followed by ( or { or a var-name char */
            if (c == '$') {
                char next = p[1];
                if (next == '\0' || next == ' ' || next == '\t') continue;
            }
            return 1;
        }
    }
    return 0;
}

/* Fork/exec a command. Captures stderr into err_out (if provided).
   Returns the exit code, or -1 on internal failure.

   Dispatch strategy:
     - If `cmd` contains shell metacharacters (&&, ||, ;, |, >, $, etc.),
       run via /bin/sh -c so the shell can parse them.
     - Otherwise, use wordexp() + execvp() for proper arg quoting
       (e.g. paths with spaces).

   The safety check (is_command_safe) MUST be called by the caller BEFORE
   this function — execute_command does not re-check. */
static int execute_command(const char *cmd, char **err_out, size_t err_out_sz) {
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
        /* child */
        close(pipefd[0]);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        if (use_shell) {
            /* Pass the whole command to /bin/sh for parsing.
               This handles &&, ||, ;, |, >, $(), etc. */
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

        /* Use poll() to wait efficiently, no busy-wait.
           Loop until pipe EOF (child closed stderr) or unrecoverable error. */
        struct pollfd pfd = { .fd = pipefd[0], .events = POLLIN };
        for (;;) {
            int pr = poll(&pfd, 1, 100);  /* 100ms tick */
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
                    break;  /* EOF - child closed stderr */
                } else {
                    if (errno == EINTR || errno == EAGAIN) continue;
                    break;
                }
            }
        }
        /* Drain anything still in the pipe (in case we exited early). */
        for (;;) {
            ssize_t r = read(pipefd[0],
                             buf ? buf + total : NULL,
                             buf ? (sz > total ? sz - total - 1 : 0) : 0);
            if (r > 0) total += (size_t)r;
            else break;
        }
        close(pipefd[0]);
        if (buf && total < sz) buf[total] = '\0';

        /* Now block until child is reaped. We MUST call waitpid to get status. */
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

/* =====================================================================
 *  AI LOGIC
 * ===================================================================== */

/* Returns a freshly malloc'd string the caller must free, or NULL. */
static char *build_prompt(const char *cmd, const char *err,
                          const char *nl_query, int retry_depth) {
    /* nl_query != NULL => MODE_ASK */
    if (nl_query) {
        char cwd[1024] = {0};
        getcwd(cwd, sizeof(cwd) - 1);

        /* Compute parent dir for context (helps with CWD-rename scenarios). */
        char parent[1024] = {0};
        size_t cwd_len = strlen(cwd);
        if (cwd_len >= sizeof(parent)) cwd_len = sizeof(parent) - 1;
        memcpy(parent, cwd, cwd_len);
        parent[cwd_len] = '\0';
        char *slash = strrchr(parent, '/');
        if (slash) {
            if (slash == parent) parent[1] = '\0';  /* root: parent is "/" */
            else *slash = '\0';
        }

        const char *user = getenv("USER");
        if (!user) user = getenv("LOGNAME");
        if (!user) user = "unknown";

        /* Detect common tools available on PATH (best-effort, non-fatal). */
        char tools[256] = "none detected";
        FILE *fp = popen(
            "for t in git docker kubectl npm pnpm yarn brew apt dnf pacman python3 jq;"
            " do command -v $t >/dev/null 2>&1 && printf '%s ' $t; done",
            "r");
        if (fp) {
            if (fgets(tools, sizeof(tools), fp)) {
                /* strip trailing space */
                size_t L = strlen(tools);
                while (L > 0 && (tools[L-1] == ' ' || tools[L-1] == '\n'))
                    tools[--L] = '\0';
            }
            pclose(fp);
            if (!tools[0]) snprintf(tools, sizeof(tools), "none detected");
        }

        char ctx[1600];
        snprintf(ctx, sizeof(ctx),
                 "OS: %s\nShell: %s\nCWD: %s\nParent dir: %s\nUser: %s\nAvailable tools: %s",
#ifdef __APPLE__
                 "macOS",
#else
                 "Linux",
#endif
                 getenv("SHELL") ? getenv("SHELL") : "unknown",
                 cwd, parent, user, tools);

        size_t need = strlen(nl_query) + strlen(ctx) + 600;
        char *p = malloc(need);
        if (!p) return NULL;
        snprintf(p, need,
                 "Context:\n%s\n\n"
                 "User request (natural language): %s\n\n"
                 "RULES:\n"
                 "1. Reply in EXACTLY this format:\n"
                 "   Analysis: <one sentence>\n"
                 "   Fix: <command>\n"
                 "   Confidence: HIGH/MEDIUM/LOW\n"
                 "2. The Fix: line must contain ONLY the raw shell command (or a `&&` chain).\n"
                 "3. The user is currently INSIDE their CWD. To rename or move the CWD itself,\n"
                 "   use parent-relative paths (e.g. `cd .. && mv oldname newname && cd newname`\n"
                 "   or `mv ../oldname ../newname`). A bare `mv oldname newname` from inside\n"
                 "   oldname will fail with 'No such file or directory'.\n"
                 "4. Prefer portable POSIX commands. On macOS use `brew`, not apt/dnf.\n"
                 "5. Preserve shell quoting for paths containing spaces.\n"
                 "6. If you cannot satisfy the request, reply with exactly: Fix: NONE",
                 ctx, nl_query);
        return p;
    }

    /* Standard error-fix prompt.
       If retry_depth > 0, we are retrying after an AI-suggested fix failed. */
    size_t need = strlen(cmd) + (err ? strlen(err) : 0) + 256;
    char *p = malloc(need);
    if (!p) return NULL;
    if (retry_depth > 0) {
        snprintf(p, need,
                 "Previous AI-suggested command: %s\n"
                 "It failed with this error: %s\n\n"
                 "Suggest a DIFFERENT approach. Reply in the format:\n"
                 "Analysis: <why previous attempt failed + new plan>\n"
                 "Fix: <new command>\n"
                 "Confidence: HIGH/MEDIUM/LOW",
                 cmd, err ? err : "(no stderr)");
    } else {
        snprintf(p, need, "Command: %s\nError: %s",
                 cmd, err ? err : "(no stderr)");
    }
    return p;
}

static void get_ai_suggestion(const char *error_log,
                              const char *full_command,
                              AppMode mode,
                              const char *model,
                              int retry_depth) {
    /* Local heuristic handlers (only for fix mode, not ask mode) */
    if (mode != MODE_ASK) {
        /* If the error starts with "exec:", execvp failed in the child —
           the command itself doesn't exist. Skip local handlers and let
           the AI fix the typo (e.g., mkdirr -> mkdir). */
        if (strncmp(error_log, "exec:", 5) == 0) {
            /* fall through to API call below */
        }
        /* Target file/dir not found - try local first */
        else if (strstr(error_log, "No such file or directory") ||
            strstr(error_log, "cannot find")) {
            const char *filename = strrchr(full_command, ' ');
            if (filename) {
                filename++;
                printf("\n\033[33m💡 Target not found: '%s'\033[0m\n", filename);
                printf("\n\033[36m📂 Files in current directory:\033[0m\n");
                fflush(stdout);
                int rc = system("ls -la 2>/dev/null | head -10");
                (void)rc;
                printf("\n\033[90m(Hint: check spelling or create the file)\033[0m\n");
            }
            return;
        }

        /* Permission denied */
        if (strstr(error_log, "Permission denied") ||
            strstr(error_log, "Operation not permitted")) {
            printf("\n\033[33m💡 Permission denied detected\033[0m\n");
            printf("\n\033[36m⚡ Suggested Fix:\033[0m \033[32msudo %s\033[0m\n",
                   full_command);
            if (mode != MODE_DRY_RUN) {
                printf("\033[33m🤔 Execute with sudo? [y/N]: \033[0m");
                fflush(stdout);
                int c = getchar();
                if (c == EOF) { printf("\n"); return; }
                while (c != '\n') {
                    int ch = getchar();
                    if (ch == EOF) break;
                    if (ch == '\n') break;
                    (void)ch;
                }
                if (c == 'y' || c == 'Y') {
                    char sudo_cmd[MAX_CMD_LEN + 8];
                    snprintf(sudo_cmd, sizeof(sudo_cmd), "sudo %s", full_command);
                    if (is_command_safe(sudo_cmd)) {
                        int rc = execute_command(sudo_cmd, NULL, 0);
                        audit_log(sudo_cmd, rc);
                        if (rc == 0) add_to_history(full_command, sudo_cmd, " SUDO");
                    }
                }
            } else {
                printf("\033[33m[DRY RUN] Would execute: sudo %s\033[0m\n",
                       full_command);
            }
            return;
        }

        /* Plain "command not found" - try local heuristic */
        if (strstr(error_log, "command not found") ||
            strstr(error_log, "not recognized")) {
            printf("\n\033[33m💡 Command not found\033[0m\n");
            const char *cmd_end = strchr(full_command, ' ');
            char cmd_name[128] = {0};
            if (cmd_end) {
                size_t n = (size_t)(cmd_end - full_command);
                if (n >= sizeof(cmd_name)) n = sizeof(cmd_name) - 1;
                memcpy(cmd_name, full_command, n);
            } else {
                strncpy(cmd_name, full_command, sizeof(cmd_name) - 1);
            }
            printf("\n\033[36m🔍 Searching for similar commands...\033[0m\n");
            fflush(stdout);
            char escaped[256];
            shell_escape_single(cmd_name, escaped, sizeof(escaped));
            char search_cmd[512];
            snprintf(search_cmd, sizeof(search_cmd),
                     "apropos %s 2>/dev/null | head -5", escaped);
            int rc = system(search_cmd);
            (void)rc;
            printf("\n\033[90m(Hint: may need to install with package manager)\033[0m\n");
            /* Fall through to AI as well? No - keep behavior: return. */
            return;
        }
    }

    /* ---- API call ---- */
    const char *api_key = get_stored_api_key();
    if (!api_key || !*api_key) {
        fprintf(stderr, "\033[31m[-] API Key missing. Run 'assess -s <key>'\033[0m\n");
        return;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        fprintf(stderr, "Failed to initialize curl\n");
        return;
    }

    CurlBuffer buf;
    buf.cap = 8192;
    buf.data = malloc(buf.cap);
    buf.size = 0;
    buf.truncated = 0;
    if (!buf.data) {
        fprintf(stderr, "Memory error\n");
        curl_easy_cleanup(curl);
        return;
    }
    buf.data[0] = '\0';

    struct curl_slist *headers = NULL;
    char auth_header[700];
    snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s", api_key);
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, auth_header);

    /* Build payload with cJSON - NO manual escaping (cJSON does it). */
    cJSON *payload = cJSON_CreateObject();
    if (!payload) {
        fprintf(stderr, "JSON alloc failed\n");
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        free(buf.data);
        return;
    }
    cJSON_AddStringToObject(payload, "model", model);
    cJSON_AddNumberToObject(payload, "temperature", 0.1);
    cJSON_AddNumberToObject(payload, "max_tokens", 500);

    cJSON *messages = cJSON_CreateArray();
    cJSON *sys_msg  = cJSON_CreateObject();
    cJSON *user_msg = cJSON_CreateObject();
    if (!messages || !sys_msg || !user_msg) {
        fprintf(stderr, "JSON alloc failed\n");
        if (messages) cJSON_Delete(messages);
        if (sys_msg)  cJSON_Delete(sys_msg);
        if (user_msg) cJSON_Delete(user_msg);
        cJSON_Delete(payload);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        free(buf.data);
        return;
    }

    const char *system_prompt =
        "You are a CLI error fixer. Strictly use this exact format:\n"
        "Analysis: <brief explanation>\n"
        "Fix: <command>\n"
        "Confidence: <HIGH/MEDIUM/LOW>\n\n"
        "CRITICAL RULES FOR 'Fix:' LINE:\n"
        "- It must contain ONLY the raw shell command to execute.\n"
        "- Do NOT add parentheses, assumptions, or explanations.\n"
        "- Preserve shell quoting (quotes around paths with spaces).\n"
        "- Example GOOD: Fix: npm install\n"
        "- Example BAD:  Fix: npm install (assuming you are in the right dir)\n"
        "- If unfixable, use exactly: Fix: NONE\n"
        "- Include ALL original arguments in the fix\n"
        "- If only a typo, fix only the typo";
    cJSON_AddStringToObject(sys_msg, "role", "system");
    cJSON_AddStringToObject(sys_msg, "content", system_prompt);
    cJSON_AddItemToArray(messages, sys_msg);

    char *user_content = build_prompt(full_command, error_log,
                                      (mode == MODE_ASK) ? full_command : NULL,
                                      retry_depth);
    if (!user_content) {
        cJSON_Delete(messages);
        cJSON_Delete(payload);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        free(buf.data);
        return;
    }
    cJSON_AddStringToObject(user_msg, "role", "user");
    cJSON_AddStringToObject(user_msg, "content", user_content);
    cJSON_AddItemToArray(messages, user_msg);
    free(user_content);

    cJSON_AddItemToObject(payload, "messages", messages);

    char *json_string = cJSON_PrintUnformatted(payload);
    if (!json_string) {
        cJSON_Delete(payload);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        free(buf.data);
        return;
    }

    printf("\033[36m[*] Analyzing with %s...\033[0m\n", model);

    curl_easy_setopt(curl, CURLOPT_URL, GROQ_ENDPOINT);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_string);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);

    CURLcode res = curl_easy_perform(curl);

    if (res != CURLE_OK) {
        fprintf(stderr, "\033[31m[-] API request failed: %s\033[0m\n",
                curl_easy_strerror(res));
        free(json_string); cJSON_Delete(payload); curl_slist_free_all(headers);
        curl_easy_cleanup(curl); free(buf.data);
        return;
    }

    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    if (http_code != 200) {
        fprintf(stderr, "\033[31m[-] API returned HTTP %ld\033[0m\n", http_code);
        if (buf.size > 0) {
            cJSON *ej = cJSON_Parse(buf.data);
            if (ej) {
                cJSON *eobj = cJSON_GetObjectItem(ej, "error");
                if (eobj) {
                    cJSON *m = cJSON_GetObjectItem(eobj, "message");
                    if (m && m->valuestring)
                        fprintf(stderr, "    %s\n", m->valuestring);
                }
                cJSON_Delete(ej);
            }
        }
        free(json_string); cJSON_Delete(payload); curl_slist_free_all(headers);
        curl_easy_cleanup(curl); free(buf.data);
        return;
    }

    if (buf.truncated) {
        fprintf(stderr, "\033[33m[!] API response was truncated (>%zu bytes)\033[0m\n",
                buf.cap);
    }

    cJSON *rj = cJSON_Parse(buf.data);
    if (rj) {
        cJSON *choices = cJSON_GetObjectItem(rj, "choices");
        if (choices && cJSON_GetArraySize(choices) > 0) {
            cJSON *m = cJSON_GetObjectItem(cJSON_GetArrayItem(choices, 0), "message");
            cJSON *content = cJSON_GetObjectItem(m, "content");
            if (content && content->valuestring) {
                char *result = strdup(content->valuestring);
                if (!result) {
                    fprintf(stderr, "OOM\n");
                } else {
                    char *fix_ptr        = strstr(result, "Fix: ");
                    char *analysis_ptr   = strstr(result, "Analysis: ");
                    char *confidence_ptr = strstr(result, "Confidence: ");

                    if (fix_ptr) {
                        char *analysis = "No analysis provided";
                        char confidence[20] = "UNKNOWN";

                        if (analysis_ptr) {
                            *fix_ptr = '\0';  /* split result */
                            analysis = analysis_ptr + strlen("Analysis: ");
                            char *nl = strchr(analysis, '\n');
                            if (nl) *nl = '\0';
                        }
                        if (confidence_ptr) {
                            sscanf(confidence_ptr + strlen("Confidence: "),
                                   "%19s", confidence);
                        }

                        char *fix_cmd = fix_ptr + strlen("Fix: ");
                        char *nl = strchr(fix_cmd, '\n');
                        if (nl) *nl = '\0';
                        clean_command(fix_cmd);

                        int valid = 1;
                        if (strlen(fix_cmd) < 2) valid = 0;
                        if (strcmp(fix_cmd, "NONE") == 0) valid = 0;
                        if (mode != MODE_ASK && strcmp(fix_cmd, full_command) == 0)
                            valid = 0;
                        /* In ASK mode, never reject for "no space" */
                        if (mode != MODE_ASK &&
                            strchr(full_command, ' ') && !strchr(fix_cmd, ' '))
                            valid = 0;

                        if (mode == MODE_EXPLAIN || mode == MODE_DRY_RUN || mode == MODE_ASK) {
                            printf("\n\033[36m💡 Analysis:\033[0m %s\n", analysis);
                            printf("\033[36m📊 Confidence:\033[0m %s\n", confidence);
                        }

                        if (valid) {
                            printf("\n\033[36m⚡ Suggested Fix:\033[0m \033[32m%s\033[0m\n",
                                   fix_cmd);
                            if (mode != MODE_ASK && strcmp(fix_cmd, full_command) != 0) {
                                printf("\033[90m- %s\033[0m\n", full_command);
                                printf("\033[32m+ %s\033[0m\n", fix_cmd);
                            }
                            if (mode != MODE_DRY_RUN) {
                                SafetyResult sr = check_safety(fix_cmd);
                                if (sr.verdict == SAFETY_HARD_BLOCK) {
                                    fprintf(stderr,
                                        "\033[31m[!] AI suggested a blocked command: %s\033[0m\n",
                                        sr.reason);
                                    fprintf(stderr,
                                        "\033[31m    Command: %s\033[0m\n", fix_cmd);
                                    fprintf(stderr,
                                        "\033[90m    (skipped; rerun with --force to override)\033[0m\n");
                                } else {
                                    /* For SAFE: standard y/N prompt.
                                       For SOFT_WARN: show context and require
                                       explicit "yes" (not just 'y'). */
                                    int proceed = 0;
                                    if (sr.verdict == SAFETY_SAFE) {
                                        printf("\033[33m🤔 Execute? [y/N]: \033[0m");
                                        fflush(stdout);
                                        int c = getchar();
                                        if (c == EOF) {
                                            printf("\n");
                                        } else if (c == 'y' || c == 'Y') {
                                            proceed = 1;
                                            while (c != '\n') {
                                                int ch = getchar();
                                                if (ch == EOF) break;
                                                if (ch == '\n') break;
                                                (void)ch;
                                            }
                                        } else {
                                            while (c != '\n') {
                                                int ch = getchar();
                                                if (ch == EOF) break;
                                                if (ch == '\n') break;
                                                (void)ch;
                                            }
                                        }
                                    } else {
                                        /* SOFT_WARN: show details, require "yes" */
                                        printf("\n\033[33m⚠️  Sensitive command: %s\033[0m\n",
                                               sr.reason);
                                        if (sr.url[0]) {
                                            printf("\033[33m   Source URL: %s\033[0m\n",
                                                   sr.url);
                                            printf("\033[90m   Verify this URL is what you expect "
                                                   "before proceeding.\033[0m\n");
                                        }
                                        printf("\033[33m   Command: %s\033[0m\n", fix_cmd);
                                        printf("\033[33m   Type 'yes' to proceed, anything else to abort: \033[0m");
                                        fflush(stdout);
                                        char buf_ans[16] = {0};
                                        if (fgets(buf_ans, sizeof(buf_ans), stdin) != NULL) {
                                            /* strip newline */
                                            buf_ans[strcspn(buf_ans, "\n")] = '\0';
                                            if (strcmp(buf_ans, "yes") == 0) {
                                                proceed = 1;
                                            }
                                        }
                                    }

                                    if (proceed) {
                                        char err_cap[1024] = {0};
                                        char *eptr = err_cap;
                                        int rc = execute_command(fix_cmd, &eptr, sizeof(err_cap));
                                        audit_log(fix_cmd, rc);
                                        if (rc == 0) {
                                            add_to_history(full_command, fix_cmd, NULL);
                                        } else if (*eptr) {
                                            fprintf(stderr,
                                                "\033[31m[-] Fix also failed: %s\033[0m\n",
                                                eptr);
                                            /* Auto-retry: feed the failure back to the AI.
                                               Only retry once (depth 0 -> 1) to avoid loops. */
                                            if (retry_depth < 1) {
                                                printf("\n\033[36m[*] Retrying with new context...\033[0m\n");
                                                char *failed_cmd = strdup(fix_cmd);
                                                char *failed_err = strdup(eptr);
                                                if (failed_cmd && failed_err) {
                                                    get_ai_suggestion(
                                                        failed_err, failed_cmd,
                                                        mode, model, retry_depth + 1);
                                                }
                                                free(failed_cmd);
                                                free(failed_err);
                                            } else {
                                                fprintf(stderr,
                                                    "\033[33m[!] Giving up after %d retries. "
                                                    "Last error: %s\033[0m\n",
                                                    retry_depth + 1, eptr);
                                            }
                                        }
                                    } else {
                                        printf("\033[90m(skipped)\033[0m\n");
                                    }
                                }
                            } else {
                                /* DRY RUN: still show safety verdict for visibility */
                                SafetyResult sr = check_safety(fix_cmd);
                                if (sr.verdict == SAFETY_HARD_BLOCK) {
                                    printf("\033[31m[DRY RUN] BLOCKED: %s\033[0m\n",
                                           sr.reason);
                                } else if (sr.verdict == SAFETY_SOFT_WARN) {
                                    printf("\033[33m[DRY RUN] Sensitive: %s\033[0m\n",
                                           sr.reason);
                                    if (sr.url[0])
                                        printf("\033[33m          URL: %s\033[0m\n", sr.url);
                                }
                                printf("\033[33m[DRY RUN] Would execute: %s\033[0m\n",
                                       fix_cmd);
                            }
                        } else if (strcmp(fix_cmd, "NONE") == 0 || strlen(fix_cmd) == 0) {
                            printf("\n\033[33m⚠️  No automatic fix available.\033[0m\n");
                            if (mode == MODE_EXPLAIN && analysis_ptr)
                                printf("\033[90m%s\033[0m\n", analysis);
                        } else {
                            printf("\033[31m[-] AI suggestion rejected:\033[0m\n");
                            printf("    Suggested: '%s'\n", fix_cmd);
                            printf("    Original:  '%s'\n", full_command);
                            if (strlen(fix_cmd) < 2)
                                printf("    Reason: Too short\n");
                            if (mode != MODE_ASK &&
                                strchr(full_command, ' ') && !strchr(fix_cmd, ' '))
                                printf("    Reason: Arguments were dropped\n");
                        }
                    } else {
                        printf("\n%s\n", result);
                    }
                    free(result);
                }
            }
        }
        cJSON_Delete(rj);
    }

    free(json_string);
    cJSON_Delete(payload);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    free(buf.data);
}

/* =====================================================================
 *  HISTORY UI
 * ===================================================================== */

static void show_history(int limit) {
    char path[512];
    if (!home_path(HISTORY_FILE, path, sizeof(path))) return;
    FILE *f = fopen(path, "r");
    if (!f) { printf("No history yet.\n"); return; }

    /* Dynamic - read all lines */
    char **lines = NULL;
    size_t n = 0, cap = 32;
    lines = malloc(cap * sizeof(char*));
    if (!lines) { fclose(f); return; }

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        if (n == cap) {
            cap *= 2;
            char **nl = realloc(lines, cap * sizeof(char*));
            if (!nl) break;
            lines = nl;
        }
        lines[n] = strdup(line);
        if (lines[n]) n++;
    }
    fclose(f);

    size_t start = (limit > 0 && (size_t)limit < n) ? n - (size_t)limit : 0;
    printf("\n\033[36m📋 Command Fix History:\033[0m\n");
    printf("\033[90m─────────────────────────────────────────\033[0m\n");
    for (size_t i = start; i < n; i++) {
        printf("  %s", lines[i]);
        free(lines[i]);
    }
    free(lines);
}

static void clear_history(void) {
    char path[512];
    if (!home_path(HISTORY_FILE, path, sizeof(path))) return;
    unlink(path);
    printf("\033[32m[+] History cleared.\033[0m\n");
}

static void print_version(void) {
    printf("assess v0.3.0 - Self-healing CLI tool\n");
}

static void print_man_page(void) {
    printf("ASSESS(1)                    User Commands                    ASSESS(1)\n\n");
    printf("NAME\n");
    printf("       assess - self-healing CLI tool that auto-fixes command errors\n\n");
    printf("SYNOPSIS\n");
    printf("       assess [OPTIONS] <command> [args...]\n");
    printf("       assess ask \"<natural language request>\"\n\n");
    printf("DESCRIPTION\n");
    printf("       assess wraps your commands and automatically fixes common errors\n");
    printf("       using AI. If a command fails, it analyzes the error and suggests\n");
    printf("       a corrected command. Use 'ask' to translate plain English into\n");
    printf("       a shell command.\n\n");
    printf("OPTIONS\n");
    printf("       -s, --setup <key>      Save API key\n");
    printf("       --set-model <model>    Set default AI model\n");
    printf("       -m, --model <model>    Use specific model for this run\n");
    printf("       -e, --explain          Show analysis and confidence\n");
    printf("       -d, --debug            Show raw error output\n");
    printf("       -n, --dry-run          Show fix without executing ANY command\n");
    printf("       -f, --force            Bypass safety check (DANGEROUS)\n");
    printf("       ask <text>             Translate natural language to a command\n");
    printf("       --history [N]          Show last N fixes (default: all)\n");
    printf("       --clear-history        Clear fix history\n");
    printf("       --version              Show version\n");
    printf("       -h, --help             Show this help\n\n");
    printf("EXAMPLES\n");
    printf("       assess ls -la\n");
    printf("       assess -e mvv file1.txt file2.txt\n");
    printf("       assess -n apt instll vim\n");
    printf("       assess ask \"list files larger than 10MB modified today\"\n");
    printf("       assess --history 5\n\n");
    printf("ENVIRONMENT\n");
    printf("       GROQ_API_KEY    Alternative to -s for API key\n\n");
    printf("FILES\n");
    printf("       ~/.assess_config    Stored API key (mode 0600)\n");
    printf("       ~/.assess_model     Default model\n");
    printf("       ~/.assess_history   Command fix history\n");
    printf("       ~/.assess_audit     Audit log (every executed command)\n\n");
    printf("SAFETY NOTES\n");
    printf("       assess blocks obviously destructive commands (rm -rf /, dd to\n");
    printf("       devices, mkfs, fork bombs, etc.). For glob-based deletes like\n");
    printf("       'rm -rf *', QUOTE the command so assess sees the literal glob:\n");
    printf("           assess 'rm -rf *'        # blocked\n");
    printf("           assess rm -rf *           # NOT blocked (shell expands * first)\n");
    printf("       Use --force to override hard blocks (dangerous, no confirmation).\n\n");
}

/* =====================================================================
 *  MAIN
 * ===================================================================== */

int main(int argc, char *argv[]) {
    /* Line-buffer stdout so printf + system() interleave correctly. */
    setvbuf(stdout, NULL, _IOLBF, 0);

    if (argc < 2) {
        print_man_page();
        return 1;
    }

    /* ---- no-arg / single-arg commands ---- */
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_man_page();
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0) { print_version(); return 0; }
    if (strcmp(argv[1], "--history") == 0) {
        show_history(argc >= 3 ? atoi(argv[2]) : 0);
        return 0;
    }
    if (strcmp(argv[1], "--clear-history") == 0) { clear_history(); return 0; }
    if ((strcmp(argv[1], "--setup") == 0 || strcmp(argv[1], "-s") == 0) && argc >= 3) {
        save_api_key(argv[2]);
        return 0;
    }
    if (strcmp(argv[1], "--set-model") == 0 && argc >= 3) {
        save_model(argv[2]);
        return 0;
    }

    /* ---- 'ask' subcommand: NL -> command ---- */
    if (strcmp(argv[1], "ask") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: assess ask \"<natural language request>\"\n");
            return 1;
        }
        char nl_query[MAX_CMD_LEN];
        /* Allow flags between 'ask' and the query, but keep it simple:
           just join everything after 'ask'. */
        int ask_start = 2;
        /* Skip leading flags */
        while (ask_start < argc && argv[ask_start][0] == '-') {
            if (strcmp(argv[ask_start], "-e") == 0 ||
                strcmp(argv[ask_start], "--explain") == 0) {
                ask_start++;
            } else if (strcmp(argv[ask_start], "-n") == 0 ||
                       strcmp(argv[ask_start], "--dry-run") == 0) {
                ask_start++;
            } else if ((strcmp(argv[ask_start], "-m") == 0 ||
                        strcmp(argv[ask_start], "--model") == 0) &&
                       ask_start + 1 < argc) {
                ask_start += 2;
            } else {
                break;
            }
        }
        if (ask_start >= argc) {
            fprintf(stderr, "Usage: assess ask \"<natural language request>\"\n");
            return 1;
        }
        reconstruct_command(nl_query, sizeof(nl_query), argv, ask_start);
        /* Determine flags */
        AppMode mode = MODE_ASK;
        const char *model = get_default_model();
        for (int i = 2; i < ask_start; i++) {
            if (strcmp(argv[i], "-e") == 0 || strcmp(argv[i], "--explain") == 0)
                mode = MODE_ASK; /* always explains */
            else if (strcmp(argv[i], "-n") == 0 || strcmp(argv[i], "--dry-run") == 0)
                mode = MODE_DRY_RUN;
            else if ((strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--model") == 0) &&
                     i + 1 < ask_start) {
                model = argv[i + 1];
                i++;
            }
        }
        if (mode == MODE_DRY_RUN) {
            get_ai_suggestion(NULL, nl_query, MODE_DRY_RUN, model, 0);
        } else {
            get_ai_suggestion(NULL, nl_query, MODE_ASK, model, 0);
        }
        return 0;
    }

    /* ---- normal mode: parse flags then run command ---- */
    int debug_mode = 0;
    int force = 0;
    AppMode mode = MODE_FIX;
    const char *model_pref = get_default_model();
    int i = 1;

    while (i < argc) {
        const char *a = argv[i];
        if (strcmp(a, "--debug") == 0 || strcmp(a, "-d") == 0) {
            debug_mode = 1;
            i++;
        } else if (strcmp(a, "--explain") == 0 || strcmp(a, "-e") == 0) {
            mode = MODE_EXPLAIN;
            i++;
        } else if (strcmp(a, "--dry-run") == 0 || strcmp(a, "-n") == 0) {
            mode = MODE_DRY_RUN;
            i++;
        } else if (strcmp(a, "--force") == 0 || strcmp(a, "-f") == 0) {
            force = 1;
            i++;
        } else if (strcmp(a, "--model") == 0 || strcmp(a, "-m") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a value\n", a);
                return 1;
            }
            model_pref = argv[i + 1];
            i += 2;
        } else {
            break;
        }
    }

    if (i >= argc) {
        fprintf(stderr, "Usage: assess [OPTIONS] <command> [args...]\n");
        fprintf(stderr, "       assess --help  for more info\n");
        return 1;
    }

    int cmd_idx = i;
    char full_command[MAX_CMD_LEN];
    reconstruct_command(full_command, sizeof(full_command), argv, cmd_idx);

    /* S1+S2: in dry-run mode, do NOT execute the original command. */
    if (mode == MODE_DRY_RUN) {
        printf("\033[33m[DRY RUN] Original command (would execute):\033[0m %s\n",
               full_command);
        if (!force && !is_command_safe(full_command)) {
            printf("\033[31m[!] Original command was blocked by safety check.\033[0m\n");
            return 2;
        }
        if (force) {
            printf("\033[33m[DRY RUN] --force: safety check bypassed.\033[0m\n");
        }
        printf("\033[33m[DRY RUN] Skipping execution; AI analysis only.\033[0m\n");
        printf("\033[90m(Hint: remove -n to actually run, or use 'assess ask \"...\"')\033[0m\n");
        return 0;
    }

    /* S2: safety-check the original command before executing. */
    if (!force && !is_command_safe(full_command)) {
        return 2;
    }
    if (force) {
        fprintf(stderr,
            "\033[33m[!] --force: bypassing safety check (proceed at your own risk)\033[0m\n");
    }

    /* Execute and capture stderr */
    char err_buf[MAX_ERR_SIZE] = {0};
    char *eptr = err_buf;
    int exit_code = execute_command(full_command, &eptr, sizeof(err_buf));

    audit_log(full_command, exit_code);

    if (exit_code != 0) {
        if (debug_mode && err_buf[0]) {
            printf("\n\033[31m[DEBUG] Original Error (exit %d):\033[0m\n%s\n",
                   exit_code, err_buf);
        }
        if (err_buf[0]) {
            printf("\n\033[33mCommand failed (exit %d). Analyzing...\033[0m\n",
                   exit_code);
            get_ai_suggestion(err_buf, full_command, mode, model_pref, 0);
        } else {
            printf("\n\033[33mCommand failed (exit %d) with no stderr output.\033[0m\n",
                   exit_code);
        }
    }

    return exit_code == 0 ? 0 : (exit_code < 0 ? 1 : exit_code);
}
