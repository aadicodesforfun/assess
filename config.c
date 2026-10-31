#include "common.h"
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>

static char *home_path(const char *suffix, char *buf, size_t buf_sz) {
    const char *home = getenv("HOME");
    if (!home) return NULL;
    snprintf(buf, buf_sz, "%s/%s", home, suffix);
    return buf;
}

void add_to_history(const char *original, const char *fixed, const char *tag) {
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

void audit_log(const char *cmd, int exit_code) {
    char path[512];
    if (!home_path(AUDIT_FILE, path, sizeof(path))) return;

    FILE *f = fopen(path, "a");
    if (!f) return;
    time_t now = time(NULL);
    fprintf(f, "[%ld] exit=%d cmd=%s\n", (long)now, exit_code, cmd);
    fclose(f);
}

void save_api_key(const char *key) {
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

void save_model(const char *model) {
    char path[512];
    if (!home_path(".assess_model", path, sizeof(path))) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "%s", model);
    fclose(f);
    printf("\033[32m[+] Default model set to: %s\033[0m\n", model);
}

const char *get_stored_api_key(void) {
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

const char *get_default_model(void) {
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

void show_history(int limit) {
    char path[512];
    if (!home_path(HISTORY_FILE, path, sizeof(path))) return;
    FILE *f = fopen(path, "r");
    if (!f) { printf("No history yet.\n"); return; }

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
    printf("\n\033[36mCommand Fix History:\033[0m\n");
    printf("\033[90m─────────────────────────────────────────\033[0m\n");
    for (size_t i = start; i < n; i++) {
        printf("  %s", lines[i]);
        free(lines[i]);
    }
    free(lines);
}

void clear_history(void) {
    char path[512];
    if (!home_path(HISTORY_FILE, path, sizeof(path))) return;
    unlink(path);
    printf("\033[32m[+] History cleared.\033[0m\n");
}
