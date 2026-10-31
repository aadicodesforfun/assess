#include "common.h"
#include "ai.h"
#include "safety.h"
#include "exec.h"
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ctype.h>
#include <curl/curl.h>
#include "cJSON.h"

#define GROQ_ENDPOINT "https://api.groq.com/openai/v1/chat/completions"

typedef struct {
    char    *data;
    size_t   size;
    size_t   cap;
    int      truncated;
} CurlBuffer;

static size_t write_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    CurlBuffer *buf = (CurlBuffer *)userp;

    if (buf->size + realsize >= buf->cap - 1) {
        size_t new_cap = buf->cap * 2;
        while (new_cap < buf->size + realsize + 1) new_cap *= 2;
        char *nd = realloc(buf->data, new_cap);
        if (!nd) {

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

static void clean_command(char *str) {
    if (!str || !*str) return;

    char *paren = strchr(str, '(');
    if (paren) {

        size_t rest_len = strlen(paren);
        int only_trailing = 1;
        for (size_t i = 1; i < rest_len; i++) {
            if (!isspace((unsigned char)paren[i])) { only_trailing = 0; break; }
        }
        if (only_trailing) *paren = '\0';
    }

    char *hash = strchr(str, '#');
    while (hash) {

        if (hash == str || isspace((unsigned char)hash[-1])) {
            *hash = '\0';
            break;
        }
        hash = strchr(hash + 1, '#');
    }

    char *end = str + strlen(str) - 1;
    while (end > str &&
           (*end == ' ' || *end == '\n' || *end == '\r' || *end == '\t' || *end == ':'))
        *end-- = '\0';

    char *dst = str;
    while (*dst == ' ' || *dst == '\t') dst++;
    if (dst != str) memmove(str, dst, strlen(dst) + 1);
}

static char *build_prompt(const char *cmd, const char *err,
                          const char *nl_query, int retry_depth) {

    if (nl_query) {
        char cwd[1024] = {0};
        getcwd(cwd, sizeof(cwd) - 1);

        char parent[1024] = {0};
        size_t cwd_len = strlen(cwd);
        if (cwd_len >= sizeof(parent)) cwd_len = sizeof(parent) - 1;
        memcpy(parent, cwd, cwd_len);
        parent[cwd_len] = '\0';
        char *slash = strrchr(parent, '/');
        if (slash) {
            if (slash == parent) parent[1] = '\0';
            else *slash = '\0';
        }

        const char *user = getenv("USER");
        if (!user) user = getenv("LOGNAME");
        if (!user) user = "unknown";

        char tools[256] = "none detected";
        FILE *fp = popen(
            "for t in git docker kubectl npm pnpm yarn brew apt dnf pacman python3 jq;"
            " do command -v $t >/dev/null 2>&1 && printf '%s ' $t; done",
            "r");
        if (fp) {
            if (fgets(tools, sizeof(tools), fp)) {

                size_t L = strlen(tools);
                while (L > 0 && (tools[L-1] == ' ' || tools[L-1] == '\n'))
                    tools[--L] = '\0';
            }
            pclose(fp);
            if (!tools[0]) snprintf(tools, sizeof(tools), "none detected");
        }

#ifdef __APPLE__
        const char *os_name = "macOS";
#else
        const char *os_name = "Linux";
#endif

        char ctx[1600];
        snprintf(ctx, sizeof(ctx),
                 "OS: %s\nShell: %s\nCWD: %s\nParent dir: %s\nUser: %s\nAvailable tools: %s",
                 os_name,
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

    size_t need = strlen(cmd) + (err ? strlen(err) : 0) + 256;
    char *p = malloc(need);
    if (!p) return NULL;
    if (retry_depth > 0) {
        snprintf(p, need,
                 "Previous AI-suggested command: %s\n"
                 "It failed with this error: %s\n\n"
                 "Suggest a DIFFERENT approach. Reply in the format:\n"
                 "Analysis: <why previous attempt failed + new plan>\n"
                 "Fix: <new command>",
                 cmd, err ? err : "(no stderr)");
    } else {
        snprintf(p, need, "Command: %s\nError: %s",
                 cmd, err ? err : "(no stderr)");
    }
    return p;
}

void get_ai_suggestion(const char *error_log,
                       const char *full_command,
                       AppMode mode,
                       const char *model,
                       int retry_depth) {

    if (mode != MODE_ASK) {

        if (strncmp(error_log, "exec:", 5) == 0) {

        }

        else if (strstr(error_log, "No such file or directory") ||
            strstr(error_log, "cannot find")) {
            const char *filename = strrchr(full_command, ' ');
            if (filename) {
                filename++;
                printf("\n\033[33m[i] Target not found: '%s'\033[0m\n", filename);
                printf("\n\033[36mFiles in current directory:\033[0m\n");
                fflush(stdout);
                int rc = system("ls -la 2>/dev/null | head -10");
                (void)rc;
                printf("\n\033[90m(Hint: check spelling or create the file)\033[0m\n");
            }
            return;
        }

        if (strstr(error_log, "Permission denied") ||
            strstr(error_log, "Operation not permitted")) {
            printf("\n\033[33m[i] Permission denied detected\033[0m\n");
            printf("\n\033[36mSuggested Fix:\033[0m \033[32msudo %s\033[0m\n",
                   full_command);
            if (mode != MODE_DRY_RUN) {
                printf("\033[33mExecute with sudo? [y/N]: \033[0m");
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

        if (strstr(error_log, "command not found") ||
            strstr(error_log, "not recognized")) {
            printf("\n\033[33m[i] Command not found\033[0m\n");
            const char *cmd_end = strchr(full_command, ' ');
            char cmd_name[128] = {0};
            if (cmd_end) {
                size_t n = (size_t)(cmd_end - full_command);
                if (n >= sizeof(cmd_name)) n = sizeof(cmd_name) - 1;
                memcpy(cmd_name, full_command, n);
            } else {
                strncpy(cmd_name, full_command, sizeof(cmd_name) - 1);
            }
            printf("\n\033[36mSearching for similar commands...\033[0m\n");
            fflush(stdout);
            char escaped[256];
            shell_escape_single(cmd_name, escaped, sizeof(escaped));
            char search_cmd[512];
            snprintf(search_cmd, sizeof(search_cmd),
                     "apropos %s 2>/dev/null | head -5", escaped);
            int rc = system(search_cmd);
            (void)rc;
            printf("\n\033[90m(Hint: may need to install with package manager)\033[0m\n");

            return;
        }
    }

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
        "Fix: <command>\n\n"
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

    const char *display_model = (strcmp(model, DEFAULT_MODEL) == 0)
                                ? "default model"
                                : model;
    printf("\033[36m[*] Analyzing with %s...\033[0m\n", display_model);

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

                    if (fix_ptr) {
                        char *analysis = "No analysis provided";

                        if (analysis_ptr) {
                            *fix_ptr = '\0';
                            analysis = analysis_ptr + strlen("Analysis: ");
                            char *nl = strchr(analysis, '\n');
                            if (nl) *nl = '\0';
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

                        if (mode != MODE_ASK &&
                            strchr(full_command, ' ') && !strchr(fix_cmd, ' '))
                            valid = 0;

                        if (mode == MODE_EXPLAIN || mode == MODE_DRY_RUN || mode == MODE_ASK) {
                            printf("\n\033[36mAnalysis:\033[0m %s\n", analysis);
                        }

                        if (valid) {
                            printf("\n\033[36mSuggested Fix:\033[0m \033[32m%s\033[0m\n",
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

                                    int proceed = 0;
                                    if (sr.verdict == SAFETY_SAFE) {
                                        printf("\033[33mExecute? [y/N]: \033[0m");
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

                                        printf("\n\033[33m[!] Sensitive command: %s\033[0m\n",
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
                            printf("\n\033[33m[!] No automatic fix available.\033[0m\n");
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
