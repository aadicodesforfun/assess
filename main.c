#include "common.h"
#include "ai.h"
#include "safety.h"
#include "exec.h"
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_version(void) {
    printf("assess v1.1.0 - Self-healing CLI tool\n");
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
    printf("       -e, --explain          Show analysis before executing\n");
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

int main(int argc, char *argv[]) {

    setvbuf(stdout, NULL, _IOLBF, 0);

    if (argc < 2) {
        print_man_page();
        return 1;
    }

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

    if (strcmp(argv[1], "ask") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: assess ask \"<natural language request>\"\n");
            return 1;
        }
        char nl_query[MAX_CMD_LEN];

        int ask_start = 2;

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

        AppMode mode = MODE_ASK;
        const char *model = get_default_model();
        for (int i = 2; i < ask_start; i++) {
            if (strcmp(argv[i], "-e") == 0 || strcmp(argv[i], "--explain") == 0)
                mode = MODE_ASK;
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

    if (!force && !is_command_safe(full_command)) {
        return 2;
    }
    if (force) {
        fprintf(stderr,
            "\033[33m[!] --force: bypassing safety check (proceed at your own risk)\033[0m\n");
    }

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
            get_ai_suggestion(err_buf, full_command, mode, model_pref, 0);
        } else {
            printf("\n\033[33m[!] Command exited %d with no stderr output.\033[0m\n",
                   exit_code);
        }
    }

    return exit_code == 0 ? 0 : (exit_code < 0 ? 1 : exit_code);
}
