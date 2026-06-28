# assess

<p align="center">
  <strong>Your terminal, but it heals itself.</strong>
</p>

<p align="center">
  A self-healing CLI tool that wraps your commands, catches errors, and auto-suggests fixes using AI. Built in C. Runs on Linux and macOS. Windows coming soon.
</p>

<p align="center">
  <code>assess v1.1.0</code> · MIT License · Zero telemetry
</p>

---

## Table of Contents

- [What is assess?](#what-is-assess)
- [Why we built it](#why-we-built-it)
- [How it works](#how-it-works)
- [Key features](#key-features)
- [Installation](#installation)
  - [Linux](#linux)
  - [macOS](#macos)
  - [Windows (coming soon)](#windows-coming-soon)
- [Quick start](#quick-start)
- [Usage](#usage)
  - [Wrap a command](#wrap-a-command)
  - [Natural language to command](#natural-language-to-command)
  - [Flags](#flags)
- [Safety model](#safety-model)
  - [Safe](#safe)
  - [Soft Warn](#soft-warn)
  - [Hard Block](#hard-block)
  - [The honest caveat](#the-honest-caveat)
- [Architecture](#architecture)
- [Configuration](#configuration)
- [Files](#files)
- [Tech stack](#tech-stack)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## What is assess?

`assess` is a command-line wrapper that sits between you and your shell. You run `assess <command>` instead of `<command>`; if the command fails, assess inspects the error and either fixes it locally (for common cases like file-not-found, permission-denied, command-not-found) or asks an AI model for a corrected command — then prompts you to execute the fix with a single keystroke.

It is not a chatbot. It is not a wrapper around ChatGPT. It is a focused tool that intercepts failures at the exact moment they happen and gives you a one-key decision: run the fix, or don't.

```
$ assess mkdirr /tmp/test_dir

Command failed (exit 127). Analyzing...
[*] Analyzing with llama-3.1-8b-instant...

Analysis: Typo detected — "mkdirr" should be "mkdir"

Suggested Fix: mkdir /tmp/test_dir
- mkdirr /tmp/test_dir
+ mkdir /tmp/test_dir

Execute? [y/N]: y
$
```

## Why we built it

Every developer loses minutes per day to typos, forgotten flags, wrong paths, and copy-pasted commands that don't quite fit their environment. The standard fix is to scroll back through history, search Stack Overflow, or fire up a chatbot in another tab. By the time you have an answer, you've broken flow.

`assess` collapses that loop into a single command. The error context — the failing command, its stderr, your OS, your shell, your current directory, the tools on your PATH — is sent to the AI in one request. You get back a single suggested command, with the original diffed against it, and you decide whether to run it. The whole interaction takes two seconds.

We also wanted to prove that an AI-assisted CLI doesn't have to be a 200 MB Node.js install with a daemon. assess is a single 77 KB C binary with no runtime dependencies beyond libcurl. It compiles in 10 seconds on a fresh Linux install.

## How it works

```
┌─────────────────────────────────────────────────────────────┐
│  $ assess mkdirr /tmp/test_dir                              │
└─────────────────────────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│  1. SAFETY CHECK                                            │
│     is_command_safe() runs first. Destructive patterns      │
│     (rm -rf /, dd to device, fork bombs) are refused.       │
└─────────────────────────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│  2. FORK + EXECVP                                           │
│     assess forks, runs your command via execvp(), and       │
│     captures stderr through a pipe. Uses poll() instead of  │
│     busy-wait, so it adds ~0% CPU overhead.                 │
└─────────────────────────────────────────────────────────────┘
                          │
                          ▼
                  ┌───────┴───────┐
                  │ exit code 0?  │
                  └───────┬───────┘
              ┌───────────┴───────────┐
             YES                      NO
              │                       │
              ▼                       ▼
         (done, silent)    ┌──────────────────────────┐
                           │  3. LOCAL HEURISTICS     │
                           │     - file not found?    │
                           │       → ls + suggest     │
                           │     - permission denied? │
                           │       → sudo prompt      │
                           │     - command not found? │
                           │       → apropos search   │
                           └────────────┬─────────────┘
                                        │
                                        ▼
                              ┌──────────────────┐
                              │  4. AI FIX (API) │
                              │     Sends:       │
                              │      - command   │
                              │      - stderr    │
                              │      - OS context │
                              │     Receives:    │
                              │      - analysis  │
                              │      - suggested │
                              │        fix       │
                              └────────┬─────────┘
                                       │
                                       ▼
                              ┌──────────────────┐
                              │  5. SAFETY GATE  │
                              │     on AI output │
                              │     → Safe /     │
                              │       Soft Warn /│
                              │       Hard Block │
                              └────────┬─────────┘
                                       │
                                       ▼
                              ┌──────────────────┐
                              │  6. CONFIRM      │
                              │     y/N prompt   │
                              │     (or "yes"    │
                              │      for soft    │
                              │      warn)       │
                              └────────┬─────────┘
                                       │
                                       ▼
                              ┌──────────────────┐
                              │  7. EXECUTE      │
                              │     + audit log  │
                              │     + history    │
                              │                  │
                              │  If fix also     │
                              │  fails: retry    │
                              │  once with new   │
                              │  error context   │
                              └──────────────────┘
```

## Key features

- **AI-powered fixes** — when a command fails, assess sends the error plus your OS, shell, CWD, and available tools to Groq and gets back a corrected command. Typos, missing flags, wrong syntax — all auto-fixed.
- **Three-tier safety** — `Safe` runs with a standard y/N prompt. `Soft Warn` (install scripts, sudo) shows the URL and requires typing `yes`. `Hard Block` (`rm -rf /`, `dd` to device, `mkfs`, fork bombs) is refused outright.
- **Natural language to command** — `assess ask "list files larger than 10MB modified today"` returns the right `find` command, with system context sent so suggestions are accurate for your machine.
- **History & audit** — every accepted fix is logged to `~/.assess_history`. Every executed command (original + fix + exit code) is appended to `~/.assess_audit` for incident review.
- **Smart retry on failure** — if an AI suggestion also fails, the new error is fed back automatically for a second attempt. Depth-limited to 1 to avoid loops.
- **Shell-chain aware** — detects `&&`, `||`, `|`, `>`, `$()` and routes through `/bin/sh` for proper parsing. Simple commands still use `wordexp()` for correct path quoting.
- **Secure by default** — API key stored with mode 0600. Dry-run mode refuses to execute anything. Sudo commands get explicit confirmation. No telemetry.
- **Linux + macOS** — pure POSIX C with vendored cJSON, no `-dev` packages needed. Compiles with `-Wall -Wextra -Wpedantic`, zero warnings on both platforms.

## Installation

### Linux

**Option A — prebuilt binary (fastest)**

Download the executable from the [releases page](https://your-domain.com/download) or the website:

```bash
curl -L https://your-domain.com/download/assess-linux-x64 -o assess
chmod +x assess
sudo mv assess /usr/local/bin/
assess --version
```

**Option B — build from source**

```bash
# Install build deps (Debian/Ubuntu)
sudo apt install build-essential libcurl4-openssl-dev

# Build
make
sudo make install
```

### macOS

macOS doesn't ship libcurl headers, so you need Homebrew's curl. The whole setup takes about 5 minutes.

```bash
# 1. Install Xcode Command Line Tools (provides clang, make)
xcode-select --install

# 2. Install Homebrew (skip if you already have it)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# 3. Install libcurl headers
brew install curl

# 4. Download the four source files
curl -L https://your-domain.com/download/assess.c -o assess.c
curl -L https://your-domain.com/download/cJSON.c -o cJSON.c
curl -L https://your-domain.com/download/cJSON.h -o cJSON.h
curl -L https://your-domain.com/download/Makefile   -o Makefile

# 5. Build (the Makefile auto-detects Apple Silicon vs Intel via pkg-config)
make
sudo make install

# 6. Verify
assess --version
```

The Makefile uses `pkg-config` to find Homebrew's libcurl automatically — it works on both Intel (`/usr/local`) and Apple Silicon (`/opt/homebrew`) Macs without any flag changes.

**Coming soon: Homebrew tap**

We're publishing a Homebrew formula so macOS users can install with two commands:

```bash
brew tap aditya/assess
brew install assess
```

Watch the repo for the v1.2 release.

### Windows (coming soon)

assess is currently POSIX-only. We're working on a native Windows port (`assess.exe`) for the v2.0 release. If you're on Windows today, your options are:

- **WSL2** — install the Linux version inside Windows Subsystem for Linux. Full functionality.
- **Git Bash / MSYS2** — untested, but the source should compile with minor tweaks. PRs welcome.

## Quick start

```bash
# Save your Groq API key (get one at https://console.groq.com/keys)
assess -s gsk_your_key_here

# Wrap any command
assess ls -la
assess git statys                    # typo — assess will fix to "git status"
assess cat /tmp/nonexistent.txt      # local file-not-found handler kicks in

# Ask in plain English
assess ask "list files larger than 10MB modified today"
assess ask "compress the downloads folder into a tar.gz with today's date"
assess ask "kill the process listening on port 8080"

# Dry run — see what assess would do without executing anything
assess -n 'rm -rf /tmp/test_dir'

# Show analysis before executing
assess -e npm instal lodash           # typo: instal → install

# View history of fixes
assess --history 10
```

## Usage

### Wrap a command

Prefix any command with `assess`:

```bash
assess <command> [args...]
```

If the command succeeds, assess exits silently with the same exit code. If it fails, assess analyzes the error and suggests a fix.

### Natural language to command

Use the `ask` subcommand to translate plain English into a shell command:

```bash
assess ask "<natural language request>"
```

assess sends your OS, shell, current directory, parent directory, username, and detected tools (git, docker, brew, npm, etc.) as context — so suggestions are accurate for your machine, not a generic Linux box.

### Flags

| Flag | Long form | Description |
|------|-----------|-------------|
| `-s <key>` | `--setup <key>` | Save your Groq API key (stored at `~/.assess_config` with mode 0600) |
| | `--set-model <model>` | Set default AI model |
| `-m <model>` | `--model <model>` | Use a specific model for this run |
| `-e` | `--explain` | Show analysis before executing the suggested fix |
| `-d` | `--debug` | Show raw stderr from the failing command |
| `-n` | `--dry-run` | Show what assess would do — executes NOTHING |
| `-f` | `--force` | Bypass safety check (DANGEROUS) |
| | `ask <text>` | Translate natural language to a command |
| | `--history [N]` | Show last N fixes (default: all) |
| | `--clear-history` | Clear fix history |
| | `--version` | Show version |
| `-h` | `--help` | Show full help |

## Safety model

assess classifies every command into one of three tiers:

### Safe

Normal commands — `ls`, `cp`, `git`, `make`, etc. The AI's suggested fix runs after a standard `Execute? [y/N]` prompt.

```
$ assess -e mvv file1.txt file2.txt

Suggested Fix: mv file1.txt file2.txt
- mvv file1.txt file2.txt
+ mv file1.txt file2.txt

Execute? [y/N]:
```

### Soft Warn

Sensitive operations that may be legitimate but warrant explicit consent:

- **Remote script execution** — `curl ... | sh`, `bash -c "$(curl ...)"`, `eval "$(wget ...)"`
- **sudo** — anything prefixed with `sudo`

For Soft Warn commands, assess extracts and displays the source URL, shows the full command, and requires you to type the literal word `yes` (not just `y`) to proceed.

```
$ assess ask "install brew on my mac"

Suggested Fix: /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

[!] Sensitive command: downloads and executes a remote script
   Source URL: https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh
   Verify this URL is what you expect before proceeding.
   Command: /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
   Type 'yes' to proceed, anything else to abort:
```

### Hard Block

Truly destructive operations that assess refuses to run, regardless of context:

- `rm -rf /`, `rm -rf /etc`, `rm -rf /home`, `rm -rf ~`, `rm -rf /*`
- `rm -rf *`, `rm -rf .`, `rm -rf ..` (with quoted globs)
- `rm -rf *.txt`, `rm -rf * backup/` (any unquoted glob target)
- `dd if=... of=/dev/sd*`, `dd if=... of=/dev/nvme*`
- `mkfs`, `mke2fs`
- `> /dev/sd*` (redirect to block device)
- Fork bombs (`:(){:|:&};:` and variants)
- `reboot`, `poweroff`, `shutdown`, `halt`, `init 0`, `init 6`
- `kill -9 1`, `kill -9 -1`
- `chmod -R 777 /`, `chown -R`
- `find / -delete`, `find / -exec rm`
- `mv / /`, `cp / /`

The `--force` flag overrides Hard Block, with a warning. Use it only when you understand exactly what the command does.

```
$ assess 'rm -rf *'
[!] Blocked potentially dangerous command: recursive delete of all files in CWD (glob)
    To override, run with --force (use with extreme caution).
```

### The honest caveat

Unquoted globs like `rm -rf *` are expanded by your shell **before** assess sees them — so `assess rm -rf *` (unquoted) will still delete your files, because by the time assess receives argv, the `*` has already become a list of filenames. Quote globs to let assess catch them:

```bash
assess rm -rf *           # files deleted — shell expanded * first
assess 'rm -rf *'         # blocked — assess sees the literal *
assess --force 'rm -rf *' # runs, with a warning
```

For full protection, install the shell wrapper (`assess.sh`) which pre-checks the raw command line before the shell expands anything. (Coming in v1.2.)

## Architecture

assess is a single C file (~1,400 lines after comment stripping) plus the vendored cJSON parser. No external dependencies beyond libcurl.

```
assess.c              Main source — all logic in one file
cJSON.c, cJSON.h      Vendored JSON parser (https://github.com/DaveGamble/cJSON)
Makefile              Build system — pkg-config aware, works on Linux + macOS
```

### Key components

| Component | Purpose |
|-----------|---------|
| `check_safety()` | Three-tier safety classifier. Returns `Safe`, `Soft Warn`, or `Hard Block` plus an optional extracted URL. |
| `needs_shell()` | Detects shell metacharacters (`&&`, `\|\|`, `;`, `\|`, `>`, `$()`) outside quotes. Decides between `wordexp()` and `/bin/sh -c` dispatch. |
| `execute_command()` | Forks, runs the command (via `execvp` or `/bin/sh -c`), captures stderr through a pipe, uses `poll()` for efficient I/O. |
| `build_prompt()` | Constructs the AI prompt. Includes OS, shell, CWD, parent dir, user, detected tools (for `ask` mode). |
| `get_ai_suggestion()` | Calls the Groq API, parses the response, runs the safety gate, prompts for confirmation, executes (with auto-retry on failure). |
| `reconstruct_command()` | Re-quotes argv back into a shell-safe string. Distinguishes shell syntax (`&&`) from filenames with spaces. |
| `audit_log()` | Appends every executed command + exit code to `~/.assess_audit`. |

### Build flags

```bash
make                    # default build with -O2
make CFLAGS="-g -O0"    # debug build
make PREFIX=/opt/assess install   # custom install location
```

## Configuration

| File | Purpose |
|------|---------|
| `~/.assess_config` | API key (mode 0600) |
| `~/.assess_model` | Default AI model |
| `~/.assess_history` | Log of accepted fixes |
| `~/.assess_audit` | Log of every executed command + exit code |

### Environment variables

- `GROQ_API_KEY` — fallback if `~/.assess_config` doesn't exist
- `HOME` — used to locate config files

## Files

The distributable package contains:

| File | Size | Description |
|------|------|-------------|
| `assess.c` | ~55 KB | Main source (single file) |
| `cJSON.c` | ~79 KB | Vendored JSON parser |
| `cJSON.h` | ~16 KB | cJSON header |
| `Makefile` | <1 KB | Build system |

Total source: ~150 KB. Compiles to a 77 KB binary.

## Tech stack

- **Language:** C11 (with POSIX 200809L extensions)
- **HTTP:** libcurl
- **JSON:** cJSON (vendored, no system dependency)
- **Shell parsing:** `wordexp(3)` for simple commands, `/bin/sh -c` for shell chains
- **I/O:** `poll(2)` for efficient stderr capture (no busy-wait)
- **AI:** Groq API (OpenAI-compatible `/v1/chat/completions` endpoint)
- **Default model:** `llama-3.1-8b-instant` (fast, cheap, accurate enough for typo-fixing)

## Roadmap

- [x] v0.1 — basic error wrapping + AI fix
- [x] v0.2 — dry-run mode, history, sudo handling
- [x] v0.3 — three-tier safety, NL mode, shell-chain dispatch, auto-retry
- [x] **v1.1 — clean output (no emojis, no confidence), single executable download**
- [ ] v1.2 — Homebrew tap, shell wrapper for unquoted-glob protection, learning cache
- [ ] v1.3 — multiple AI providers (OpenAI, Anthropic, local Ollama)
- [ ] v2.0 — native Windows support (`assess.exe`)

## Contributing

PRs welcome. The codebase is small (~1,400 lines) and well-structured — read `assess.c` top to bottom and you'll understand the whole tool.

Areas we'd love help with:

- **Windows port** — replace `fork`/`execvp` with `CreateProcess`, `poll` with IOCP, `wordexp` with a Windows equivalent
- **Shell wrapper** — write `assess.sh` that pre-checks unquoted globs before the shell expands them
- **More safety patterns** — if you find a destructive pattern we miss, open an issue with the command and what should happen
- **Provider support** — add OpenAI, Anthropic, Ollama backends alongside Groq

### Build from source

```bash
git clone https://github.com/your-username/assess.git
cd assess
make
./assess --version
```

### Run the test suite

```bash
gcc -Wall -Wextra -O2 -I. -o test_safety scripts/test_safety.c cJSON.c -lcurl
./test_safety
# 39 passed, 0 failed
```

## License

MIT — see [LICENSE](LICENSE).

---

<p align="center">
  Built for the terminal, by people who live in the terminal.
</p>
