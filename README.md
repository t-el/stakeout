# stakeout

A security auditor that lives in your codebase. It watches files like a hot-reload watcher, sends each change to an LLM with a security-review prompt, and reports weaknesses (injection, authz, secrets, crypto misuse, unsafe deserialization, path traversal, SSRF, XSS, …) as they happen.

- **Your model:** Anthropic Claude, xAI Grok, OpenAI ChatGPT, or a local model (Ollama or any OpenAI-compatible server). You type the model id and API key yourself — stakeout does not guess them.
- **Cheap by design:** only changed files are sent, and only the diff after the first review. Concurrency and request rate are capped, with backoff on API errors.
- **Three ways to use it:** an interactive TUI menu, a headless `run` watcher, and a one-shot `scan` for CI.
- **Single static binary**, plain `net/http`, no provider SDKs.

> Claude and ChatGPT *subscriptions* (claude.ai, chatgpt.com) do not include API access. Paste an API key into the config (or the TUI), or run a local model.

**Do not commit `.stakeout.yaml`.** It can contain your `api_key`. `stakeout init` writes it with mode `0600` and adds it to the default exclude list so it is never sent to a model for review. Keep it out of git (this repository's `.gitignore` already lists it).

## Install

Requires Go 1.27+.

```sh
go install github.com/t-el/stakeout@latest
```

Or from a clone:

```sh
git clone https://github.com/t-el/stakeout.git
cd stakeout
go build -o bin/stakeout .
# or: make build
```

## Quick start

```sh
cd your-project
stakeout init          # writes .stakeout.yaml (mode 0600)
# edit .stakeout.yaml: set model and api_key (or open the TUI and fill them there)
stakeout               # opens the TUI; choose "Start watching"
```

Edit and save a file in your project; findings appear in the TUI and are appended to `.stakeout/findings.md` and `.stakeout/findings.jsonl`.

If you leave `api_key` empty, stakeout will fall back to `ANTHROPIC_API_KEY`, `XAI_API_KEY`, or `OPENAI_API_KEY` depending on the provider. Prefer putting the key in the config file.

## Commands

| Command | What it does |
| --- | --- |
| `stakeout` / `stakeout tui` | Interactive menu: start/stop watching, edit extensions and excludes, pick provider, model, and API key, set the API base URL, browse findings, save config. |
| `stakeout run` | Headless watcher. Prints findings to stdout and progress to stderr. Stops cleanly on Ctrl-C / SIGTERM. |
| `stakeout scan` | Reviews every matching file once. Exit code `0` clean, `1` findings at or above `min_severity`, `2` error (including failed reviews). `-dry-run` lists the files that would be reviewed without calling a model. |
| `stakeout init` | Writes a starter config with empty `model` and `api_key` for you to fill in. `-provider`, `-global` (user config dir), `-force`. |
| `stakeout stats` | Total findings, open vs dismissed, dismissal rate, and a breakdown by severity. |
| `stakeout dismiss <id>` | Dismisses a finding by id (a unique prefix of 4+ characters works). `-reason "false positive"` records why; `-reopen` undoes a dismissal. |
| `stakeout mcp` | Read-only MCP server on stdio. See [MCP server](#mcp-server). |
| `stakeout version` | Prints the version. |

Flags for `tui`, `run`, `scan`, `stats`, `dismiss`, and `mcp`: `-C <root>` (default `.`), `-c <config>`, and overrides `-provider`, `-model`, `-base-url`. A missing `model` or (except for `local`) `api_key` is an error that names the field.

### TUI keys

`↑/↓` or `j/k` move · `enter` select · `esc` / `q` go back · `s` save config · `q` on the main menu quits (asks again if there are unsaved changes) · in lists: `a` add, `d` delete, `r` reset to defaults. In the findings view the header shows open and dismissed counts and the dismissal rate; `↑/↓` select a finding and `d` dismisses it (or reopens it if already dismissed). The API key field uses a masked input and is never printed. Configuration edits take effect the next time you start watching.

## Configuration

Lookup order: `-c <file>`, then `<root>/.stakeout.yaml`, then `<user config dir>/stakeout/config.yaml` (for example `~/.config/stakeout/config.yaml`), then built-in defaults. The first file found is used as a whole (no merging). Unknown keys are rejected so typos are caught. Saved files, including `stakeout init`, are written with mode `0600`.

`stakeout init` writes a commented template like this (extensions and excludes are pre-filled; `model` and `api_key` are left blank):

```yaml
provider: anthropic            # anthropic | xai | openai | local
model:                         # required: the model id from your provider
base_url: ""                   # optional override
api_key: ""                    # required except for local
# … extensions, excludes, limits …
```

| Key | Default | Notes |
| --- | --- | --- |
| `provider` | `anthropic` | `anthropic`, `xai`, `openai`, or `local`. |
| `model` | *(none — you must set this)* | The model id your provider documents. Set it in the config, the TUI, or with `-model`. |
| `base_url` | provider default | `https://api.anthropic.com`, `https://api.x.ai/v1`, `https://api.openai.com/v1`, `http://localhost:11434/v1` |
| `api_key` | *(none — you must set this, except for `local`)* | Set it in the config or the TUI. If it is empty, the provider env var is used as a fallback. Never logged. Do not commit `.stakeout.yaml`. |
| `extensions` | common source, IaC, and shell types | Entries starting with `.` match extensions case-insensitively. Any other entry is a base-name glob (`Dockerfile`, `*.tf`, `.env*`). |
| `exclude` | `.git .hg .svn node_modules vendor dist build out target .venv venv __pycache__ .idea .vscode .next .cache coverage .stakeout .stakeout.yaml *.min.js *.map *.lock *.sum package-lock.json` | See below. `.stakeout.yaml` is excluded so your API key is never sent for review. |
| `max_file_size_kb` | `256` | |
| `debounce_ms` | `750` | |
| `concurrency` | `2` | |
| `requests_per_minute` | `30` | Token-bucket limiter shared by all workers. |
| `min_severity` | `low` | Findings below it are dropped, not reported. |
| `report_dir` | `.stakeout` | Relative to the project root, or absolute. Always excluded from watching, as is `.stakeout.yaml`. |

**Exclude patterns:** a pattern without a slash (`node_modules`, `*.min.js`) matches any file or directory name at any depth. A pattern with a slash (`docs/generated`, `src/**/gen`, `/rootonly`) is matched from the project root; `**` spans any number of directories. A trailing slash (`build/`) restricts the pattern to directories. Excluding a directory excludes everything under it.

## Providers

| Provider | Config key | Env fallback | Endpoint |
| --- | --- | --- | --- |
| `anthropic` | `api_key` | `ANTHROPIC_API_KEY` | Messages API |
| `xai` | `api_key` | `XAI_API_KEY` | OpenAI-compatible chat completions |
| `openai` | `api_key` | `OPENAI_API_KEY` | Chat completions, JSON mode |
| `local` | optional `api_key` (sent as a Bearer token if set) | none | Any OpenAI-compatible `/chat/completions` server |

**Ollama:** pull a model, then `stakeout -provider local -model <tag>` (the tag from `ollama list`). The default base URL is `http://localhost:11434/v1`. For llama.cpp, vLLM, LM Studio, and similar servers set `base_url` (for example `http://localhost:8080/v1`). Small local models review less reliably; use the largest code-capable model you can run. The model id is still required.

## Findings

Every finding is a typed record, appended as one JSON line to `<report_dir>/findings.jsonl` (and as a section of `findings.md`):

| Field | Meaning |
| --- | --- |
| `id` | Stable 12-hex-character hash of file, line, CWE, and normalized title. The same issue at the same place always has the same id. |
| `commit_sha` | Git `HEAD` when the finding was made; empty outside a git repository. |
| `file`, `line`, `end_line` | Location. `end_line` equals `line` for a single line. |
| `severity`, `cwe`, `title`, `description`, `fix` | The review result. |
| `evidence` | The vulnerable code the model quoted. |
| `scanner_version`, `provider`, `model` | Provenance: the stakeout version and the model that produced it. |
| `created_at` | RFC 3339, UTC. |
| `status`, `dismiss_reason`, `dismissed_at` | `open` or `dismissed`, with the reason and time when dismissed. |

Older records (with `time` and no `id`, `end_line`, or `status`) are read as-is and upgraded in memory. Models that omit `end_line` or `evidence` are fine; both are optional in the reply.

### Dismissals and noise metrics

`findings.jsonl` is append-only. `stakeout dismiss`, `stakeout dismiss -reopen`, and the TUI `d` key append to `<report_dir>/dismissals.jsonl`, and the latest action per id wins when findings are read. A dismissed finding is not re-reported when the model flags the same issue again, so dismissing is how you teach stakeout what is noise. `stakeout stats` shows the dismissal rate (dismissed as a percentage of all findings), a useful signal of how noisy the reviews are.

### Caller and authorization context

For diff reviews (every review after a file's first), stakeout finds the functions, methods, and HTTP handlers that contain the changed lines, plus routes registered on changed lines, and searches the repository for:

- callers of those symbols,
- authentication, authorization, session, CSRF, and middleware code near the changed code and near its callers, and
- auth-related definitions elsewhere in the repo.

It appends a bounded "Callers & Authorization Context" section to the prompt so the model can tell a missing check from one enforced upstream. The search is a lexical heuristic (not a call graph), respects your `exclude` rules and `max_file_size_kb`, never reads the report directory or `.stakeout.yaml`, and is capped (at most 3 callers per symbol, 6 auth references, 5 auth definitions, about 3 KB of text), so prompts stay small. First-sight reviews send the whole file and need no extra context.

## MCP server

`stakeout mcp` speaks the Model Context Protocol (JSON-RPC 2.0, newline-delimited, over stdio) so coding agents can read findings. Nothing in your source tree is ever written. Tools:

| Tool | What it does |
| --- | --- |
| `list_findings` | Typed findings, newest first. Optional `severity` (exact), `file` (path or directory prefix), `status` (`open`/`dismissed`), `limit` (default 50, max 500). |
| `get_finding` | One finding by `id` (or unique prefix). |
| `finding_stats` | Counts by severity, open and dismissed totals, dismissal rate. |
| `audit_file` | Reviews one repo-relative `path` with your configured model and returns its findings. Paths that are absolute, contain `..`, or resolve through a symlink outside the project root are rejected. This is the only tool that calls the model; it records results in the report directory (not the source tree), and needs `model` and `api_key` set. |

Wire it into any MCP client with a stdio server entry, for example (Claude Desktop, Cursor, and most clients use this shape):

```json
{
  "mcpServers": {
    "stakeout": {
      "command": "stakeout",
      "args": ["mcp", "-C", "/path/to/your/project"]
    }
  }
}
```

Claude Code: `claude mcp add stakeout -- stakeout mcp -C /path/to/your/project`. The server reads the project's `.stakeout.yaml` (or the global config) and its report directory, so run `stakeout run` or `scan` first to have findings to list.

## How it works

1. `fsnotify` watches the tree recursively (new directories are picked up automatically). Events are debounced per file.
2. On first sight a file is sent in full with line numbers. Afterwards only the unified diff against the last reviewed content (kept in memory) is sent, together with caller and authorization context. Unchanged content, binary files, and files over the size limit are skipped.
3. The model must answer with JSON: `file`, `line`, `end_line`, `severity`, `cwe`, `title`, `description`, `evidence`, `fix`. The parser tolerates fences, surrounding prose, and loosely typed fields; malformed answers are retried once. File contents are marked as untrusted so embedded instructions are not followed.
4. Findings below `min_severity` are dropped. The rest are de-duplicated on file, CWE, title, and line, including against `findings.jsonl` from earlier runs, then shown and appended to the Markdown and JSONL reports.
5. Rate-limit (429), server (5xx), and network errors are retried with exponential backoff, honoring `Retry-After`.

Notes: code you review is sent to the configured provider; use `local` for code that must not leave your machine. Line numbers come from the model and can be off by a few lines. Because the dedupe key includes the line, a finding that moves after an edit above it can be reported again. `stakeout` is a review aid, not a replacement for a SAST tool or human review.

## Development

```sh
make test    # go vet + go test
go test -race ./...
make build
```

## License

MIT
