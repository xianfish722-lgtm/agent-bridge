# agent-bridge

**English | [简体中文](README.zh-CN.md)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Platform: Windows-first](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](#platform-support)
[![CI](https://github.com/xianfish722-lgtm/agent-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/xianfish722-lgtm/agent-bridge/actions/workflows/ci.yml)

**agent-bridge** connects **OpenAI Codex** and **Google Antigravity** for bidirectional collaboration.

If you use both agents side by side, this project lets each agent invoke the other's CLI via hardened MCP bridges—and seamlessly hand off work when one side hits a quota limit:

- **Bidirectional Read-Only Delegation & Cross-Review**: Ask the other model to inspect code, review diffs, or investigate tricky bugs—protected by hard recursion blocking and a concurrency cap.
- **Isolated Workspace Execution**: Run write tasks inside an isolated `git worktree`, review the captured patch first, and apply manually (never auto-commits, pushes, or merges).
- **Safe Session Continuity (Plan A)**: Resume bridge-owned task subsessions, or losslessly `fork` a Codex Desktop conversation to borrow context without mutating or locking your main chat.
- **Quota Handoff (`relay` Skill)**: When one model runs low on quota, use the bundled handoff skill to generate a concise `HANDOFF.md` so the other agent can verify the workspace and pick up right where you left off.
- **Built-in Operations & Local Dashboard**: Includes `agent-bridge doctor`, lease-verified `bridge-gc` (default `--dry-run`), and `bridge-dashboard` (terminal summary, sanitized HTML export, and loopback-only `127.0.0.1` web UI).

---

## Platform Support

> **Windows-first**: Production support targets **Windows 10/11**, where children start suspended inside a non-breakable Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so whole-tree exit can be proven before worktree cleanup.
>
> **macOS / Linux (read-only degraded mode)**: Process groups alone cannot prove detached descendants (`setsid()` / `setpgid()`) have exited. Therefore, isolated write worktrees are intentionally rejected on POSIX hosts, while read-only delegation runs on a best-effort basis.

---

## Architecture

```mermaid
flowchart LR
    AGY["Google Antigravity"] <-->|MCP stdio| CB["agent-bridge-codex\n(native codex.exe bridge)"]
    CB --> CCLI["codex exec"]

    CDX["OpenAI Codex"] <-->|MCP stdio| AB["agent-bridge-agy\n(hardened agy-mcp==0.1.9)"]
    AB --> ACLI["agy CLI"]

    CB -.-> STATE["~/.agent-bridge/\nsessions.json + audit.db"]
    AB -.-> STATE
    STATE -.-> OPS["agent-bridge doctor / init-config\nbridge-gc / bridge-dashboard"]

    CB -.-> WT1["../.agent-bridge-worktrees/"]
    AB -.-> WT2["repo/.agy-mcp/worktrees/"]

    SKILLS["skills/relay & skills/cross-review"] -.-> AGY
    SKILLS -.-> CDX
```

---

## Prerequisites

- **OS**: Windows 10/11 (primary support)
- **Python**: `>= 3.11`
- **Git**: Installed and available in `PATH`
- **CLIs installed and authenticated**:
  - OpenAI Codex CLI (`codex`) — installed via npm (`@openai/codex`) or another source providing native `codex.exe`
  - Google Antigravity CLI (`agy`) — installed at `%LOCALAPPDATA%\agy\bin\agy.exe` or available in `PATH`

---

## 5-Minute Quickstart

### 1. Clone and install in a virtual environment

```powershell
git clone https://github.com/xianfish722-lgtm/agent-bridge.git
cd agent-bridge
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

### 2. Generate ready-to-paste MCP configs

```powershell
.\.venv\Scripts\agent-bridge.exe init-config
```

This **read-only** command auto-detects your `.venv\Scripts\agent-bridge-*.exe`, `codex`, and `agy` paths and prints copy-pasteable snippets without touching any global files:

- Merge the JSON snippet into **Antigravity**'s `mcp_config.json` (default: `~/.gemini/config/mcp_config.json` or `~/.gemini/antigravity/mcp_config.json`).
- Append the TOML snippet to **Codex**'s `config.toml` (default: `~/.codex/config.toml`).

Reference templates are also provided in [examples/mcp_config.example.json](examples/mcp_config.example.json) and [examples/codex-config.example.toml](examples/codex-config.example.toml). Restart/reload both clients after editing their configs.

### 3. (Optional) Install bundled workflow Skills & Rule

- Copy `skills/relay` and `skills/cross-review` to your shared skills directory (e.g. `~/.agents/skills/`).
- Copy `rules/codex-bridge-collab.md` to your Antigravity rules directory (e.g. `~/.gemini/config/rules/`).

### 4. Verify your environment

```powershell
.\.venv\Scripts\agent-bridge.exe doctor
```

Confirm `codex`, `agy`, and `git` report `[OK]` and both MCP config entries are detected.

### 5. First read-only call

By default, snippets use `AGENT_BRIDGE_ENABLE_WRITE="0"` (read-only mode). Try asking:

- In **Antigravity**: *"Use `codex_ask` (`role="reviewer"`) to do a read-only review of this repository's structure."*
- In **Codex**: *"Use `agy` (`mode="review"`, `sandbox=true`, `allow_write=false`) to summarize the open risks in this diff."*

### 6. Opt in to isolated `git worktree` writes (optional)

When you are ready for delegated code edits inside a Git repository with at least one commit (`HEAD`):

1. Run `.\.venv\Scripts\agent-bridge.exe init-config --enable-write` (or set `AGENT_BRIDGE_ENABLE_WRITE="1"` in your MCP config env).
2. Reload/restart Antigravity and Codex.
3. Codex `worker` tasks write into `../.agent-bridge-worktrees/` and require explicit `codex_apply` / `codex_cleanup`. Agy `execute + allow_write=True` tasks require `worktree=True` inside `<repo>/.agy-mcp/worktrees/` (auto-excluded in `.git/info/exclude`).

---

## MCP Tools Overview

### `agent-bridge-codex` (Antigravity → Codex)

| Tool | Purpose |
| :--- | :--- |
| `codex_doctor` | Probe native `codex.exe`, write switch, recursion guard, and concurrency limit. |
| `codex_ask` / `codex_start` | Run synchronous or background Codex task (`explorer` / `web_researcher` / `reviewer`, or `worker` when writes are enabled). Supports `session_mode="ephemeral" \| "new" \| "resume" \| "fork"`. |
| `codex_status` / `codex_result` / `codex_cancel` | Inspect progress, fetch final output/diff/patch path, or terminate the Windows process tree. |
| `codex_apply` / `codex_cleanup` | Verify and apply a reviewed worker patch (`git apply --check` first; never commits) or remove the temporary worktree. |
| `codex_sessions` | List Codex sessions by project `cwd`. Bridge task subsessions allow `resume`/`fork`; desktop main chats are strictly `fork`-only. |

### `agent-bridge-agy` (Codex → Antigravity)

Wraps `agy-mcp==0.1.9` with a shared concurrency pool, recursion guard, `--sandbox` + `--mode` enforcement (`plan` for read-only, `accept-edits` for isolated writes), permanent removal of `agy_install_skill` and `agy_purge`, single-settlement SQLite audit logging, and a new `agy_task_sessions(cwd)` tool for resuming only bridge-owned task subsessions.

---

## CLI & Local Dashboard

All commands live under `.venv\Scripts\`:

```powershell
# Health check (binaries, MCP config switches, Git HEAD, sessions, worktree leases)
.\.venv\Scripts\agent-bridge.exe doctor

# Print MCP config snippets (read-only; no files modified)
.\.venv\Scripts\agent-bridge.exe init-config
.\.venv\Scripts\agent-bridge.exe init-config --enable-write

# Preview orphan worktrees & expired bridge sessions (default dry-run, never deletes)
.\.venv\Scripts\bridge-gc.exe

# Apply lease-verified cleanup (preserves running, awaiting_review, and uncertain_exit)
.\.venv\Scripts\bridge-gc.exe --apply --worktree-hours 24 --session-days 14

# Terminal efficiency summary
.\.venv\Scripts\bridge-dashboard.exe --terminal

# Local read-only web UI (binds strictly to 127.0.0.1 with Host header validation)
.\.venv\Scripts\bridge-dashboard.exe --serve --open

# Export sanitized static HTML report / raw JSONL audit log
.\.venv\Scripts\bridge-dashboard.exe --export .\bridge-report.html
.\.venv\Scripts\bridge-dashboard.exe --export-jsonl .\audit-export.jsonl
```

---

## Safety Guarantees

- **Hard recursion blocking**: Stamps `CROSS_AGENT_DEPTH=1` and passes `--ignore-user-config` so agents never trigger infinite cross-model loops.
- **Per-process concurrency cap (`<= 2`)**: Enforced across sync and async calls inside each bridge MCP server process (note: separate IDE windows run separate MCP server processes).
- **Read-only by default**: Write mode requires explicit `AGENT_BRIDGE_ENABLE_WRITE=1`.
- **Three-stage worktree verification**: External Git filters and `fsmonitor` are disabled during inspection/patching; nested `.git` changes, symlinks, and reparse points are blocked; `bridge-gc` defaults to `--dry-run` and never uses `--force`.
- **No automatic Git mutations**: The bridge never runs `git commit`, `git push`, or `git merge`.
- **Desktop chat protection**: Plan A prevents direct `resume` / `agy_continue` on desktop main conversations.
- **Privacy defaults**: API keys/cloud tokens are scrubbed from child environments, `prompt_hint` audit storage is off by default (`AGENT_BRIDGE_AUDIT_PROMPT_HINT=0`), and HTML exports redact local paths, session IDs, error text, and `prompt_hint` unless `--include-raw` is passed.

See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability reporting instructions.

---

## FAQ & Troubleshooting

- **My repository is inside OneDrive / a cloud-sync folder / a symlinked directory and worktree creation fails.**
  On Windows, `worktree.py` checks ancestor directories for `FILE_ATTRIBUTE_REPARSE_POINT` to guard against symlink/junction escapes. OneDrive placeholder directories also carry reparse attributes, so write mode currently requires storing target Git repos on a normal local path.
- **Codex fails with a Windows sandbox error.**
  `agent-bridge-codex` defaults to `CODEX_WINDOWS_SANDBOX="elevated"`. Override it in your MCP server `env` (for example `"unelevated"` or `""` to omit the override) if your local Codex installation uses a different sandbox setup.
- **`doctor` cannot find `codex`, `agy`, or my Antigravity `mcp_config.json`.**
  - Set `CODEX_BIN` to the full path of `codex.exe`.
  - Set `AGY_BIN` to the full path of `agy.exe` (auto-detection checks `AGY_BIN`, `%LOCALAPPDATA%\agy\bin\agy.exe`, and `PATH`).
  - Set `AGENT_BRIDGE_AGY_MCP_CONFIG` if your Antigravity config lives outside `~/.gemini/config/mcp_config.json` and `~/.gemini/antigravity/mcp_config.json`.
- **Why is `agy-mcp` pinned to `==0.1.9`?**
  `agy_launcher.py` applies runtime safety patches to `agy-mcp` internals and fails closed if the installed version or hook targets differ. This exact pin ensures every user installs the verified compatible release.

---

## Repository Layout

```text
agent-bridge/
├── pyproject.toml                   # Package metadata, pinned deps, 5 CLI entrypoints
├── README.md / README.zh-CN.md      # Bilingual documentation
├── LICENSE / SECURITY.md / CONTRIBUTING.md
├── .github/workflows/ci.yml         # Windows CI (Python 3.11 & 3.12)
├── examples/                        # Anonymized MCP config templates
├── skills/                          # Bundled relay & cross-review skills
├── rules/                           # Optional Antigravity collaboration rule template
├── openspec/                        # OpenSpec skeleton for larger design specs
├── src/agent_bridge/                # Core MCP bridges, safety guards, audit, GC, dashboard
└── tests/                           # Unit & regression test suite
```

---

## Roadmap

- **Native `agy` adapter (v0.3+)**: Call `agy` CLI directly to eliminate runtime monkey-patching of `agy-mcp`.
- **POSIX write-mode isolation**: Investigate Linux subreaper/cgroup or container-backed ownership for non-Windows hosts.
- **Refined Windows reparse-tag handling**: Distinguish cloud-sync placeholders (OneDrive) from symlinks/junctions.
- **Bounded in-memory job cache**: Add eviction for completed/cleaned jobs in long-lived `CodexSupervisor` sessions.

---

## Credits

- Built on top of the Model Context Protocol SDK ([`mcp`](https://github.com/modelcontextprotocol/python-sdk)).
- The Codex → Antigravity bridge builds on and hardens [`Boulea7/agy-mcp`](https://github.com/Boulea7/agy-mcp) (`0.1.9`, MIT License).

## License

Released under the [MIT License](LICENSE).
