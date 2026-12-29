# Security Policy

## Security Model & Built-in Guarantees

`agent-bridge` is designed for local single-user developer workstations with defense-in-depth defaults:

- **Recursion Blocking**: Every delegated child process receives `CROSS_AGENT_DEPTH=1` (and Codex invocations pass `--ignore-user-config`). Any bridge entrypoint detecting non-zero recursion depth or `AGY_CLI_DISABLE_AUTO_UPDATE=1` refuses execution.
- **Per-Process Concurrency Cap**: Each bridge MCP server process enforces a hard concurrency ceiling of `2` across synchronous and asynchronous calls (shared semaphore per bridge process).
- **Read-Only Default**: Write capabilities are disabled unless `AGENT_BRIDGE_ENABLE_WRITE=1` is explicitly set in the MCP server environment.
- **Isolated Git Worktree Writes**: When writes are enabled, changes must run inside an isolated `git worktree` (bare main-checkout writes are rejected). Git external filters and `fsmonitor` are disabled during inspection/patching, nested `.git` changes and symlinks/reparse points are rejected, and three-stage verification guards review → apply → cleanup. The bridge **never** runs `git commit`, `git push`, or `git merge`.
- **Platform Process-Tree Boundary**:
  - **Windows (production)**: Subprocesses start suspended and are attached to a non-breakable Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) before resuming, providing verifiable whole-tree exit proofs.
  - **POSIX (read-only degraded)**: Because detached descendants (`setsid()` / `setpgid()`) cannot be provably tracked with process groups alone, isolated write worktrees are rejected on non-Windows hosts.
- **Plan A Desktop Conversation Protection**: Bridge-owned task subsessions may be resumed, while desktop main conversations are protected from direct `resume` / `agy_continue` (Codex desktop sessions are strictly `fork`-only). High-risk admin tools (`agy_install_skill`, `agy_purge`) are permanently removed from `agy-mcp`.
- **Local-Only Dashboard & Redaction**: `bridge-dashboard --serve` binds strictly to loopback (`127.0.0.1` / `localhost` / `::1`) and validates the `Host` header against DNS rebinding. Static HTML exports redact local paths, raw session IDs, error text, and `prompt_hint` by default. Environment scrubbing strips common API keys and cloud tokens from delegated child processes, and `prompt_hint` audit storage is off by default (`AGENT_BRIDGE_AUDIT_PROMPT_HINT=0`).
- **Exact `agy-mcp` Pin**: Runtime patches target `agy-mcp==0.1.9` and fail closed if the installed version or expected hook targets differ.

## Reporting a Vulnerability

If you discover a security vulnerability in `agent-bridge`:

1. **Do not** disclose exploit details or proof-of-concept payloads in a public issue.
2. Open a private vulnerability report via **GitHub Security Advisories** on the repository's **Security** tab (recommended).
3. Include:
   - Affected version / commit SHA
   - OS and Python version
   - Steps to reproduce and potential impact
   - Any suggested mitigation (optional)

We will acknowledge reports as soon as possible and coordinate a fix before public disclosure.
