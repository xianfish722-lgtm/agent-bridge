# codex-bridge Collaboration Rule (Template)

Copy or adapt this rule in your Antigravity rules directory to keep cross-model delegation disciplined,
safe, and quota-conscious.

## When to Propose Calling Codex
- Complex low-level logic, tricky algorithms, deep refactors, or concurrency-heavy implementations.
- Independent read-only Code Review and risk hunting before finalizing significant changes.
- Stubborn bugs that remain unresolved after two investigation rounds and benefit from a second model.

## Concise Approval Prompt (Before Invoking)
Keep the proposal to **3 lines max**:
- State **what Codex will do**, **expected benefit**, and **current mode** (read-only analysis/review,
  or isolated `git worktree` write if `AGENT_BRIDGE_ENABLE_WRITE=1` is already enabled).
- Wait for explicit user approval before calling Codex (if the user explicitly invoked `cross-review`,
  that authorizes the single read-only review call).

## Execution & Wrap-Up Discipline
- Keep prompts minimal and targeted: include exact file paths, symbols, repro steps, and constraints;
  avoid dumping unrelated logs.
- Follow the currently active MCP server configuration (verify with `codex_doctor` when unsure). Do
  not assume write mode is enabled.
- Count background Codex jobs toward the per-process concurrency limit of **2**.
- The primary agent remains responsible for verifying, integrating, and testing all returned results.
