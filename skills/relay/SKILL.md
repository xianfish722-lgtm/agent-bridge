---
name: relay
description: >-
  Lightweight cross-model project handoff workflow between OpenAI Codex and Google Antigravity
  when both share the same local project directory. Use when the user asks to initialize handoff,
  hand off before running out of quota, or take over an existing HANDOFF.md.
---

# Cross-Model Relay (Codex <-> Antigravity)

Use this workflow when **Codex and Antigravity share the same local project directory** and you
need to transfer ownership cleanly (for example, when one side runs low on quota). Write `HANDOFF.md`
in the user's preferred language and keep it concise to save context.

## Core Principles

1. **Single source of truth**: Maintain one `HANDOFF.md` in the project root (overwrite in place,
   strictly **<= 100 lines**). Do not keep separate per-model handoff files.
2. **Workspace truth > documentation**: Quota limits often interrupt work mid-task. Always verify
   Git status and actual files on disk before trusting `HANDOFF.md`.
3. **Never touch Git history automatically**: Hand-off and take-over must **never** auto-run
   `git commit`, `git push`, `git merge`, `git reset`, or overwrite uncommitted changes.
4. **Keep secrets out**: Never record API keys, tokens, passwords, personal credentials, or full
   chat transcripts in `HANDOFF.md`.

---

## Mode 1: Initialize Handoff

1. Read [HANDOFF_TEMPLATE.md](./resources/HANDOFF_TEMPLATE.md).
2. Check whether `HANDOFF.md` already exists in the project root (update it if present; never
   silently discard useful state).
3. Create `HANDOFF.md` using the template with project goal, branch/HEAD state, current progress,
   and exact next step.
4. If the repository is shared with other collaborators and has a `.gitignore`, remind the user
   they can add `HANDOFF.md` (and optional `HANDOFF_LOG.md`) to `.gitignore` or `.git/info/exclude`.

---

## Mode 2: Take Over

1. **Read current state**:
   - Read `HANDOFF.md` in the project root. If missing, notify the user and inspect Git/code directly.
   - If `HANDOFF_LOG.md` exists, read only the last 2–3 entries.
2. **Verify the actual workspace (required)**:
   - In a Git repo, inspect `git status --short --branch`, `git log -n 5 --oneline`, and
     `git diff --stat` (plus key file diffs when uncommitted edits exist).
   - Outside a Git repo, note that there is no Git repository and check the referenced files on disk.
3. **Detect interrupted partial work**:
   - Compare `HANDOFF.md` against actual edits to spot unfinished changes left behind after a quota cutoff.
4. **Report before editing**:
   - Summarize in 5–8 lines: (a) where the previous agent stopped, (b) whether disk state matches
     `HANDOFF.md` (list unexpected changes and ask whether to continue or pause), and (c) the exact
     next action.
   - If state matches and the user asked to take over and continue, update `Current owner` in
     `HANDOFF.md` and proceed. For read-only checks, report only without modifying `HANDOFF.md`.

---

## Mode 3: Hand Off

1. **Quiesce active work**:
   - Ensure background commands and delegated subagents have finished writing.
   - In a Git repo, record `git status --short --branch`, `git rev-parse --short HEAD`, and a brief
     summary of uncommitted changes (leave partial edits intact; do not force-commit).
2. **Update `HANDOFF.md` (overwrite in place, <= 100 lines)**:
   - Follow [HANDOFF_TEMPLATE.md](./resources/HANDOFF_TEMPLATE.md) and ensure accuracy for:
     - **Decided choices & do-not-retry notes**: Keep only active decisions and known dead ends.
     - **Progress**: Separate completed, in-progress (exact file + blocker), and todo items.
     - **Verification facts**: List commands actually run and real results (write "not run" otherwise).
     - **Exact first step for next owner**: Name the specific file and action to start with.
   - Set `Current owner` to `Awaiting takeover (previous: <agent>)`.
3. **Optional log**:
   - Only if `HANDOFF_LOG.md` already exists or the user requests it, append 4–6 lines (timestamp,
     handing-off agent, key files touched, one-line summary). Never edit historical entries.
4. **Stop writing and provide a starter prompt**:
   - Confirm `HANDOFF.md` is saved and whether the working tree is clean, then give a one-line prompt
     the user can paste into the next agent:
     > Take over: read `HANDOFF.md`, verify the current Git/workspace state, and continue `<task>`.
