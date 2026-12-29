---
name: cross-review
description: >-
  Independent read-only cross-model code review workflow between OpenAI Codex and Google
  Antigravity via agent-bridge. Use when the user explicitly asks both agents to review the
  same code or diff while the calling agent stays responsible for verifying and summarizing findings.
---

# Cross-Model Read-Only Review

## Define Scope

- Use when explicitly requested (or when the user asks the other model for a read-only review of a diff).
- Keep ordinary single-model reviews on the current agent. Use `relay` when transferring ownership.
- Pin the review target: record repository path, base/target commits, or current working-tree diff
  (plus any explicitly requested untracked files).
- For mutable working trees, note relevant file fingerprints/status; for non-Git folders, list target
  files and content summaries.
- **Do not bias the peer model**: do not share the primary agent's hypotheses before the peer forms
  an independent judgment.
- Pass only minimal necessary context (paths, scope, focus areas, constraints). Keep secrets,
  irrelevant long logs, and full chat history local.

## Invoke Independent Review

1. An explicit user request for cross-review authorizes that single read-only call. If proposing it
   proactively, obtain user approval first per local collaboration rules.
2. Respect the combined concurrency cap of **2** (native subagents + bridge jobs). Default to one
   peer call and instruct the peer to review directly without delegating further.
3. Choose the read-only bridge entrypoint matching the active primary agent:
   - **Codex calling Antigravity**: use `agy` with `cd`, `PROMPT`, `backend="agy"`,
     `mode="review"`, `sandbox=true`, `allow_write=false`.
   - **Antigravity calling Codex**: use `codex_ask` with `cwd`, `prompt`, `role="reviewer"`,
     `session_mode="ephemeral"`.
   - For long tasks, use the corresponding async `start` / `status` / `result` tools with the same
     read-only parameters and wait for the terminal state.
4. Only use bridge entrypoints verified to enforce read-only mode and recursion blocking. Stop and
   report if the backend cannot guarantee those constraints.
5. Ask the peer to report findings by severity with location, trigger condition, impact, and evidence
   (plus unverified assumptions, or the inspected scope if no issues are found).

## Primary Agent Verification & Delivery

- Check every peer finding against the exact same code version and tests; look for counterexamples,
  merge duplicates, and preserve evidence-backed disagreements.
- Separate **confirmed issues**, **unverified items**, and **coverage gaps**, giving the smallest
  safe fix suggestion for each confirmed issue.
- Clearly report the peer model used, review baseline, actual coverage, and verification steps.
- If a call fails, times out, or returns partial output, state only what actually completed; never
  declare cross-review complete unless the terminal status succeeded.
- This workflow is strictly read-only. Editing code, applying patches, cleaning worktrees, updating
  `HANDOFF.md`, or committing to Git requires separate user authorization.
