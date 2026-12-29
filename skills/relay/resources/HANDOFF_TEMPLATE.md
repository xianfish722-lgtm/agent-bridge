# Project Handoff State (HANDOFF)

> Single source of truth, co-edited and overwritten in place. Keep strictly under 100 lines.
> When taking over, always treat the **actual code and Git state** as authoritative.

- **Project**: `<project name>`
- **Current owner**: `Awaiting takeover (previous: Codex / Antigravity)`
- **Last updated**: `YYYY-MM-DD HH:MM`
- **Git anchor**: branch `<branch>` | HEAD `<short-sha>` | working tree `<clean / dirty>`

## 1. Current Goal & Phase
- One sentence describing what is being built and the current phase (design / coding / debugging / wrap-up).

## 2. Decided Choices & Do-Not-Retry Notes
- [Decision] Why approach A was chosen over approach B.
- [Guardrail] Dead ends already ruled out, or files/configs that must not be touched.

## 3. Progress
- **Completed**:
  - [x] ...
- **In Progress (blockers / partial work)**:
  - [ ] `<task>` (file: `path/to/file`, status: ...)
- **Todo**:
  - [ ] ...

## 4. Uncommitted Changes Summary (if any)
- `path/to/file`: brief summary of edits and whether it builds/runs.

## 5. Latest Verification
- Command: `<e.g. pytest / npm test / none>`
- Result: `<passed / failed with key error / not run>`

## 6. Exact First Step for the Next Agent
1. Run `git status` / `git diff` to confirm workspace state matches this file.
2. Start from `<specific file or issue>` and perform `<concrete action>`.
