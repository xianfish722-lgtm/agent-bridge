# Contributing to agent-bridge

Thank you for contributing! Keep changes focused, preserve the safety invariants in [SECURITY.md](SECURITY.md), and make sure all tests pass.

## Development Setup (Windows PowerShell)

```powershell
git clone https://github.com/xianfish722-lgtm/agent-bridge.git
cd agent-bridge
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

Run the test suite:

```powershell
.\.venv\Scripts\pytest.exe -v
```

To also run the real Windows NTFS Junction verification (outside restricted sandboxes):

```powershell
$env:AGENT_BRIDGE_REQUIRE_REAL_JUNCTION = "1"
.\.venv\Scripts\pytest.exe -v tests\test_agy_safety.py
```

## Platform Boundary

- **Windows 10/11** is the primary supported platform and the CI target (`windows-latest`), because verifiable whole-tree process ownership relies on Windows Job Objects.
- **macOS / Linux** intentionally reject write-mode worktree tasks and keep read-only delegation on a best-effort process-group basis. Do not bypass `supports_full_tree_ownership()` checks without an equivalent kernel-level ownership mechanism.

## Pull Request Checklist

- [ ] No hardcoded personal paths, usernames, emails, tokens, or secrets in code, tests, docs, or commit messages.
- [ ] Safety invariants preserved: recursion guard, per-process concurrency cap `<= 2`, read-only default, isolated worktree verification, Plan A desktop session protection, exact `agy-mcp==0.1.9` compatibility verification.
- [ ] New or updated behavior is covered by focused `pytest` unit/regression tests.
- [ ] `.\.venv\Scripts\pytest.exe -v` passes with zero failures.
- [ ] Documentation (`README.md` / `README.zh-CN.md`) updated when CLI flags, MCP tools, or config options change.
- [ ] Changes do not introduce automatic `git commit`, `git push`, `git merge`, or unprompted modification of users' global configs (`~/.gemini/...`, `~/.codex/...`).

## OpenSpec Notes

The repository includes an `openspec/` skeleton (`openspec/config.yaml`) used for design specifications and larger changes. Small bug fixes and documentation PRs do not require an OpenSpec proposal.
