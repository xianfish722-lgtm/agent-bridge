"""Unit and regression tests for agent-bridge Phase 1 & Phase 2A."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent_bridge.agy_launcher import apply_agy_mcp_patches, get_shared_slots
from agent_bridge.codex_mcp import (
    CodexSupervisor,
    build_codex_exec_command,
    extract_text_from_events,
    resolve_native_codex_bin,
)
from agent_bridge.guards import (
    AGY_CHILD_MARKER_ENV,
    CROSS_AGENT_DEPTH_ENV,
    build_child_env,
    check_recursion_guard,
    get_max_concurrency,
)


def _init_temp_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo_dir), check=True, capture_output=True)
    (repo_dir / "hello.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    (repo_dir / "README.md").write_text("# Demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=str(repo_dir), check=True, capture_output=True)
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(repo_dir), check=True, capture_output=True, text=True,
    )
    return head.stdout.strip()


def test_recursion_guard_blocks_depth_and_agy_child() -> None:
    assert check_recursion_guard({}) is None
    assert check_recursion_guard({CROSS_AGENT_DEPTH_ENV: "0"}) is None
    assert check_recursion_guard({CROSS_AGENT_DEPTH_ENV: "1"}) is not None
    assert check_recursion_guard({CROSS_AGENT_DEPTH_ENV: "2"}) is not None
    for invalid_depth in ("-1", "invalid", " "):
        assert check_recursion_guard({CROSS_AGENT_DEPTH_ENV: invalid_depth}) is not None
    assert check_recursion_guard({AGY_CHILD_MARKER_ENV: "1"}) is not None


def test_child_env_scrubs_secrets_and_stamps_depth() -> None:
    child = build_child_env(
        {
            "OPENAI_API_KEY": "sk-secret",
            "GITHUB_TOKEN": "ghp-secret",
            "PATH": "C:\\Windows",
        }
    )
    assert "OPENAI_API_KEY" not in child
    assert "GITHUB_TOKEN" not in child
    assert child["PATH"] == "C:\\Windows"
    assert child[CROSS_AGENT_DEPTH_ENV] == "1"


def test_max_concurrency_clamped_to_two() -> None:
    assert get_max_concurrency({}) == 2
    assert get_max_concurrency({"AGENT_BRIDGE_MAX_CONCURRENCY": "1"}) == 1
    assert get_max_concurrency({"AGENT_BRIDGE_MAX_CONCURRENCY": "8"}) == 2


def test_build_codex_exec_command_flags_and_windows_sandbox(tmp_path: Path) -> None:
    out_file = tmp_path / "last.txt"
    argv = build_codex_exec_command(
        codex_bin="C:\\bin\\codex.exe",
        cwd=tmp_path,
        last_message_path=out_file,
        sandbox="read-only",
        model="gpt-6.1-terra",
        windows_sandbox="elevated",
    )
    assert argv[0] == "C:\\bin\\codex.exe"
    assert "--json" in argv
    assert "--ephemeral" in argv
    assert "--ignore-user-config" in argv
    assert "--skip-git-repo-check" in argv
    assert "--sandbox" in argv and "read-only" in argv
    assert "-c" in argv and 'windows.sandbox="elevated"' in argv
    assert "--model" in argv and "gpt-6.1-terra" in argv
    assert argv[-1] == "-"


def test_extract_text_from_jsonl_events() -> None:
    events = [
        {"type": "thread.started", "thread_id": "t1"},
        {"type": "item.completed", "item": {"type": "agent_message", "text": "Review OK: no blockers."}},
    ]
    text, err = extract_text_from_events(events)
    assert text == "Review OK: no blockers."
    assert err is None

    err_events = [{"type": "turn.failed", "error": {"message": "quota exceeded"}}]
    _, err2 = extract_text_from_events(err_events)
    assert err2 == "quota exceeded"


def test_codex_supervisor_blocks_recursion_and_phase1_worker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.delenv("AGENT_BRIDGE_ENABLE_WRITE", raising=False)
    sup = CodexSupervisor(codex_bin_resolver=lambda: sys.executable)

    res_worker = sup.start_job(prompt="edit file", cwd=str(tmp_path), role="worker")
    assert res_worker["success"] is False
    assert "Phase 1 is read-only" in res_worker["error"]

    monkeypatch.setenv(CROSS_AGENT_DEPTH_ENV, "1")
    res_rec = sup.start_job(prompt="review", cwd=str(tmp_path), role="reviewer")
    assert res_rec["success"] is False
    assert "Recursive delegation blocked" in res_rec["error"]

    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.setenv(AGY_CHILD_MARKER_ENV, "1")
    res_agy_rec = sup.start_job(prompt="review", cwd=str(tmp_path), role="reviewer")
    assert res_agy_rec["success"] is False
    assert "Recursive delegation blocked" in res_agy_rec["error"]


def test_codex_supervisor_async_lifecycle_and_concurrency_cap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)

    fake_script = tmp_path / "fake_codex.py"
    fake_script.write_text(
        """
import json, os, sys, time
from pathlib import Path

prompt = sys.stdin.read()
out_path = Path(sys.argv[1])
sleep_s = float(sys.argv[2])
time.sleep(sleep_s)
depth = os.environ.get("CROSS_AGENT_DEPTH", "")
payload = {"type": "item.completed", "item": {"type": "agent_message", "text": f"depth={depth}|len={len(prompt)}"}}
print(json.dumps(payload), flush=True)
out_path.write_text(f"OK depth={depth}", encoding="utf-8")
""".strip(),
        encoding="utf-8",
    )

    def _fake_cmd_builder(*, codex_bin, cwd, last_message_path, sandbox, model):
        return [sys.executable, str(fake_script), str(last_message_path), "0.6"]

    sup = CodexSupervisor(
        max_concurrency=2,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=_fake_cmd_builder,
    )

    j1 = sup.start_job(prompt="task 1", cwd=str(tmp_path), role="explorer", timeout=30)
    j2 = sup.start_job(prompt="task 2", cwd=str(tmp_path), role="reviewer", timeout=30)
    assert j1["success"] is True
    assert j2["success"] is True

    j3 = sup.start_job(prompt="task 3", cwd=str(tmp_path), role="reviewer", timeout=30)
    assert j3["success"] is False
    assert "concurrency limit reached" in j3["error"]

    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        s1 = sup.get_status(j1["job_id"])
        s2 = sup.get_status(j2["job_id"])
        if s1["status"] != "running" and s2["status"] != "running":
            break
        time.sleep(0.05)

    r1 = sup.get_result(j1["job_id"])
    r2 = sup.get_result(j2["job_id"])
    assert r1["success"] is True
    assert r1["output"] == "OK depth=1"
    assert r2["success"] is True
    assert r2["output"] == "OK depth=1"


def test_codex_supervisor_cancel(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)

    sleeper = tmp_path / "sleep_codex.py"
    sleeper.write_text("import sys, time; sys.stdin.read(); time.sleep(30)", encoding="utf-8")

    sup = CodexSupervisor(
        max_concurrency=2,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda **kw: [sys.executable, str(sleeper)],
    )
    started = sup.start_job(prompt="slow", cwd=str(tmp_path), role="reviewer", timeout=30)
    assert started["success"] is True
    time.sleep(0.15)
    cancelled = sup.cancel_job(started["job_id"])
    assert cancelled["success"] is True
    assert cancelled["cancelled"] is True

    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        st = sup.get_status(started["job_id"])
        if st["status"] != "running":
            break
        time.sleep(0.05)
    assert sup.get_status(started["job_id"])["status"] == "cancelled"


def test_agy_launcher_hardening_tools_sandbox_doctor_and_shared_pool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import agy_mcp.adapters.agy as agy_adapter_mod
    import agy_mcp.config as agy_config_mod
    import agy_mcp.safety as agy_safety_mod
    import agy_mcp.server as agy_server_mod
    import agy_mcp.supervisor as agy_supervisor_mod
    from agy_mcp.models import BridgeRequest, Capability
    from agy_mcp.session_store import SessionStore

    monkeypatch.delenv("AGENT_BRIDGE_ENABLE_WRITE", raising=False)
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)

    apply_agy_mcp_patches(max_concurrency=2)
    exposed_tools = set(agy_server_mod.mcp._tool_manager._tools.keys())
    assert "agy_install_skill" not in exposed_tools
    assert "agy_purge" not in exposed_tools
    assert {"agy", "agy_start", "agy_status", "agy_result", "agy_cancel", "agy_doctor"}.issubset(exposed_tools)

    req = agy_server_mod._build_request({"prompt": "read only", "cwd": str(tmp_path), "mode": "ask", "sandbox": False})
    assert req.sandbox is True

    fake_agy = tmp_path / "custom_agy.exe"
    fake_agy.write_text("stub", encoding="utf-8")
    monkeypatch.setenv("AGY_BIN", str(fake_agy))
    monkeypatch.setenv("AGY_MCP_SESSION_ROOT", str(tmp_path / "agy_sessions"))
    monkeypatch.setenv("PATH", "")
    agy_config_mod.get_config(reload=True)
    agy_server_mod._reset_state_for_tests()
    agy_adapter, _ = agy_server_mod._ensure_adapters(force_refresh=True)
    assert agy_adapter.bin_override == str(fake_agy)

    fake_cap = Capability(
        bin_path=str(fake_agy),
        backend="agy",
        version="1.5.19",
        authenticated=True,
        supports_print=True,
        supports_sandbox=True,
        raw_help="--print --sandbox --mode",
    )
    monkeypatch.setattr(agy_adapter, "detect", lambda refresh=False: fake_cap)
    argv = agy_adapter.build_command(BridgeRequest(prompt="inspect", cwd=str(tmp_path), sandbox=False), log_path=None)
    assert "--sandbox" in argv
    assert "--mode" in argv and "plan" in argv

    child_env = agy_adapter._build_subprocess_env(BridgeRequest(prompt="hi", cwd=str(tmp_path)))
    assert child_env[CROSS_AGENT_DEPTH_ENV] == "1"

    apply_agy_mcp_patches(max_concurrency=2)
    shared = get_shared_slots()
    sup = agy_supervisor_mod.Supervisor(store=SessionStore(tmp_path / "sessions"))
    assert sup._job_slots is shared
    assert sup._max_concurrent_jobs == 2

    assert shared.acquire(blocking=False) is True
    assert shared.acquire(blocking=False) is True
    try:
        sync_res = agy_server_mod._bridge_run(
            BridgeRequest(prompt="third sync", cwd=str(tmp_path), mode="ask"),
            agy_config_mod.get_config(),
            agy_safety_mod.SafetyPolicy(),
        )
        assert sync_res.success is False
        assert "concurrency limit reached" in (sync_res.error or "")
        assert sup._job_slots.acquire(blocking=False) is False
    finally:
        shared.release()
        shared.release()

    policy = agy_safety_mod.SafetyPolicy()
    dec_write = policy.gate_request(
        BridgeRequest(prompt="edit", cwd=str(tmp_path), mode="execute", allow_write=True),
        worktree_default=True,
        is_git_workspace=True,
        cwd=tmp_path,
    )
    assert dec_write.allowed is False
    assert "Phase 1 is read-only" in (dec_write.reason or "")

    monkeypatch.setenv(CROSS_AGENT_DEPTH_ENV, "1")
    dec_rec = policy.gate_request(
        BridgeRequest(prompt="review", cwd=str(tmp_path), mode="ask"),
        worktree_default=True,
        is_git_workspace=False,
        cwd=tmp_path,
    )
    assert dec_rec.allowed is False
    assert "Recursive delegation blocked" in (dec_rec.reason or "")


def test_phase2a_codex_worker_rejects_non_git_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)

    sup = CodexSupervisor(codex_bin_resolver=lambda: sys.executable)
    res = sup.start_job(prompt="edit", cwd=str(tmp_path), role="worker")
    assert res["success"] is False
    assert "requires a Git repository" in res["error"]


def test_phase2a_codex_worker_worktree_lifecycle_apply_and_cleanup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)

    repo_dir = tmp_path / "demo_repo"
    initial_head = _init_temp_git_repo(repo_dir)

    worker_script = tmp_path / "fake_worker.py"
    worker_script.write_text(
        """
import json, sys
from pathlib import Path

sys.stdin.read()
out_path = Path(sys.argv[1])
cwd = Path.cwd()
(cwd / "hello.py").write_text("def greet():\\n    return 'hello phase2a'\\n", encoding="utf-8")
(cwd / "src").mkdir(exist_ok=True)
(cwd / "src" / "extra.py").write_text("VALUE = 42\\n", encoding="utf-8")
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "edited 2 files"}}), flush=True)
out_path.write_text("edited 2 files", encoding="utf-8")
""".strip(),
        encoding="utf-8",
    )

    sup = CodexSupervisor(
        max_concurrency=2,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            sys.executable, str(worker_script), str(last_message_path),
        ],
    )

    res = sup.run_sync(
        prompt="update greet and add src/extra.py",
        cwd=str(repo_dir),
        role="worker",
        timeout=30,
        allowed_files=["hello.py", "src/"],
    )
    assert res["success"] is True
    assert res["status"] == "completed"
    assert sorted(res["changed_files"]) == ["hello.py", "src/extra.py"]
    assert res["worker_made_commits"] is False
    assert res["patch_path"] and Path(res["patch_path"]).is_file()

    # Main repo MUST remain untouched before explicit `apply_job`
    assert (repo_dir / "hello.py").read_text(encoding="utf-8") == "def greet():\n    return 'hi'\n"
    assert not (repo_dir / "src" / "extra.py").exists()

    # Apply reviewed patch + cleanup worktree
    applied = sup.apply_job(res["job_id"], cleanup=True)
    assert applied["success"] is True
    assert applied["cleaned"] is True
    assert (repo_dir / "hello.py").read_text(encoding="utf-8") == "def greet():\n    return 'hello phase2a'\n"
    assert (repo_dir / "src" / "extra.py").read_text(encoding="utf-8") == "VALUE = 42\n"

    # Must NEVER auto-commit
    head_after = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(repo_dir), check=True, capture_output=True, text=True,
    ).stdout.strip()
    assert head_after == initial_head

    # Worktree and patch cleaned up; second apply rejected
    assert not Path(res["worktree_path"]).exists()
    assert not Path(res["patch_path"]).exists()
    applied_again = sup.apply_job(res["job_id"])
    assert applied_again["success"] is False
    assert "already applied" in applied_again["error"]


def test_phase2a_codex_worker_scope_violation_blocks_apply(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)

    repo_dir = tmp_path / "scope_repo"
    _init_temp_git_repo(repo_dir)

    bad_worker = tmp_path / "bad_worker.py"
    bad_worker.write_text(
        """
import sys
from pathlib import Path

sys.stdin.read()
out_path = Path(sys.argv[1])
cwd = Path.cwd()
(cwd / "README.md").write_text("# Tampered\\n", encoding="utf-8")
(cwd / "secrets.txt").write_text("oops\\n", encoding="utf-8")
out_path.write_text("done", encoding="utf-8")
""".strip(),
        encoding="utf-8",
    )

    sup = CodexSupervisor(
        max_concurrency=2,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            sys.executable, str(bad_worker), str(last_message_path),
        ],
    )

    res = sup.run_sync(
        prompt="only touch hello.py",
        cwd=str(repo_dir),
        role="worker",
        timeout=30,
        allowed_files=["hello.py"],
        forbidden_files=["secrets.txt"],
    )
    assert res["success"] is False
    assert res["status"] == "blocked"
    assert res["violated_files"] == ["secrets.txt"]
    assert "README.md" in res["outside_allowed_files"]

    # Apply MUST be refused
    apply_res = sup.apply_job(res["job_id"])
    assert apply_res["success"] is False
    assert (repo_dir / "README.md").read_text(encoding="utf-8") == "# Demo\n"
    assert not (repo_dir / "secrets.txt").exists()

    # Cleanup succeeds cleanly
    clean_res = sup.cleanup_job(res["job_id"])
    assert clean_res["success"] is True
    assert not Path(res["worktree_path"]).exists()


def test_phase2a_agy_launcher_enforces_worktree_and_accept_edits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import asyncio
    import agy_mcp.adapters.agy as agy_adapter_mod
    import agy_mcp.config as agy_config_mod
    import agy_mcp.safety as agy_safety_mod
    import agy_mcp.server as agy_server_mod
    import agy_mcp.worktree as agy_worktree_mod
    from agy_mcp.models import BridgeRequest, Capability

    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.setenv("AGY_MCP_SESSION_ROOT", str(tmp_path / "agy_sessions"))
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)

    apply_agy_mcp_patches(max_concurrency=2)
    agy_config_mod.get_config(reload=True)
    agy_server_mod._reset_state_for_tests()

    # Admin tools stay removed even in Phase 2A
    exposed_tools = set(agy_server_mod.mcp._tool_manager._tools.keys())
    assert "agy_install_skill" not in exposed_tools
    assert "agy_purge" not in exposed_tools

    # Upstream worktree subprocess proxy injects stdin=DEVNULL to prevent Windows MCP stdio hangs
    captured_kwargs: dict = {}
    orig_real_run = subprocess.run

    def _spy_run(*args, **kwargs):
        captured_kwargs.update(kwargs)
        return orig_real_run(*args, **kwargs)

    monkeypatch.setattr(agy_worktree_mod.subprocess._real, "run", _spy_run)
    agy_worktree_mod.is_git_repo(tmp_path)
    assert captured_kwargs.get("stdin") is subprocess.DEVNULL
    monkeypatch.setattr(agy_worktree_mod.subprocess._real, "run", orig_real_run)

    # `_build_request` defaults omitted `worktree=None` to True, but preserves explicit `worktree=False`
    req_default = agy_server_mod._build_request({
        "prompt": "edit module",
        "cwd": str(tmp_path),
        "mode": "execute",
        "allow_write": True,
        "worktree": None,
        "sandbox": False,
    })
    assert req_default.worktree is True
    assert req_default.sandbox is True

    req_explicit_false = agy_server_mod._build_request({
        "prompt": "edit module",
        "cwd": str(tmp_path),
        "mode": "execute",
        "allow_write": True,
        "worktree": False,
        "sandbox": False,
    })
    assert req_explicit_false.worktree is False
    assert req_explicit_false.sandbox is True

    # Real Git repo: explicit worktree=False MUST be rejected directly at BOTH sync and async MCP entrypoints!
    repo_dir = tmp_path / "agy_repo"
    _init_temp_git_repo(repo_dir)

    sync_false_resp = asyncio.run(
        agy_server_mod.agy_tool(
            PROMPT="edit file",
            cd=str(repo_dir),
            mode="execute",
            allow_write=True,
            worktree=False,
            dry_run=True,
        )
    )
    assert sync_false_resp.success is False
    assert "worktree=True is mandatory" in (sync_false_resp.error or "")

    async_false_resp = agy_server_mod.agy_start_tool(
        PROMPT="edit file",
        cd=str(repo_dir),
        mode="execute",
        allow_write=True,
        worktree=False,
    )
    assert async_false_resp.success is False
    assert "worktree=True is mandatory" in (async_false_resp.error or "")

    # Non-Git directory MUST be rejected at BOTH sync and async MCP entrypoints
    non_git_dir = tmp_path / "no_git"
    non_git_dir.mkdir()
    sync_non_git = asyncio.run(
        agy_server_mod.agy_tool(
            PROMPT="edit file",
            cd=str(non_git_dir),
            mode="execute",
            allow_write=True,
            dry_run=True,
        )
    )
    assert sync_non_git.success is False
    assert "requires a Git repository" in (sync_non_git.error or "")

    async_non_git = agy_server_mod.agy_start_tool(
        PROMPT="edit file",
        cd=str(non_git_dir),
        mode="execute",
        allow_write=True,
    )
    assert async_non_git.success is False
    assert "requires a Git repository" in (async_non_git.error or "")

    # Authorizing worktree=True is read-only. Exclude belongs to actual worktree creation.
    policy = agy_safety_mod.SafetyPolicy()
    dec_ok = policy.gate_request(
        BridgeRequest(prompt="edit", cwd=str(repo_dir), mode="execute", allow_write=True, worktree=True),
        worktree_default=True,
        is_git_workspace=True,
        cwd=repo_dir,
    )
    assert dec_ok.allowed is True
    exclude_text = (repo_dir / ".git" / "info" / "exclude").read_text(encoding="utf-8")
    assert ".agy-mcp/" not in exclude_text

    # Command builder uses --mode accept-edits for write runs, --mode plan for read-only runs
    adapter = agy_adapter_mod.AgyPrintBackend(bin_override=str(tmp_path / "agy.exe"))
    fake_cap = Capability(
        bin_path=str(tmp_path / "agy.exe"),
        backend="agy",
        version="1.5.19",
        authenticated=True,
        supports_print=True,
        supports_sandbox=True,
        raw_help="--print --sandbox --mode",
    )
    monkeypatch.setattr(adapter, "detect", lambda refresh=False: fake_cap)
    argv_write = adapter.build_command(
        BridgeRequest(prompt="write", cwd=str(repo_dir), mode="execute", allow_write=True, worktree=True),
        log_path=None,
    )
    assert "--sandbox" in argv_write
    assert "--mode" in argv_write and "accept-edits" in argv_write

    argv_read = adapter.build_command(
        BridgeRequest(prompt="read", cwd=str(repo_dir), mode="ask"),
        log_path=None,
    )
    assert "--sandbox" in argv_read
    assert "--mode" in argv_read and "plan" in argv_read


def test_phase2b_codex_command_builder_new_resume_fork(tmp_path: Path) -> None:
    out_file = tmp_path / "last.txt"

    argv_new = build_codex_exec_command(
        codex_bin="C:\\bin\\codex.exe",
        cwd=tmp_path,
        last_message_path=out_file,
        sandbox="read-only",
        windows_sandbox="elevated",
        session_mode="new",
    )
    assert "--ephemeral" not in argv_new
    assert "--ignore-user-config" in argv_new
    assert "--sandbox" in argv_new and "read-only" in argv_new

    argv_resume = build_codex_exec_command(
        codex_bin="C:\\bin\\codex.exe",
        cwd=tmp_path,
        last_message_path=out_file,
        sandbox="read-only",
        windows_sandbox="elevated",
        session_mode="resume",
        session_id="sess-123",
    )
    assert argv_resume[:3] == ["C:\\bin\\codex.exe", "exec", "resume"]
    assert "--ignore-user-config" in argv_resume
    assert 'sandbox_mode="read-only"' in argv_resume
    assert 'windows.sandbox="elevated"' in argv_resume
    assert "--cd" not in argv_resume
    assert argv_resume[-2:] == ["sess-123", "-"]

    argv_fork = build_codex_exec_command(
        codex_bin="C:\\bin\\codex.exe",
        cwd=tmp_path,
        last_message_path=out_file,
        sandbox="workspace-write",
        windows_sandbox="elevated",
        session_mode="fork",
        session_id="desktop-999",
    )
    assert argv_fork[:3] == ["C:\\bin\\codex.exe", "exec", "fork"]
    assert 'sandbox_mode="workspace-write"' in argv_fork
    assert argv_fork[-2:] == ["desktop-999", "-"]


def test_phase2b_plan_a_codex_sessions_resume_and_fork_guards(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import json
    from agent_bridge.codex_mcp import codex_sessions_tool
    from agent_bridge.sessions import get_bridge_session

    monkeypatch.setenv("AGENT_BRIDGE_SESSION_STORE", str(tmp_path / "bridge_sessions.json"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex_home"))
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)

    proj_a = tmp_path / "proj_a"
    proj_b = tmp_path / "proj_b"
    proj_a.mkdir()
    proj_b.mkdir()

    # Seed fake Codex desktop sessions (proj_a real chat, proj_a Guardian review noise, proj_b chat)
    codex_home = tmp_path / "codex_home"
    sess_dir = codex_home / "sessions" / "2026" / "12" / "02"
    sess_dir.mkdir(parents=True)
    (codex_home / "session_index.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"id": "desktop-main-001", "thread_name": "登录模块开发", "updated_at": "2026-12-02T01:00:00Z"}),
                json.dumps({"id": "internal-001", "thread_name": "Guardian review", "updated_at": "2026-12-02T01:05:00Z"}),
                json.dumps({"id": "other-proj-001", "thread_name": "其他项目", "updated_at": "2026-12-02T01:10:00Z"}),
            ]
        ) + "\n",
        encoding="utf-8",
    )
    for sid, scwd in [
        ("desktop-main-001", str(proj_a)),
        ("internal-001", str(proj_a)),
        ("other-proj-001", str(proj_b)),
    ]:
        (sess_dir / f"rollout-2026-12-02-{sid}.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"id": sid, "cwd": scwd, "timestamp": "2026-12-02T01:00:00Z"}}) + "\n",
            encoding="utf-8",
        )

    fake_codex = tmp_path / "fake_session_codex.py"
    fake_codex.write_text(
        """
import json, sys
from pathlib import Path

sys.stdin.read()
out_path = Path(sys.argv[1])
emitted_sid = sys.argv[2]
print(json.dumps({"type": "thread.started", "thread_id": emitted_sid}), flush=True)
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": f"reply:{emitted_sid}"}}), flush=True)
out_path.write_text(f"reply:{emitted_sid}", encoding="utf-8")
""".strip(),
        encoding="utf-8",
    )

    emitted_ids = iter(["bridge-sess-001", "bridge-sess-001", "fork-child-001", "fork-child-001"])

    sup = CodexSupervisor(
        max_concurrency=2,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            sys.executable, str(fake_codex), str(last_message_path), next(emitted_ids),
        ],
    )

    # 1. Start reusable bridge task subsession (`new`)
    r_new = sup.run_sync(prompt="审一下登录模块", cwd=str(proj_a), role="reviewer", session_mode="new")
    assert r_new["success"] is True
    assert r_new["session_id"] == "bridge-sess-001"

    # 2. `codex_sessions(cwd=proj_a)` lists bridge session (resume/fork) + desktop chat (fork only),
    #    filtering out Guardian review and proj_b
    listed = codex_sessions_tool(cwd=str(proj_a))
    assert listed["success"] is True
    by_id = {row["session_id"]: row for row in listed["sessions"]}
    assert set(by_id.keys()) == {"bridge-sess-001", "desktop-main-001"}
    assert by_id["bridge-sess-001"]["allowed_modes"] == ["resume", "fork"]
    assert by_id["desktop-main-001"]["origin"] == "desktop"
    assert by_id["desktop-main-001"]["allowed_modes"] == ["fork"]

    # 3. Direct `resume` on desktop main conversation MUST be hard-rejected (Plan A!)
    r_bad_resume = sup.run_sync(
        prompt="直接插话",
        cwd=str(proj_a),
        role="reviewer",
        session_mode="resume",
        session_id="desktop-main-001",
    )
    assert r_bad_resume["success"] is False
    assert "Plan A protects desktop main conversations" in r_bad_resume["error"]

    # 4. `resume` on bridge-owned task subsession succeeds and increments turn_count
    r_res = sup.run_sync(
        prompt="第二轮复审",
        cwd=str(proj_a),
        role="reviewer",
        session_mode="resume",
        session_id="bridge-sess-001",
    )
    assert r_res["success"] is True
    assert get_bridge_session("codex", "bridge-sess-001")["turn_count"] == 2

    # 5. `fork` on desktop main conversation succeeds, returns NEW bridge_fork child, which can then be resumed
    r_fork = sup.run_sync(
        prompt="基于主对话背景评审",
        cwd=str(proj_a),
        role="reviewer",
        session_mode="fork",
        session_id="desktop-main-001",
    )
    assert r_fork["success"] is True
    assert r_fork["session_id"] == "fork-child-001"
    assert r_fork["forked_from"] == "desktop-main-001"
    fork_meta = get_bridge_session("codex", "fork-child-001")
    assert fork_meta is not None and fork_meta["origin"] == "bridge_fork"

    r_fork_resume = sup.run_sync(
        prompt="继续在分叉副本里复审",
        cwd=str(proj_a),
        role="reviewer",
        session_mode="resume",
        session_id="fork-child-001",
    )
    assert r_fork_resume["success"] is True


def test_phase2b_plan_a_agy_session_guard_and_task_sessions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import asyncio
    import agy_mcp.config as agy_config_mod
    import agy_mcp.safety as agy_safety_mod
    import agy_mcp.server as agy_server_mod
    from agy_mcp.models import BridgeRequest
    from agent_bridge.sessions import record_bridge_session

    monkeypatch.setenv("AGENT_BRIDGE_SESSION_STORE", str(tmp_path / "agy_bridge_sessions.json"))
    monkeypatch.setenv("AGY_MCP_SESSION_ROOT", str(tmp_path / "agy_sessions"))
    monkeypatch.delenv("AGENT_BRIDGE_ENABLE_WRITE", raising=False)
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)

    apply_agy_mcp_patches(max_concurrency=2)
    agy_config_mod.get_config(reload=True)
    agy_server_mod._reset_state_for_tests()

    # `agy_task_sessions` is registered on MCP server
    tools_map = agy_server_mod.mcp._tool_manager._tools
    assert "agy_task_sessions" in tools_map

    proj_a = tmp_path / "agy_proj_a"
    proj_b = tmp_path / "agy_proj_b"
    proj_a.mkdir()
    proj_b.mkdir()

    # Continuing an unknown/desktop Antigravity conversation MUST be rejected (Plan A!)
    bad_cont = asyncio.run(
        agy_server_mod.agy_continue_tool(
            SESSION_ID="desktop-agy-main-999",
            PROMPT="hi",
            cd=str(proj_a),
        )
    )
    assert bad_cont.success is False
    assert "Plan A protects Antigravity desktop main conversations" in (bad_cont.error or "")

    # Bridge-owned agy sessions are listed per project and allowed by gate_request
    record_bridge_session(backend="agy", session_id="agy-bridge-a1", cwd=str(proj_a), role="ask", label="审模块A")
    record_bridge_session(backend="agy", session_id="agy-bridge-b1", cwd=str(proj_b), role="ask", label="审模块B")

    task_sessions_fn = tools_map["agy_task_sessions"].fn
    listed = task_sessions_fn(cwd=str(proj_a))
    assert listed["success"] is True
    assert [row["session_id"] for row in listed["sessions"]] == ["agy-bridge-a1"]

    policy = agy_safety_mod.SafetyPolicy()
    dec_ok = policy.gate_request(
        BridgeRequest(prompt="follow up", cwd=str(proj_a), mode="ask", session_id="agy-bridge-a1"),
        worktree_default=True,
        is_git_workspace=False,
        cwd=proj_a,
    )
    assert dec_ok.allowed is True


def test_native_codex_exe_resolved_on_this_host() -> None:
    resolved = resolve_native_codex_bin()
    assert resolved is not None
    assert resolved.lower().endswith(".exe")
