"""Regression tests for the protected Agy tool entrypoints."""

from __future__ import annotations

import asyncio
import io
import json
import os
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from agy_mcp import config, safety, server
from agy_mcp.adapters import agy, gemini
from agy_mcp.models import CanonicalEvent, Capability

from agent_bridge import agy_launcher, sessions, worktree as bridge_worktree
from agent_bridge.agy_launcher import apply_agy_mcp_patches, get_shared_slots
from agent_bridge.audit import flush_audit_queue, list_worktree_leases, query_audit_events
from agent_bridge.guards import CROSS_AGENT_DEPTH_ENV
from agent_bridge.owned_process import ProcessOwnershipError
from agent_bridge.sessions import list_bridge_sessions, record_bridge_session


@pytest.fixture(autouse=True)
def isolated_agy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.setenv("AGY_MCP_SESSION_ROOT", str(tmp_path / "agy_jobs"))
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.setattr(agy_launcher, "supports_full_tree_ownership", lambda: True)
    apply_agy_mcp_patches(max_concurrency=2)
    config.get_config(reload=True)
    server._reset_state_for_tests()
    yield
    server._reset_state_for_tests()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    for args in (
        ["init", "-q"],
        ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-qm", "initial"],
    ):
        subprocess.run(["git", *args], cwd=repo, stdin=subprocess.DEVNULL, check=True)
    return repo


def _capability(**updates) -> Capability:
    return Capability(
        bin_path=sys.executable,
        backend="agy",
        authenticated=True,
        supports_print=True,
        supports_sandbox=True,
        raw_help="--print --sandbox --mode",
    ).model_copy(update=updates)


def _call(entrypoint: str, cwd: Path, **kwargs):
    payload = {"PROMPT": "inspect the checkout", "cd": str(cwd), **kwargs}
    if entrypoint == "agy_start":
        return server.agy_start_tool(**payload)
    if entrypoint == "agy_continue":
        return asyncio.run(server.agy_continue_tool(**payload))
    return asyncio.run(server.agy_tool(**payload))


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
@pytest.mark.parametrize(
    ("backend", "cap_updates", "error"),
    [
        ("gemini", {}, "only the protected Agy backend"),
        ("auto", {"bin_path": ""}, "Agy backend unavailable"),
        ("auto", {"supports_print": False}, "non-interactive mode"),
        ("auto", {"authenticated": False}, "not authenticated"),
        ("auto", {"supports_sandbox": False}, "must advertise both"),
        ("agy", {"raw_help": "--print --sandbox"}, "must advertise both"),
        ("agy", {"raw_help": None}, "must advertise both"),
    ],
)
def test_protected_backend_is_required_before_any_job_or_git_write(
    entrypoint: str, backend: str, cap_updates: dict, error: str, repo: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected(*_args, **_kwargs):
        pytest.fail("backend must not spawn or fall back to Gemini")

    monkeypatch.setattr(agy.AgyPrintBackend, "_probe", lambda self: _capability(**cap_updates))
    monkeypatch.setattr(gemini.GeminiCliBackend, "_probe", unexpected)
    monkeypatch.setattr(agy.subprocess, "Popen", unexpected)
    exclude = repo / ".git" / "info" / "exclude"
    before = exclude.read_bytes()

    response = _call(entrypoint, repo, backend=backend, mode="execute", allow_write=True)

    assert response.success is False
    assert error in response.error
    assert not response.job_id
    assert exclude.read_bytes() == before
    assert not (repo / ".agy-mcp").exists()


def test_failed_help_probe_cannot_confirm_capabilities(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agy.AgyPrintBackend, "locate_binary", lambda self, name: sys.executable)
    monkeypatch.setattr(agy, "detect_agy_auth_source", lambda: "test")
    monkeypatch.setattr(agy, "detect_agy_account_issue", lambda: None)
    monkeypatch.setattr(agy.AgyPrintBackend, "_discover_model", staticmethod(lambda: None))

    def run_probe(command, **kwargs):
        if command[-1] == "--help":
            assert kwargs["check"] is True
            raise subprocess.CalledProcessError(1, command, output=b"--print --sandbox --mode")
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(agy.subprocess._real, "run", run_probe)
    response = _call("agy", tmp_path)
    assert response.success is False
    assert "could not be verified" in response.error


@pytest.fixture
def child(monkeypatch: pytest.MonkeyPatch):
    """Exercise the real adapter and capture argv without starting a real CLI."""
    captured = []
    started = threading.Event()

    class Process:
        def __init__(self, command, **kwargs):
            captured.append((command, kwargs))
            prompt = next(arg for arg in command if arg.startswith("--print="))
            self.returncode = None if "interrupt" in prompt else 0
            self.proof_available = "unverified" not in prompt
            self.stdout = io.StringIO("")
            self.stderr = io.StringIO("")
            started.set()

        def poll(self):
            return self.returncode

        def tree_exited(self):
            return self.returncode is not None and self.proof_available

        def terminate_tree(self):
            self.returncode = 0
            return self.proof_available

        def close_tree(self):
            pass

    def report_session(ctx, _adapter, _started_at):
        ctx.seen_session_id[0] = "observed-test-session"

    monkeypatch.setattr(agy.AgyPrintBackend, "_probe", lambda self: _capability())
    monkeypatch.setattr(agy_launcher, "_launch_owned_agy_process", Process)
    monkeypatch.setattr(agy, "_tail_transcripts", report_session)
    return captured, started


def _wait_for_job(job_id: str):
    supervisor = server._ensure_state()[3]
    deadline = time.monotonic() + 5
    while supervisor.has_active_job(job_id):
        assert time.monotonic() < deadline, "background job did not settle"
        time.sleep(0.01)
    result = server.agy_result_tool(job_id=job_id)
    assert result.success is True, result.error
    return result.record


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
def test_only_real_worktree_creation_updates_exclude(entrypoint: str, repo: Path, child) -> None:
    calls, _ = child
    exclude = repo / ".git" / "info" / "exclude"
    before = exclude.read_bytes()
    preview = _call("agy", repo, mode="execute", allow_write=True, dry_run=True)
    assert preview.success is True
    assert exclude.read_bytes() == before
    assert not (repo / ".agy-mcp").exists()

    slots = get_shared_slots()
    assert slots.acquire(blocking=False) and slots.acquire(blocking=False)
    try:
        busy = _call(entrypoint, repo, mode="execute", allow_write=True)
        assert busy.success is False
        assert exclude.read_bytes() == before
    finally:
        slots.release()
        slots.release()

    result = _call(entrypoint, repo, mode="execute", allow_write=True)
    assert result.success is True
    if result.job_id:
        assert _wait_for_job(result.job_id).status == "completed"
    assert len(calls) == 1
    argv, kwargs = calls[0]
    assert "--sandbox" in argv
    assert argv[argv.index("--mode") + 1] == "accept-edits"
    assert kwargs["env"][CROSS_AGENT_DEPTH_ENV] == "1"
    assert Path(kwargs["cwd"]).parent == repo / ".agy-mcp" / "worktrees"
    assert ".agy-mcp/" in exclude.read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
def test_host_without_full_ownership_rejects_before_creating_worktree(entrypoint: str, repo: Path, child, monkeypatch) -> None:
    monkeypatch.setattr(agy_launcher, "supports_full_tree_ownership", lambda: False)
    response = _call(entrypoint, repo, mode="execute", allow_write=True)
    assert not response.success
    assert "require full process tree ownership" in response.error
    assert not child[0]
    assert not (repo / ".agy-mcp").exists()
    assert not list_worktree_leases()


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
def test_non_boolean_upstream_safety_decision_is_rejected(entrypoint: str, repo: Path, child, monkeypatch) -> None:
    monkeypatch.setattr(
        safety.SafetyPolicy, "screen_prompt", lambda *_args, **_kwargs: SimpleNamespace(allowed=0),
    )
    response = _call(entrypoint, repo, mode="execute", allow_write=True)
    assert not response.success
    assert "could not verify the upstream safety policy decision" in response.error
    assert not child[0]
    assert not list_worktree_leases()


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
@pytest.mark.parametrize("interruption", ["cancelled", "timed_out"])
def test_explicit_interruption_overrides_exit_zero_and_cannot_authorize_resume(
    entrypoint: str, interruption: str, repo: Path, child, monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls, started = child
    # A synchronous adapter can still emit cancellation without a supervisor Event.
    if entrypoint == "agy" and interruption == "cancelled":
        original_emit = agy.AgyPrintBackend._emit

        def emit(self, ctx, event):
            if event.type == "result":
                event = CanonicalEvent(type="result", subtype="cancelled", metadata={"cancelled": True, "exit_code": 0})
            original_emit(self, ctx, event)

        monkeypatch.setattr(agy.AgyPrintBackend, "_emit", emit)

    prompt = "complete with an explicit cancellation" if entrypoint == "agy" and interruption == "cancelled" else "interrupt this job"
    response = _call(entrypoint, repo, PROMPT=prompt, timeout=1)
    expected_status = "cancelled" if interruption == "cancelled" else "failed"
    reason = "cancelled" if interruption == "cancelled" else "timeout"
    error = "Agy job cancelled" if interruption == "cancelled" else "Agy job timed out"

    if entrypoint == "agy_start":
        assert response.success and response.job_id
        assert started.wait(2)
        if interruption == "cancelled":
            assert server.agy_cancel_tool(job_id=response.job_id).signalled
        terminal = _wait_for_job(response.job_id)
        assert terminal.exit_code == 0
        assert terminal.extra["reason_code"] == reason
        assert terminal.session_id is None
    else:
        assert response.success is False
        terminal = response
        assert terminal.SESSION_ID == ""
    assert terminal.status == expected_status
    assert terminal.error == error
    assert not list_bridge_sessions("agy", cwd=str(repo))
    flush_audit_queue(timeout=3.0)
    [event] = query_audit_events(limit=20)
    assert (event["status"], event["reason_code"], event["error"], event["session_id"]) == (
        interruption, reason, error, None,
    )

    resumed = _call("agy_continue", repo, SESSION_ID="observed-test-session")
    assert resumed.success is False
    assert "Plan A protects" in resumed.error
    assert len(calls) == 1
    argv, _ = calls[0]
    assert "--sandbox" in argv
    assert argv[argv.index("--mode") + 1] == "plan"


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
@pytest.mark.parametrize("launch_failed", [False, True])
def test_unproven_tree_retains_worktree(entrypoint: str, launch_failed: bool, repo: Path, child, monkeypatch) -> None:
    if launch_failed:
        def failed_ownership(*_args, **_kwargs):
            raise ProcessOwnershipError("test ownership could not be verified")

        monkeypatch.setattr(agy_launcher, "_launch_owned_agy_process", failed_ownership)
    response = _call(entrypoint, repo, PROMPT="leave an unverified child", mode="execute", allow_write=True)
    if entrypoint == "agy_start":
        record = _wait_for_job(response.job_id)
        assert record.exit_code == (None if launch_failed else 0)
        assert record.extra["reason_code"] == "uncertain_exit"
        assert record.session_id is None
        assert "tree exit could not be verified" in server.agy_result_tool(job_id=response.job_id).result_text
    else:
        record = response
        assert response.success is False
        assert response.SESSION_ID == ""
    assert record.status == "failed"
    assert "tree exit could not be verified" in record.error
    [lease] = list_worktree_leases()
    assert lease["state"] == "uncertain_exit"
    assert lease["approved_delete_oid"] is None
    assert Path(lease["worktree_path"]).is_dir()
    assert not list_bridge_sessions("agy")
    flush_audit_queue()
    [event] = query_audit_events()
    assert (event["status"], event["reason_code"], event["changed_count"]) == ("failed", "uncertain_exit", None)


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
def test_session_registration_failure_does_not_publish_a_resume_id(entrypoint: str, repo: Path, child) -> None:
    registry = Path(os.environ["AGENT_BRIDGE_SESSION_STORE"])
    registry.write_text("corrupt test registry", encoding="utf-8")

    response = _call(entrypoint, repo)
    if entrypoint == "agy_start":
        record = _wait_for_job(response.job_id)
        assert record.session_id is None
        assert record.extra["reason_code"] == "session_registration_failed"
        assert "session registration failed" in server.agy_result_tool(job_id=response.job_id).result_text
    else:
        record = response
        assert not response.success
        assert response.SESSION_ID == ""
    assert record.status == "failed"
    assert "session registration failed" in record.error
    assert registry.read_text(encoding="utf-8") == "corrupt test registry"
    tasks = server.mcp._tool_manager._tools["agy_task_sessions"].fn(cwd=str(repo))
    assert not tasks["success"] and "session registry corrupt" in tasks["error"]
    flush_audit_queue()
    [event] = query_audit_events()
    assert (event["status"], event["reason_code"], event["session_id"]) == ("failed", "session_registration_failed", None)

    registry.write_text('{"version": 1, "sessions": {}, "retired": []}', encoding="utf-8")
    resumed = _call("agy_continue", repo, SESSION_ID="observed-test-session")
    assert not resumed.success
    assert "Plan A protects" in resumed.error


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
def test_lease_write_failure_surfaces_and_retains_worktree(entrypoint: str, repo: Path, child, monkeypatch) -> None:
    monkeypatch.setattr(agy_launcher, "update_worktree_lease", lambda *args, **kwargs: False)
    response = _call(entrypoint, repo, mode="execute", allow_write=True)
    if entrypoint == "agy_start":
        record = _wait_for_job(response.job_id)
        assert record.extra["reason_code"] == "lease_update_failed"
        assert "lease could not be safely finalized" in server.agy_result_tool(job_id=response.job_id).result_text
    else:
        record = response
        assert not response.success
    assert record.status == "failed"
    assert "lease could not be safely finalized" in record.error
    [lease] = list_worktree_leases()
    assert lease["state"] == "running"
    assert Path(lease["worktree_path"]).is_dir()


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
def test_unexpected_settlement_error_cannot_publish_success(entrypoint: str, repo: Path, child, monkeypatch) -> None:
    def unexpected(*_args, **_kwargs):
        raise RuntimeError("test settlement failure")

    monkeypatch.setattr(agy_launcher, "_collect_and_update_agy_worktree", unexpected)
    response = _call(entrypoint, repo, mode="execute", allow_write=True)
    if entrypoint == "agy_start":
        result = _wait_for_job(response.job_id)
    else:
        assert not response.success
        result = response
    assert result.status == "failed"
    assert "lease could not be safely finalized" in result.error
    [lease] = list_worktree_leases()
    assert lease["state"] == "running"
    assert Path(lease["worktree_path"]).is_dir()


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
def test_resume_token_is_released_if_capability_probe_raises(entrypoint: str, repo: Path, monkeypatch) -> None:
    sid = "registered-test-session"
    assert record_bridge_session(backend="agy", session_id=sid, cwd=str(repo))["persisted"]

    def broken_probe(_adapter):
        raise RuntimeError("test probe failure")

    monkeypatch.setattr(agy.AgyPrintBackend, "_probe", broken_probe)
    response = _call(entrypoint, repo, SESSION_ID=sid)
    assert not response.success
    registry = Path(os.environ["AGENT_BRIDGE_SESSION_STORE"])
    assert not json.loads(registry.read_text(encoding="utf-8")).get("active_uses")


@pytest.mark.parametrize("entrypoint", ["agy_continue", "agy_start"])
@pytest.mark.parametrize("exit_verified", [False, True])
def test_read_only_resume_token_follows_tree_exit_proof(entrypoint: str, exit_verified: bool, repo: Path, child) -> None:
    sid = "observed-test-session"
    assert record_bridge_session(backend="agy", session_id=sid, cwd=str(repo))["persisted"]
    prompt = "inspect the project" if exit_verified else "leave an unverified child"
    response = _call(entrypoint, repo, PROMPT=prompt, SESSION_ID=sid, mode="ask")
    if entrypoint == "agy_start":
        terminal = _wait_for_job(response.job_id)
    else:
        terminal = response
    assert terminal.status == ("completed" if exit_verified else "failed")
    assert len(child[0]) == 1
    assert not list_worktree_leases()

    registry = Path(os.environ["AGENT_BRIDGE_SESSION_STORE"])
    tokens = json.loads(registry.read_text(encoding="utf-8")).get("active_uses", {}).get(f"agy:{sid}", {})
    if exit_verified:
        assert not tokens
    else:
        [token] = tokens.values()
        assert token["uncertain_exit"] is True
        refused = _call(entrypoint, repo, SESSION_ID=sid, mode="ask")
        assert not refused.success
        assert "previous use has unverified process exit" in refused.error
        assert len(child[0]) == 1


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
@pytest.mark.parametrize("creates_empty_commit", [False, True])
@pytest.mark.skipif(sys.platform != "win32", reason="worktree writes require Windows Job Objects")
def test_actual_owned_process_and_worktree_ref_settlement(entrypoint: str, creates_empty_commit: bool, repo: Path, monkeypatch) -> None:
    monkeypatch.setattr(agy.AgyPrintBackend, "_probe", lambda self: _capability())
    monkeypatch.setattr(agy, "_tail_transcripts", lambda *_args: None)
    code = "print('offline adapter operation completed')"
    if creates_empty_commit:
        code += (
            "; import os, subprocess; "
            "env = {name: value for name, value in os.environ.items() if not name.upper().startswith('GIT_CONFIG_')}; "
            "subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', "
            "'commit', '--allow-empty', '-qm', 'child commit'], check=True, env=env)"
        )
    monkeypatch.setattr(agy, "prepare_subprocess_command", lambda *_args: ([sys.executable, "-B", "-c", code], False))
    response = _call(entrypoint, repo, mode="execute", allow_write=True)
    assert response.success, response.error
    if entrypoint == "agy_start":
        terminal = _wait_for_job(response.job_id)
        assert terminal.status == "completed", terminal.error
    [lease] = list_worktree_leases()
    if creates_empty_commit:
        assert lease["state"] == "awaiting_review"
        assert lease["approved_delete_oid"] is None
    else:
        assert lease["state"] == "no_changes"
        assert lease["approved_delete_oid"] == lease["base_commit"]


def test_agy_continue_blocked_when_uncertain_exit_release_write_fails(
    repo: Path, child, monkeypatch: pytest.MonkeyPatch,
) -> None:
    sid = "uncertain-write-fail-session"
    assert record_bridge_session(backend="agy", session_id=sid, cwd=str(repo))["persisted"]

    orig_write = sessions._write_registry_payload_unlocked
    state = {"calls": 0}

    def fail_on_release(*args, **kwargs):
        state["calls"] += 1
        if state["calls"] == 2:
            raise TimeoutError("simulated release lock timeout")
        return orig_write(*args, **kwargs)

    monkeypatch.setattr(sessions, "_write_registry_payload_unlocked", fail_on_release)
    first = _call("agy_continue", repo, PROMPT="leave an unverified child", SESSION_ID=sid, mode="ask")
    assert first.success is False
    assert "tree exit could not be verified" in first.error

    refused = _call("agy_continue", repo, PROMPT="retry after lock recovers", SESSION_ID=sid, mode="ask")
    assert refused.success is False
    assert "previous use has unverified process exit" in refused.error
    assert len(child[0]) == 1


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start", "agy_continue"])
def test_ordinary_launch_oserror_does_not_poison_session_or_lease(
    entrypoint: str, repo: Path, child, monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_launch = agy_launcher._launch_owned_agy_process
    toggle = {"fail": True}

    def maybe_fail_launch(*args, **kwargs):
        if toggle["fail"]:
            raise FileNotFoundError("simulated missing agy binary")
        return orig_launch(*args, **kwargs)

    monkeypatch.setattr(agy_launcher, "_launch_owned_agy_process", maybe_fail_launch)

    if entrypoint == "agy_continue":
        sid = "healthy-continue-session"
        assert record_bridge_session(backend="agy", session_id=sid, cwd=str(repo))["persisted"]
        failed = _call("agy_continue", repo, PROMPT="inspect", SESSION_ID=sid, mode="ask")
        assert failed.success is False
        registry = Path(os.environ["AGENT_BRIDGE_SESSION_STORE"])
        assert not json.loads(registry.read_text(encoding="utf-8")).get("active_uses")

        toggle["fail"] = False
        recovered = _call("agy_continue", repo, PROMPT="inspect again", SESSION_ID=sid, mode="ask")
        assert recovered.success is True
        assert recovered.status == "completed"
        return

    response = _call(entrypoint, repo, PROMPT="edit files", mode="execute", allow_write=True)
    if entrypoint == "agy_start" and response.job_id:
        record = _wait_for_job(response.job_id)
    else:
        record = response
        assert not response.success
    assert record.status == "failed"
    assert "tree exit could not be verified" not in (record.error or "")
    [lease] = list_worktree_leases()
    assert lease["state"] == "failed"


@pytest.mark.parametrize("entrypoint", ["agy", "agy_start"])
@pytest.mark.parametrize("link_rel", [".agy-mcp", ".agy-mcp/worktrees"])
def test_agy_worktree_rejects_same_repo_junction_reparse_point(
    entrypoint: str, link_rel: str, repo: Path, child, monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_dir = repo / "src"
    secret_dir.mkdir()
    code_file = secret_dir / "code.py"
    code_file.write_text("keep\n", encoding="utf-8")
    subprocess.run(["git", "add", "src/code.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "add src"],
        cwd=repo, check=True, capture_output=True,
    )

    link_path = repo / Path(link_rel)
    link_path.parent.mkdir(parents=True, exist_ok=True)
    created_real_symlink = False
    try:
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(secret_dir), str(link_path))
        else:
            os.symlink(secret_dir, link_path, target_is_directory=True)
            created_real_symlink = True
    except (PermissionError, OSError):
        if os.environ.get("AGENT_BRIDGE_REQUIRE_REAL_JUNCTION") == "1":
            raise
        # Restricted sandboxes block FSCTL_SET_REPARSE_POINT; verify the full lstat -> _tracked_create_worktree chain.
        link_path.mkdir(exist_ok=True)
        orig_lstat = bridge_worktree.os.lstat
        link_abs = os.path.abspath(str(link_path))
        link_key = link_abs.lower() if os.name == "nt" else link_abs

        def fake_lstat(path, *args, **kwargs):
            st = orig_lstat(path, *args, **kwargs)
            cur = os.path.abspath(str(path))
            if (cur.lower() if os.name == "nt" else cur) == link_key:
                return SimpleNamespace(
                    st_mode=(st.st_mode if os.name == "nt" else (stat.S_IFLNK | (st.st_mode & 0o777))),
                    st_file_attributes=getattr(st, "st_file_attributes", 0) | getattr(
                        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400,
                    ),
                )
            return st

        monkeypatch.setattr(bridge_worktree.os, "lstat", fake_lstat)

    try:
        response = _call(entrypoint, repo, PROMPT="edit files", mode="execute", allow_write=True)
        if entrypoint == "agy_start" and response.job_id:
            terminal = _wait_for_job(response.job_id)
        else:
            terminal = response
        assert getattr(response, "success", True) is False or terminal.status == "failed"
        err_text = (getattr(terminal, "error", "") or "") + " " + (getattr(response, "error", "") or "")
        assert "symlink or reparse point" in err_text
        assert not child[0]
        assert not list_worktree_leases()
        assert [p.name for p in secret_dir.iterdir()] == ["code.py"]
    finally:
        if created_real_symlink and link_path.is_symlink():
            link_path.unlink()
        elif link_path.exists() or (os.name == "nt" and link_path.is_junction()):
            os.rmdir(link_path)
