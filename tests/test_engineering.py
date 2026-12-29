"""Engineering tests for Phase 3: cross-process locking, SQLite WAL audit, lease-safe GC, doctor, and dashboard."""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent_bridge.agy_launcher import apply_agy_mcp_patches
from agent_bridge.audit import (
    export_audit_jsonl,
    flush_audit_queue,
    list_worktree_leases,
    query_audit_events,
    record_audit_event,
    register_worktree_lease,
    summarize_audit,
)
from agent_bridge.codex_mcp import CodexSupervisor
from agent_bridge.dashboard import (
    create_dashboard_server,
    render_html_dashboard,
    render_terminal_report,
)
from agent_bridge.gc_doctor import run_doctor, run_gc
from agent_bridge.guards import (
    AGY_CHILD_MARKER_ENV,
    CROSS_AGENT_DEPTH_ENV,
    get_process_start_signature,
    redact_sensitive_text,
)
from agent_bridge.sessions import (
    inspect_session_registry,
    is_retired_bridge_session,
    list_bridge_sessions,
    list_codex_sessions_for_project,
    prune_expired_bridge_sessions,
    record_bridge_session,
)
from agent_bridge.worktree import (
    create_isolated_worktree,
    get_branch_oid,
    get_git_common_dir,
    get_head_commit,
    has_reparse_point_in_chain,
)


def _init_git_repo(repo_dir: Path, *, with_commit: bool = True) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo_dir), check=True, capture_output=True)
    if with_commit:
        (repo_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo_dir), check=True, capture_output=True)


def test_secret_redaction_and_control_char_stripping() -> None:
    raw = "\x1b[31msk-proj-abcdefghijklmnop123456\x1b[0m Bearer supersecrettoken12345 api_key=my_secret_99"
    cleaned = redact_sensitive_text(raw, max_chars=200)
    assert "\x1b" not in cleaned
    assert "abcdefghijklmnop" not in cleaned
    assert "supersecrettoken12345" not in cleaned
    assert "my_secret_99" not in cleaned
    assert "[REDACTED" in cleaned


def test_sessions_cross_process_concurrent_writes_no_lost_updates(tmp_path: Path) -> None:
    reg_path = tmp_path / "shared_sessions.json"
    worker_code = """
import sys
from pathlib import Path
from agent_bridge.sessions import record_bridge_session

reg = Path(sys.argv[1])
prefix = sys.argv[2]
count = int(sys.argv[3])
for i in range(count):
    record_bridge_session(
        backend="codex",
        session_id=f"{prefix}-{i:03d}",
        cwd=str(reg.parent),
        role="reviewer",
        label=f"task {prefix} {i}",
        registry_path=reg,
    )
"""
    p1 = subprocess.Popen([sys.executable, "-c", worker_code, str(reg_path), "procA", "15"])
    p2 = subprocess.Popen([sys.executable, "-c", worker_code, str(reg_path), "procB", "15"])
    assert p1.wait(timeout=30) == 0
    assert p2.wait(timeout=30) == 0

    rows = list_bridge_sessions("codex", limit=100, registry_path=reg_path)
    ids = {r["session_id"] for r in rows}
    assert len(ids) == 30
    assert "procA-000" in ids and "procA-014" in ids
    assert "procB-000" in ids and "procB-014" in ids


def test_sessions_corrupt_registry_refuses_overwrite_and_gc(tmp_path: Path) -> None:
    reg_path = tmp_path / "corrupt_sessions.json"
    corrupt_text = "{not-valid-json"
    reg_path.write_text(corrupt_text, encoding="utf-8")

    info = inspect_session_registry(reg_path)
    assert info["state"] == "corrupt"

    # Must NOT overwrite corrupt file
    record_bridge_session(
        backend="codex",
        session_id="should-not-clobber",
        cwd=str(tmp_path),
        registry_path=reg_path,
    )
    assert reg_path.read_text(encoding="utf-8") == corrupt_text

    # GC must refuse to prune corrupt file
    gc_res = prune_expired_bridge_sessions(max_age_days=1, dry_run=False, registry_path=reg_path)
    assert gc_res["ok"] is False
    assert gc_res["state"] == "corrupt"
    assert reg_path.read_text(encoding="utf-8") == corrupt_text


def test_sessions_gc_retired_protects_codex_desktop_and_agy_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import agy_mcp.config as agy_config_mod
    import agy_mcp.safety as agy_safety_mod
    import agy_mcp.server as agy_server_mod
    from agy_mcp.models import BridgeRequest

    reg_path = tmp_path / "sessions.json"
    codex_home = tmp_path / "codex_home"
    proj = tmp_path / "proj"
    proj.mkdir()
    monkeypatch.setenv("AGENT_BRIDGE_SESSION_STORE", str(reg_path))
    monkeypatch.setenv("CODEX_HOME", str(codex_home))
    monkeypatch.setenv("AGY_MCP_SESSION_ROOT", str(tmp_path / "agy_store"))
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)

    # Create rollout for old bridge session + real desktop session
    sess_dir = codex_home / "sessions" / "2026" / "11" / "01"
    sess_dir.mkdir(parents=True)
    for sid in ("old-codex-bridge", "real-desktop-chat"):
        (sess_dir / f"rollout-2026-11-01-{sid}.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"id": sid, "cwd": str(proj), "timestamp": "2026-11-01T00:00:00Z"}}) + "\n",
            encoding="utf-8",
        )

    old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
    fresh_ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    reg_path.write_text(
        json.dumps(
            {
                "version": 1,
                "sessions": {
                    "codex:old-codex-bridge": {
                        "session_id": "old-codex-bridge",
                        "backend": "codex",
                        "origin": "bridge",
                        "cwd": str(proj),
                        "updated_at": old_ts,
                        "created_at": old_ts,
                        "turn_count": 2,
                    },
                    "codex:active-old-bridge": {
                        "session_id": "active-old-bridge",
                        "backend": "codex",
                        "origin": "bridge",
                        "cwd": str(proj),
                        "updated_at": old_ts,
                        "created_at": old_ts,
                        "turn_count": 1,
                    },
                    "agy:old-agy-bridge": {
                        "session_id": "old-agy-bridge",
                        "backend": "agy",
                        "origin": "bridge",
                        "cwd": str(proj),
                        "updated_at": old_ts,
                        "created_at": old_ts,
                        "turn_count": 1,
                    },
                    "agy:fresh-agy-bridge": {
                        "session_id": "fresh-agy-bridge",
                        "backend": "agy",
                        "origin": "bridge",
                        "cwd": str(proj),
                        "updated_at": fresh_ts,
                        "created_at": fresh_ts,
                        "turn_count": 1,
                    },
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    pruned = prune_expired_bridge_sessions(
        max_age_days=14,
        dry_run=False,
        active_session_ids={"active-old-bridge"},
        registry_path=reg_path,
    )
    assert pruned["ok"] is True
    assert {c["key"] for c in pruned["pruned"]} == {"codex:old-codex-bridge", "agy:old-agy-bridge"}
    assert "codex:active-old-bridge" in pruned["skipped_active"]
    assert is_retired_bridge_session("codex", "old-codex-bridge", registry_path=reg_path) is True
    assert is_retired_bridge_session("agy", "old-agy-bridge", registry_path=reg_path) is True

    # Pruned Codex bridge session MUST NOT reappear as origin="desktop"
    listed = list_codex_sessions_for_project(cwd=str(proj), codex_home=codex_home, registry_path=reg_path)
    listed_ids = {row["session_id"] for row in listed}
    assert "old-codex-bridge" not in listed_ids
    assert "real-desktop-chat" in listed_ids
    assert "active-old-bridge" in listed_ids

    # Pruned Agy bridge session MUST be blocked even if upstream JobStore still has a record for it
    apply_agy_mcp_patches(max_concurrency=2)
    agy_config_mod.get_config(reload=True)
    agy_server_mod._reset_state_for_tests()
    _cfg, _saf, store, _sup = agy_server_mod._ensure_state()
    store.create_job(
        job_id="job_old_retired",
        session_id="old-agy-bridge",
        cwd=str(proj),
        request={"prompt": "old"},
        backend="agy",
    )
    policy = agy_safety_mod.SafetyPolicy()
    dec = policy.gate_request(
        BridgeRequest(prompt="resume retired", cwd=str(proj), mode="ask", session_id="old-agy-bridge"),
        worktree_default=True,
        is_git_workspace=False,
        cwd=proj,
    )
    assert dec.allowed is False
    assert "Plan A" in (dec.reason or "")


def test_sqlite_audit_multiprocess_concurrent_writes_and_jsonl_export(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_audit.db"
    worker_code = """
import sys
from pathlib import Path
from agent_bridge.audit import flush_audit_queue, record_audit_event

db = Path(sys.argv[1])
prefix = sys.argv[2]
for i in range(20):
    record_audit_event(
        invocation_id=f"{prefix}-{i:03d}",
        direction="agy->codex" if prefix == "p1" else "codex->agy",
        entrypoint="codex_ask" if prefix == "p1" else "agy",
        role="reviewer",
        cwd=str(db.parent),
        status="completed",
        duration_sec=0.5,
        workflow_run_id="wf-001",
        parent_invocation_id="root-001",
        db_path=db,
    )
flush_audit_queue(timeout=5.0)
"""
    p1 = subprocess.Popen([sys.executable, "-c", worker_code, str(db_path), "p1"])
    p2 = subprocess.Popen([sys.executable, "-c", worker_code, str(db_path), "p2"])
    assert p1.wait(timeout=30) == 0
    assert p2.wait(timeout=30) == 0

    # Duplicate invocation_id must be ignored (idempotent single settlement)
    record_audit_event(
        invocation_id="p1-000",
        direction="agy->codex",
        entrypoint="codex_ask",
        role="reviewer",
        cwd=str(tmp_path),
        status="failed",
        db_path=db_path,
        sync=True,
    )

    events = query_audit_events(limit=100, db_path=db_path)
    assert len(events) == 40
    p1_0 = next(e for e in events if e["invocation_id"] == "p1-000")
    assert p1_0["status"] == "completed"
    assert p1_0["schema_version"] == 1
    assert p1_0["workflow_run_id"] == "wf-001"
    assert p1_0["parent_invocation_id"] == "root-001"

    jsonl_path = tmp_path / "export.jsonl"
    exported = export_audit_jsonl(jsonl_path, db_path=db_path)
    assert exported == 40
    lines = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 40


def test_codex_single_settlement_audit_and_worktree_lease_lifecycle(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    db_path = tmp_path / "codex_audit.db"
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(db_path))
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)

    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)

    fake_worker = tmp_path / "fake_worker.py"
    fake_worker.write_text(
        """
import json, sys
from pathlib import Path

prompt = sys.stdin.read()
out_path = Path(sys.argv[1])
if "MODIFY_FILE" in prompt:
    Path("app.py").write_text("VALUE = 42\\n", encoding="utf-8")
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "done"}}), flush=True)
out_path.write_text("done", encoding="utf-8")
""".strip(),
        encoding="utf-8",
    )

    sup = CodexSupervisor(
        max_concurrency=2,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            sys.executable, str(fake_worker), str(last_message_path),
        ],
    )

    # 1. Worker run with ZERO changes -> changed_count == 0, lease == no_changes
    res_clean = sup.run_sync(prompt="NO_OP check", cwd=str(repo_dir), role="worker")
    assert res_clean["success"] is True
    assert res_clean["changed_files"] == []

    # 2. Worker run with 1 change -> changed_count == 1, lease == awaiting_review -> applied -> cleaned
    res_mod = sup.run_sync(prompt="MODIFY_FILE now", cwd=str(repo_dir), role="worker")
    assert res_mod["success"] is True
    assert res_mod["changed_files"] == ["app.py"]

    # 3. Rejected call (Plan A direct resume on unregistered desktop ID)
    res_rej = sup.run_sync(
        prompt="bad resume",
        cwd=str(repo_dir),
        role="reviewer",
        session_mode="resume",
        session_id="desktop-unowned-123",
    )
    assert res_rej["success"] is False

    flush_audit_queue(timeout=3.0)
    events = query_audit_events(limit=20, db_path=db_path)
    assert len(events) == 3

    by_job = {e.get("job_id"): e for e in events}
    assert by_job[res_clean["job_id"]]["changed_count"] == 0
    assert by_job[res_clean["job_id"]]["write_mode"] is True
    assert by_job[res_mod["job_id"]]["changed_count"] == 1
    assert by_job[res_mod["job_id"]]["changed_files"] == ["app.py"]
    rej_ev = next(e for e in events if e["status"] == "rejected")
    assert rej_ev["reason_code"] == "plan_a_desktop_protected"

    leases = {l["job_id"]: l for l in list_worktree_leases(db_path=db_path)}
    assert leases[res_clean["job_id"]]["state"] == "no_changes"
    assert leases[res_clean["job_id"]]["approved_delete_oid"] is not None
    assert leases[res_mod["job_id"]]["state"] == "awaiting_review"

    assert sup.apply_job(res_mod["job_id"], cleanup=False)["success"] is True
    leases = {l["job_id"]: l for l in list_worktree_leases(db_path=db_path)}
    assert leases[res_mod["job_id"]]["state"] == "applied"
    assert leases[res_mod["job_id"]]["approved_delete_oid"] is not None

    assert sup.cleanup_job(res_mod["job_id"])["success"] is True
    assert sup.cleanup_job(res_clean["job_id"])["success"] is True
    leases = {l["job_id"]: l for l in list_worktree_leases(db_path=db_path)}
    assert leases[res_mod["job_id"]]["state"] == "cleaned"
    assert leases[res_clean["job_id"]]["state"] == "cleaned"


def test_agy_single_settlement_sync_async_fast_complete_upstream_error_and_gate_reject(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import agy_mcp.adapters.base as agy_base_mod
    import agy_mcp.config as agy_config_mod
    import agy_mcp.server as agy_server_mod
    from agy_mcp.adapters.base import AdapterRunResult
    from agy_mcp.models import CanonicalEvent, Capability

    db_path = tmp_path / "agy_audit.db"
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(db_path))
    monkeypatch.setenv("AGY_MCP_SESSION_ROOT", str(tmp_path / "agy_sessions"))
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)

    apply_agy_mcp_patches(max_concurrency=2)
    agy_config_mod.get_config(reload=True)
    agy_server_mod._reset_state_for_tests()

    repo_dir = tmp_path / "agy_repo"
    _init_git_repo(repo_dir)

    # 1. Gate rejection on sync `agy` (explicit worktree=False) -> exactly 1 rejected event
    rej_sync = asyncio.run(
        agy_server_mod.agy_tool(
            PROMPT="edit without worktree",
            cd=str(repo_dir),
            mode="execute",
            allow_write=True,
            worktree=False,
        )
    )
    assert rej_sync.success is False

    # 2. Gate rejection on async `agy_start` -> exactly 1 rejected event
    rej_async = agy_server_mod.agy_start_tool(
        PROMPT="edit without worktree async",
        cd=str(repo_dir),
        mode="execute",
        allow_write=True,
        worktree=False,
    )
    assert rej_async.success is False

    # 3. Async `agy_start` fast-completing job + upstream_error mapping
    class _FakeAdapter:
        def __init__(self, mode: str) -> None:
            self._mode = mode

        def detect(self, refresh: bool = False) -> Capability:
            return Capability(
                bin_path="fake-agy.exe",
                backend="agy",
                version="1.5.19",
                authenticated=True,
                supports_print=True,
                supports_sandbox=True,
                raw_help="--print --sandbox --mode",
            )

        def run(self, request, *, event_sink=None, log_path=None, cancel_event=None, **_kw):
            def _mk(events, *, session_id=None, exit_code=0, had_upstream_error=False, upstream_error_text=None):
                return AdapterRunResult(
                    events=events,
                    session_id=session_id,
                    exit_code=exit_code,
                    duration_ms=5,
                    stdout_tail="",
                    stderr_tail="",
                    log_path=None,
                    artifacts=[],
                    had_upstream_error=had_upstream_error,
                    upstream_error_text=upstream_error_text,
                )

            if self._mode == "fast_ok":
                ev = CanonicalEvent(type="result", subtype="success", text="fast ok")
                if event_sink is not None:
                    event_sink.emit(ev)
                return _mk([ev], session_id="agy-fast-sess-1", exit_code=0)
            if self._mode == "cancel_me":
                while cancel_event is not None and not cancel_event.is_set():
                    time.sleep(0.01)
                return _mk([], exit_code=-1)
            if self._mode == "timeout_err":
                ev = CanonicalEvent(type="error", text="command timed out after 5s")
                if event_sink is not None:
                    event_sink.emit(ev)
                return _mk([ev], exit_code=124)
            ev = CanonicalEvent(type="error", text="quota exceeded upstream")
            if event_sink is not None:
                event_sink.emit(ev)
            return _mk(
                [ev],
                exit_code=0,
                had_upstream_error=True,
                upstream_error_text="quota exceeded upstream",
            )

    _cfg, _saf, _store, sup = agy_server_mod._ensure_state()
    modes = iter(["fast_ok", "upstream_err", "cancel_me", "timeout_err"])
    monkeypatch.setattr(sup, "_adapter_factory", lambda req, cfg, saf: (_FakeAdapter(next(modes)), []))

    r_fast = agy_server_mod.agy_start_tool(PROMPT="fast task", cd=str(repo_dir), mode="ask")
    assert r_fast.success is True and r_fast.job_id
    r_up = agy_server_mod.agy_start_tool(PROMPT="upstream error task", cd=str(repo_dir), mode="ask")
    assert r_up.success is True and r_up.job_id

    # Wait for first two slots to free up
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        s1 = sup.status(r_fast.job_id)
        s2 = sup.status(r_up.job_id)
        if s1 and s2 and s1.status != "running" and s2.status != "running":
            break
        time.sleep(0.02)

    r_cancel = agy_server_mod.agy_start_tool(PROMPT="cancel task", cd=str(repo_dir), mode="ask")
    assert r_cancel.success is True and r_cancel.job_id
    sup.cancel(r_cancel.job_id)
    r_to = agy_server_mod.agy_start_tool(PROMPT="timeout task", cd=str(repo_dir), mode="ask")
    assert r_to.success is True and r_to.job_id

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        s3 = sup.status(r_cancel.job_id)
        s4 = sup.status(r_to.job_id)
        if s3 and s4 and s3.status != "running" and s4.status != "running":
            break
        time.sleep(0.02)

    flush_audit_queue(timeout=3.0)
    events = query_audit_events(limit=20, db_path=db_path)
    assert len(events) == 6

    statuses = [e["status"] for e in events]
    assert statuses.count("rejected") == 2
    by_job = {e.get("job_id"): e for e in events}
    assert by_job[r_fast.job_id]["status"] == "completed"
    assert by_job[r_fast.job_id]["session_id"] == "agy-fast-sess-1"
    assert by_job[r_up.job_id]["status"] == "failed"
    assert by_job[r_up.job_id]["reason_code"] == "upstream_error"
    assert by_job[r_cancel.job_id]["status"] == "cancelled"
    assert by_job[r_to.job_id]["status"] == "timed_out"
    assert by_job[r_to.job_id]["reason_code"] == "timeout"


def test_bridge_gc_lease_safety_dirty_skip_active_preserve_and_untracked_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    db_path = tmp_path / "gc_audit.db"
    reg_path = tmp_path / "gc_sessions.json"
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(db_path))
    monkeypatch.setenv("AGENT_BRIDGE_SESSION_STORE", str(reg_path))

    repo_dir = tmp_path / "myrepo"
    _init_git_repo(repo_dir)
    common_dir = get_git_common_dir(repo_dir)
    assert common_dir is not None

    # Create 4 isolated worktrees
    wt_clean_applied = create_isolated_worktree(repo_dir, "job_applied")
    wt_dirty_applied = create_isolated_worktree(repo_dir, "job_dirty")
    wt_awaiting = create_isolated_worktree(repo_dir, "job_review")
    wt_running_live = create_isolated_worktree(repo_dir, "job_live")

    # Write patches for applied & dirty
    wt_clean_applied.patch_path.write_text("dummy patch", encoding="utf-8")
    wt_dirty_applied.patch_path.write_text("keep me if dirty", encoding="utf-8")
    # Make wt_dirty_applied dirty (uncommitted modification) -> normal `git worktree remove` MUST refuse!
    (wt_dirty_applied.worktree_path / "app.py").write_text("DIRTY = True\n", encoding="utf-8")

    # Also create an untracked legacy folder inside `.agent-bridge-worktrees`
    untracked_dir = wt_clean_applied.worktree_path.parent / "legacy-untracked-wt"
    untracked_dir.mkdir(parents=True, exist_ok=True)
    (untracked_dir / "note.txt").write_text("do not blind-delete", encoding="utf-8")

    cur_pid = os.getpid()
    cur_sig = get_process_start_signature(cur_pid)
    for lid, wt, state, pid, sig in [
        ("codex:job_applied", wt_clean_applied, "applied", 99999999, "win:1"),
        ("codex:job_dirty", wt_dirty_applied, "applied", 99999999, "win:1"),
        ("codex:job_review", wt_awaiting, "awaiting_review", 99999999, "win:1"),
        ("codex:job_live", wt_running_live, "running", cur_pid, cur_sig),
    ]:
        register_worktree_lease(
            lease_id=lid,
            backend="codex",
            job_id=lid.split(":", 1)[1],
            repo_root=wt.repo_root,
            git_common_dir=common_dir,
            worktree_path=wt.worktree_path,
            container_root=wt.worktree_path.parent,
            branch=wt.branch,
            base_commit=wt.base_commit,
            patch_path=wt.patch_path,
            owner_pid=pid,
            owner_start_sig=sig,
            state=state,
            db_path=db_path,
        )

    # Backdate all leases by 72 hours directly in SQLite
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat(timespec="seconds")
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE worktree_leases SET created_at = ?, updated_at = ?", (old_ts, old_ts))
    conn.commit()
    conn.close()

    # Dry-run first: deletes NOTHING
    dry = run_gc(dry_run=True, worktree_hours=24, roots=[str(repo_dir)], db_path=db_path, registry_path=reg_path)
    assert dry["ok"] is True
    assert wt_clean_applied.worktree_path.exists()
    assert [r["lease_id"] for r in dry["worktrees"]["candidates"]] == ["codex:job_applied"]
    assert [r["lease_id"] for r in dry["worktrees"]["skipped_during_apply"]] == ["codex:job_dirty"]
    preserved_ids = {p["lease_id"]: p["reason"] for p in dry["worktrees"]["preserved_leases"]}
    assert preserved_ids["codex:job_review"] == "awaiting_review_preserved"
    assert preserved_ids["codex:job_live"] == "owner_process_alive_or_uncertain"

    # Apply: removes clean applied worktree+branch+patch, SKIPS dirty (preserves patch & branch),
    # preserves awaiting_review & live running, and reports (never deletes) untracked legacy dir!
    applied = run_gc(dry_run=False, worktree_hours=24, roots=[str(repo_dir)], db_path=db_path, registry_path=reg_path)
    assert applied["ok"] is True
    assert [c["lease_id"] for c in applied["worktrees"]["cleaned"]] == ["codex:job_applied"]
    assert [s["lease_id"] for s in applied["worktrees"]["skipped_during_apply"]] == ["codex:job_dirty"]

    assert not wt_clean_applied.worktree_path.exists()
    assert get_branch_oid(repo_dir, wt_clean_applied.branch) is None
    assert not wt_clean_applied.patch_path.exists()

    # Dirty worktree, its branch, and its patch MUST be preserved!
    assert wt_dirty_applied.worktree_path.exists()
    assert get_branch_oid(repo_dir, wt_dirty_applied.branch) is not None
    assert wt_dirty_applied.patch_path.exists()

    # Awaiting review, live running, and untracked legacy dir MUST survive!
    assert wt_awaiting.worktree_path.exists()
    assert wt_running_live.worktree_path.exists()
    assert untracked_dir.exists()
    assert any("legacy-untracked-wt" in u["path"] for u in applied["worktrees"]["untracked_reported"])


def test_reparse_point_containment_blocks_escape(tmp_path: Path) -> None:
    container = tmp_path / "container"
    outside = tmp_path / "outside"
    container.mkdir()
    outside.mkdir()
    assert has_reparse_point_in_chain(outside, container=container) is True

    # Test real Windows NTFS junction via `mklink /J` if on Windows
    if os.name == "nt":
        junction = container / "evil_junction"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and junction.exists():
            assert has_reparse_point_in_chain(junction, container=container) is True
            # Remove junction cleanly without touching `outside`
            subprocess.run(["cmd", "/c", "rmdir", str(junction)], stdin=subprocess.DEVNULL, check=False)


def test_doctor_reports_config_sources_and_no_head_repo(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    no_head_repo = tmp_path / "empty_git"
    _init_git_repo(no_head_repo, with_commit=False)

    agy_cfg = tmp_path / "mcp_config.json"
    agy_cfg.write_text(
        json.dumps({"mcpServers": {"codex-bridge": {"env": {"AGENT_BRIDGE_ENABLE_WRITE": "1"}}}}),
        encoding="utf-8",
    )
    codex_cfg = tmp_path / "config.toml"
    codex_cfg.write_text(
        '[mcp_servers.agy-bridge.env]\nAGENT_BRIDGE_ENABLE_WRITE = "0"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "0")

    report = run_doctor(
        roots=[str(no_head_repo)],
        db_path=tmp_path / "doc.db",
        registry_path=tmp_path / "doc_sessions.json",
        agy_mcp_config_path=agy_cfg,
        codex_config_path=codex_cfg,
    )
    ws = report["write_switches"]
    assert ws["current_process_env"]["write_enabled"] is False
    assert ws["antigravity_codex_bridge"]["write_enabled"] is True
    assert ws["codex_agy_bridge"]["write_enabled"] is False

    repo_info = report["repositories"][0]
    assert repo_info["is_git_repo"] is True
    assert repo_info["head_ready"] is False
    assert "without a HEAD commit" in repo_info["note"]


def test_dashboard_security_escaping_sanitization_and_http_host_guard(tmp_path: Path) -> None:
    db_path = tmp_path / "dash.db"
    reg_path = tmp_path / "dash_sessions.json"
    secret_dir = tmp_path / "secret_project_dir"
    secret_dir.mkdir()

    record_audit_event(
        invocation_id="inv_xss_1",
        direction="agy->codex",
        entrypoint="codex_ask",
        role="worker",
        cwd=str(secret_dir),
        session_mode="resume",
        session_id="raw-session-uuid-999",
        session_reused=True,
        status="completed",
        duration_sec=2.34,
        write_mode=True,
        changed_files=["src/<script>alert(1)</script>.py"],
        changed_count=1,
        prompt_hint="\x1b[31mfix </script> bug",
        db_path=db_path,
        sync=True,
    )
    record_audit_event(
        invocation_id="inv_uncollected_2",
        direction="codex->agy",
        entrypoint="agy",
        role="execute",
        cwd=str(secret_dir),
        status="failed",
        duration_sec=1.1,
        write_mode=True,
        changed_files=None,
        changed_count=None,
        error="boom \x1b[31m<img src=x onerror=alert(1)>",
        db_path=db_path,
        sync=True,
    )

    summary = summarize_audit(days=30, db_path=db_path)
    assert summary["write_changed_collected"] == 1
    assert summary["write_changed_missing"] == 1

    # Terminal report must strip ANSI control chars
    term = render_terminal_report(summary)
    assert "\x1b" not in term
    assert "N/A" in term

    # Sanitized HTML export omits absolute path, raw session_id, and prompt_hint, and escapes script tags
    html_sanitized = render_html_dashboard(summary, live_mode=False, include_raw=False)
    assert "</script> bug" not in html_sanitized
    assert "raw-session-uuid-999" not in html_sanitized
    assert str(secret_dir) not in html_sanitized
    assert "<script>alert(1)</script>" not in html_sanitized

    # Non-loopback bind MUST be refused
    with pytest.raises(ValueError):
        create_dashboard_server(host="0.0.0.0", port=0, db_path=db_path, registry_path=reg_path)

    # Loopback HTTP server enforces Host header check & read-only routes
    server = create_dashboard_server(host="127.0.0.1", port=0, db_path=db_path, registry_path=reg_path)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/summary", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        assert resp.status == 200
        body = json.loads(resp.read().decode("utf-8"))
        assert body["total_calls"] == 2

        # Evil Host header (DNS rebinding) -> 403
        conn.request("GET", "/api/summary", headers={"Host": "evil.attacker.com"})
        resp_evil = conn.getresponse()
        resp_evil.read()
        assert resp_evil.status == 403

        # POST -> 405
        conn.request("POST", "/api/summary", headers={"Host": f"127.0.0.1:{port}"})
        resp_post = conn.getresponse()
        resp_post.read()
        assert resp_post.status == 405

        # Unknown path -> 404
        conn.request("GET", "/secret", headers={"Host": f"127.0.0.1:{port}"})
        resp_404 = conn.getresponse()
        resp_404.read()
        assert resp_404.status == 404
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_p0_1_repo_scoped_leases_approved_oid_and_preserve_on_advanced_branch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    from agent_bridge.audit import get_worktree_lease, make_worktree_lease_id

    db_path = tmp_path / "p01.db"
    reg_path = tmp_path / "p01_sessions.json"
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(db_path))

    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    _init_git_repo(repo_a)
    _init_git_repo(repo_b)
    common_a = get_git_common_dir(repo_a)
    common_b = get_git_common_dir(repo_b)
    assert common_a is not None and common_b is not None

    # Same branch name in two repos MUST get distinct collision-free lease IDs
    lid_a = make_worktree_lease_id("agy", common_a, "agy-mcp/same")
    lid_b = make_worktree_lease_id("agy", common_b, "agy-mcp/same")
    assert lid_a != lid_b

    # Branch advanced AFTER release approval -> GC must preserve branch AND NOT mark lease `cleaned`
    wt = create_isolated_worktree(repo_a, "job_adv")
    approved_oid = wt.base_commit
    (wt.worktree_path / "app.py").write_text("NEW_COMMIT = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(wt.worktree_path), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "unapproved advance"], cwd=str(wt.worktree_path), check=True, capture_output=True)

    register_worktree_lease(
        lease_id=lid_a,
        backend="codex",
        job_id="job_adv",
        repo_root=wt.repo_root,
        git_common_dir=common_a,
        worktree_path=wt.worktree_path,
        container_root=wt.worktree_path.parent,
        branch=wt.branch,
        base_commit=wt.base_commit,
        approved_delete_oid=approved_oid,
        patch_path=wt.patch_path,
        owner_pid=99999999,
        owner_start_sig="win:1",
        state="applied",
        db_path=db_path,
    )
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat(timespec="seconds")
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE worktree_leases SET created_at = ?, updated_at = ?", (old_ts, old_ts))
    conn.commit()
    conn.close()

    res = run_gc(dry_run=False, worktree_hours=24, roots=[str(repo_a)], db_path=db_path, registry_path=reg_path)
    assert res["worktrees"]["cleaned"] == []
    assert [s["lease_id"] for s in res["worktrees"]["skipped_during_apply"]] == [lid_a]
    # Branch MUST still exist because OID advanced past approved_oid, and lease stays retryable (`applied`)
    assert wt.worktree_path.is_dir()
    assert get_branch_oid(repo_a, wt.branch) is not None
    lease_after = get_worktree_lease(lid_a, db_path=db_path)
    assert lease_after is not None and lease_after["state"] == "applied"


def test_p0_2_conditional_lease_transition_prevents_late_worker_clobber(tmp_path: Path) -> None:
    from agent_bridge.audit import get_worktree_lease, update_worktree_lease

    db_path = tmp_path / "p02.db"
    register_worktree_lease(
        lease_id="codex:test_cond",
        backend="codex",
        job_id="j1",
        repo_root=tmp_path,
        git_common_dir=tmp_path / ".git",
        worktree_path=tmp_path / "wt",
        container_root=tmp_path,
        branch="agent-bridge/j1",
        base_commit="abc",
        state="applied",
        db_path=db_path,
    )
    # Late worker trying to transition from creating/running MUST fail and leave `applied` intact
    changed = update_worktree_lease(
        "codex:test_cond",
        state="failed",
        expected_states=("creating", "running"),
        db_path=db_path,
    )
    assert changed is False
    lease = get_worktree_lease("codex:test_cond", db_path=db_path)
    assert lease is not None and lease["state"] == "applied"


def test_p0_3_readonly_resume_active_use_blocks_gc_and_no_unretire_on_late_writeback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    from agent_bridge.sessions import (
        authorize_and_acquire_bridge_session,
        get_bridge_session,
        release_bridge_session_use,
    )

    reg_path = tmp_path / "p03_sessions.json"
    old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
    reg_path.write_text(
        json.dumps(
            {
                "version": 1,
                "sessions": {
                    "codex:ro-sess-1": {
                        "session_id": "ro-sess-1",
                        "backend": "codex",
                        "origin": "bridge",
                        "cwd": str(tmp_path),
                        "updated_at": old_ts,
                        "created_at": old_ts,
                        "turn_count": 1,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    # Acquire active-use lease (read-only resume, zero worktrees)
    allowed, token, err = authorize_and_acquire_bridge_session("codex", "ro-sess-1", registry_path=reg_path)
    assert allowed is True and token is not None and err is None

    # Concurrent GC MUST skip this expired session while active-use lease is held!
    gc_while_active = prune_expired_bridge_sessions(max_age_days=14, dry_run=False, registry_path=reg_path)
    assert gc_while_active["ok"] is True
    assert gc_while_active["pruned"] == []
    assert "codex:ro-sess-1" in gc_while_active["skipped_active"]

    # After release, GC retires it
    release_bridge_session_use("codex", "ro-sess-1", token, registry_path=reg_path)
    gc_after = prune_expired_bridge_sessions(max_age_days=14, dry_run=False, registry_path=reg_path)
    assert [c["key"] for c in gc_after["pruned"]] == ["codex:ro-sess-1"]
    assert is_retired_bridge_session("codex", "ro-sess-1", registry_path=reg_path) is True

    # Normal late writeback MUST NOT un-retire the tombstoned session!
    record_bridge_session(backend="codex", session_id="ro-sess-1", cwd=str(tmp_path), registry_path=reg_path)
    assert is_retired_bridge_session("codex", "ro-sess-1", registry_path=reg_path) is True
    assert get_bridge_session("codex", "ro-sess-1", registry_path=reg_path) is None

    # Corrupt registry MUST fail closed without invoking fallback_checker
    reg_path.write_text("{corrupt", encoding="utf-8")
    fallback_called = False

    def _bad_fallback() -> bool:
        nonlocal fallback_called
        fallback_called = True
        return True

    ok_corrupt, tok_corrupt, _reason = authorize_and_acquire_bridge_session(
        "agy", "anything", fallback_checker=_bad_fallback, registry_path=reg_path,
    )
    assert ok_corrupt is False and tok_corrupt is None
    assert fallback_called is False


def test_p0_4_export_refuses_to_overwrite_db_registry_and_hardlinks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    from agent_bridge.audit import assert_safe_export_target
    from agent_bridge.cli import main_dashboard

    db_path = tmp_path / "state_audit.db"
    reg_path = tmp_path / "state_sessions.json"
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(db_path))
    monkeypatch.setenv("AGENT_BRIDGE_SESSION_STORE", str(reg_path))

    record_audit_event(
        invocation_id="keep_me",
        direction="agy->codex",
        entrypoint="codex_ask",
        role="reviewer",
        cwd=str(tmp_path),
        status="completed",
        db_path=db_path,
        sync=True,
    )
    reg_path.write_text('{"version": 1, "sessions": {}}', encoding="utf-8")

    # Refuses DB, WAL, registry, and lock files
    for forbidden in (
        db_path,
        Path(f"{db_path}-wal"),
        reg_path,
        reg_path.with_suffix(".lock"),
    ):
        with pytest.raises(ValueError, match="protected agent-bridge state file"):
            export_audit_jsonl(forbidden, db_path=db_path, registry_path=reg_path)
        with pytest.raises(ValueError, match="protected agent-bridge state file"):
            assert_safe_export_target(forbidden, db_path=db_path, registry_path=reg_path)

    # Hardlink alias to DB MUST also be rejected
    hardlink = tmp_path / "alias.jsonl"
    try:
        os.link(db_path, hardlink)
    except OSError:
        hardlink = None
    if hardlink is not None:
        with pytest.raises(ValueError, match="same file/hardlink"):
            export_audit_jsonl(hardlink, db_path=db_path, registry_path=reg_path)

    # CLI returns non-zero exit code without truncating DB
    rc = main_dashboard(["--export", str(db_path), "--no-health"])
    assert rc == 2
    assert len(query_audit_events(limit=10, db_path=db_path)) == 1


def test_p1_prompt_hint_default_off_and_readonly_diff_preserves_full_count(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    from agent_bridge.worktree import list_worktree_changed_files_readonly

    db_path = tmp_path / "p1.db"
    monkeypatch.delenv("AGENT_BRIDGE_AUDIT_PROMPT_HINT", raising=False)
    record_audit_event(
        invocation_id="hint_off",
        direction="agy->codex",
        entrypoint="codex_ask",
        role="reviewer",
        cwd=str(tmp_path),
        status="completed",
        prompt_hint="unprefixed_raw_secret_1234567890",
        db_path=db_path,
        sync=True,
    )
    ev = query_audit_events(limit=5, db_path=db_path)[0]
    assert ev["prompt_hint"] is None

    # Full count preserved even when sample is capped at max_files=2
    repo = tmp_path / "many_files"
    _init_git_repo(repo)
    base = get_head_commit(repo)
    for i in range(4):
        (repo / f"f{i}.txt").write_text(f"{i}\n", encoding="utf-8")
    collected = list_worktree_changed_files_readonly(repo, base, max_files=2)
    assert collected is not None
    sample, total_count = collected
    assert len(sample) == 2
    assert total_count == 4


def test_p0_1_superseded_stale_lease_cannot_delete_new_running_worktree_on_same_path_ref_oid(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    db_path = tmp_path / "p01_gen.db"
    reg_path = tmp_path / "p01_gen_sessions.json"
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(db_path))

    repo = tmp_path / "gen_repo"
    _init_git_repo(repo)
    common = get_git_common_dir(repo)
    assert common is not None

    # Create a clean worktree representing a NEW running generation on a reused path/ref/base_commit
    wt = create_isolated_worktree(repo, "shared_slug")
    cur_pid = os.getpid()
    cur_sig = get_process_start_signature(cur_pid)

    # Register an OLD stale `applied` lease for the EXACT same path, branch, and base_commit
    register_worktree_lease(
        lease_id="agy:old_gen_lease",
        backend="agy",
        job_id="old_job",
        repo_root=wt.repo_root,
        git_common_dir=common,
        worktree_path=wt.worktree_path,
        container_root=wt.worktree_path.parent,
        branch=wt.branch,
        base_commit=wt.base_commit,
        approved_delete_oid=wt.base_commit,
        owner_pid=99999999,
        owner_start_sig="win:1",
        state="applied",
        db_path=db_path,
    )
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat(timespec="seconds")
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "UPDATE worktree_leases SET created_at = ?, updated_at = ? WHERE lease_id = ?",
        (old_ts, old_ts, "agy:old_gen_lease"),
    )
    conn.commit()
    conn.close()

    # Register a NEW live `running` lease on the exact same path/ref/OID
    register_worktree_lease(
        lease_id="agy:new_gen_lease",
        backend="agy",
        job_id="new_job",
        repo_root=wt.repo_root,
        git_common_dir=common,
        worktree_path=wt.worktree_path,
        container_root=wt.worktree_path.parent,
        branch=wt.branch,
        base_commit=wt.base_commit,
        owner_pid=cur_pid,
        owner_start_sig=cur_sig,
        state="running",
        db_path=db_path,
    )

    gc_res = run_gc(dry_run=False, worktree_hours=24, roots=[str(repo)], db_path=db_path, registry_path=reg_path)
    assert gc_res["worktrees"]["cleaned"] == []
    # Worktree and branch of the new running task MUST remain completely untouched!
    assert wt.worktree_path.exists()
    assert get_branch_oid(repo, wt.branch) == wt.base_commit
    preserved = {p["lease_id"]: p["reason"] for p in gc_res["worktrees"]["preserved_leases"]}
    assert preserved["agy:old_gen_lease"] == "superseded_by_newer_or_active_lease"
    assert preserved["agy:new_gen_lease"] == "owner_process_alive_or_uncertain"


def test_p0_2_cancel_with_unverified_subtree_exit_blocks_explicit_cleanup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import agent_bridge.codex_mcp as codex_mcp_mod
    from agent_bridge.audit import get_worktree_lease

    db_path = tmp_path / "p02_cancel.db"
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(db_path))
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)

    repo = tmp_path / "cancel_repo"
    _init_git_repo(repo)
    sleeper = tmp_path / "slow_worker.py"
    sleeper.write_text("import sys, time; sys.stdin.read(); time.sleep(30)", encoding="utf-8")

    # Perform real cleanup but withhold the full-tree exit proof from the supervisor.
    real_terminate = codex_mcp_mod.OwnedProcess.terminate_tree

    def _unverified_terminate(proc, timeout: float = 2.0) -> bool:
        real_terminate(proc, timeout)
        return False

    monkeypatch.setattr(codex_mcp_mod.OwnedProcess, "terminate_tree", _unverified_terminate)

    sup = CodexSupervisor(
        max_concurrency=2,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            sys.executable, str(sleeper),
        ],
    )
    started = sup.start_job(prompt="slow work", cwd=str(repo), role="worker", timeout=30)
    assert started["success"] is True
    job_id = started["job_id"]
    deadline = time.monotonic() + 5.0
    while sup._jobs[job_id].pid is None and time.monotonic() < deadline:
        time.sleep(0.02)
    assert sup._jobs[job_id].pid is not None

    cancel_res = sup.cancel_job(job_id)
    assert cancel_res["success"] is True and cancel_res["cancelled"] is True

    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        st = sup.get_status(job_id)
        if st["status"] != "running":
            break
        time.sleep(0.05)

    assert sup.get_status(job_id)["status"] == "cancelled"
    job = sup._jobs[job_id]
    assert job.lease_id is not None
    lease = get_worktree_lease(job.lease_id, db_path=db_path)
    assert lease is not None and lease["state"] == "uncertain_exit"

    # Explicit `codex_cleanup` MUST refuse to delete while lease is in `uncertain_exit`!
    cleanup_res = sup.cleanup_job(job_id)
    assert cleanup_res["success"] is False
    assert "uncertain_exit" in (cleanup_res.get("error") or "")
    assert job.worktree is not None and job.worktree.worktree_path.exists()


def test_p0_3_malformed_retired_and_invalid_utf8_classified_corrupt_and_block_fallback(
    tmp_path: Path,
) -> None:
    from agent_bridge.sessions import authorize_and_acquire_bridge_session

    reg_path = tmp_path / "bad_retired.json"
    # Valid JSON, but `retired` has wrong type (list instead of dict) -> MUST be `corrupt`!
    reg_path.write_text(
        json.dumps({"version": 1, "sessions": {}, "retired": ["agy:old-sess"]}),
        encoding="utf-8",
    )
    info = inspect_session_registry(reg_path)
    assert info["state"] == "corrupt"

    fallback_invoked = False

    def _fallback() -> bool:
        nonlocal fallback_invoked
        fallback_invoked = True
        return True

    ok, tok, reason = authorize_and_acquire_bridge_session(
        "agy", "old-sess", fallback_checker=_fallback, registry_path=reg_path,
    )
    assert ok is False and tok is None
    assert "corrupt" in (reason or "")
    assert fallback_invoked is False

    # Invalid UTF-8 bytes -> MUST also be `corrupt` and block fallback!
    reg_path.write_bytes(b"\xff\xfe\x00\x80invalid")
    info_utf8 = inspect_session_registry(reg_path)
    assert info_utf8["state"] == "corrupt"
    ok2, tok2, reason2 = authorize_and_acquire_bridge_session(
        "agy", "old-sess", fallback_checker=_fallback, registry_path=reg_path,
    )
    assert ok2 is False and tok2 is None
    assert "corrupt" in (reason2 or "")
    assert fallback_invoked is False


def test_fail_closed_when_lease_registration_or_read_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import agy_mcp.worktree as agy_worktree_mod
    import agent_bridge.agy_launcher as agy_launcher_mod
    import agent_bridge.codex_mcp as codex_mcp_mod

    repo = tmp_path / "fail_closed_repo"
    _init_git_repo(repo)

    # 1. Agy: if register_worktree_lease returns False, create_worktree aborts & rolls back
    apply_agy_mcp_patches(max_concurrency=2)
    monkeypatch.setattr(agy_launcher_mod, "register_worktree_lease", lambda **kw: False)
    with pytest.raises(agy_worktree_mod.WorktreeError, match="failed to persist worktree lease"):
        agy_worktree_mod.create_worktree(repo, "rollback_slug")
    assert not (repo / ".agy-mcp" / "worktrees" / "rollback_slug").exists()

    # 2. Codex: if get_worktree_lease returns None (unreadable/missing DB), cleanup_job fails closed
    #    and MUST NOT invoke remove_isolated_worktree!
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)
    fake_worker = tmp_path / "ok_worker.py"
    fake_worker.write_text(
        'import sys; from pathlib import Path; sys.stdin.read(); Path(sys.argv[1]).write_text("ok", encoding="utf-8")',
        encoding="utf-8",
    )
    sup = CodexSupervisor(
        max_concurrency=2,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            sys.executable, str(fake_worker), str(last_message_path),
        ],
    )
    res = sup.run_sync(prompt="noop", cwd=str(repo), role="worker")
    assert res["success"] is True
    job_id = res["job_id"]

    delete_called = False

    def _spy_remove(info):
        nonlocal delete_called
        delete_called = True
        return True, "should not be called"

    monkeypatch.setattr(codex_mcp_mod, "get_worktree_lease", lambda lid, **kw: None)
    monkeypatch.setattr(codex_mcp_mod, "remove_isolated_worktree", _spy_remove)

    clean_res = sup.cleanup_job(job_id)
    assert clean_res["success"] is False
    assert "missing, unreadable" in (clean_res.get("error") or "")
    assert delete_called is False

    # 3. Codex: if register_worktree_lease raises OSError during start_job, worktree is rolled back
    #    AND concurrency slot + session_use_token are NOT leaked!
    def _boom_register(**kw):
        raise OSError("simulated disk full during lease write")

    monkeypatch.setattr(codex_mcp_mod, "register_worktree_lease", _boom_register)
    from agent_bridge.worktree import remove_isolated_worktree as real_remove_wt

    monkeypatch.setattr(codex_mcp_mod, "remove_isolated_worktree", real_remove_wt)
    wt_container = repo.parent / ".agent-bridge-worktrees"
    before_dirs = set(wt_container.iterdir()) if wt_container.is_dir() else set()

    sup2 = CodexSupervisor(
        max_concurrency=1,
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            sys.executable, str(fake_worker), str(last_message_path),
        ],
    )
    fail_start = sup2.start_job(prompt="will fail lease", cwd=str(repo), role="worker")
    assert fail_start["success"] is False
    assert "failed to persist worktree lease" in (fail_start.get("error") or "")
    # No leftover worktree dir
    after_dirs = set(wt_container.iterdir()) if wt_container.is_dir() else set()
    assert after_dirs == before_dirs
    # Concurrency slot (cap=1) was released cleanly -> a read-only call can still run!
    ok_after = sup2.run_sync(prompt="slot check", cwd=str(repo), role="reviewer")
    assert ok_after["success"] is True


def test_dashboard_serve_falls_back_on_windows_excluded_port_10013(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import agent_bridge.dashboard as dash_mod

    real_create = dash_mod.create_dashboard_server
    calls: list[int] = []

    def _flaky_create(*, host="127.0.0.1", port=8765, **kw):
        calls.append(port)
        if port == 8765:
            raise PermissionError(10013, "WinError 10013 excluded port range")
        return real_create(host=host, port=port, **kw)

    monkeypatch.setattr(dash_mod, "create_dashboard_server", _flaky_create)

    server, note = dash_mod.bind_dashboard_server_with_fallback(
        host="127.0.0.1",
        port=8765,
        db_path=tmp_path / "fb.db",
        registry_path=tmp_path / "fb_sessions.json",
    )
    try:
        assert calls == [8765, 0]
        assert server.server_address[1] > 0
        assert note is not None and "8765" in note and "automatically switched" in note
    finally:
        server.server_close()

    with pytest.raises(PermissionError):
        dash_mod.bind_dashboard_server_with_fallback(
            host="127.0.0.1",
            port=8765,
            strict_port=True,
            db_path=tmp_path / "fb.db",
            registry_path=tmp_path / "fb_sessions.json",
        )
