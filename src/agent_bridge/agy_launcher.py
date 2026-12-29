"""Tightened launcher for `Boulea7/agy-mcp` (Codex -> Antigravity direction).

Applies six clean runtime hardening layers without modifying upstream `agy-mcp` source:
1. Shared concurrency pool (`threading.Semaphore(cap)`, default 2) across BOTH sync
   (`agy` / `agy_continue`) and async (`agy_start`) entrypoints so combined active jobs <= 2.
2. Fixes upstream `agy_doctor` / `_ensure_adapters` ignoring `AGY_BIN` by wiring `bin_override`
   from `config.backend.agy_bin` / `AGY_BIN`, plus `stdin=DEVNULL` proxy for Windows MCP stdio.
3. Enforces recursion guard (`CROSS_AGENT_DEPTH >= 1` blocked) AND stamps
   `CROSS_AGENT_DEPTH=1` into every child `agy.exe` process.
4. Phase 1 vs Phase 2A write isolation:
   - ALWAYS removes mutating admin MCP tools (`agy_install_skill`, `agy_purge`).
   - ALWAYS forces `--sandbox` on child `agy.exe`.
   - Phase 1 (`AGENT_BRIDGE_ENABLE_WRITE=0`): rejects `execute`/`allow_write`, forces `--mode plan`.
   - Phase 2A (`AGENT_BRIDGE_ENABLE_WRITE=1`): unlocks `mode="execute"` + `allow_write=True` ONLY
     inside a Git repository with MANDATORY `worktree=True` (explicit `worktree=False` rejected),
     adds `.agy-mcp/` to `.git/info/exclude`, and passes `--mode accept-edits` for write runs.
5. Phase 2B (Plan A session reuse & desktop chat protection):
   - Records every bridge-created `agy` conversation UUID in the bridge session registry.
   - Atomically authorizes & marks active-use under `sessions.lock` before allowing `agy_continue`
     / `SESSION_ID`, blocking desktop main chats, GC-retired sessions, and unreadable registries.
   - Exposes `agy_task_sessions(cwd, limit)` to list project-scoped resumable bridge subsessions.
6. Phase 3 (Single-settlement audit logging & repo-scoped worktree resource leases):
   - Sync git diff & lease updates run on worker threads (never blocking the MCP asyncio loop);
     audit settlement is exception-isolated and runs even if upstream `_finalize` throws.
"""

from __future__ import annotations

import contextvars
import functools
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from agent_bridge.audit import (
    make_worktree_lease_id,
    new_invocation_id,
    record_audit_event,
    register_worktree_lease,
    update_worktree_lease,
    worktree_resource_lock,
)
from agent_bridge.guards import (
    CROSS_AGENT_DEPTH_ENV,
    check_recursion_guard,
    get_max_concurrency,
    is_write_enabled,
    next_recursion_depth,
)
from agent_bridge.sessions import (
    authorize_and_acquire_bridge_session,
    list_bridge_sessions,
    make_label_hint,
    normalize_dir_key,
    record_bridge_session,
    release_bridge_session_use,
)
from agent_bridge.worktree import (
    ensure_local_git_exclude,
    get_branch_oid,
    get_git_common_dir,
    get_git_root,
    get_head_commit,
    list_worktree_changed_files_readonly,
)

REMOVED_ADMIN_TOOLS: tuple[str, ...] = ("agy_install_skill", "agy_purge")

_PATCHED = False
_SHARED_CAP: int = 2
_SHARED_SLOTS: threading.Semaphore = threading.Semaphore(2)

_AUDIT_LOCK = threading.RLock()
_WORKTREE_HANDLES_BY_PATH: dict[str, dict[str, Any]] = {}
_SYNC_TOOL_CTX: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "agent_bridge_agy_sync_ctx",
    default=None,
)
_TLS = threading.local()


def get_shared_slots() -> threading.Semaphore:
    return _SHARED_SLOTS


def ensure_default_agy_bin(env: dict[str, str] | None = None) -> str | None:
    """Default AGY_BIN to the standard Windows user install path when unset."""
    target = os.environ if env is None else env
    if target.get("AGY_BIN"):
        return target["AGY_BIN"]
    local_app_data = target.get("LOCALAPPDATA")
    if local_app_data:
        candidate = Path(local_app_data) / "agy" / "bin" / "agy.exe"
        if candidate.is_file():
            target["AGY_BIN"] = str(candidate)
            return str(candidate)
    return None


class _DevNullSubprocessProxy:
    """Module proxy ensuring `subprocess.run` defaults `stdin=subprocess.DEVNULL`.

    Inside a Windows MCP stdio server, inheriting the open JSON-RPC stdin pipe
    causes child `git` / CLI probe subprocesses to block until timeout.
    """

    def __init__(self, real_module: Any) -> None:
        self._real = real_module

    def run(self, *args: Any, **kwargs: Any) -> Any:
        if "stdin" not in kwargs and "input" not in kwargs:
            kwargs["stdin"] = self._real.DEVNULL
        return self._real.run(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


def _is_write_request(request: Any) -> bool:
    return getattr(request, "mode", None) == "execute" and bool(getattr(request, "allow_write", False))


def _upstream_jobstore_has_session(session_id: str, agy_server_mod: Any) -> bool:
    """Read-only fallback check invoked ONLY inside `sessions.lock` when registry is healthy & unretired."""
    try:
        store = agy_server_mod._store
        if store is not None:
            for rec in store.list_jobs(limit=None):
                if getattr(rec, "session_id", None) == session_id:
                    return True
    except Exception:  # noqa: BLE001
        pass
    return False


def _remove_mutating_admin_tools(mcp_instance: Any) -> list[str]:
    """Always unregister mutating admin tools (`agy_install_skill`, `agy_purge`) in both Phase 1 & 2."""
    removed: list[str] = []
    for tool_name in REMOVED_ADMIN_TOOLS:
        try:
            tool_map = getattr(getattr(mcp_instance, "_tool_manager", None), "_tools", None)
            if isinstance(tool_map, dict) and tool_name in tool_map:
                if hasattr(mcp_instance, "remove_tool"):
                    mcp_instance.remove_tool(tool_name)
                else:
                    tool_map.pop(tool_name, None)
                removed.append(tool_name)
        except Exception:  # noqa: BLE001
            continue
    return removed


def _register_task_sessions_tool(mcp_instance: Any) -> None:
    """Register `agy_task_sessions` once for project-scoped bridge subsession lookup."""
    tool_map = getattr(getattr(mcp_instance, "_tool_manager", None), "_tools", None)
    if isinstance(tool_map, dict) and "agy_task_sessions" in tool_map:
        return

    @mcp_instance.tool(
        name="agy_task_sessions",
        description=(
            "List bridge-owned Antigravity task subsessions filtered by project `cwd`. "
            "Pass a returned `session_id` to `agy_continue` to resume the same task without "
            "touching Antigravity Desktop main conversations (Plan A)."
        ),
    )
    def agy_task_sessions_tool(cwd: str | None = None, limit: int = 20) -> dict[str, Any]:
        if limit < 1 or limit > 100:
            return {"success": False, "error": "limit must be between 1 and 100"}
        sessions = list_bridge_sessions("agy", cwd=cwd, limit=limit)
        return {
            "success": True,
            "cwd_filter": cwd,
            "count": len(sessions),
            "sessions": sessions,
        }


def _collect_and_update_agy_worktree(
    wt_meta: dict[str, Any] | None,
    *,
    status: str,
    session_id: str | None,
) -> tuple[list[str] | None, int | None]:
    """Collect read-only worktree diff (preserving full count) and transition lease under resource lock."""
    if not wt_meta:
        return None, None
    wt_path = Path(wt_meta["worktree_path"])
    base_repo = Path(wt_meta["base_repo"])
    branch = str(wt_meta["branch"])
    base_commit = str(wt_meta["base_commit"])
    lease_id = str(wt_meta["lease_id"])

    changed_files: list[str] | None = None
    changed_count: int | None = None
    if wt_path.is_dir():
        collected = list_worktree_changed_files_readonly(wt_path, base_commit)
        if collected is not None:
            changed_files, changed_count = collected

    approved_oid: str | None = None
    if status == "completed":
        if changed_count is not None and changed_count > 0:
            lease_state = "awaiting_review"
        elif changed_count == 0:
            lease_state = "no_changes"
            approved_oid = get_branch_oid(base_repo, branch) or base_commit
        else:
            lease_state = "awaiting_review"
    elif status in ("cancelled", "timed_out", "failed", "blocked"):
        lease_state = status
    else:
        lease_state = "failed"

    try:
        with worktree_resource_lock():
            update_worktree_lease(
                lease_id,
                state=lease_state,
                expected_states=("creating", "running"),
                approved_delete_oid=approved_oid,
                session_id=session_id,
            )
    except Exception:  # noqa: BLE001
        pass
    return changed_files, changed_count


def _classify_sync_response(
    resp: Any,
    *,
    gate_denied: bool,
    rejected_early: bool,
) -> tuple[str, str | None]:
    if getattr(resp, "success", False):
        return "completed", None
    err = str(getattr(resp, "error", "") or "")
    lowered = err.lower()
    if rejected_early or gate_denied:
        return "rejected", None
    if "concurrency limit" in lowered or "supervisor busy" in lowered:
        return "rejected", "concurrency_limit"
    if "recursive delegation" in lowered or "cross_agent_depth" in lowered:
        return "rejected", "recursion_blocked"
    if "upstream error" in lowered:
        return "failed", "upstream_error"
    if "timed out" in lowered or "timeout" in lowered:
        return "timed_out", "timeout"
    return "failed", None


def _wrap_sync_mcp_tool(tool_fn: Any, *, entrypoint: str) -> Any:
    """Wrap FastMCP async `agy` / `agy_continue` tool preserving signature & never blocking event loop."""

    @functools.wraps(tool_fn)
    async def _wrapped(*args: Any, **kwargs: Any) -> Any:
        started_mono = time.monotonic()
        inv_id = new_invocation_id("agy")
        prompt_val = kwargs.get("PROMPT")
        if prompt_val is None:
            if entrypoint == "agy" and len(args) >= 1:
                prompt_val = args[0]
            elif entrypoint == "agy_continue" and len(args) >= 2:
                prompt_val = args[1]
        sid_val = kwargs.get("SESSION_ID")
        if sid_val is None and entrypoint == "agy_continue" and len(args) >= 1:
            sid_val = args[0]
        cwd_val = str(kwargs.get("cd", "."))
        role_val = str(kwargs.get("mode", "ask"))
        model_val = kwargs.get("model")
        write_flag = role_val == "execute" and bool(kwargs.get("allow_write", False))

        ctx: dict[str, Any] = {
            "invocation_id": inv_id,
            "started_mono": started_mono,
            "entrypoint": entrypoint,
            "gate_denied": False,
            "bridge_entered": False,
            "worktree_meta": None,
            "changed_files": None,
            "changed_count": None,
            "session_use_token": None,
            "session_use_sid": None,
        }
        token = _SYNC_TOOL_CTX.set(ctx)
        resp = None
        exc_error: str | None = None
        try:
            resp = await tool_fn(*args, **kwargs)
            return resp
        except Exception as exc:  # noqa: BLE001
            exc_error = str(exc)
            raise
        finally:
            _SYNC_TOOL_CTX.reset(token)
            try:
                duration = time.monotonic() - started_mono
                if exc_error is not None:
                    status, reason_code = "failed", "exception"
                    final_err: str | None = exc_error
                    final_sid = str(sid_val).strip() if isinstance(sid_val, str) and sid_val.strip() else None
                else:
                    rejected_early = not ctx["bridge_entered"]
                    status, reason_code = _classify_sync_response(
                        resp,
                        gate_denied=bool(ctx.get("gate_denied")),
                        rejected_early=rejected_early,
                    )
                    final_err = None if status == "completed" else str(getattr(resp, "error", "") or "") or None
                    resp_sid = getattr(resp, "SESSION_ID", None)
                    final_sid = (
                        str(resp_sid).strip()
                        if isinstance(resp_sid, str) and resp_sid.strip()
                        else (str(sid_val).strip() if isinstance(sid_val, str) and sid_val.strip() else None)
                    )

                has_req_sid = isinstance(sid_val, str) and bool(sid_val.strip())
                if entrypoint == "agy_continue" or has_req_sid:
                    session_mode = "continue"
                    session_reused = (status == "completed" and has_req_sid)
                else:
                    session_mode = "new" if final_sid else "ephemeral"
                    session_reused = False

                record_audit_event(
                    invocation_id=inv_id,
                    direction="codex->agy",
                    entrypoint=entrypoint,
                    role=role_val,
                    cwd=cwd_val,
                    model=model_val if isinstance(model_val, str) else None,
                    session_mode=session_mode,
                    session_id=final_sid,
                    session_reused=session_reused,
                    status=status,
                    reason_code=reason_code,
                    duration_sec=duration,
                    write_mode=write_flag or (ctx.get("worktree_meta") is not None),
                    changed_files=ctx.get("changed_files"),
                    changed_count=ctx.get("changed_count"),
                    error=final_err,
                    prompt_hint=make_label_hint(str(prompt_val or "")),
                )
            except Exception:  # noqa: BLE001
                pass

    return _wrapped


def _wrap_async_start_tool(tool_fn: Any, agy_server_mod: Any) -> Any:
    """Wrap FastMCP sync `agy_start` tool preserving signature and handing off to Supervisor._finalize."""

    @functools.wraps(tool_fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        started_mono = time.monotonic()
        inv_id = new_invocation_id("agy")
        prompt_val = kwargs.get("PROMPT")
        if prompt_val is None and len(args) >= 1:
            prompt_val = args[0]
        sid_val = kwargs.get("SESSION_ID")
        cwd_val = str(kwargs.get("cd", "."))
        role_val = str(kwargs.get("mode", "ask"))
        model_val = kwargs.get("model")
        write_flag = role_val == "execute" and bool(kwargs.get("allow_write", False))

        pending: dict[str, Any] = {
            "invocation_id": inv_id,
            "started_mono": started_mono,
            "entrypoint": "agy_start",
            "role": role_val,
            "cwd": cwd_val,
            "model": model_val if isinstance(model_val, str) else None,
            "requested_sid": str(sid_val).strip() if isinstance(sid_val, str) and sid_val.strip() else None,
            "write_mode": write_flag,
            "prompt_hint": make_label_hint(str(prompt_val or "")),
            "gate_denied": False,
            "bound_job_id": None,
            "worktree_meta": None,
            "session_use_token": None,
            "session_use_sid": None,
        }
        _TLS.async_start_ctx = pending
        try:
            resp = tool_fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            _TLS.async_start_ctx = None
            try:
                if pending.get("session_use_token") and pending.get("session_use_sid"):
                    release_bridge_session_use("agy", pending["session_use_sid"], pending["session_use_token"])
                record_audit_event(
                    invocation_id=inv_id,
                    direction="codex->agy",
                    entrypoint="agy_start",
                    role=role_val,
                    cwd=cwd_val,
                    model=pending["model"],
                    session_mode="continue" if pending["requested_sid"] else "ephemeral",
                    session_id=pending["requested_sid"],
                    session_reused=False,
                    status="failed",
                    reason_code="exception",
                    duration_sec=time.monotonic() - started_mono,
                    write_mode=write_flag,
                    error=str(exc),
                    prompt_hint=pending["prompt_hint"],
                )
            except Exception:  # noqa: BLE001
                pass
            raise
        finally:
            _TLS.async_start_ctx = None

        # If supervisor started the background job, Supervisor._finalize owns terminal settlement.
        if getattr(resp, "success", False) and getattr(resp, "status", None) == "running" and getattr(resp, "job_id", None):
            return resp

        # Otherwise submission failed/was rejected before running — settle once here.
        try:
            if pending.get("session_use_token") and pending.get("session_use_sid"):
                release_bridge_session_use("agy", pending["session_use_sid"], pending["session_use_token"])

            bound_job_id = pending.get("bound_job_id")
            sup = getattr(agy_server_mod, "_supervisor", None)
            if bound_job_id and sup is not None and hasattr(sup, "_audit_contexts"):
                with _AUDIT_LOCK:
                    sup._audit_contexts.pop(bound_job_id, None)

            wt_meta = pending.get("worktree_meta")
            if wt_meta is not None:
                with _AUDIT_LOCK:
                    _WORKTREE_HANDLES_BY_PATH.pop(normalize_dir_key(wt_meta["worktree_path"]), None)
                with worktree_resource_lock():
                    if not Path(wt_meta["worktree_path"]).exists():
                        update_worktree_lease(
                            wt_meta["lease_id"],
                            state="cleaned",
                            expected_states=("creating", "running"),
                        )
                    else:
                        update_worktree_lease(
                            wt_meta["lease_id"],
                            state="failed",
                            expected_states=("creating", "running"),
                        )

            err_text = str(getattr(resp, "error", "") or "") or "agy_start failed"
            lowered = err_text.lower()
            is_rejected = (
                bool(pending.get("gate_denied"))
                or bound_job_id is None
                and (
                    "busy" in lowered
                    or "concurrency" in lowered
                    or "recursive" in lowered
                    or "invalid" in lowered
                    or "must match" in lowered
                    or "exceeds" in lowered
                    or "already exists" in lowered
                    or "phase 1" in lowered
                    or "plan a" in lowered
                    or "worktree=true" in lowered
                    or "requires a git repository" in lowered
                )
            )
            record_audit_event(
                invocation_id=inv_id,
                direction="codex->agy",
                entrypoint="agy_start",
                job_id=getattr(resp, "job_id", None) or bound_job_id,
                role=role_val,
                cwd=cwd_val,
                model=pending["model"],
                session_mode="continue" if pending["requested_sid"] else "ephemeral",
                session_id=pending["requested_sid"],
                session_reused=False,
                status="rejected" if is_rejected else "failed",
                duration_sec=time.monotonic() - started_mono,
                write_mode=write_flag,
                error=err_text,
                prompt_hint=pending["prompt_hint"],
            )
        except Exception:  # noqa: BLE001
            pass
        return resp

    return _wrapped


def apply_agy_mcp_patches(max_concurrency: int | None = None) -> dict[str, Any]:
    """Patch `agy_mcp` runtime concurrency, AGY_BIN resolution, recursion guard, Phase 1/2A/2B & audit hooks."""
    global _PATCHED, _SHARED_CAP, _SHARED_SLOTS
    import agy_mcp.adapters.agy as agy_adapter_mod
    import agy_mcp.adapters.base as agy_base_mod
    import agy_mcp.adapters.gemini as gemini_adapter_mod
    import agy_mcp.bridge as agy_bridge_mod
    import agy_mcp.models as agy_models_mod
    import agy_mcp.safety as agy_safety_mod
    import agy_mcp.server as agy_server_mod
    import agy_mcp.supervisor as agy_supervisor_mod
    import agy_mcp.worktree as agy_worktree_mod

    cap = max_concurrency if max_concurrency is not None else get_max_concurrency()
    _SHARED_CAP = cap
    _SHARED_SLOTS = threading.Semaphore(cap)
    agy_server_mod._BRIDGE_CONCURRENCY = cap

    if not _PATCHED:
        # 0. Prevent Windows MCP stdio stdin inheritance hangs in upstream git/probe subprocesses
        safe_subprocess = _DevNullSubprocessProxy(subprocess)
        agy_worktree_mod.subprocess = safe_subprocess  # type: ignore[assignment]
        agy_adapter_mod.subprocess = safe_subprocess  # type: ignore[assignment]

        # 0b. Track upstream `create_worktree` calls with collision-free repo-scoped lease keys
        orig_create_worktree = agy_worktree_mod.create_worktree

        def _tracked_create_worktree(cwd: Path, session_id: str, *, base_ref: str = "HEAD") -> Any:
            # Hold shared resource lock across BOTH creation and lease registration so GC
            # cannot race a freshly created worktree on a reused path/ref. Fail closed if
            # lease persistence fails: roll back the new worktree before releasing the lock.
            with worktree_resource_lock():
                handle = orig_create_worktree(cwd, session_id, base_ref=base_ref)
                try:
                    base_commit = get_head_commit(handle.base_repo)
                    common_dir = get_git_common_dir(handle.base_repo) or (handle.base_repo / ".git")
                    lease_id = make_worktree_lease_id("agy", common_dir, handle.branch)
                    registered = register_worktree_lease(
                        lease_id=lease_id,
                        backend="agy",
                        repo_root=handle.base_repo,
                        git_common_dir=common_dir,
                        worktree_path=handle.path,
                        container_root=handle.path.parent,
                        branch=handle.branch,
                        base_commit=base_commit,
                        state="running",
                    )
                    if not registered:
                        raise RuntimeError("register_worktree_lease returned False")
                except Exception as exc:  # noqa: BLE001
                    try:
                        agy_worktree_mod.cleanup_worktree(handle)
                    except Exception:  # noqa: BLE001
                        pass
                    raise agy_worktree_mod.WorktreeError(
                        f"failed to persist worktree lease (aborted safely): {exc}"
                    ) from exc

                meta = {
                    "lease_id": lease_id,
                    "worktree_path": str(handle.path),
                    "branch": handle.branch,
                    "base_repo": str(handle.base_repo),
                    "base_commit": base_commit,
                }
                with _AUDIT_LOCK:
                    _WORKTREE_HANDLES_BY_PATH[normalize_dir_key(handle.path)] = meta
                sync_ctx = _SYNC_TOOL_CTX.get()
                if sync_ctx is not None:
                    sync_ctx["worktree_meta"] = meta
                async_ctx = getattr(_TLS, "async_start_ctx", None)
                if isinstance(async_ctx, dict):
                    async_ctx["worktree_meta"] = meta
                return handle

        agy_worktree_mod.create_worktree = _tracked_create_worktree  # type: ignore[assignment]
        agy_bridge_mod.create_worktree = _tracked_create_worktree  # type: ignore[assignment]
        agy_supervisor_mod.create_worktree = _tracked_create_worktree  # type: ignore[assignment]

        # 1. Shared concurrency pool + async audit context binding for Supervisor (`agy_start`)
        orig_sup_init = agy_supervisor_mod.Supervisor.__init__
        orig_sup_finalize = agy_supervisor_mod.Supervisor._finalize

        def _tight_sup_init(self, *args: Any, **kwargs: Any) -> None:
            requested = kwargs.get("max_concurrent_jobs")
            effective = _SHARED_CAP if requested is None else min(int(requested), _SHARED_CAP)
            kwargs["max_concurrent_jobs"] = effective
            orig_sup_init(self, *args, **kwargs)
            self._job_slots = _SHARED_SLOTS
            self._max_concurrent_jobs = _SHARED_CAP
            self._audit_contexts: dict[str, dict[str, Any]] = {}

            orig_create_job = self.store.create_job

            def _bound_create_job(*cj_args: Any, **cj_kwargs: Any) -> Any:
                record = orig_create_job(*cj_args, **cj_kwargs)
                pending = getattr(_TLS, "async_start_ctx", None)
                if isinstance(pending, dict):
                    pending["bound_job_id"] = record.job_id
                    ctx_copy = dict(pending)
                    with _AUDIT_LOCK:
                        self._audit_contexts[record.job_id] = ctx_copy
                    wt_meta = pending.get("worktree_meta")
                    if wt_meta is not None:
                        try:
                            with worktree_resource_lock():
                                update_worktree_lease(
                                    wt_meta["lease_id"],
                                    state="running",
                                    expected_states=("creating", "running"),
                                    session_id=record.session_id,
                                )
                        except Exception:  # noqa: BLE001
                            pass
                return record

            self.store.create_job = _bound_create_job  # type: ignore[method-assign]

        def _audited_sup_finalize(
            self,
            *,
            job_id: str,
            result: Any,
            run_error: str | None,
            cancel_event: threading.Event,
            request: Any,
            route_warnings: list[str],
        ) -> None:
            finalize_exc: str | None = None
            try:
                orig_sup_finalize(
                    self,
                    job_id=job_id,
                    result=result,
                    run_error=run_error,
                    cancel_event=cancel_event,
                    request=request,
                    route_warnings=route_warnings,
                )
            except Exception as exc:  # noqa: BLE001
                finalize_exc = str(exc)
                raise
            finally:
                try:
                    with _AUDIT_LOCK:
                        ctx = getattr(self, "_audit_contexts", {}).pop(job_id, None)
                        wt_meta = (ctx or {}).get("worktree_meta")
                        req_cwd_key = normalize_dir_key(str(getattr(request, "cwd", ".")))
                        if wt_meta is None:
                            wt_meta = _WORKTREE_HANDLES_BY_PATH.pop(req_cwd_key, None)
                        else:
                            _WORKTREE_HANDLES_BY_PATH.pop(normalize_dir_key(wt_meta["worktree_path"]), None)

                    if ctx and ctx.get("session_use_token") and ctx.get("session_use_sid"):
                        release_bridge_session_use("agy", ctx["session_use_sid"], ctx["session_use_token"])

                    record = None
                    try:
                        record = self.store.get_job(job_id)
                    except Exception:  # noqa: BLE001
                        record = None

                    raw_status = getattr(record, "status", None)
                    if raw_status is None or raw_status == "running":
                        # Upstream finalize threw before updating store; infer from result/cancel_event
                        was_cancelled = cancel_event.is_set()
                        if result is None:
                            raw_status = "cancelled" if was_cancelled else "failed"
                        elif getattr(result, "exit_code", None) == 0 and getattr(result, "had_upstream_error", False):
                            raw_status = "upstream_error"
                        elif getattr(result, "exit_code", None) == 0:
                            raw_status = "completed"
                        elif was_cancelled:
                            raw_status = "cancelled"
                        else:
                            raw_status = "failed"

                    err_text = (getattr(record, "error", None) if record is not None else None) or run_error or finalize_exc
                    reason_code: str | None = None
                    if raw_status == "completed":
                        audit_status = "completed"
                    elif raw_status == "cancelled":
                        audit_status = "cancelled"
                        reason_code = "cancelled"
                    elif raw_status == "upstream_error":
                        audit_status = "failed"
                        reason_code = "upstream_error"
                    else:
                        timed_out_flag = bool(getattr(result, "timed_out", False)) if result is not None else False
                        err_lower = str(err_text or "").lower()
                        if timed_out_flag or "timed out" in err_lower:
                            audit_status = "timed_out"
                            reason_code = "timeout"
                        else:
                            audit_status = "failed"

                    final_sid = (
                        (getattr(record, "session_id", None) if record is not None else None)
                        or (getattr(result, "session_id", None) if result is not None else None)
                        or getattr(request, "session_id", None)
                    )
                    changed_files, changed_count = _collect_and_update_agy_worktree(
                        wt_meta,
                        status=audit_status,
                        session_id=str(final_sid) if final_sid else None,
                    )

                    req_sid = (ctx or {}).get("requested_sid") or getattr(request, "session_id", None)
                    started_mono = (ctx or {}).get("started_mono")
                    duration = (time.monotonic() - started_mono) if isinstance(started_mono, float) else 0.0
                    orig_cwd = (ctx or {}).get("cwd") or str(getattr(request, "cwd", "."))
                    role_val = (ctx or {}).get("role") or str(getattr(request, "mode", "ask"))
                    model_val = (ctx or {}).get("model") or getattr(request, "model", None)
                    write_flag = bool((ctx or {}).get("write_mode")) or _is_write_request(request) or (wt_meta is not None)

                    if req_sid:
                        session_mode = "continue"
                        session_reused = (audit_status == "completed")
                    else:
                        session_mode = "new" if final_sid else "ephemeral"
                        session_reused = False

                    record_audit_event(
                        invocation_id=(ctx or {}).get("invocation_id") or new_invocation_id("agy"),
                        direction="codex->agy",
                        entrypoint=(ctx or {}).get("entrypoint") or "agy_start",
                        job_id=job_id,
                        role=role_val,
                        cwd=orig_cwd,
                        model=model_val if isinstance(model_val, str) else None,
                        session_mode=session_mode,
                        session_id=str(final_sid) if final_sid else None,
                        session_reused=session_reused,
                        status=audit_status,
                        reason_code=reason_code,
                        duration_sec=duration,
                        write_mode=write_flag,
                        changed_files=changed_files,
                        changed_count=changed_count,
                        error=None if audit_status == "completed" else (str(err_text) if err_text else None),
                        prompt_hint=(ctx or {}).get("prompt_hint") or make_label_hint(str(getattr(request, "prompt", ""))),
                    )
                except Exception:  # noqa: BLE001
                    pass

        agy_supervisor_mod.Supervisor.__init__ = _tight_sup_init  # type: ignore[method-assign]
        agy_supervisor_mod.Supervisor._finalize = _audited_sup_finalize  # type: ignore[method-assign]

        # 2. Shared concurrency pool + recursion guard + worker-thread diff/lease handling for sync calls
        orig_bridge_run = agy_server_mod._bridge_run

        def _guarded_bridge_run(
            request: Any, config: Any, safety: Any,
        ) -> Any:
            started_mono = time.monotonic()
            outer_ctx = _SYNC_TOOL_CTX.get()
            local_managed = outer_ctx is None
            if outer_ctx is not None:
                outer_ctx["bridge_entered"] = True
                active_ctx = outer_ctx
                token = None
            else:
                active_ctx = {
                    "invocation_id": new_invocation_id("agy"),
                    "started_mono": started_mono,
                    "entrypoint": "agy_continue" if getattr(request, "session_id", None) else "agy",
                    "gate_denied": False,
                    "bridge_entered": True,
                    "worktree_meta": None,
                    "changed_files": None,
                    "changed_count": None,
                    "session_use_token": None,
                    "session_use_sid": None,
                }
                token = _SYNC_TOOL_CTX.set(active_ctx)

            resp = None
            try:
                recursion_error = check_recursion_guard()
                if recursion_error:
                    active_ctx["gate_denied"] = True
                    resp = agy_models_mod.BridgeResponse(
                        success=False,
                        error=safety.redact(recursion_error),
                        cwd=safety.redact(str(request.cwd)),
                        adapter=agy_models_mod.AdapterMetadata(),
                    ).touch()
                    return resp

                slots = _SHARED_SLOTS
                if not slots.acquire(blocking=False):
                    active_ctx["gate_denied"] = True
                    resp = agy_models_mod.BridgeResponse(
                        success=False,
                        error=safety.redact(
                            f"concurrency limit reached: max {_SHARED_CAP} concurrent agy jobs "
                            "across sync and async entrypoints (最多同时运行 2 个子 Agent)"
                        ),
                        cwd=safety.redact(str(request.cwd)),
                        adapter=agy_models_mod.AdapterMetadata(),
                    ).touch()
                    return resp
                try:
                    effective_req = request
                    updates: dict[str, Any] = {}
                    if not getattr(effective_req, "sandbox", False):
                        updates["sandbox"] = True
                    if (
                        is_write_enabled()
                        and _is_write_request(effective_req)
                        and getattr(effective_req, "worktree", None) is None
                    ):
                        updates["worktree"] = True
                    if updates:
                        effective_req = effective_req.model_copy(update=updates)
                    resp = orig_bridge_run(effective_req, config, safety)
                    return resp
                finally:
                    slots.release()
            finally:
                # Run blocking git diff, lease transition, and session-use release HERE on the worker thread
                try:
                    if active_ctx.get("session_use_token") and active_ctx.get("session_use_sid"):
                        release_bridge_session_use(
                            "agy",
                            active_ctx["session_use_sid"],
                            active_ctx["session_use_token"],
                        )
                        active_ctx["session_use_token"] = None

                    status, reason_code = _classify_sync_response(
                        resp,
                        gate_denied=bool(active_ctx.get("gate_denied")),
                        rejected_early=False,
                    )
                    req_sid = getattr(request, "session_id", None)
                    resp_sid = getattr(resp, "SESSION_ID", None) if resp is not None else None
                    final_sid = (
                        str(resp_sid).strip() if isinstance(resp_sid, str) and resp_sid.strip() else None
                    ) or req_sid

                    wt_meta = active_ctx.get("worktree_meta")
                    if wt_meta is not None:
                        with _AUDIT_LOCK:
                            _WORKTREE_HANDLES_BY_PATH.pop(normalize_dir_key(wt_meta["worktree_path"]), None)
                        c_files, c_count = _collect_and_update_agy_worktree(
                            wt_meta,
                            status=status,
                            session_id=str(final_sid) if final_sid else None,
                        )
                        active_ctx["changed_files"] = c_files
                        active_ctx["changed_count"] = c_count

                    if local_managed:
                        record_audit_event(
                            invocation_id=active_ctx.get("invocation_id") or new_invocation_id("agy"),
                            direction="codex->agy",
                            entrypoint=str(active_ctx.get("entrypoint") or "agy"),
                            role=str(getattr(request, "mode", "ask")),
                            cwd=str(getattr(request, "cwd", ".")),
                            model=getattr(request, "model", None),
                            session_mode="continue" if req_sid else ("new" if final_sid else "ephemeral"),
                            session_id=str(final_sid) if final_sid else None,
                            session_reused=(status == "completed" and bool(req_sid)),
                            status=status,
                            reason_code=reason_code,
                            duration_sec=time.monotonic() - started_mono,
                            write_mode=_is_write_request(request) or (wt_meta is not None),
                            changed_files=active_ctx.get("changed_files"),
                            changed_count=active_ctx.get("changed_count"),
                            error=None if status == "completed" else (str(getattr(resp, "error", "") or "") or None),
                            prompt_hint=make_label_hint(str(getattr(request, "prompt", ""))),
                        )
                except Exception:  # noqa: BLE001
                    pass
                finally:
                    if local_managed and token is not None:
                        _SYNC_TOOL_CTX.reset(token)

        agy_server_mod._bridge_run = _guarded_bridge_run  # type: ignore[assignment]

        # 3. Fix upstream `agy_doctor` / `_ensure_adapters` ignoring `AGY_BIN`
        orig_agy_init = agy_adapter_mod.AgyPrintBackend.__init__

        def _agy_init_with_env_bin(
            self,
            *,
            bin_override: str | None = None,
            safety: Any = None,
        ) -> None:
            resolved_override = bin_override or os.environ.get("AGY_BIN") or ensure_default_agy_bin()
            orig_agy_init(self, bin_override=resolved_override, safety=safety)

        agy_adapter_mod.AgyPrintBackend.__init__ = _agy_init_with_env_bin  # type: ignore[method-assign]

        def _patched_ensure_adapters(*, force_refresh: bool = False):
            config, safety, _store_, _supervisor_ = agy_server_mod._ensure_state()
            with agy_server_mod._state_lock:
                if force_refresh:
                    agy_server_mod._agy_adapter = None
                    agy_server_mod._gemini_adapter = None
                if agy_server_mod._agy_adapter is None:
                    agy_bin = config.backend.agy_bin or os.environ.get("AGY_BIN") or ensure_default_agy_bin()
                    agy_server_mod._agy_adapter = agy_adapter_mod.AgyPrintBackend(
                        bin_override=agy_bin,
                        safety=safety,
                    )
                if agy_server_mod._gemini_adapter is None:
                    agy_server_mod._gemini_adapter = gemini_adapter_mod.GeminiCliBackend(
                        bin_override=config.backend.gemini_bin or os.environ.get("GEMINI_BIN"),
                        safety=safety,
                    )
                return agy_server_mod._agy_adapter, agy_server_mod._gemini_adapter

        agy_server_mod._ensure_adapters = _patched_ensure_adapters  # type: ignore[assignment]

        # 4. Stamp CROSS_AGENT_DEPTH=1 on every child `agy.exe` process
        orig_build_env = agy_adapter_mod.AgyPrintBackend._build_subprocess_env

        def _patched_build_env(self, request: Any) -> dict[str, str]:
            env = orig_build_env(self, request)
            env[CROSS_AGENT_DEPTH_ENV] = str(next_recursion_depth())
            return env

        agy_adapter_mod.AgyPrintBackend._build_subprocess_env = _patched_build_env  # type: ignore[method-assign]

        # 4b. Phase 2B: record every bridge-created `agy` session_id (never revoking retired tombstones)
        orig_agy_run = agy_adapter_mod.AgyPrintBackend.run

        def _patched_agy_run(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            res = orig_agy_run(self, request, *args, **kwargs)
            sid = getattr(res, "session_id", None)
            if isinstance(sid, str) and sid.strip() and getattr(res, "exit_code", None) == 0:
                record_bridge_session(
                    backend="agy",
                    session_id=sid.strip(),
                    cwd=str(getattr(request, "cwd", ".")),
                    role=str(getattr(request, "mode", "ask")),
                    origin="bridge",
                    label=make_label_hint(str(getattr(request, "prompt", ""))),
                )
            return res

        agy_adapter_mod.AgyPrintBackend.run = _patched_agy_run  # type: ignore[method-assign]

        # 5. Request hardening: always force sandbox=True; default omitted worktree=None to True
        #    while preserving explicit worktree=False so gate_request rejects it explicitly.
        orig_build_request = agy_server_mod._build_request

        def _patched_build_request(payload: dict[str, Any]) -> Any:
            updated = dict(payload)
            updated["sandbox"] = True
            if (
                is_write_enabled()
                and updated.get("mode") == "execute"
                and bool(updated.get("allow_write"))
                and updated.get("worktree") is None
            ):
                updated["worktree"] = True
            return orig_build_request(updated)

        agy_server_mod._build_request = _patched_build_request  # type: ignore[assignment]

        # 6. Command hardening: always --sandbox; --mode plan for read-only, --mode accept-edits for Phase 2A write
        orig_build_command = agy_adapter_mod.AgyPrintBackend.build_command

        def _patched_build_command(self, request: Any, *, log_path: Path | None) -> list[str]:
            effective_req = request
            if not getattr(effective_req, "sandbox", False):
                effective_req = effective_req.model_copy(update={"sandbox": True})
            argv = orig_build_command(self, effective_req, log_path=log_path)
            cap_info = self.detect()
            if cap_info.supports_sandbox and "--sandbox" not in argv:
                argv.append("--sandbox")
            if agy_base_mod.has_flag(cap_info.raw_help or "", "--mode") and "--mode" not in argv:
                target_mode = "accept-edits" if (is_write_enabled() and _is_write_request(effective_req)) else "plan"
                argv.extend(["--mode", target_mode])
            return argv

        agy_adapter_mod.AgyPrintBackend.build_command = _patched_build_command  # type: ignore[method-assign]

        # 7. Recursion guard + Phase 1/2A write gate + Phase 2B atomic Plan A session authorization
        orig_gate_request = agy_safety_mod.SafetyPolicy.gate_request

        def _mark_gate_denied() -> None:
            sync_ctx = _SYNC_TOOL_CTX.get()
            if sync_ctx is not None:
                sync_ctx["gate_denied"] = True
            async_ctx = getattr(_TLS, "async_start_ctx", None)
            if isinstance(async_ctx, dict):
                async_ctx["gate_denied"] = True

        def _patched_gate_request(
            self,
            request: Any,
            *,
            worktree_default: bool,
            is_git_workspace: bool,
            cwd: Path,
        ):
            recursion_error = check_recursion_guard()
            if recursion_error:
                _mark_gate_denied()
                return agy_safety_mod.SafetyDecision(allowed=False, reason=recursion_error)

            acquired_sid: str | None = None
            acquired_token: str | None = None
            req_sid = getattr(request, "session_id", None)
            if isinstance(req_sid, str) and req_sid.strip():
                cleaned_sid = req_sid.strip()
                allowed, tok, deny_reason = authorize_and_acquire_bridge_session(
                    "agy",
                    cleaned_sid,
                    fallback_checker=lambda: _upstream_jobstore_has_session(cleaned_sid, agy_server_mod),
                )
                if not allowed:
                    _mark_gate_denied()
                    return agy_safety_mod.SafetyDecision(
                        allowed=False,
                        reason=(
                            f"Plan A protects Antigravity desktop main conversations: SESSION_ID "
                            f"{cleaned_sid!r} is not an active bridge-owned agy task subsession "
                            f"({deny_reason}). Start a task subsession via agy/agy_start first, "
                            "then resume it with agy_continue."
                        ),
                    )
                acquired_sid = cleaned_sid
                acquired_token = tok

            def _release_if_unattached() -> None:
                if acquired_token and acquired_sid:
                    release_bridge_session_use("agy", acquired_sid, acquired_token)

            wants_write = getattr(request, "mode", None) == "execute" or bool(getattr(request, "allow_write", False))
            if not is_write_enabled() and wants_write:
                _release_if_unattached()
                _mark_gate_denied()
                return agy_safety_mod.SafetyDecision(
                    allowed=False,
                    reason=(
                        "Phase 1 is read-only: execute/allow_write is disabled until Phase 2 "
                        "(git worktree write isolation). Set AGENT_BRIDGE_ENABLE_WRITE=1 when ready."
                    ),
                )

            if is_write_enabled() and _is_write_request(request):
                if getattr(request, "worktree", None) is False:
                    _release_if_unattached()
                    _mark_gate_denied()
                    return agy_safety_mod.SafetyDecision(
                        allowed=False,
                        reason="Phase 2A forbids bare main-checkout writes: worktree=True is mandatory.",
                    )
                repo = get_git_root(cwd)
                if repo is None or not is_git_workspace:
                    _release_if_unattached()
                    _mark_gate_denied()
                    return agy_safety_mod.SafetyDecision(
                        allowed=False,
                        reason=f"Phase 2A execute+allow_write requires a Git repository for worktree isolation: {cwd}",
                    )
                ensure_local_git_exclude(repo, ".agy-mcp/")

            decision = orig_gate_request(
                self,
                request,
                worktree_default=True if is_write_enabled() else worktree_default,
                is_git_workspace=is_git_workspace,
                cwd=cwd,
            )
            if not getattr(decision, "allowed", True):
                _release_if_unattached()
                _mark_gate_denied()
                return decision

            # Bind active-use token to current lifecycle context (or release if direct policy unit call)
            if acquired_token and acquired_sid:
                sync_ctx = _SYNC_TOOL_CTX.get()
                async_ctx = getattr(_TLS, "async_start_ctx", None)
                if sync_ctx is not None:
                    sync_ctx["session_use_token"] = acquired_token
                    sync_ctx["session_use_sid"] = acquired_sid
                elif isinstance(async_ctx, dict):
                    async_ctx["session_use_token"] = acquired_token
                    async_ctx["session_use_sid"] = acquired_sid
                else:
                    release_bridge_session_use("agy", acquired_sid, acquired_token)
            return decision

        agy_safety_mod.SafetyPolicy.gate_request = _patched_gate_request  # type: ignore[method-assign]

        # 8. Wrap MCP tool entrypoints (`agy`, `agy_continue`, `agy_start`) for single-settlement audit
        tool_map = getattr(getattr(agy_server_mod.mcp, "_tool_manager", None), "_tools", None)
        if isinstance(tool_map, dict):
            if "agy" in tool_map and hasattr(tool_map["agy"], "fn"):
                wrapped_agy = _wrap_sync_mcp_tool(tool_map["agy"].fn, entrypoint="agy")
                tool_map["agy"].fn = wrapped_agy
                if hasattr(agy_server_mod, "agy_tool"):
                    agy_server_mod.agy_tool = wrapped_agy
            if "agy_continue" in tool_map and hasattr(tool_map["agy_continue"], "fn"):
                wrapped_cont = _wrap_sync_mcp_tool(tool_map["agy_continue"].fn, entrypoint="agy_continue")
                tool_map["agy_continue"].fn = wrapped_cont
                if hasattr(agy_server_mod, "agy_continue_tool"):
                    agy_server_mod.agy_continue_tool = wrapped_cont
            if "agy_start" in tool_map and hasattr(tool_map["agy_start"], "fn"):
                wrapped_start = _wrap_async_start_tool(tool_map["agy_start"].fn, agy_server_mod)
                tool_map["agy_start"].fn = wrapped_start
                if hasattr(agy_server_mod, "agy_start_tool"):
                    agy_server_mod.agy_start_tool = wrapped_start

        _PATCHED = True

    if agy_server_mod._supervisor is not None:
        agy_server_mod._supervisor._job_slots = _SHARED_SLOTS
        agy_server_mod._supervisor._max_concurrent_jobs = _SHARED_CAP

    removed_tools = _remove_mutating_admin_tools(agy_server_mod.mcp)
    _register_task_sessions_tool(agy_server_mod.mcp)
    return {
        "max_concurrency": cap,
        "write_enabled": is_write_enabled(),
        "agy_bin": ensure_default_agy_bin(),
        "removed_tools": removed_tools,
    }


def main() -> None:
    ensure_default_agy_bin()
    apply_agy_mcp_patches()
    import agy_mcp.server as agy_server_mod

    agy_server_mod.mcp.run()


if __name__ == "__main__":
    main()
