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
   - Requires a verified Agy backend and enforces `--sandbox` and the protected `--mode`.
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
import importlib.metadata
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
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
    redact_sensitive_text,
)
from agent_bridge.owned_process import (
    OwnedProcess,
    ProcessOwnershipError,
    supports_full_tree_ownership,
)
from agent_bridge.sessions import (
    SessionStoreError,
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
    has_reparse_point_in_chain,
    list_worktree_changed_files_readonly,
)

REMOVED_ADMIN_TOOLS: tuple[str, ...] = ("agy_install_skill", "agy_purge")
SUPPORTED_AGY_MCP_VERSION = "0.1.9"

_PATCHED = False
_SHARED_CAP: int = 2
_SHARED_SLOTS: threading.Semaphore = threading.Semaphore(2)

_AUDIT_LOCK = threading.RLock()
_SYNC_TOOL_CTX: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "agent_bridge_agy_sync_ctx",
    default=None,
)
_TLS = threading.local()


@dataclass
class _AgyRunScope:
    job_id: str | None = None
    requested_sid: str | None = None
    session_use_token: str | None = None
    worktree_meta: dict[str, Any] | None = None
    child: _OwnedAgyChild | None = None
    process_exit_verified: bool = True
    interruption: str | None = None
    registration_error: str | None = None


_AGY_RUN_SCOPE: contextvars.ContextVar[_AgyRunScope | None] = contextvars.ContextVar(
    "agent_bridge_agy_run_scope", default=None,
)


def _release_agy_scope_session(scope: _AgyRunScope) -> None:
    if scope.session_use_token and scope.requested_sid:
        release_bridge_session_use(
            "agy", scope.requested_sid, scope.session_use_token,
            uncertain_exit=not scope.process_exit_verified,
        )
        scope.session_use_token = None


def get_shared_slots() -> threading.Semaphore:
    return _SHARED_SLOTS


def ensure_default_agy_bin(env: dict[str, str] | None = None) -> str | None:
    """Resolve AGY_BIN from explicit env, default Windows install path, or PATH fallback."""
    target = os.environ if env is None else env
    explicit = target.get("AGY_BIN", "").strip()
    if explicit:
        return explicit
    local_app_data = target.get("LOCALAPPDATA")
    if local_app_data:
        candidate = Path(local_app_data) / "agy" / "bin" / "agy.exe"
        if candidate.is_file():
            target["AGY_BIN"] = str(candidate)
            return str(candidate)
    path_env = target.get("PATH")
    candidates = ("agy.exe", "agy") if os.name == "nt" else ("agy",)
    for name in candidates:
        found = shutil.which(name, path=path_env)
        if found:
            resolved = str(Path(found).resolve())
            target["AGY_BIN"] = resolved
            return resolved
    return None


class _DevNullSubprocessProxy:
    """Module proxy ensuring `subprocess.run` defaults `stdin=subprocess.DEVNULL`.

    Inside a Windows MCP stdio server, inheriting the open JSON-RPC stdin pipe
    causes child `git` / CLI probe subprocesses to block until timeout.
    """

    def __init__(self, real_module: Any, *, check_help: bool = False) -> None:
        self._real = real_module
        self._check_help = check_help

    def run(self, *args: Any, **kwargs: Any) -> Any:
        if "stdin" not in kwargs and "input" not in kwargs:
            kwargs["stdin"] = self._real.DEVNULL
        # Upstream treats any --help output as evidence, even from a failed probe.
        if self._check_help and args and args[0][-1:] == ["--help"]:
            kwargs["check"] = True
        return self._real.run(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class _OwnedAgyChild:
    """Keep Agy's wait loop, but reap its owned descendants before pipe drains join."""

    def __init__(self, process: Any) -> None:
        self._process = process
        self._checked_after_root_exit = False
        self._verified = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._process, name)

    def verify_tree_exit(self) -> bool:
        if not self._verified:
            try:
                self._verified = self._process.tree_exited() or self._process.terminate_tree()
            except Exception:  # noqa: BLE001 - absence of proof stays false
                self._verified = False
        return self._verified is True

    def poll(self) -> int | None:
        exit_code = self._process.poll()
        if exit_code is not None and not self._checked_after_root_exit:
            self._checked_after_root_exit = True
            self.verify_tree_exit()
        return exit_code

    def close(self) -> None:
        self._process.close_tree()


def _launch_owned_agy_process(*args: Any, **kwargs: Any) -> Any:
    return OwnedProcess(*args, **kwargs)


class _AgySubprocessProxy(_DevNullSubprocessProxy):
    def Popen(self, *args: Any, **kwargs: Any) -> _OwnedAgyChild:
        scope = _AGY_RUN_SCOPE.get()
        if scope is None:
            raise RuntimeError("Agy process launch requires an active execution scope")
        if scope.child is not None:
            raise RuntimeError("Agy execution scope already owns a process")
        try:
            proc = _launch_owned_agy_process(*args, **kwargs)
        except ProcessOwnershipError:
            scope.process_exit_verified = False
            raise
        scope.process_exit_verified = False
        scope.child = _OwnedAgyChild(proc)
        return scope.child


def _is_write_request(request: Any) -> bool:
    return getattr(request, "mode", None) == "execute" and bool(getattr(request, "allow_write", False))


_INTERRUPTED_AGY_RESULTS = {
    "cancelled": ("cancelled", "cancelled", "Agy job cancelled"),
    "timed_out": ("failed", "timeout", "Agy job timed out"),
}
_UNCERTAIN_AGY_EXIT = "Agy process tree exit could not be verified"
_AGY_LEASE_UPDATE_FAILED = "Agy worktree lease could not be safely finalized. The worktree was retained"
_AGY_SETTLEMENT_FAILED = "Agy invocation could not be safely finalized"


def _join_agy_errors(*errors: str | None) -> str | None:
    return ". ".join(error for error in errors if error) or None


def _agy_scope_failure(scope: _AgyRunScope) -> tuple[str | None, str | None]:
    if not scope.process_exit_verified:
        return "uncertain_exit", _UNCERTAIN_AGY_EXIT
    if scope.registration_error:
        return "session_registration_failed", scope.registration_error
    return None, None


def _persist_agy_job(store: Any, record: Any) -> None:
    # On Windows a concurrent status read can briefly prevent atomic replacement of meta.json.
    for attempt in range(5):
        try:
            store.update_job(record)
            return
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in (5, 32) or attempt == 4:
                raise
            time.sleep(0.02 * (attempt + 1))


def _adapter_interruption(result: Any) -> str | None:
    """agy-mcp 0.1.9 exposes interruption on its canonical terminal event."""
    terminal = next((ev for ev in reversed(getattr(result, "events", ())) if ev.type == "result"), None)
    if terminal is None:
        return None
    if terminal.subtype == "cancelled" or terminal.metadata.get("cancelled") is True:
        return "cancelled"
    if terminal.subtype == "wrapper_timeout" or terminal.metadata.get("timed_out") is True:
        return "timed_out"
    return None


def _upstream_jobstore_has_session(session_id: str, agy_server_mod: Any) -> bool:
    """Read-only fallback check invoked ONLY inside `sessions.lock` when registry is healthy & unretired."""
    try:
        store = agy_server_mod._store
        if store is not None:
            for rec in store.list_jobs(limit=None):
                if rec.backend == "agy" and rec.status == "completed" and rec.session_id == session_id:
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
        try:
            sessions = list_bridge_sessions("agy", cwd=cwd, limit=limit)
        except SessionStoreError as exc:
            return {"success": False, "error": redact_sensitive_text(str(exc))}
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
    process_exit_verified: bool,
) -> tuple[list[str] | None, int | None, str | None]:
    """Collect read-only worktree diff (preserving full count) and transition lease under resource lock."""
    if not wt_meta:
        return None, None, None
    wt_path = Path(wt_meta["worktree_path"])
    base_repo = Path(wt_meta["base_repo"])
    branch = str(wt_meta["branch"])
    base_commit = str(wt_meta["base_commit"])
    lease_id = str(wt_meta["lease_id"])

    changed_files: list[str] | None = None
    changed_count: int | None = None
    if process_exit_verified:
        try:
            collected = list_worktree_changed_files_readonly(wt_path, base_commit) if wt_path.is_dir() else None
            if collected is not None:
                changed_files, changed_count = collected
        except (OSError, subprocess.SubprocessError):
            pass

    approved_oid: str | None = None
    if not process_exit_verified:
        lease_state = "uncertain_exit"
    elif status == "completed":
        if changed_count is not None and changed_count > 0:
            lease_state = "awaiting_review"
        elif changed_count == 0:
            try:
                if get_branch_oid(base_repo, branch) == base_commit:
                    approved_oid = base_commit
            except (OSError, subprocess.SubprocessError):
                pass
            lease_state = "no_changes" if approved_oid else "awaiting_review"
        else:
            lease_state = "awaiting_review"
    elif status in ("cancelled", "timed_out", "failed", "blocked"):
        lease_state = status
    else:
        lease_state = "failed"

    updated = False
    try:
        with worktree_resource_lock():
            updated = update_worktree_lease(
                lease_id,
                state=lease_state,
                expected_states=("creating", "running"),
                approved_delete_oid=approved_oid,
                session_id=session_id,
            )
    except Exception:  # noqa: BLE001
        pass
    return changed_files, changed_count, None if updated else _AGY_LEASE_UPDATE_FAILED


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
    if getattr(resp, "status", None) == "cancelled":
        return "cancelled", "cancelled"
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
                    if "final_status" in ctx:
                        status, reason_code = ctx["final_status"], ctx.get("reason_code")
                    else:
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
                    if ctx.get("unpublished_session"):
                        final_sid = None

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
        }
        _TLS.async_start_ctx = pending
        try:
            resp = tool_fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            _TLS.async_start_ctx = None
            try:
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
            bound_job_id = pending.get("bound_job_id")
            sup = getattr(agy_server_mod, "_supervisor", None)
            if bound_job_id and sup is not None and hasattr(sup, "_audit_contexts"):
                with _AUDIT_LOCK:
                    sup._audit_contexts.pop(bound_job_id, None)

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


def _verify_agy_mcp_compatibility(
    *,
    agy_adapter_mod: Any,
    agy_bridge_mod: Any,
    agy_safety_mod: Any,
    agy_server_mod: Any,
    agy_supervisor_mod: Any,
    agy_worktree_mod: Any,
) -> str:
    """Fail closed if installed `agy-mcp` version or required patch hooks do not match."""
    installed_version: str | None = None
    try:
        installed_version = importlib.metadata.version("agy-mcp")
    except importlib.metadata.PackageNotFoundError:
        import agy_mcp

        raw_ver = getattr(agy_mcp, "__version__", None)
        installed_version = str(raw_ver).strip() if raw_ver else None

    if installed_version != SUPPORTED_AGY_MCP_VERSION:
        raise RuntimeError(
            f"Unsupported agy-mcp version {installed_version!r}; "
            f"agent-bridge requires exact agy-mcp=={SUPPORTED_AGY_MCP_VERSION} "
            "to keep runtime safety hooks intact."
        )

    required_targets: tuple[tuple[str, Any, str], ...] = (
        ("agy_mcp.adapters.agy", agy_adapter_mod, "_shutdown_cascade"),
        ("agy_mcp.bridge", agy_bridge_mod, "_select_backend"),
        ("agy_mcp.supervisor.Supervisor", agy_supervisor_mod.Supervisor, "_finalize"),
        ("agy_mcp.supervisor.Supervisor", agy_supervisor_mod.Supervisor, "_start_reserved"),
        ("agy_mcp.supervisor.Supervisor", agy_supervisor_mod.Supervisor, "_run_job"),
        ("agy_mcp.server", agy_server_mod, "_bridge_run"),
        ("agy_mcp.server", agy_server_mod, "_build_request"),
        ("agy_mcp.server", agy_server_mod, "_ensure_adapters"),
        ("agy_mcp.safety.SafetyPolicy", agy_safety_mod.SafetyPolicy, "gate_request"),
        ("agy_mcp.worktree", agy_worktree_mod, "create_worktree"),
    )
    missing = [
        f"{label}.{attr}"
        for label, obj, attr in required_targets
        if not hasattr(obj, attr)
    ]
    if missing:
        raise RuntimeError(
            f"Incompatible agy-mcp=={installed_version} layout; missing required patch target(s): "
            + ", ".join(missing)
        )
    return installed_version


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

    _verify_agy_mcp_compatibility(
        agy_adapter_mod=agy_adapter_mod,
        agy_bridge_mod=agy_bridge_mod,
        agy_safety_mod=agy_safety_mod,
        agy_server_mod=agy_server_mod,
        agy_supervisor_mod=agy_supervisor_mod,
        agy_worktree_mod=agy_worktree_mod,
    )

    cap = max_concurrency if max_concurrency is not None else get_max_concurrency()
    _SHARED_CAP = cap
    _SHARED_SLOTS = threading.Semaphore(cap)
    agy_server_mod._BRIDGE_CONCURRENCY = cap

    if not _PATCHED:
        # 0. Prevent Windows MCP stdio stdin inheritance hangs in upstream git/probe subprocesses
        agy_worktree_mod.subprocess = _DevNullSubprocessProxy(subprocess)  # type: ignore[assignment]
        agy_adapter_mod.subprocess = _AgySubprocessProxy(subprocess, check_help=True)  # type: ignore[assignment]
        orig_shutdown_cascade = agy_adapter_mod._shutdown_cascade

        def _shutdown_owned_agy_child(child: Any, **kwargs: Any) -> int | None:
            if not isinstance(child, _OwnedAgyChild):
                return orig_shutdown_cascade(child, **kwargs)
            child.verify_tree_exit()
            return child.poll()

        agy_adapter_mod._shutdown_cascade = _shutdown_owned_agy_child

        # 0b. Track upstream `create_worktree` calls with collision-free repo-scoped lease keys
        orig_create_worktree = agy_worktree_mod.create_worktree

        def _tracked_create_worktree(cwd: Path, session_id: str, *, base_ref: str = "HEAD") -> Any:
            # Hold shared resource lock across BOTH creation and lease registration so GC
            # cannot race a freshly created worktree on a reused path/ref. Fail closed if
            # lease persistence fails: roll back the new worktree before releasing the lock.
            with worktree_resource_lock():
                scope = _AGY_RUN_SCOPE.get()
                raw_cwd = Path(cwd).expanduser()
                repo = get_git_root(raw_cwd)
                if repo is None:
                    raise agy_worktree_mod.WorktreeError(f"cwd is not a git repository: {cwd}")
                safe_name = agy_worktree_mod._validate_session_name(session_id)
                expected_agy_dir = repo / agy_worktree_mod._WORKTREE_DIR_NAME
                expected_container = expected_agy_dir / agy_worktree_mod._WORKTREE_SUBDIR
                expected_worktree = expected_container / safe_name
                if (
                    has_reparse_point_in_chain(expected_agy_dir, container=repo)
                    or has_reparse_point_in_chain(expected_container, container=repo)
                    or has_reparse_point_in_chain(expected_worktree, container=expected_container)
                ):
                    raise agy_worktree_mod.WorktreeError(
                        f"refusing to create worktree through symlink or reparse point: {expected_worktree}"
                    )
                handle = orig_create_worktree(cwd, session_id, base_ref=base_ref)
                try:
                    if (
                        normalize_dir_key(handle.base_repo) != normalize_dir_key(repo)
                        or normalize_dir_key(handle.path) != normalize_dir_key(expected_worktree)
                        or has_reparse_point_in_chain(handle.path, container=expected_container)
                    ):
                        raise agy_worktree_mod.WorktreeError(
                            f"created worktree escaped expected container: {handle.path}"
                        )
                    base_commit = get_head_commit(handle.path)
                    common_dir = get_git_common_dir(handle.base_repo) or (handle.base_repo / ".git")
                    lease_id = make_worktree_lease_id("agy", common_dir, handle.branch)
                    registered = register_worktree_lease(
                        lease_id=lease_id,
                        backend="agy",
                        repo_root=handle.base_repo,
                        git_common_dir=common_dir,
                        worktree_path=handle.path,
                        container_root=expected_container,
                        branch=handle.branch,
                        base_commit=base_commit,
                        session_id=scope.requested_sid if scope else None,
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

                # Creation is reached only after admission, capability and slot checks.
                # Like the local exclude helper, treat this metadata update as best effort.
                try:
                    ensure_local_git_exclude(handle.base_repo, ".agy-mcp/")
                except (OSError, subprocess.SubprocessError):
                    pass

                meta = {
                    "lease_id": lease_id,
                    "worktree_path": str(handle.path),
                    "branch": handle.branch,
                    "base_repo": str(handle.base_repo),
                    "base_commit": base_commit,
                }
                if scope is not None:
                    scope.worktree_meta = meta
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

        def _require_protected_agy(adapter: Any) -> None:
            if not isinstance(adapter, agy_adapter_mod.AgyPrintBackend):
                raise RuntimeError("only the protected Agy backend is allowed")
            capability = adapter.detect()
            if capability.backend != "agy" or not capability.bin_path or not capability.supports_print:
                raise RuntimeError("Agy backend unavailable or non-interactive mode could not be verified")
            advertised_flags = agy_base_mod.detect_flags(capability.raw_help or "")
            if not capability.supports_sandbox or not {"--sandbox", "--mode"} <= advertised_flags:
                raise RuntimeError("Agy backend must advertise both --sandbox and --mode")

        def _protect_adapter_selection(select_adapter: Any) -> Any:
            def _select(request: Any, config: Any, safety: Any) -> Any:
                try:
                    # Explicit selection disables upstream auto fallback to Gemini.
                    adapter, warnings = select_adapter(request.model_copy(update={"backend": "agy"}), config, safety)
                    if not isinstance(adapter, agy_adapter_mod.AgyPrintBackend):
                        raise RuntimeError("only the protected Agy backend is allowed")
                    adapter.build_command(request, log_path=None)
                except Exception:
                    _mark_gate_denied()
                    raise
                return adapter, warnings

            return _select

        agy_bridge_mod._select_backend = _protect_adapter_selection(agy_bridge_mod._select_backend)

        # 1. Shared concurrency pool + async audit context binding for Supervisor (`agy_start`)
        orig_sup_init = agy_supervisor_mod.Supervisor.__init__
        orig_sup_start_reserved = agy_supervisor_mod.Supervisor._start_reserved
        orig_sup_run_job = agy_supervisor_mod.Supervisor._run_job

        def _scoped_sup_start_reserved(self, request: Any, *, job_id: str) -> Any:
            scope = _AgyRunScope(requested_sid=request.session_id)
            token = _AGY_RUN_SCOPE.set(scope)
            resp = None
            try:
                resp = orig_sup_start_reserved(self, request, job_id=job_id)
                return resp
            finally:
                _AGY_RUN_SCOPE.reset(token)
                if not getattr(resp, "success", False):
                    if scope.job_id:
                        with _AUDIT_LOCK:
                            self._agy_run_scopes.pop(scope.job_id, None)
                    try:
                        if scope.worktree_meta:
                            meta = scope.worktree_meta
                            updated = False
                            try:
                                with worktree_resource_lock():
                                    updated = update_worktree_lease(
                                        meta["lease_id"],
                                        state="failed" if Path(meta["worktree_path"]).exists() else "cleaned",
                                        expected_states=("creating", "running"),
                                    )
                            except Exception:  # noqa: BLE001
                                pass
                            if not updated:
                                if resp is None:
                                    raise RuntimeError(_AGY_LEASE_UPDATE_FAILED)
                                resp.error = _join_agy_errors(resp.error, _AGY_LEASE_UPDATE_FAILED)
                    finally:
                        _release_agy_scope_session(scope)

        def _scoped_sup_run_job(self, job_id: str, *args: Any, **kwargs: Any) -> None:
            with _AUDIT_LOCK:
                scope = self._agy_run_scopes.pop(job_id, None) or _AgyRunScope()
            token = _AGY_RUN_SCOPE.set(scope)
            try:
                orig_sup_run_job(self, job_id, *args, **kwargs)
            finally:
                _AGY_RUN_SCOPE.reset(token)
                _release_agy_scope_session(scope)

        def _tight_sup_init(self, *args: Any, **kwargs: Any) -> None:
            requested = kwargs.get("max_concurrent_jobs")
            effective = _SHARED_CAP if requested is None else min(int(requested), _SHARED_CAP)
            kwargs["max_concurrent_jobs"] = effective
            orig_sup_init(self, *args, **kwargs)
            self._adapter_factory = _protect_adapter_selection(self._adapter_factory)
            self._job_slots = _SHARED_SLOTS
            self._max_concurrent_jobs = _SHARED_CAP
            self._audit_contexts: dict[str, dict[str, Any]] = {}
            self._agy_run_scopes: dict[str, _AgyRunScope] = {}

            orig_create_job = self.store.create_job

            def _bound_create_job(*cj_args: Any, **cj_kwargs: Any) -> Any:
                record = orig_create_job(*cj_args, **cj_kwargs)
                if (scope := _AGY_RUN_SCOPE.get()) is not None:
                    scope.job_id = record.job_id
                    with _AUDIT_LOCK:
                        self._agy_run_scopes[record.job_id] = scope
                pending = getattr(_TLS, "async_start_ctx", None)
                if isinstance(pending, dict):
                    pending["bound_job_id"] = record.job_id
                    ctx_copy = dict(pending)
                    with _AUDIT_LOCK:
                        self._audit_contexts[record.job_id] = ctx_copy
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
            scope = _AGY_RUN_SCOPE.get() or _AgyRunScope()
            with _AUDIT_LOCK:
                ctx = self._audit_contexts.pop(job_id, {})
            wt_meta = scope.worktree_meta

            exit_code = getattr(result, "exit_code", None)
            requested_sid = ctx.get("requested_sid") or request.session_id
            final_sid = getattr(result, "session_id", None) or requested_sid
            lease_sid = final_sid
            status, reason_code, error = "failed", None, run_error
            interruption = scope.interruption or _adapter_interruption(result)
            if interruption:
                status, reason_code, error = _INTERRUPTED_AGY_RESULTS[interruption]
                if not requested_sid:
                    final_sid = None
            elif exit_code == 0 and result.had_upstream_error:
                status, reason_code = "upstream_error", "upstream_error"
                error = error or result.upstream_error_text or agy_supervisor_mod._pick_error_from_events(result.events)
                error = self.safety.redact(error or "upstream error")
            elif exit_code == 0:
                status = "completed"
            elif cancel_event.is_set():
                status, reason_code = "cancelled", "cancelled"
                if not requested_sid:
                    final_sid = None
            elif result is not None:
                error = error or agy_supervisor_mod._pick_error_from_events(result.events) or "non-zero exit"
                if "timed out" in error.lower():
                    reason_code = "timeout"

            if wt_meta and exit_code is not None and scope.child is None:
                scope.process_exit_verified = False
            safety_reason, safety_error = _agy_scope_failure(scope)
            if safety_error:
                if status == "completed":
                    status = "failed"
                reason_code = reason_code or safety_reason
                error = _join_agy_errors(error, safety_error)
                final_sid = None

            audit_status = "timed_out" if reason_code == "timeout" else status
            if audit_status == "upstream_error":
                audit_status = "failed"
            try:
                changed_files, changed_count, lease_error = _collect_and_update_agy_worktree(
                    wt_meta,
                    status=audit_status,
                    session_id=lease_sid,
                    process_exit_verified=scope.process_exit_verified,
                )
            except Exception:  # noqa: BLE001 - leave the lease retained if settlement is interrupted
                changed_files, changed_count, lease_error = None, None, _AGY_LEASE_UPDATE_FAILED
            if lease_error:
                if status == "completed":
                    status = audit_status = "failed"
                reason_code = reason_code or "lease_update_failed"
                error = _join_agy_errors(error, lease_error)

            try:
                record = self.store.get_job(job_id)
                if record is None:
                    self.store.append_event(
                        job_id,
                        agy_models_mod.CanonicalEvent(
                            type="error", subtype="meta_lost",
                            text=f"job meta vanished before finalize: status={status!r}",
                        ),
                    )
                else:
                    # Publish exactly once after safety, session and lease outcomes are known.
                    record.touch(status=status)
                    record.finished_at = record.updated_at
                    record.exit_code = exit_code
                    record.session_id = final_sid
                    record.error = error
                    if result is not None and result.artifacts:
                        record.artifacts = list(result.artifacts)
                    if route_warnings:
                        record.extra.setdefault("route_warnings", list(route_warnings))
                    if reason_code:
                        record.extra["reason_code"] = reason_code
                    if safety_error:
                        record.extra[safety_reason] = safety_error
                    if lease_error:
                        record.extra["lease_update_error"] = lease_error
                    _persist_agy_job(self.store, record)
            except Exception as exc:  # noqa: BLE001
                # The audit records the publication failure even if the job store is unavailable.
                audit_status = "failed"
                reason_code = "job_store_update_failed"
                error = _join_agy_errors(error, self.safety.redact(str(exc)))
            finally:
                try:
                    _release_agy_scope_session(scope)
                finally:
                    try:
                        started_mono = ctx.get("started_mono")
                        record_audit_event(
                            invocation_id=ctx.get("invocation_id") or new_invocation_id("agy"),
                            direction="codex->agy",
                            entrypoint=ctx.get("entrypoint") or "agy_start",
                            job_id=job_id,
                            role=ctx.get("role") or request.mode,
                            cwd=ctx.get("cwd") or str(request.cwd),
                            model=ctx.get("model") or request.model,
                            session_mode="continue" if requested_sid else ("new" if final_sid else "ephemeral"),
                            session_id=final_sid,
                            session_reused=audit_status == "completed" and bool(requested_sid),
                            status=audit_status,
                            reason_code=reason_code,
                            duration_sec=time.monotonic() - started_mono if isinstance(started_mono, float) else 0.0,
                            write_mode=bool(ctx.get("write_mode")) or _is_write_request(request) or wt_meta is not None,
                            changed_files=changed_files,
                            changed_count=changed_count,
                            error=None if audit_status == "completed" else error,
                            prompt_hint=ctx.get("prompt_hint") or make_label_hint(request.prompt),
                        )
                    except Exception:  # noqa: BLE001
                        pass

        agy_supervisor_mod.Supervisor.__init__ = _tight_sup_init  # type: ignore[method-assign]
        agy_supervisor_mod.Supervisor._finalize = _audited_sup_finalize  # type: ignore[method-assign]
        agy_supervisor_mod.Supervisor._start_reserved = _scoped_sup_start_reserved  # type: ignore[method-assign]
        agy_supervisor_mod.Supervisor._run_job = _scoped_sup_run_job  # type: ignore[method-assign]

        orig_result_text = agy_server_mod._result_text_from_events

        def _settled_result_text(events: list[Any], *, status: str, fallback: str | None, safety: Any) -> str:
            public_failures = (
                _UNCERTAIN_AGY_EXIT, _AGY_LEASE_UPDATE_FAILED, "Agy session registration failed",
                "Agy job cancelled", "Agy job timed out",
            )
            if status != "completed" and fallback and any(reason in fallback for reason in public_failures):
                return safety.redact(fallback)
            return orig_result_text(events, status=status, fallback=fallback, safety=safety)

        agy_server_mod._result_text_from_events = _settled_result_text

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
                }
                token = _SYNC_TOOL_CTX.set(active_ctx)

            scope = _AgyRunScope(requested_sid=request.session_id)
            scope_token = _AGY_RUN_SCOPE.set(scope)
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
                    if interruption := scope.interruption:
                        resp.status, _, resp.error = _INTERRUPTED_AGY_RESULTS[interruption]
                        resp.success = False
                        if not getattr(effective_req, "session_id", None):
                            resp.SESSION_ID = ""
                    return resp
                finally:
                    slots.release()
            finally:
                # Run blocking git diff, lease transition, and session-use release HERE on the worker thread
                try:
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
                    lease_sid = final_sid

                    if scope.interruption and not req_sid:
                        final_sid = None
                        active_ctx["unpublished_session"] = True
                        if resp is not None:
                            resp.SESSION_ID = ""

                    wt_meta = scope.worktree_meta
                    if wt_meta and status == "completed" and scope.child is None:
                        scope.process_exit_verified = False
                    safety_reason, safety_error = _agy_scope_failure(scope)
                    if safety_error:
                        if status == "completed":
                            status = "failed"
                        reason_code = reason_code or safety_reason
                        final_sid = None
                        active_ctx["unpublished_session"] = True
                        if resp is not None:
                            resp.SESSION_ID = ""

                    c_files, c_count, lease_error = _collect_and_update_agy_worktree(
                        wt_meta,
                        status=status,
                        session_id=lease_sid,
                        process_exit_verified=scope.process_exit_verified,
                    )
                    if lease_error:
                        if status == "completed":
                            status = "failed"
                        reason_code = reason_code or "lease_update_failed"

                    if resp is not None and (safety_error or lease_error):
                        if resp.success:
                            resp.status = "failed"
                        resp.success = False
                        resp.error = _join_agy_errors(resp.error, safety_error, lease_error)
                    active_ctx["final_status"] = status
                    active_ctx["reason_code"] = reason_code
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
                except Exception:  # noqa: BLE001 - a caller must not observe an unverified success
                    active_ctx["final_status"] = "failed"
                    active_ctx["reason_code"] = "settlement_failed"
                    active_ctx["unpublished_session"] = True
                    if resp is not None:
                        resp.error = _join_agy_errors(
                            resp.error, _AGY_LEASE_UPDATE_FAILED if scope.worktree_meta else _AGY_SETTLEMENT_FAILED,
                        )
                        if resp.success:
                            resp.status = "failed"
                        resp.success = False
                        resp.SESSION_ID = ""
                finally:
                    _AGY_RUN_SCOPE.reset(scope_token)
                    if local_managed and token is not None:
                        _SYNC_TOOL_CTX.reset(token)
                    _release_agy_scope_session(scope)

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

        # 4b. Phase 2B: record sessions only from successful Agy runs.
        orig_agy_run = agy_adapter_mod.AgyPrintBackend.run

        def _patched_agy_run(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            scope = _AGY_RUN_SCOPE.get() or _AgyRunScope()
            scope_token = _AGY_RUN_SCOPE.set(scope)
            try:
                try:
                    res = orig_agy_run(self, request, *args, **kwargs)
                finally:
                    if scope.child is not None:
                        try:
                            scope.process_exit_verified = scope.child.verify_tree_exit()
                        finally:
                            try:
                                scope.child.close()
                            except Exception:  # noqa: BLE001 - do not mask the adapter result
                                pass
                scope.interruption = _adapter_interruption(res)
                if res.exit_code is not None and scope.child is None:
                    scope.process_exit_verified = False
                sid = res.session_id
                if (
                    scope.process_exit_verified and not scope.interruption and res.exit_code == 0
                    and not res.had_upstream_error and isinstance(sid, str) and sid.strip()
                ):
                    try:
                        outcome = record_bridge_session(
                            backend="agy", session_id=sid.strip(), cwd=str(request.cwd), role=request.mode,
                            origin="bridge", label=make_label_hint(request.prompt),
                        )
                        failure = outcome.get("registration_error")
                        if outcome.get("persisted") is not True:
                            scope.registration_error = _join_agy_errors(
                                "Agy session registration failed", self.safety.redact(str(failure)) if failure else None,
                            )
                    except Exception:  # noqa: BLE001 - a failed write cannot publish a resumable ID
                        scope.registration_error = "Agy session registration failed"
                return res
            finally:
                _AGY_RUN_SCOPE.reset(scope_token)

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
            _require_protected_agy(self)
            effective_req = request
            if not getattr(effective_req, "sandbox", False):
                effective_req = effective_req.model_copy(update={"sandbox": True})
            argv = orig_build_command(self, effective_req, log_path=log_path)
            if any(arg == "--mode" or arg.startswith(("--mode=", "--sandbox=")) for arg in argv[1:]):
                raise RuntimeError("Agy command supplied an unexpected sandbox or mode override")
            if "--sandbox" not in argv:
                argv.append("--sandbox")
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
            if request.backend not in ("auto", "agy"):
                _mark_gate_denied()
                return agy_safety_mod.SafetyDecision(
                    allowed=False,
                    reason="only the protected Agy backend is allowed; use backend='agy' or 'auto'",
                )

            wants_write = getattr(request, "mode", None) == "execute" or bool(getattr(request, "allow_write", False))
            if not is_write_enabled() and wants_write:
                _mark_gate_denied()
                return agy_safety_mod.SafetyDecision(
                    allowed=False,
                    reason=(
                        "Phase 1 is read-only: execute/allow_write is disabled until Phase 2 "
                        "(git worktree write isolation). Set AGENT_BRIDGE_ENABLE_WRITE=1 when ready."
                    ),
                )

            if is_write_enabled() and _is_write_request(request):
                if getattr(request, "worktree", None) is not True:
                    _mark_gate_denied()
                    return agy_safety_mod.SafetyDecision(
                        allowed=False,
                        reason="Phase 2A forbids bare main-checkout writes: worktree=True is mandatory.",
                    )
                repo = get_git_root(cwd)
                if repo is None or not is_git_workspace:
                    _mark_gate_denied()
                    return agy_safety_mod.SafetyDecision(
                        allowed=False,
                        reason=f"Phase 2A execute+allow_write requires a Git repository for worktree isolation: {cwd}",
                    )
                if not supports_full_tree_ownership():
                    _mark_gate_denied()
                    return agy_safety_mod.SafetyDecision(
                        allowed=False,
                        reason="Agy worktree writes require full process tree ownership on this platform",
                    )

            decision = orig_gate_request(
                self,
                request,
                worktree_default=True if is_write_enabled() else worktree_default,
                is_git_workspace=is_git_workspace,
                cwd=cwd,
            )
            allowed = getattr(decision, "allowed", None)
            if not isinstance(allowed, bool):
                _mark_gate_denied()
                return agy_safety_mod.SafetyDecision(
                    allowed=False, reason="Agy could not verify the upstream safety policy decision",
                )
            if not allowed:
                _mark_gate_denied()
                return decision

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

            # Bind active-use token to current lifecycle context (or release if direct policy unit call)
            if acquired_token and acquired_sid:
                if (scope := _AGY_RUN_SCOPE.get()) is not None:
                    scope.session_use_token = acquired_token
                    scope.requested_sid = acquired_sid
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
