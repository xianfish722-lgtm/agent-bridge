"""Thin Windows-native MCP server exposing OpenAI Codex CLI (`codex.exe exec --json`) to Antigravity.

- Phase 1 (default, AGENT_BRIDGE_ENABLE_WRITE=0): read-only roles (`explorer`, `web_researcher`,
  `reviewer`), hard concurrency cap <= 2, hard recursion guard, works in Git and non-Git directories.
- Phase 2A (AGENT_BRIDGE_ENABLE_WRITE=1): unlocks `role="worker"` with mandatory isolated sibling
  `git worktree`, optional `allowed_files` / `forbidden_files` scope enforcement, raw binary patch
  capture, and explicit review-then-apply tools (`codex_apply`, `codex_cleanup`). Never auto-commits.
- Phase 2B (Plan A session reuse):
  - `session_mode="ephemeral"` (default): stateless one-shot (`--ephemeral`).
  - `session_mode="new"`: starts a persistent bridge-owned task subsession and returns `session_id`.
  - `session_mode="resume"`: resumes ONLY a bridge-owned task subsession (hard-rejects desktop main chats).
  - `session_mode="fork"`: forks ANY session (including desktop main chats discovered via `codex_sessions`)
    into a fresh bridge-owned child session without mutating or locking the original desktop conversation.
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, TextIO

import anyio
from mcp.server.fastmcp import FastMCP

from agent_bridge.audit import (
    LeaseStoreError,
    get_worktree_lease,
    make_worktree_lease_id,
    new_invocation_id,
    record_audit_event,
    register_worktree_lease,
    update_worktree_lease,
    worktree_resource_lock,
)
from agent_bridge.guards import (
    CROSS_AGENT_DEPTH_ENV,
    build_child_env,
    check_recursion_guard,
    get_max_concurrency,
    is_write_enabled,
)
from agent_bridge.owned_process import OwnedProcess, ProcessOwnershipError, supports_full_tree_ownership
from agent_bridge.sessions import (
    SessionStoreError,
    authorize_and_acquire_bridge_session,
    list_codex_sessions_for_project,
    make_label_hint,
    record_bridge_session,
    release_bridge_session_use,
    validate_session_id,
)
from agent_bridge.worktree import (
    WorktreeError,
    WorktreeInfo,
    apply_patch_to_repo,
    check_file_scope,
    collect_worktree_changes,
    create_isolated_worktree,
    get_git_common_dir,
    get_git_root,
    remove_isolated_worktree,
)

RoleName = Literal["explorer", "web_researcher", "reviewer", "worker"]
SessionMode = Literal["ephemeral", "new", "resume", "fork"]
READ_ONLY_ROLES: frozenset[str] = frozenset({"explorer", "web_researcher", "reviewer"})
VALID_SESSION_MODES: frozenset[str] = frozenset({"ephemeral", "new", "resume", "fork"})

_MAX_EVENTS_KEPT = 200
_MAX_JSONL_LINE_CHARS = 4 * 1024 * 1024
_MAX_STDERR_CHARS = 8_000
_MAX_OUTPUT_CHARS = 32_000
_POLL_SLEEP_S = 0.05
_IO_DRAIN_TIMEOUT_S = 5.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def resolve_native_codex_bin(env: dict[str, str] | None = None) -> str | None:
    """Locate native `codex.exe` directly on Windows to bypass `.cmd` batch shim bugs."""
    source = os.environ if env is None else env
    explicit = source.get("CODEX_BIN", "").strip()
    if explicit and Path(explicit).is_file():
        return str(Path(explicit).resolve())

    if os.name == "nt":
        candidates: list[Path] = []
        appdata = source.get("APPDATA")
        if appdata:
            npm_openai = Path(appdata) / "npm" / "node_modules" / "@openai"
            candidates.extend(
                npm_openai.glob("codex/node_modules/@openai/codex-win32-*/vendor/*/bin/codex.exe")
            )
            candidates.extend(
                npm_openai.glob("codex-win32-*/vendor/*/bin/codex.exe")
            )
        for path in candidates:
            if path.is_file():
                return str(path.resolve())

        which_exe = shutil.which("codex.exe")
        if which_exe:
            return str(Path(which_exe).resolve())

    which_bin = shutil.which("codex")
    return str(Path(which_bin).resolve()) if which_bin else None


def build_role_prompt(
    prompt: str,
    role: str,
    *,
    allowed_files: list[str] | None = None,
    forbidden_files: list[str] | None = None,
) -> str:
    """Prepend concise role framing aligned with the user's subagent conventions."""
    role_guides = {
        "explorer": "你是只读 explorer 子 Agent：调查本地代码、项目结构与问题根因，不得修改文件。",
        "web_researcher": "你是只读 web_researcher 子 Agent：负责技术方案对比、文档调研与只读分析，不得修改文件。",
        "reviewer": "你是只读 reviewer 子 Agent：独立审查代码质量、边界缺陷、并发/安全风险与验证缺口，不得修改文件。",
        "worker": (
            "你是隔离 git worktree 中的 worker 子 Agent：仅在当前 worktree 的分配范围内完成代码修改与必要测试，"
            "严禁执行 git commit / git push / git merge / git reset，严禁修改仓库外文件。"
        ),
    }
    guide = role_guides.get(role, role_guides["reviewer"])
    scope_lines: list[str] = []
    if role == "worker":
        if allowed_files:
            scope_lines.append("允许修改范围（allowed_files）：" + ", ".join(allowed_files))
        if forbidden_files:
            scope_lines.append("禁止修改范围（forbidden_files）：" + ", ".join(forbidden_files))
    scope_block = ("\n" + "\n".join(scope_lines)) if scope_lines else ""
    return (
        f"[Subagent Role: {role}]\n"
        f"{guide}{scope_block}\n"
        "硬性约束：禁止再次委派或调用任何外部 AI Agent；直接给出精炼、可核验的结论与文件路径。\n\n"
        f"{prompt.strip()}\n"
    )


def get_windows_sandbox_mode(env: dict[str, str] | None = None) -> str | None:
    """Return configured Windows sandbox backend for `codex exec` (default: 'elevated')."""
    if os.name != "nt":
        return None
    source = os.environ if env is None else env
    raw = source.get("CODEX_WINDOWS_SANDBOX", "elevated").strip()
    return raw or None


def build_codex_exec_command(
    *,
    codex_bin: str,
    cwd: Path,
    last_message_path: Path,
    sandbox: str = "read-only",
    model: str | None = None,
    windows_sandbox: str | None = None,
    session_mode: SessionMode = "ephemeral",
    session_id: str | None = None,
) -> list[str]:
    """Build exact `codex exec` / `codex exec resume` / `codex exec fork` argv."""
    effective_win_sandbox = windows_sandbox if windows_sandbox is not None else get_windows_sandbox_mode()

    if session_mode in ("resume", "fork"):
        if not session_id:
            raise ValueError(f"session_id is required when session_mode={session_mode!r}")
        # `codex exec resume` and `codex exec fork` do not take `--cd`, `--color`, or `--sandbox`;
        # working directory is enforced via subprocess `cwd`, and sandbox via `-c sandbox_mode=...`.
        argv = [
            codex_bin,
            "exec",
            session_mode,
            "--json",
            "--ignore-user-config",
            "--skip-git-repo-check",
            "-c",
            f'sandbox_mode="{sandbox}"',
            "-o",
            str(last_message_path),
        ]
        if effective_win_sandbox:
            argv.extend(["-c", f'windows.sandbox="{effective_win_sandbox}"'])
        if model and model.strip():
            argv.extend(["--model", model.strip()])
        argv.extend([session_id, "-"])
        return argv

    argv = [
        codex_bin,
        "exec",
        "--json",
    ]
    if session_mode == "ephemeral":
        argv.append("--ephemeral")
    argv.extend(
        [
            "--ignore-user-config",
            "--skip-git-repo-check",
            "--color",
            "never",
            "--sandbox",
            sandbox,
            "--cd",
            str(cwd),
            "--output-last-message",
            str(last_message_path),
        ]
    )
    if effective_win_sandbox:
        argv.extend(["-c", f'windows.sandbox="{effective_win_sandbox}"'])
    if model and model.strip():
        argv.extend(["--model", model.strip()])
    argv.append("-")
    return argv


def parse_codex_jsonl_line(line: str) -> dict[str, Any] | None:
    text = line.strip()
    if not text or not text.startswith("{"):
        return None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _event_error_message(event: dict[str, Any]) -> str | None:
    error = event.get("error")
    nested = error.get("message") if isinstance(error, dict) else error
    for message in (event.get("message"), nested):
        if isinstance(message, str) and message.strip():
            return message.strip()
    return None


@dataclass
class _CodexEventState:
    """Track the execution outcome across the full JSONL stream."""

    thread_id: str | None = None
    fallback_session_id: str | None = None
    output: str = ""
    turn_in_progress: bool = False
    turn_completed: bool = False
    turn_error: str | None = None
    stream_error: str | None = None

    @property
    def session_id(self) -> str | None:
        return self.thread_id or self.fallback_session_id

    @property
    def error(self) -> str | None:
        return self.turn_error or self.stream_error

    def observe_session_id(self, event: dict[str, Any]) -> None:
        thread_id = event.get("thread_id")
        if self.thread_id is None and event.get("type") == "thread.started":
            if isinstance(thread_id, str) and thread_id.strip():
                self.thread_id = thread_id.strip()
        if self.session_id is None:
            for value in (thread_id, event.get("session_id")):
                if isinstance(value, str) and value.strip():
                    self.fallback_session_id = value.strip()
                    break

    def observe(self, event: dict[str, Any]) -> None:
        self.observe_session_id(event)
        event_type = str(event.get("type", ""))
        if event_type == "turn.started":
            self.turn_in_progress = True
            self.turn_completed = False
        elif event_type == "turn.completed":
            self.turn_in_progress = False
            self.turn_completed = True
            # A retry can emit a top-level error before a successful completion.
            self.stream_error = None
        elif event_type == "turn.failed":
            self.turn_in_progress = False
            self.turn_completed = False
            self.turn_error = (
                self.turn_error or _event_error_message(event) or self.stream_error or "codex emitted turn.failed"
            )
        elif event_type == "error":
            self.stream_error = self.stream_error or _event_error_message(event) or "codex emitted an error event"

        if event_type in {"item.started", "item.updated"}:
            return
        item = event.get("item")
        if isinstance(item, dict) and str(item.get("type")) in {"agent_message", "assistant_message", "message"}:
            message = item.get("text")
            if isinstance(message, str) and message.strip():
                self.output = message.strip()
            elif isinstance(item.get("content"), list):
                parts = [
                    str(part["text"])
                    for part in item["content"]
                    if isinstance(part, dict) and part.get("text")
                ]
                if joined := "\n".join(parts).strip():
                    self.output = joined

        message = event.get("text")
        if event_type in {"agent_message", "assistant"} and isinstance(message, str) and message.strip():
            self.output = message.strip()


def extract_session_id_from_events(events: list[dict[str, Any]]) -> str | None:
    """Extract persisted thread/session UUID from Codex `--json` JSONL events."""
    state = _CodexEventState()
    for event in events:
        state.observe_session_id(event)
    return state.session_id


def extract_text_from_events(events: list[dict[str, Any]]) -> tuple[str, str | None]:
    """Extract final assistant text and any reported error from Codex `--json` JSONL events."""
    state = _CodexEventState()
    for event in events:
        state.observe(event)
    return state.output, state.error


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n... ({len(text) - limit} chars omitted) ..."


@dataclass
class CodexJob:
    job_id: str
    role: str
    cwd: str
    model: str | None
    timeout: int
    entrypoint: str = "codex_start"
    invocation_id: str = field(default_factory=lambda: new_invocation_id("codex"))
    session_mode: SessionMode = "ephemeral"
    requested_session_id: str | None = None
    session_id: str | None = None
    session_persisted: bool | None = None
    session_warning: str | None = None
    label_hint: str = ""
    status: str = "running"
    phase: str = "starting"
    started_at: str = field(default_factory=_utc_now)
    finished_at: str | None = None
    exit_code: int | None = None
    output: str = ""
    error: str | None = None
    stderr_tail: str = ""
    events: list[dict[str, Any]] = field(default_factory=list)
    pid: int | None = None
    allowed_files: list[str] = field(default_factory=list)
    forbidden_files: list[str] = field(default_factory=list)
    worktree: WorktreeInfo | None = None
    changed_files: list[str] = field(default_factory=list)
    diff_stat: str = ""
    patch_path: str | None = None
    violated_files: list[str] = field(default_factory=list)
    outside_allowed_files: list[str] = field(default_factory=list)
    worker_made_commits: bool = False
    diff_collected: bool = False
    lease_id: str | None = None
    worktree_settled: bool = False
    session_use_token: str | None = None
    resource_op_active: bool = False
    applied_at: str | None = None
    cleaned_at: str | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)
    thread: threading.Thread | None = field(default=None, repr=False)
    started_mono: float = field(default_factory=time.monotonic, repr=False)

    def to_status_dict(self) -> dict[str, Any]:
        last_event_type = self.events[-1].get("type") if self.events else None
        payload: dict[str, Any] = {
            "success": True,
            "job_id": self.job_id,
            "role": self.role,
            "cwd": self.cwd,
            "model": self.model,
            "session_mode": self.session_mode,
            "session_id": self.session_id if self.session_persisted is not False else None,
            "status": self.status,
            "phase": self.phase,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_sec": round(time.monotonic() - self.started_mono, 2),
            "exit_code": self.exit_code,
            "event_count": len(self.events),
            "last_event_type": last_event_type,
            "error": self.error,
        }
        if self.session_persisted is not None:
            payload["session_persisted"] = self.session_persisted
            payload["session_warning"] = self.session_warning
        if self.worktree is not None:
            payload["worktree_path"] = str(self.worktree.worktree_path)
            payload["worktree_branch"] = self.worktree.branch
        return payload

    def to_result_dict(self, *, include_events: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "success": self.status == "completed",
            "job_id": self.job_id,
            "role": self.role,
            "cwd": self.cwd,
            "session_mode": self.session_mode,
            "session_id": self.session_id if self.session_persisted is not False else None,
            "status": self.status,
            "exit_code": self.exit_code,
            "output": _truncate(self.output, _MAX_OUTPUT_CHARS),
            "error": self.error,
            "stderr_tail": _truncate(self.stderr_tail, _MAX_STDERR_CHARS),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }
        if self.session_persisted is not None:
            payload["session_persisted"] = self.session_persisted
            payload["session_warning"] = self.session_warning
        if self.session_mode == "fork" and self.requested_session_id:
            payload["forked_from"] = self.requested_session_id
        if self.worktree is not None:
            payload["repo_root"] = str(self.worktree.repo_root)
            payload["worktree_path"] = str(self.worktree.worktree_path)
            payload["worktree_branch"] = self.worktree.branch
            payload["changed_files"] = list(self.changed_files)
            payload["diff_stat"] = self.diff_stat
            payload["patch_path"] = self.patch_path
            payload["worker_made_commits"] = self.worker_made_commits
            payload["applied_at"] = self.applied_at
            payload["cleaned_at"] = self.cleaned_at
            if self.violated_files:
                payload["violated_files"] = list(self.violated_files)
            if self.outside_allowed_files:
                payload["outside_allowed_files"] = list(self.outside_allowed_files)
        if include_events:
            payload["events"] = list(self.events)
        return payload


class CodexSupervisor:
    """In-process async supervisor enforcing concurrency <= 2, recursion guard, worktree isolation, and Plan A sessions."""

    def __init__(
        self,
        *,
        max_concurrency: int | None = None,
        codex_bin_resolver=resolve_native_codex_bin,
        command_builder=build_codex_exec_command,
    ) -> None:
        self.max_concurrency = max_concurrency if max_concurrency is not None else get_max_concurrency()
        if self.max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        self._slots = threading.Semaphore(self.max_concurrency)
        self._lock = threading.RLock()
        self._jobs: dict[str, CodexJob] = {}
        self._resolve_bin = codex_bin_resolver
        self._build_cmd = command_builder

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for job in self._jobs.values() if job.status == "running")

    def validate_request(
        self,
        *,
        prompt: str,
        cwd: str,
        role: str,
        timeout: int,
        session_mode: str = "ephemeral",
        session_id: str | None = None,
    ) -> tuple[Path | None, Path | None, str | None, str | None]:
        recursion_error = check_recursion_guard()
        if recursion_error:
            return None, None, None, recursion_error

        if not prompt or not prompt.strip():
            return None, None, None, "prompt is required"

        if session_mode not in VALID_SESSION_MODES:
            return None, None, None, f"Unsupported session_mode: {session_mode!r}"

        if session_mode in ("resume", "fork"):
            sid_err = validate_session_id(session_id or "")
            if sid_err:
                return None, None, None, f"session_mode={session_mode!r}: {sid_err}"
        elif session_id is not None:
            return (
                None,
                None,
                None,
                f"session_id is only accepted when session_mode is 'resume' or 'fork' (got {session_mode!r})",
            )

        if role not in READ_ONLY_ROLES:
            if role == "worker" and not is_write_enabled():
                return (
                    None,
                    None,
                    None,
                    "Phase 1 is read-only: role='worker' is disabled until Phase 2 "
                    "(git worktree write isolation). Use explorer / web_researcher / reviewer.",
                )
            if role != "worker":
                return None, None, None, f"Unsupported role: {role!r}"
            if not supports_full_tree_ownership():
                return None, None, None, "Codex worker mode requires Windows process-tree ownership"

        if timeout < 5 or timeout > 1800:
            return None, None, None, "timeout must be between 5 and 1800 seconds"

        cwd_path = Path(cwd).expanduser().resolve()
        if not cwd_path.is_dir():
            return None, None, None, f"cwd does not exist or is not a directory: {cwd}"

        repo_root: Path | None = None
        if role == "worker":
            repo_root = get_git_root(cwd_path)
            if repo_root is None:
                return (
                    None,
                    None,
                    None,
                    f"role='worker' requires a Git repository for isolated worktree execution: {cwd_path}",
                )

        codex_bin = self._resolve_bin()
        if not codex_bin:
            return None, None, None, "Native codex binary not found; install @openai/codex or set CODEX_BIN."

        return cwd_path, repo_root, codex_bin, None

    def start_job(
        self,
        *,
        prompt: str,
        cwd: str = ".",
        role: RoleName = "reviewer",
        model: str | None = None,
        timeout: int = 300,
        allowed_files: list[str] | None = None,
        forbidden_files: list[str] | None = None,
        session_mode: SessionMode = "ephemeral",
        session_id: str | None = None,
        _entrypoint: str = "codex_start",
    ) -> dict[str, Any]:
        req_started = time.monotonic()
        inv_id = new_invocation_id("codex")
        cleaned_sid = session_id.strip() if isinstance(session_id, str) and session_id.strip() else None
        prompt_hint = make_label_hint(prompt) if isinstance(prompt, str) else ""
        cwd_path, repo_root, codex_bin, err = self.validate_request(
            prompt=prompt,
            cwd=cwd,
            role=role,
            timeout=timeout,
            session_mode=session_mode,
            session_id=cleaned_sid,
        )
        if err or cwd_path is None or codex_bin is None:
            final_err = err or "invalid request"
            record_audit_event(
                invocation_id=inv_id,
                direction="agy->codex",
                entrypoint=_entrypoint,
                role=str(role),
                cwd=str(cwd),
                model=model,
                session_mode=str(session_mode),
                session_id=cleaned_sid,
                session_reused=False,
                status="rejected",
                duration_sec=time.monotonic() - req_started,
                write_mode=(role == "worker"),
                error=final_err,
                prompt_hint=prompt_hint,
            )
            return {"success": False, "error": final_err}

        # Atomically authorize & lock active use for `resume` under `sessions.lock` so concurrent
        # `bridge-gc` cannot retire this session mid-flight (including read-only resumes).
        session_use_token: str | None = None
        if session_mode == "resume" and cleaned_sid:
            allowed, session_use_token, deny_reason = authorize_and_acquire_bridge_session(
                "codex",
                cleaned_sid,
            )
            if not allowed:
                deny_err = (
                    f"Plan A protects desktop main conversations from direct resume: session_id "
                    f"{cleaned_sid!r} rejected ({deny_reason})."
                )
                record_audit_event(
                    invocation_id=inv_id,
                    direction="agy->codex",
                    entrypoint=_entrypoint,
                    role=str(role),
                    cwd=str(cwd_path),
                    model=model,
                    session_mode=str(session_mode),
                    session_id=cleaned_sid,
                    session_reused=False,
                    status="rejected",
                    reason_code="plan_a_desktop_protected",
                    duration_sec=time.monotonic() - req_started,
                    write_mode=(role == "worker"),
                    error=deny_err,
                    prompt_hint=prompt_hint,
                )
                return {"success": False, "error": deny_err}

        if not self._slots.acquire(blocking=False):
            if session_use_token and cleaned_sid:
                release_bridge_session_use("codex", cleaned_sid, session_use_token)
            busy_err = (
                f"concurrency limit reached: max {self.max_concurrency} concurrent Codex "
                "subagent jobs allowed (最多同时运行 2 个子 Agent)"
            )
            record_audit_event(
                invocation_id=inv_id,
                direction="agy->codex",
                entrypoint=_entrypoint,
                role=str(role),
                cwd=str(cwd_path),
                model=model,
                session_mode=str(session_mode),
                session_id=cleaned_sid,
                session_reused=False,
                status="rejected",
                reason_code="concurrency_limit",
                duration_sec=time.monotonic() - req_started,
                write_mode=(role == "worker"),
                error=busy_err,
                prompt_hint=prompt_hint,
            )
            return {
                "success": False,
                "error": busy_err,
            }

        job_id = f"codex_{secrets.token_hex(6)}"
        worktree_info: WorktreeInfo | None = None
        lease_id: str | None = None
        run_cwd = cwd_path

        if role == "worker":
            assert repo_root is not None
            try:
                common_dir = get_git_common_dir(repo_root)
                if common_dir is None:
                    raise WorktreeError("cannot verify Git common directory")
                lease_id = make_worktree_lease_id("codex", common_dir, job_id)
                with worktree_resource_lock():
                    worktree_info = create_isolated_worktree(repo_root, job_id)
                    try:
                        registered = register_worktree_lease(
                            lease_id=lease_id,
                            backend="codex",
                            job_id=job_id,
                            repo_root=worktree_info.repo_root,
                            git_common_dir=common_dir,
                            worktree_path=worktree_info.worktree_path,
                            container_root=worktree_info.worktree_path.parent,
                            branch=worktree_info.branch,
                            base_commit=worktree_info.base_commit,
                            patch_path=worktree_info.patch_path,
                            session_id=cleaned_sid,
                            state="running",
                        )
                        if not registered:
                            raise RuntimeError("register_worktree_lease returned False")
                    except Exception as exc:  # noqa: BLE001
                        rb_ok, rb_msg = remove_isolated_worktree(worktree_info)
                        worktree_info = None
                        suffix = "" if rb_ok else f" (rollback warning: {rb_msg})"
                        raise WorktreeError(
                            f"failed to persist worktree lease (aborted safely): {exc}{suffix}"
                        ) from exc
                try:
                    rel_sub = cwd_path.relative_to(repo_root)
                    candidate_sub = worktree_info.worktree_path / rel_sub
                    run_cwd = candidate_sub if candidate_sub.is_dir() else worktree_info.worktree_path
                except ValueError:
                    run_cwd = worktree_info.worktree_path
            except (WorktreeError, OSError, TimeoutError) as exc:
                self._slots.release()
                if session_use_token and cleaned_sid:
                    release_bridge_session_use("codex", cleaned_sid, session_use_token)
                wt_err = f"worktree creation failed: {exc}"
                record_audit_event(
                    invocation_id=inv_id,
                    direction="agy->codex",
                    entrypoint=_entrypoint,
                    job_id=job_id,
                    role=str(role),
                    cwd=str(cwd_path),
                    model=model,
                    session_mode=str(session_mode),
                    session_id=cleaned_sid,
                    session_reused=False,
                    status="failed",
                    reason_code="worktree_error",
                    duration_sec=time.monotonic() - req_started,
                    write_mode=True,
                    error=wt_err,
                    prompt_hint=prompt_hint,
                )
                return {"success": False, "error": wt_err}

        cleaned_allowed = [item.strip() for item in (allowed_files or []) if item and item.strip()]
        cleaned_forbidden = [item.strip() for item in (forbidden_files or []) if item and item.strip()]

        job = CodexJob(
            job_id=job_id,
            role=role,
            cwd=str(cwd_path),
            model=model,
            timeout=timeout,
            entrypoint=_entrypoint,
            invocation_id=inv_id,
            session_mode=session_mode,
            requested_session_id=cleaned_sid,
            session_id=cleaned_sid if session_mode == "resume" else None,
            label_hint=prompt_hint,
            allowed_files=cleaned_allowed,
            forbidden_files=cleaned_forbidden,
            worktree=worktree_info,
            lease_id=lease_id,
            session_use_token=session_use_token,
            started_mono=req_started,
        )
        with self._lock:
            self._jobs[job_id] = job

        full_prompt = build_role_prompt(
            prompt,
            role,
            allowed_files=cleaned_allowed,
            forbidden_files=cleaned_forbidden,
        )
        sandbox = "read-only" if role in READ_ONLY_ROLES else "workspace-write"
        thread = threading.Thread(
            target=self._run_worker,
            args=(job, codex_bin, run_cwd, full_prompt, sandbox),
            name=f"codex-worker-{job_id}",
            daemon=True,
        )
        job.thread = thread
        try:
            thread.start()
        except RuntimeError as exc:
            self._slots.release()
            if session_use_token and cleaned_sid:
                release_bridge_session_use("codex", cleaned_sid, session_use_token)
            if worktree_info is not None:
                with worktree_resource_lock():
                    clean_ok, _ = remove_isolated_worktree(worktree_info)
                    if lease_id:
                        update_worktree_lease(
                            lease_id,
                            state="cleaned" if clean_ok else "failed",
                            expected_states=("creating", "running"),
                        )
            with self._lock:
                job.status = "failed"
                job.phase = "failed"
                job.error = f"failed to start worker thread: {exc}"
                job.finished_at = _utc_now()
            record_audit_event(
                invocation_id=inv_id,
                direction="agy->codex",
                entrypoint=_entrypoint,
                job_id=job_id,
                role=str(role),
                cwd=str(cwd_path),
                model=model,
                session_mode=str(session_mode),
                session_id=cleaned_sid,
                session_reused=False,
                status="failed",
                duration_sec=time.monotonic() - req_started,
                write_mode=(role == "worker"),
                error=job.error,
                prompt_hint=prompt_hint,
            )
            return {"success": False, "job_id": job_id, "error": job.error}

        return job.to_status_dict()

    def run_sync(
        self,
        *,
        prompt: str,
        cwd: str = ".",
        role: RoleName = "reviewer",
        model: str | None = None,
        timeout: int = 300,
        allowed_files: list[str] | None = None,
        forbidden_files: list[str] | None = None,
        session_mode: SessionMode = "ephemeral",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        started = self.start_job(
            prompt=prompt,
            cwd=cwd,
            role=role,
            model=model,
            timeout=timeout,
            allowed_files=allowed_files,
            forbidden_files=forbidden_files,
            session_mode=session_mode,
            session_id=session_id,
            _entrypoint="codex_ask",
        )
        if not started.get("success"):
            return started
        job_id = started["job_id"]
        job = self._jobs.get(job_id)
        if job and job.thread:
            job.thread.join(timeout=timeout + 15)
        return self.get_result(job_id)

    def get_status(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return {"success": False, "error": f"job_id not found: {job_id!r}"}
            return job.to_status_dict()

    def get_result(self, job_id: str, *, include_events: bool = False) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return {"success": False, "error": f"job_id not found: {job_id!r}"}
            if job.status == "running":
                return {
                    "success": False,
                    "job_id": job_id,
                    "status": "running",
                    "error": "job is still running; poll codex_status until finished",
                }
            return job.to_result_dict(include_events=include_events)

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return {"success": False, "error": f"job_id not found: {job_id!r}"}
            if job.status != "running" or job.phase == "finalizing":
                return {
                    "success": True,
                    "job_id": job_id,
                    "cancelled": False,
                    "status": job.status,
                }
            job.cancel_event.set()
        return {"success": True, "job_id": job_id, "cancelled": True, "status": "cancelling"}

    def apply_job(self, job_id: str, *, cleanup: bool = False) -> dict[str, Any]:
        """Apply a reviewed worker job's patch to the main working tree (never commits)."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return {"success": False, "error": f"job_id not found: {job_id!r}"}
            if job.role != "worker" or job.worktree is None:
                return {"success": False, "job_id": job_id, "error": "job is not a worktree worker run"}
            if job.status == "running":
                return {"success": False, "job_id": job_id, "error": "job is still running"}
            if job.resource_op_active:
                return {
                    "success": False,
                    "job_id": job_id,
                    "error": "another apply or cleanup operation is already in progress for this job",
                }
            if job.status == "blocked":
                return {
                    "success": False,
                    "job_id": job_id,
                    "error": job.error or "cannot apply a blocked worker run (file scope violation)",
                    "violated_files": list(job.violated_files),
                    "outside_allowed_files": list(job.outside_allowed_files),
                }
            if job.status != "completed":
                return {
                    "success": False,
                    "job_id": job_id,
                    "error": f"cannot apply worker run with status={job.status!r}",
                }
            if job.applied_at is not None:
                return {
                    "success": False,
                    "job_id": job_id,
                    "error": f"job was already applied at {job.applied_at}",
                }
            if job.cleaned_at is not None:
                return {
                    "success": False,
                    "job_id": job_id,
                    "error": f"job was already cleaned up at {job.cleaned_at}",
                }
            if not job.patch_path:
                if job.worker_made_commits:
                    return {
                        "success": False,
                        "job_id": job_id,
                        "error": (
                            "worker created commits with no net file diff to apply; inspect the isolated "
                            "worktree/branch manually or call codex_cleanup to discard it"
                        ),
                    }
                return {
                    "success": False,
                    "job_id": job_id,
                    "error": "worker run produced no file changes to apply",
                }
            job.resource_op_active = True
            info = job.worktree
            lease_id = job.lease_id
        result = {"success": False, "job_id": job_id, "applied": False, "cleaned": False}
        try:
            with worktree_resource_lock():
                lease = get_worktree_lease(lease_id) if lease_id else None
                if not job.worktree_settled or not lease or lease["state"] != "awaiting_review":
                    raise LeaseStoreError("apply requires verified process exit and an awaiting_review lease")
                if not info.reviewed_head or lease.get("patch_sha256") != info.reviewed_patch_sha256:
                    raise WorktreeError("reviewed patch identity is missing or inconsistent")
                ok, msg = apply_patch_to_repo(info)
                if not ok:
                    raise WorktreeError(msg)
                with self._lock:
                    job.applied_at = _utc_now()
                result.update(applied=True, applied_at=job.applied_at, repo_root=str(info.repo_root),
                              changed_files=list(job.changed_files), message=msg)
                if not update_worktree_lease(lease_id, state="applied", expected_states=("awaiting_review",),
                                             approved_delete_oid=info.reviewed_head):
                    raise LeaseStoreError("patch applied but applied lease state could not be persisted")
                if cleanup:
                    ok, detail = remove_isolated_worktree(info)
                    result["cleanup_detail"] = detail
                    if not ok:
                        raise WorktreeError(detail)
                    with self._lock:
                        job.cleaned_at = _utc_now()
                    result["cleaned"] = True
                    if not update_worktree_lease(lease_id, state="cleaned", expected_states=("applied",)):
                        raise LeaseStoreError("resources removed but cleaned lease state could not be persisted")
                result["success"] = True
        except (LeaseStoreError, WorktreeError, OSError) as exc:
            result["error"] = str(exc)
        finally:
            with self._lock:
                job.resource_op_active = False
        return result

    def cleanup_job(self, job_id: str) -> dict[str, Any]:
        """Remove a worker job's isolated worktree, temporary branch, and patch artifact."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return {"success": False, "error": f"job_id not found: {job_id!r}"}
            if job.status == "running":
                return {
                    "success": False,
                    "job_id": job_id,
                    "error": "job is still running; call codex_cancel first",
                }
            if job.resource_op_active:
                return {
                    "success": False,
                    "job_id": job_id,
                    "error": "another apply or cleanup operation is already in progress for this job",
                }
            if job.worktree is None:
                return {
                    "success": True,
                    "job_id": job_id,
                    "cleaned": False,
                    "message": "job has no worktree to clean up",
                }
            job.resource_op_active = True
            worktree_info = job.worktree
            lease_id = job.lease_id

        try:
            with worktree_resource_lock():
                lease = get_worktree_lease(lease_id) if lease_id else None
                state = lease.get("state") if lease else None
                if state == "cleaned" or job.cleaned_at is not None:
                    return {"success": state == "cleaned", "job_id": job_id, "cleaned": False,
                            "message": "resources already removed", "lease_state": state}
                if not job.worktree_settled or state not in {
                    "awaiting_review", "applied", "discarded", "no_changes",
                    "failed", "cancelled", "timed_out", "blocked",
                }:
                    raise LeaseStoreError(f"lease missing, unreadable, or protected: state={state!r}")
                ok, detail = remove_isolated_worktree(worktree_info)
                if not ok:
                    raise WorktreeError(detail)
                with self._lock:
                    job.cleaned_at = _utc_now()
                persisted = update_worktree_lease(lease_id, state="cleaned", expected_states=(state,))
                return {"success": persisted, "job_id": job_id, "cleaned": True, "message": detail,
                        "error": None if persisted else "resources removed but cannot persist cleaned lease state"}
        except (OSError, WorktreeError, LeaseStoreError) as exc:
            return {"success": False, "job_id": job_id, "cleaned": job.cleaned_at is not None, "error": str(exc)}
        finally:
            with self._lock:
                job.resource_op_active = False

    def _run_worker(
        self,
        job: CodexJob,
        codex_bin: str,
        run_cwd: Path,
        full_prompt: str,
        sandbox: str,
    ) -> None:
        event_state = _CodexEventState()
        exit_code: int | None = None
        raw_stdout = ""
        raw_stderr = ""
        final_output = ""
        io_errors: list[str] = []
        oversized_json_event = False
        io_finished = threading.Event()
        cancelled = False
        timed_out = False
        process_exit_verified = True
        term_status = "failed"
        command_error: str | None = None
        scope_block_error: str | None = None
        session_persisted: bool | None = None
        session_warning: str | None = None

        def read_stdout(stream: TextIO) -> None:
            nonlocal raw_stdout, oversized_json_event
            max_line = _MAX_JSONL_LINE_CHARS
            with stream:
                while not io_finished.is_set():
                    line = stream.readline(max_line + 1)
                    if not line:
                        break
                    if len(line) > max_line:
                        oversized_json = line.lstrip().startswith("{")
                        while not line.endswith("\n") and not io_finished.is_set():
                            line = stream.readline(max_line + 1)
                            if not line:
                                break
                        if oversized_json:
                            with self._lock:
                                oversized_json_event = True
                        continue
                    parsed = parse_codex_jsonl_line(line)
                    with self._lock:
                        if io_finished.is_set():
                            break
                        if parsed is None:
                            remaining = _MAX_OUTPUT_CHARS - len(raw_stdout)
                            if remaining > 0 and not line.lstrip().startswith("{"):
                                raw_stdout += line[:remaining]
                            continue
                        event_state.observe(parsed)
                        if len(job.events) < _MAX_EVENTS_KEPT:
                            job.events.append(parsed)
                        if event_state.session_id is not None:
                            job.session_id = event_state.session_id

        def read_stderr(stream: TextIO) -> None:
            nonlocal raw_stderr
            with stream:
                while not io_finished.is_set():
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    with self._lock:
                        raw_stderr = (raw_stderr + chunk)[-_MAX_STDERR_CHARS:]

        def write_stdin(stream: TextIO) -> None:
            try:
                with stream:
                    stream.write(full_prompt)
            except BrokenPipeError:
                pass
            except OSError as exc:
                if exc.errno not in (errno.EPIPE, errno.EINVAL):
                    raise

        def transfer_pipe(name: str, stream: TextIO, transfer: Callable[[TextIO], None]) -> None:
            try:
                transfer(stream)
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    io_errors.append(f"codex {name} transfer failed: {exc}")

        try:
            with tempfile.TemporaryDirectory(prefix="codex-bridge-") as tmp_dir:
                last_msg_path = Path(tmp_dir) / "last_message.txt"
                cmd_kwargs: dict[str, Any] = {
                    "codex_bin": codex_bin,
                    "cwd": run_cwd,
                    "last_message_path": last_msg_path,
                    "sandbox": sandbox,
                    "model": job.model,
                }
                if self._build_cmd is build_codex_exec_command:
                    cmd_kwargs["session_mode"] = job.session_mode
                    cmd_kwargs["session_id"] = job.requested_session_id
                argv = self._build_cmd(**cmd_kwargs)
                child_env = build_child_env()
                with self._lock:
                    job.phase = "running"

                if job.cancel_event.is_set():
                    cancelled = True
                else:
                    deadline = time.monotonic() + job.timeout
                    proc = OwnedProcess(
                        argv,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        cwd=str(run_cwd),
                        env=child_env,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                    )
                    process_exit_verified = False
                    transfers: list[threading.Thread] = []
                    pipes = (
                        ("stdout", proc.stdout, read_stdout),
                        ("stderr", proc.stderr, read_stderr),
                        ("stdin", proc.stdin, write_stdin),
                    )
                    try:
                        with self._lock:
                            job.pid = proc.pid

                        for name, stream, transfer in pipes:
                            assert stream is not None
                            thread = threading.Thread(
                                target=transfer_pipe, args=(name, stream, transfer), daemon=True,
                            )
                            thread.start()
                            transfers.append(thread)

                        while proc.poll() is None:
                            if job.cancel_event.is_set():
                                cancelled = True
                                break
                            if time.monotonic() >= deadline:
                                timed_out = True
                                break
                            job.cancel_event.wait(min(_POLL_SLEEP_S, max(0, deadline - time.monotonic())))
                    finally:
                        try:
                            # The root can exit while a descendant still holds the pipes or writes the worktree.
                            process_exit_verified = proc.terminate_tree()
                            exit_code = proc.poll()
                        finally:
                            proc.close_tree()
                            for _, stream, _ in pipes[len(transfers):]:
                                if stream is not None:
                                    with suppress(OSError):
                                        stream.close()
                            io_deadline = time.monotonic() + _IO_DRAIN_TIMEOUT_S
                            for thread in transfers:
                                thread.join(timeout=max(0, io_deadline - time.monotonic()))
                            with self._lock:
                                io_finished.set()
                                if any(thread.is_alive() for thread in transfers):
                                    io_errors.append("codex pipes did not close after process cleanup")

                file_output = ""
                if last_msg_path.is_file():
                    try:
                        file_output = last_msg_path.read_text(encoding="utf-8", errors="replace").strip()
                    except OSError:
                        pass

                with self._lock:
                    final_output = file_output or event_state.output or (raw_stdout.strip() if not job.events else "")
                    command_error = event_state.error or (io_errors[0] if io_errors else None)
                    stderr = raw_stderr.strip()

                if command_error is None:
                    if exit_code != 0:
                        command_error = stderr[-1000:] or f"codex exited with code {exit_code}"
                    elif event_state.turn_in_progress:
                        command_error = "codex exited without a terminal turn event"
                    elif oversized_json_event and not (event_state.turn_completed and final_output):
                        command_error = "codex emitted a JSONL event exceeding the size limit"
                    elif not final_output:
                        command_error = "codex returned no assistant output"

                if (
                    job.worktree is not None
                    and process_exit_verified
                    and not cancelled
                    and not job.cancel_event.is_set()
                    and not timed_out
                ):
                    with self._lock:
                        job.phase = "collecting-diff"
                    diff_info = collect_worktree_changes(job.worktree)
                    violated, outside = check_file_scope(
                        diff_info.changed_files,
                        allowed_files=job.allowed_files,
                        forbidden_files=job.forbidden_files,
                    )
                    with self._lock:
                        job.changed_files = diff_info.changed_files
                        job.diff_stat = diff_info.diff_stat
                        job.patch_path = str(diff_info.patch_path) if diff_info.patch_path else None
                        job.worker_made_commits = diff_info.worker_made_commits
                        job.violated_files = violated
                        job.outside_allowed_files = outside
                        job.diff_collected = True
                    if violated or outside:
                        parts: list[str] = []
                        if violated:
                            parts.append(f"modified forbidden_files: {', '.join(violated)}")
                        if outside:
                            parts.append(f"modified files outside allowed_files: {', '.join(outside)}")
                        scope_block_error = "Worker file scope violation — " + "; ".join(parts)

        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, ProcessOwnershipError):
                process_exit_verified = False
            command_error = str(exc)

        with self._lock:
            job.phase = "finalizing"
            cancelled = cancelled or job.cancel_event.is_set()

        term_error = command_error
        if cancelled:
            term_status = "cancelled"
            term_error = "job cancelled"
        elif timed_out:
            term_status = "timed_out"
            term_error = f"codex timed out after {job.timeout}s"
        elif scope_block_error:
            term_status = "blocked"
            term_error = scope_block_error
        elif command_error is None and process_exit_verified:
            term_status = "completed"

        if not process_exit_verified:
            message = "codex process tree exit could not be verified"
            term_error = f"{term_error}. {message}" if term_error else message

        worktree_settled = False
        if job.worktree is not None and job.lease_id:
            approved_oid: str | None = None
            if not process_exit_verified:
                lease_state = "uncertain_exit"
            elif term_status == "completed":
                has_unreviewed_commits = bool(
                    job.worker_made_commits
                    or (job.worktree.reviewed_head and job.worktree.reviewed_head != job.worktree.base_commit)
                )
                if job.patch_path or has_unreviewed_commits:
                    lease_state = "awaiting_review"
                    approved_oid = None
                else:
                    lease_state = "no_changes"
                    approved_oid = job.worktree.reviewed_head or job.worktree.base_commit
            else:
                lease_state = term_status

            try:
                with worktree_resource_lock():
                    lease_updated = update_worktree_lease(
                        job.lease_id,
                        state=lease_state,
                        expected_states=("creating", "running"),
                        approved_delete_oid=approved_oid,
                        patch_path=job.patch_path,
                        patch_sha256=job.worktree.reviewed_patch_sha256,
                        session_id=job.session_id,
                    )
            except Exception:  # noqa: BLE001
                lease_updated = False
            worktree_settled = lease_updated and process_exit_verified
            if not lease_updated:
                message = "worktree lease could not be finalized; apply and cleanup are blocked"
                term_error = f"{term_error}. {message}" if term_error else message
                if term_status == "completed":
                    term_status = "failed"

        if term_status == "completed" and job.session_mode in ("new", "resume", "fork"):
            session_persisted = False
            if job.session_id:
                try:
                    registration = record_bridge_session(
                        backend="codex",
                        session_id=job.session_id,
                        cwd=job.cwd,
                        role=job.role,
                        origin="bridge_fork" if job.session_mode == "fork" else "bridge",
                        source_session_id=job.requested_session_id if job.session_mode == "fork" else None,
                        label=job.label_hint,
                    )
                    session_persisted = registration["persisted"] is True
                    if not session_persisted:
                        session_warning = registration.get("registration_error") or "session registration failed"
                except Exception as exc:  # noqa: BLE001
                    session_warning = f"session registration failed: {exc}"
            else:
                session_warning = "codex did not report a session ID; the session cannot be resumed"

        try:
            with self._lock:
                job.exit_code = exit_code
                job.stderr_tail = raw_stderr.strip()
                job.output = final_output
                job.worktree_settled = worktree_settled
                job.session_persisted = session_persisted
                job.session_warning = session_warning
                job.status = term_status
                job.phase = term_status
                job.error = term_error
                job.finished_at = _utc_now()

            record_audit_event(
                invocation_id=job.invocation_id,
                direction="agy->codex",
                entrypoint=job.entrypoint,
                job_id=job.job_id,
                role=job.role,
                cwd=job.cwd,
                model=job.model,
                session_mode=job.session_mode,
                session_id=job.session_id,
                session_reused=(job.session_mode == "resume" and term_status == "completed"),
                status=term_status,
                duration_sec=time.monotonic() - job.started_mono,
                write_mode=(job.role == "worker"),
                changed_files=list(job.changed_files) if job.diff_collected else None,
                changed_count=len(job.changed_files) if job.diff_collected else None,
                error=term_error,
                prompt_hint=job.label_hint,
            )
        finally:
            self._slots.release()
            if job.session_use_token and job.requested_session_id:
                release_bridge_session_use("codex", job.requested_session_id, job.session_use_token,
                                           uncertain_exit=not process_exit_verified)


_supervisor: CodexSupervisor | None = None
_sup_lock = threading.Lock()


def get_supervisor() -> CodexSupervisor:
    global _supervisor
    with _sup_lock:
        if _supervisor is None:
            _supervisor = CodexSupervisor()
        return _supervisor


mcp = FastMCP(
    name="codex-bridge",
    instructions=(
        "Thin Windows-native Codex CLI subagent bridge for Antigravity. "
        "Supports read-only roles (explorer, web_researcher, reviewer) in any directory, "
        "Phase 2A worker role (when AGENT_BRIDGE_ENABLE_WRITE=1) in an isolated Git worktree "
        "with review-before-apply (codex_apply / codex_cleanup), and Phase 2B Plan A session reuse "
        "(session_mode='new'/'resume' for bridge task subsessions, session_mode='fork' for desktop chats, "
        "plus codex_sessions to list project sessions). Hard concurrency cap <= 2 and blocks recursion."
    ),
)


@mcp.tool(
    name="codex_doctor",
    description="Check native codex.exe path, version, recursion guard state, write mode, and concurrency limit.",
)
def codex_doctor_tool() -> dict[str, Any]:
    codex_bin = resolve_native_codex_bin()
    version = None
    probe_error = None
    if codex_bin:
        try:
            proc = subprocess.run(
                [codex_bin, "--version"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            version = (proc.stdout or proc.stderr).strip() or None
            if proc.returncode != 0:
                probe_error = f"codex --version exited {proc.returncode}"
        except OSError as exc:
            probe_error = str(exc)
    else:
        probe_error = "native codex.exe not found"

    sup = get_supervisor()
    return {
        "success": codex_bin is not None and probe_error is None,
        "codex_bin": codex_bin,
        "is_native_exe": bool(codex_bin and codex_bin.lower().endswith(".exe")),
        "version": version,
        "max_concurrency": sup.max_concurrency,
        "active_jobs": sup.active_count(),
        "write_enabled": is_write_enabled(),
        "windows_sandbox": get_windows_sandbox_mode(),
        "recursion_blocked": check_recursion_guard() is not None,
        "recursion_depth_env": os.environ.get(CROSS_AGENT_DEPTH_ENV, "0"),
        "error": probe_error,
    }


@mcp.tool(
    name="codex_ask",
    description=(
        "Run a synchronous Codex subagent query. Plan A session modes: 'ephemeral' (default one-shot), "
        "'new' (start reusable bridge task subsession), 'resume' (continue bridge-owned task subsession only), "
        "'fork' (safely borrow context from any desktop or bridge session into a new child without mutating original)."
    ),
)
async def codex_ask_tool(
    prompt: str,
    cwd: str = ".",
    role: RoleName = "reviewer",
    model: str | None = None,
    timeout: int = 300,
    allowed_files: list[str] | None = None,
    forbidden_files: list[str] | None = None,
    session_mode: SessionMode = "ephemeral",
    session_id: str | None = None,
) -> dict[str, Any]:
    sup = get_supervisor()
    return await anyio.to_thread.run_sync(
        lambda: sup.run_sync(
            prompt=prompt,
            cwd=cwd,
            role=role,
            model=model,
            timeout=timeout,
            allowed_files=allowed_files,
            forbidden_files=forbidden_files,
            session_mode=session_mode,
            session_id=session_id,
        )
    )


@mcp.tool(
    name="codex_start",
    description=(
        "Start an async Codex subagent job in the background and immediately return job_id. "
        "Supports Plan A session_mode ('ephemeral' | 'new' | 'resume' | 'fork') and Phase 2A worktree worker."
    ),
)
def codex_start_tool(
    prompt: str,
    cwd: str = ".",
    role: RoleName = "reviewer",
    model: str | None = None,
    timeout: int = 600,
    allowed_files: list[str] | None = None,
    forbidden_files: list[str] | None = None,
    session_mode: SessionMode = "ephemeral",
    session_id: str | None = None,
) -> dict[str, Any]:
    return get_supervisor().start_job(
        prompt=prompt,
        cwd=cwd,
        role=role,
        model=model,
        timeout=timeout,
        allowed_files=allowed_files,
        forbidden_files=forbidden_files,
        session_mode=session_mode,
        session_id=session_id,
    )


@mcp.tool(
    name="codex_status",
    description="Check status and progress of a Codex subagent job started with codex_start.",
)
def codex_status_tool(job_id: str) -> dict[str, Any]:
    return get_supervisor().get_status(job_id)


@mcp.tool(
    name="codex_result",
    description="Fetch final assistant output, session_id, diff summary, patch path, and diagnostics for a finished job.",
)
def codex_result_tool(job_id: str, include_events: bool = False) -> dict[str, Any]:
    return get_supervisor().get_result(job_id, include_events=include_events)


@mcp.tool(
    name="codex_cancel",
    description="Cancel a running Codex subagent job and terminate its Windows process tree.",
)
def codex_cancel_tool(job_id: str) -> dict[str, Any]:
    return get_supervisor().cancel_job(job_id)


@mcp.tool(
    name="codex_apply",
    description=(
        "Apply a reviewed, completed worker job's patch to the main working tree after `git apply --check`. "
        "Never commits or pushes. Pass cleanup=true to also remove the temporary worktree after applying."
    ),
)
def codex_apply_tool(job_id: str, cleanup: bool = False) -> dict[str, Any]:
    return get_supervisor().apply_job(job_id, cleanup=cleanup)


@mcp.tool(
    name="codex_cleanup",
    description="Remove a finished worker job's isolated Git worktree, temporary branch, and patch file.",
)
def codex_cleanup_tool(job_id: str) -> dict[str, Any]:
    return get_supervisor().cleanup_job(job_id)


@mcp.tool(
    name="codex_sessions",
    description=(
        "List Codex sessions filtered by project `cwd`. Bridge-owned task subsessions allow 'resume' and 'fork'; "
        "Codex Desktop main conversations are listed as fork-only (Plan A protects desktop chats from direct resume)."
    ),
)
def codex_sessions_tool(
    cwd: str | None = None,
    include_desktop: bool = True,
    limit: int = 20,
) -> dict[str, Any]:
    if limit < 1 or limit > 100:
        return {"success": False, "error": "limit must be between 1 and 100"}
    try:
        sessions = list_codex_sessions_for_project(cwd=cwd, include_desktop=include_desktop, limit=limit)
    except SessionStoreError as exc:
        return {"success": False, "error": str(exc)}
    return {
        "success": True,
        "cwd_filter": cwd,
        "count": len(sessions),
        "sessions": sessions,
    }


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
