"""SQLite (WAL) call audit log and worktree resource lease store for agent-bridge.

Design highlights:
- Zero external dependencies (Python stdlib `sqlite3` in WAL mode with `busy_timeout=10000`).
- Safe across independent Windows processes (`codex-bridge`, `agy-bridge`, `bridge-gc`, `bridge-dashboard`).
- MCP audit recording uses a bounded in-process queue + background writer thread so slow disk
  I/O never blocks MCP tool responses; `flush_audit_queue()` drains deterministically on exit/tests.
- Primary key `invocation_id` guarantees idempotent single-settlement accounting.
- `prompt_hint` storage is opt-in (`AGENT_BRIDGE_AUDIT_PROMPT_HINT=1`, default OFF) to prevent
  unprefixed secrets from being persisted.
- Worktree leases use repo-scoped unique keys, conditional state transitions (`expected_states`),
  explicit `approved_delete_oid`, and a shared `worktree_resource_lock` across worker/apply/cleanup/GC.
"""

from __future__ import annotations

import atexit
import contextlib
import hashlib
import json
import math
import os
import queue
import secrets
import sqlite3
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent_bridge.guards import (
    cross_process_file_lock,
    get_process_start_signature,
    parse_bool_env,
    redact_sensitive_text,
)
from agent_bridge.sessions import default_registry_path, normalize_dir_key

AUDIT_DB_ENV = "AGENT_BRIDGE_AUDIT_DB"
AUDIT_PROMPT_HINT_ENV = "AGENT_BRIDGE_AUDIT_PROMPT_HINT"
WORKFLOW_RUN_ID_ENV = "AGENT_BRIDGE_WORKFLOW_RUN_ID"
PARENT_INVOCATION_ID_ENV = "AGENT_BRIDGE_PARENT_INVOCATION_ID"

SCHEMA_VERSION = 1
_MAX_CHANGED_FILES_STORED = 50
_MAX_QUEUE_SIZE = 512
_STDERR_WARN_INTERVAL_S = 30.0

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS invocations (
    invocation_id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL DEFAULT 1,
    ts TEXT NOT NULL,
    direction TEXT NOT NULL,
    entrypoint TEXT NOT NULL,
    job_id TEXT,
    role TEXT NOT NULL,
    cwd TEXT NOT NULL,
    model TEXT,
    session_mode TEXT NOT NULL,
    session_id TEXT,
    session_reused INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    reason_code TEXT,
    duration_sec REAL NOT NULL DEFAULT 0.0,
    write_mode INTEGER NOT NULL DEFAULT 0,
    changed_files_json TEXT,
    changed_count INTEGER,
    error TEXT,
    prompt_hint TEXT,
    workflow_run_id TEXT,
    parent_invocation_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_invocations_ts ON invocations (ts DESC);
CREATE INDEX IF NOT EXISTS idx_invocations_dir_ts ON invocations (direction, ts DESC);
CREATE INDEX IF NOT EXISTS idx_invocations_status ON invocations (status);
CREATE INDEX IF NOT EXISTS idx_invocations_session ON invocations (session_id);

CREATE TABLE IF NOT EXISTS worktree_leases (
    lease_id TEXT PRIMARY KEY,
    backend TEXT NOT NULL,
    job_id TEXT,
    repo_root TEXT NOT NULL,
    git_common_dir TEXT NOT NULL,
    worktree_path TEXT NOT NULL,
    container_root TEXT NOT NULL,
    branch TEXT NOT NULL,
    base_commit TEXT NOT NULL,
    approved_delete_oid TEXT,
    patch_sha256 TEXT,
    verified_exit_protocol INTEGER NOT NULL DEFAULT 0,
    patch_path TEXT,
    owner_pid INTEGER NOT NULL,
    owner_start_sig TEXT,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    session_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_leases_state_updated ON worktree_leases (state, updated_at);
CREATE INDEX IF NOT EXISTS idx_leases_worktree_path ON worktree_leases (worktree_path);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_invocation_id(prefix: str = "inv") -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def make_worktree_lease_id(backend: str, git_common_dir: Path | str, resource_tag: str) -> str:
    """Create a collision-free lease key scoped by `(backend, git_common_dir, unique_tag)`."""
    repo_hash = hashlib.sha256(normalize_dir_key(git_common_dir).encode("utf-8")).hexdigest()[:12]
    safe_tag = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in resource_tag)[:48] or "wt"
    return f"{backend}:{repo_hash}:{safe_tag}:{secrets.token_hex(4)}"


def default_audit_db_path() -> Path:
    override = os.environ.get(AUDIT_DB_ENV, "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".agent-bridge" / "audit.db").resolve()


def _protected_state_paths(
    *,
    db_path: Path | None = None,
    registry_path: Path | None = None,
) -> list[Path]:
    """Return all active bridge state/database/lock paths that exports must NEVER overwrite."""
    dbs: list[Path] = []
    for p in (db_path, default_audit_db_path(), (Path.home() / ".agent-bridge" / "audit.db").resolve()):
        if p is not None:
            dbs.append(Path(p).expanduser().resolve())
    regs: list[Path] = []
    for p in (registry_path, default_registry_path(), (Path.home() / ".agent-bridge" / "sessions.json").resolve()):
        if p is not None:
            regs.append(Path(p).expanduser().resolve())

    protected: list[Path] = []
    for db in dbs:
        protected.extend(
            [
                db,
                Path(f"{db}-wal"),
                Path(f"{db}-shm"),
                Path(f"{db}-journal"),
                db.parent / f"{db.name}.init.lock",
                db.parent / f"{db.name}.gc.lock",
                db.parent / f"{db.name}.resource.lock",
            ]
        )
    for reg in regs:
        protected.extend([reg, reg.with_suffix(".lock")])
    return protected


def assert_safe_export_target(
    target_path: Path,
    *,
    db_path: Path | None = None,
    registry_path: Path | None = None,
) -> None:
    """Refuse to export over any bridge SQLite DB, WAL/SHM, session registry, or lock file.

    Checks both case-normalized resolved paths AND `os.path.samefile()` to catch Windows
    case aliases, 8.3 short paths, and NTFS hardlinks.
    """
    resolved_target = Path(target_path).expanduser().resolve()
    target_key = normalize_dir_key(resolved_target)
    target_exists = resolved_target.exists()

    for prot in _protected_state_paths(db_path=db_path, registry_path=registry_path):
        if normalize_dir_key(prot) == target_key:
            raise ValueError(
                f"Refusing to overwrite protected agent-bridge state file: {resolved_target}"
            )
        if target_exists and prot.exists():
            try:
                if os.path.samefile(resolved_target, prot):
                    raise ValueError(
                        f"Refusing to overwrite protected agent-bridge state file (same file/hardlink): {resolved_target}"
                    )
            except OSError as exc:
                raise ValueError(
                    f"Unable to verify export target is distinct from protected state file {prot}: {exc}"
                ) from exc


@contextlib.contextmanager
def worktree_resource_lock(
    db_path: Path | None = None,
    *,
    timeout: float = 10.0,
) -> Iterator[None]:
    """Shared cross-process lock serializing worker lease finalization, apply, cleanup, and GC."""
    target_db = db_path or default_audit_db_path()
    lock_path = target_db.parent / f"{target_db.name}.resource.lock"
    with cross_process_file_lock(lock_path, timeout=timeout):
        yield


_INITIALIZED_DBS: set[str] = set()
_INIT_LOCK = threading.Lock()


def _ensure_schema_initialized(db_path: Path) -> None:
    key = str(db_path.resolve())
    with _INIT_LOCK:
        if key in _INITIALIZED_DBS and db_path.is_file():
            return
        db_path.parent.mkdir(parents=True, exist_ok=True)
        init_lock_path = db_path.parent / f"{db_path.name}.init.lock"
        with cross_process_file_lock(init_lock_path, timeout=10.0):
            conn = sqlite3.connect(str(db_path), timeout=10.0)
            try:
                conn.execute("PRAGMA busy_timeout = 10000;")
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA synchronous = NORMAL;")
                conn.executescript(_SCHEMA_SQL)
                # Forward-compatible migration for older worktree_leases tables
                cols = {row[1] for row in conn.execute("PRAGMA table_info(worktree_leases)").fetchall()}
                if "approved_delete_oid" not in cols:
                    conn.execute("ALTER TABLE worktree_leases ADD COLUMN approved_delete_oid TEXT")
                if "verified_exit_protocol" not in cols:
                    conn.execute("ALTER TABLE worktree_leases ADD COLUMN verified_exit_protocol INTEGER NOT NULL DEFAULT 0")
                if "patch_sha256" not in cols:
                    conn.execute("ALTER TABLE worktree_leases ADD COLUMN patch_sha256 TEXT")
                conn.commit()
            finally:
                conn.close()
        _INITIALIZED_DBS.add(key)


def _connect(db_path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    if not readonly:
        _ensure_schema_initialized(db_path)
    if readonly:
        uri = db_path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    else:
        conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000;")
    return conn


def classify_reason_code(status: str, error: str | None) -> str | None:
    """Derive a stable low-cardinality reason_code from status and error message."""
    if status == "completed":
        return None
    if status == "timed_out":
        return "timeout"
    if status == "cancelled":
        return "cancelled"
    text = (error or "").lower()
    if "recursive delegation" in text or "cross_agent_depth" in text:
        return "recursion_blocked"
    if "concurrency limit" in text or "supervisor busy" in text:
        return "concurrency_limit"
    if "plan a" in text or "not a bridge-owned" in text or "desktop main conversation" in text or "retired by bridge-gc" in text:
        return "plan_a_desktop_protected"
    if "phase 1 is read-only" in text:
        return "phase1_read_only"
    if "worktree=true is mandatory" in text or "bare main-checkout" in text:
        return "worktree_required"
    if "requires a git repository" in text or "not a git repository" in text:
        return "non_git_write"
    if "file scope violation" in text or "forbidden_files" in text or "outside allowed_files" in text:
        return "file_scope_violation"
    if "worktree creation failed" in text or "git worktree" in text:
        return "worktree_error"
    if "upstream error" in text:
        return "upstream_error"
    if "not authenticated" in text:
        return "not_authenticated"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "invalid" in text or "required" in text or "unsupported" in text or "must be" in text:
        return "validation_error"
    if status == "blocked":
        return "blocked"
    if status == "rejected":
        return "rejected"
    return "execution_failed"


def _write_invocation_sync(db_path: Path, row: dict[str, Any]) -> None:
    last_exc: Exception | None = None
    for attempt in range(6):
        conn = _connect(db_path, readonly=False)
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO invocations (
                    invocation_id, schema_version, ts, direction, entrypoint, job_id,
                    role, cwd, model, session_mode, session_id, session_reused,
                    status, reason_code, duration_sec, write_mode,
                    changed_files_json, changed_count, error, prompt_hint,
                    workflow_run_id, parent_invocation_id
                ) VALUES (
                    :invocation_id, :schema_version, :ts, :direction, :entrypoint, :job_id,
                    :role, :cwd, :model, :session_mode, :session_id, :session_reused,
                    :status, :reason_code, :duration_sec, :write_mode,
                    :changed_files_json, :changed_count, :error, :prompt_hint,
                    :workflow_run_id, :parent_invocation_id
                )
                """,
                row,
            )
            conn.commit()
            return
        except sqlite3.OperationalError as exc:
            last_exc = exc
            if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                time.sleep(0.03 * (attempt + 1))
                continue
            raise
        finally:
            conn.close()
    if last_exc is not None:
        raise last_exc


class _AuditWriter:
    """Bounded async writer isolating MCP tool threads from SQLite disk latency."""

    def __init__(self) -> None:
        self._queue: queue.Queue[tuple[Path, dict[str, Any]]] = queue.Queue(maxsize=_MAX_QUEUE_SIZE)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._dropped_count = 0
        self._write_error_count = 0
        self._last_warn_mono = 0.0

    def _warn_rate_limited(self, msg: str) -> None:
        now = time.monotonic()
        if now - self._last_warn_mono >= _STDERR_WARN_INTERVAL_S:
            self._last_warn_mono = now
            print(f"[agent-bridge:audit] {msg}", file=sys.stderr)

    def _ensure_thread(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._thread = threading.Thread(
                target=self._run,
                name="agent-bridge-audit-writer",
                daemon=True,
            )
            self._thread.start()

    def _run(self) -> None:
        while True:
            db_path, row = self._queue.get()
            try:
                _write_invocation_sync(db_path, row)
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    self._write_error_count += 1
                    self._warn_rate_limited(f"write failed for {db_path}: {exc}")
            finally:
                self._queue.task_done()

    def enqueue(self, db_path: Path, row: dict[str, Any]) -> bool:
        self._ensure_thread()
        try:
            self._queue.put_nowait((db_path, row))
            return True
        except queue.Full:
            with self._lock:
                self._dropped_count += 1
                self._warn_rate_limited(
                    f"audit queue full (dropped={self._dropped_count}); skipping event {row.get('invocation_id')}"
                )
            return False

    def flush(self, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + max(0.05, timeout)
        while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        return self._queue.unfinished_tasks == 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "queued": self._queue.qsize(),
                "dropped": self._dropped_count,
                "write_errors": self._write_error_count,
            }


_WRITER = _AuditWriter()
atexit.register(lambda: _WRITER.flush(timeout=1.5))


def flush_audit_queue(timeout: float = 3.0) -> bool:
    """Wait until queued audit events are committed to SQLite."""
    return _WRITER.flush(timeout=timeout)


def get_audit_writer_stats() -> dict[str, int]:
    return _WRITER.stats()


def record_audit_event(
    *,
    direction: str,
    entrypoint: str,
    role: str,
    cwd: str,
    status: str,
    duration_sec: float = 0.0,
    invocation_id: str | None = None,
    job_id: str | None = None,
    model: str | None = None,
    session_mode: str = "ephemeral",
    session_id: str | None = None,
    session_reused: bool = False,
    reason_code: str | None = None,
    write_mode: bool = False,
    changed_files: list[str] | None = None,
    changed_count: int | None = None,
    error: str | None = None,
    prompt_hint: str | None = None,
    workflow_run_id: str | None = None,
    parent_invocation_id: str | None = None,
    db_path: Path | None = None,
    sync: bool = False,
) -> str:
    """Record a single terminal bridge invocation event (sanitized, idempotent)."""
    inv_id = invocation_id or new_invocation_id()
    target_db = db_path or default_audit_db_path()

    # Default OFF to prevent unprefixed secrets from persisting in audit DB.
    store_hint = parse_bool_env(AUDIT_PROMPT_HINT_ENV, default=False)
    safe_hint = redact_sensitive_text(prompt_hint, max_chars=80) if (store_hint and prompt_hint) else ""
    safe_error = redact_sensitive_text(error, max_chars=300) if error else None

    if changed_files is not None:
        trimmed = [redact_sensitive_text(str(p), max_chars=260) for p in changed_files[:_MAX_CHANGED_FILES_STORED]]
        files_json: str | None = json.dumps(trimmed, ensure_ascii=False)
        eff_count: int | None = len(changed_files) if changed_count is None else int(changed_count)
    else:
        files_json = None
        eff_count = changed_count

    eff_reason = reason_code if reason_code is not None else classify_reason_code(status, safe_error)
    wf_id = workflow_run_id or os.environ.get(WORKFLOW_RUN_ID_ENV, "").strip() or None
    parent_id = parent_invocation_id or os.environ.get(PARENT_INVOCATION_ID_ENV, "").strip() or None

    try:
        resolved_cwd = str(Path(cwd).expanduser().resolve()) if cwd else ""
    except OSError:
        resolved_cwd = str(cwd or "")

    row: dict[str, Any] = {
        "invocation_id": inv_id,
        "schema_version": SCHEMA_VERSION,
        "ts": _utc_now(),
        "direction": str(direction),
        "entrypoint": str(entrypoint),
        "job_id": job_id,
        "role": str(role or "unknown"),
        "cwd": resolved_cwd,
        "model": model.strip() if isinstance(model, str) and model.strip() else None,
        "session_mode": str(session_mode or "ephemeral"),
        "session_id": session_id.strip() if isinstance(session_id, str) and session_id.strip() else None,
        "session_reused": 1 if session_reused else 0,
        "status": str(status),
        "reason_code": eff_reason,
        "duration_sec": round(max(0.0, float(duration_sec)), 3),
        "write_mode": 1 if write_mode else 0,
        "changed_files_json": files_json,
        "changed_count": eff_count,
        "error": safe_error,
        "prompt_hint": safe_hint or None,
        "workflow_run_id": wf_id,
        "parent_invocation_id": parent_id,
    }

    if sync:
        try:
            _write_invocation_sync(target_db, row)
        except Exception as exc:  # noqa: BLE001
            print(f"[agent-bridge:audit] sync write failed: {exc}", file=sys.stderr)
    else:
        _WRITER.enqueue(target_db, row)
    return inv_id


# ---------------------------------------------------------------------------
# Worktree Lease Registry (synchronous, ACID via SQLite WAL)
# ---------------------------------------------------------------------------


def register_worktree_lease(
    *,
    lease_id: str,
    backend: str,
    repo_root: Path | str,
    git_common_dir: Path | str,
    worktree_path: Path | str,
    container_root: Path | str,
    branch: str,
    base_commit: str,
    job_id: str | None = None,
    patch_path: Path | str | None = None,
    session_id: str | None = None,
    approved_delete_oid: str | None = None,
    patch_sha256: str | None = None,
    state: str = "creating",
    owner_pid: int | None = None,
    owner_start_sig: str | None = None,
    db_path: Path | None = None,
) -> bool:
    """Insert a fresh worktree ownership lease (never overwrites an existing colliding lease)."""
    target_db = db_path or default_audit_db_path()
    pid = owner_pid if owner_pid is not None else os.getpid()
    sig = owner_start_sig if owner_start_sig is not None else get_process_start_signature(pid)
    now = _utc_now()
    try:
        if patch_sha256 is None and patch_path and state in ("applied", "discarded") and Path(patch_path).is_file():
            patch_sha256 = hashlib.sha256(Path(patch_path).read_bytes()).hexdigest()
        conn = _connect(target_db, readonly=False)
        try:
            conn.execute(
                """
                INSERT INTO worktree_leases (
                    lease_id, backend, job_id, repo_root, git_common_dir,
                    worktree_path, container_root, branch, base_commit,
                    approved_delete_oid, patch_path, patch_sha256, owner_pid, owner_start_sig,
                    state, created_at, updated_at, session_id, verified_exit_protocol
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    lease_id,
                    backend,
                    job_id,
                    str(repo_root),
                    str(git_common_dir),
                    str(worktree_path),
                    str(container_root),
                    branch,
                    base_commit,
                    approved_delete_oid,
                    str(patch_path) if patch_path else None,
                    patch_sha256,
                    int(pid),
                    sig,
                    state,
                    now,
                    now,
                    session_id,
                ),
            )
            conn.commit()
            return True
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        print(f"[agent-bridge:lease] failed to register lease {lease_id}: {exc}", file=sys.stderr)
        return False


def update_worktree_lease(
    lease_id: str,
    *,
    state: str,
    expected_states: tuple[str, ...] | None = None,
    approved_delete_oid: str | None = None,
    patch_sha256: str | None = None,
    patch_path: Path | str | None = None,
    session_id: str | None = None,
    db_path: Path | None = None,
) -> bool:
    """Conditionally update state/approved_delete_oid/patch/session on an existing worktree lease.

    When `expected_states` is supplied, the transition ONLY commits if the current state is in
    `expected_states`, preventing late worker finalization from clobbering `applied` / `cleaned`.
    """
    target_db = db_path or default_audit_db_path()
    now = _utc_now()
    try:
        conn = _connect(target_db, readonly=False)
        try:
            params: list[Any] = [
                state,
                approved_delete_oid,
                patch_sha256,
                str(patch_path) if patch_path else None,
                session_id,
                now,
                lease_id,
            ]
            where_clause = "WHERE lease_id = ?"
            if expected_states:
                placeholders = ",".join("?" for _ in expected_states)
                where_clause += f" AND state IN ({placeholders})"
                params.extend(expected_states)
            cur = conn.execute(
                f"""
                UPDATE worktree_leases
                SET state = ?,
                    approved_delete_oid = COALESCE(?, approved_delete_oid),
                    patch_sha256 = COALESCE(?, patch_sha256),
                    patch_path = COALESCE(?, patch_path),
                    session_id = COALESCE(?, session_id),
                    updated_at = ?
                {where_clause}
                """,
                params,
            )
            conn.commit()
            return (cur.rowcount or 0) > 0
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        print(f"[agent-bridge:lease] failed to update lease {lease_id}: {exc}", file=sys.stderr)
        return False


class LeaseStoreError(RuntimeError):
    """Lease protection could not be read from persistent storage."""


def _read_lease_rows(db_path: Path, sql: str, params: tuple[str, ...]) -> list[dict[str, Any]]:
    try:
        db_path.stat()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise LeaseStoreError(f"cannot inspect lease database: {exc}") from exc
    try:
        with contextlib.closing(_connect(db_path, readonly=True)) as conn:
            cursor = conn.execute(sql, params)
            required = {"lease_id", "backend", "repo_root", "git_common_dir", "worktree_path", "container_root",
                        "branch", "base_commit", "owner_pid", "state", "created_at", "updated_at", "session_id"}
            if not required.issubset(col[0] for col in cursor.description):
                raise LeaseStoreError("incomplete worktree lease schema")
            return [dict(row) for row in cursor]
    except (sqlite3.Error, OSError) as exc:
        raise LeaseStoreError(f"cannot read worktree leases: {exc}") from exc


def get_worktree_lease(lease_id: str, *, db_path: Path | None = None) -> dict[str, Any] | None:
    rows = _read_lease_rows(db_path or default_audit_db_path(),
                            "SELECT * FROM worktree_leases WHERE lease_id = ?", (lease_id,))
    return rows[0] if rows else None


def list_worktree_leases(
    *, states: tuple[str, ...] | None = None, db_path: Path | None = None,
) -> list[dict[str, Any]]:
    where = f" WHERE state IN ({','.join('?' for _ in states)})" if states else ""
    return _read_lease_rows(db_path or default_audit_db_path(),
                            f"SELECT * FROM worktree_leases{where} ORDER BY updated_at DESC", states or ())


def get_active_session_ids_from_leases(db_path: Path | None = None) -> set[str]:
    released = {"awaiting_review", "applied", "discarded", "no_changes", "cancelled", "timed_out", "failed", "blocked"}
    return {
        f"{row['backend']}:{row['session_id']}" for row in list_worktree_leases(db_path=db_path)
        if row.get("session_id") and row["state"] != "cleaned"
        and (row["state"] not in released or not row.get("verified_exit_protocol"))
    }


# ---------------------------------------------------------------------------
# Query, Full-Window SQL Aggregation & Paginated Export helpers
# ---------------------------------------------------------------------------


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    raw_files = d.pop("changed_files_json", None)
    if raw_files is None:
        d["changed_files"] = None
    else:
        try:
            parsed = json.loads(raw_files)
            d["changed_files"] = parsed if isinstance(parsed, list) else None
        except json.JSONDecodeError:
            d["changed_files"] = None
    d["session_reused"] = bool(d.get("session_reused"))
    d["write_mode"] = bool(d.get("write_mode"))
    return d


def query_audit_events(
    *,
    limit: int = 100,
    days: int | None = None,
    direction: str | None = None,
    role: str | None = None,
    status: str | None = None,
    search: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    target_db = db_path or default_audit_db_path()
    if not target_db.is_file():
        return []
    capped_limit = max(1, min(int(limit), 1000))
    clauses: list[str] = []
    params: list[Any] = []
    if days is not None and days > 0:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).isoformat(timespec="seconds")
        clauses.append("ts >= ?")
        params.append(cutoff)
    if direction:
        clauses.append("direction = ?")
        params.append(direction)
    if role:
        clauses.append("role = ?")
        params.append(role)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(cwd LIKE ? OR prompt_hint LIKE ? OR error LIKE ? OR role LIKE ? OR reason_code LIKE ? OR changed_files_json LIKE ?)"
        )
        params.extend([like] * 6)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM invocations {where_sql} ORDER BY ts DESC LIMIT ?"
    params.append(capped_limit)

    try:
        conn = _connect(target_db, readonly=True)
    except sqlite3.Error:
        return []
    try:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_event(r) for r in rows]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def _percentile(ordered_values: list[float], pct: float) -> float:
    if not ordered_values:
        return 0.0
    idx = max(0, min(len(ordered_values) - 1, math.ceil(len(ordered_values) * pct) - 1))
    return round(ordered_values[idx], 2)


def summarize_audit(
    *,
    days: int | None = 30,
    recent_limit: int = 25,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Compute full-window KPIs and breakdowns via SQL (no 1,000-row cap)."""
    target_db = db_path or default_audit_db_path()
    exists = target_db.is_file()
    size_bytes = target_db.stat().st_size if exists else 0

    empty_summary: dict[str, Any] = {
        "db_path": str(target_db),
        "db_exists": exists,
        "db_size_bytes": size_bytes,
        "window_days": days,
        "total_calls": 0,
        "executed_calls": 0,
        "completed_calls": 0,
        "rejected_calls": 0,
        "failed_calls": 0,
        "success_rate_pct": 0.0,
        "reuse_hits": 0,
        "fork_calls": 0,
        "reuse_rate_pct": 0.0,
        "avg_duration_sec": 0.0,
        "p95_duration_sec": 0.0,
        "write_runs": 0,
        "write_changed_collected": 0,
        "write_changed_missing": 0,
        "total_changed_files": 0,
        "by_direction": {},
        "by_status": {},
        "by_role": {},
        "by_entrypoint": {},
        "by_reason_code": {},
        "top_changed_files": [],
        "daily_series": [],
        "known_cwds": [],
        "recent_events": [],
        "writer_stats": get_audit_writer_stats(),
    }
    if not exists:
        return empty_summary

    where_sql = ""
    params: list[Any] = []
    if days is not None and days > 0:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).isoformat(timespec="seconds")
        where_sql = "WHERE ts >= ?"
        params.append(cutoff)

    try:
        conn = _connect(target_db, readonly=True)
    except sqlite3.Error:
        return empty_summary

    try:
        agg = conn.execute(
            f"""
            SELECT
                COUNT(*) AS total_calls,
                SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_calls,
                SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) AS rejected_calls,
                SUM(CASE WHEN status IN ('failed', 'timed_out', 'blocked') THEN 1 ELSE 0 END) AS failed_calls,
                SUM(CASE WHEN session_reused = 1 THEN 1 ELSE 0 END) AS reuse_hits,
                SUM(CASE WHEN session_mode = 'fork' AND status != 'rejected' THEN 1 ELSE 0 END) AS fork_calls,
                AVG(CASE WHEN status != 'rejected' THEN duration_sec END) AS avg_dur,
                SUM(CASE WHEN write_mode = 1 THEN 1 ELSE 0 END) AS write_runs,
                SUM(CASE WHEN write_mode = 1 AND changed_count IS NOT NULL THEN 1 ELSE 0 END) AS write_collected,
                SUM(CASE WHEN write_mode = 1 AND changed_count IS NULL THEN 1 ELSE 0 END) AS write_missing,
                SUM(CASE WHEN write_mode = 1 AND changed_count IS NOT NULL THEN changed_count ELSE 0 END) AS total_changed
            FROM invocations
            {where_sql}
            """,
            params,
        ).fetchone()

        total = int(agg["total_calls"] or 0) if agg else 0
        if total == 0:
            return empty_summary

        completed = int(agg["completed_calls"] or 0)
        rejected = int(agg["rejected_calls"] or 0)
        failed = int(agg["failed_calls"] or 0)
        reuse_hits = int(agg["reuse_hits"] or 0)
        fork_calls = int(agg["fork_calls"] or 0)
        avg_dur = round(float(agg["avg_dur"] or 0.0), 2)
        write_runs = int(agg["write_runs"] or 0)
        write_collected = int(agg["write_collected"] or 0)
        write_missing = int(agg["write_missing"] or 0)
        total_changed = int(agg["total_changed"] or 0)

        executed = max(0, total - rejected)
        success_rate = round((completed / executed) * 100.0, 1) if executed else 0.0
        reuse_rate = round((reuse_hits / executed) * 100.0, 1) if executed else 0.0

        dur_where = f"{where_sql} AND status != 'rejected'" if where_sql else "WHERE status != 'rejected'"
        dur_rows = conn.execute(
            f"SELECT duration_sec FROM invocations {dur_where} ORDER BY duration_sec ASC",
            params,
        ).fetchall()
        p95_dur = _percentile([float(r["duration_sec"] or 0.0) for r in dur_rows], 0.95)

        def _group_counts(col: str, extra_where: str = "", limit_n: int | None = None) -> dict[str, int]:
            w = where_sql
            if extra_where:
                w = f"{w} AND {extra_where}" if w else f"WHERE {extra_where}"
            lim = f"LIMIT {int(limit_n)}" if limit_n else ""
            rows = conn.execute(
                f"SELECT {col} AS k, COUNT(*) AS cnt FROM invocations {w} GROUP BY {col} ORDER BY cnt DESC {lim}",
                params,
            ).fetchall()
            return {str(r["k"]): int(r["cnt"]) for r in rows if r["k"] is not None}

        by_direction = _group_counts("direction")
        by_status = _group_counts("status")
        by_role = _group_counts("role")
        by_entrypoint = _group_counts("entrypoint")
        by_reason = _group_counts("reason_code", extra_where="reason_code IS NOT NULL", limit_n=10)

        day_rows = conn.execute(
            f"""
            SELECT substr(ts, 1, 10) AS day, COUNT(*) AS cnt
            FROM invocations
            {where_sql}
            GROUP BY substr(ts, 1, 10)
            ORDER BY day DESC
            LIMIT 14
            """,
            params,
        ).fetchall()
        daily_series = [{"day": str(r["day"]), "count": int(r["cnt"])} for r in reversed(day_rows) if r["day"]]

        cwd_rows = conn.execute(
            f"SELECT DISTINCT cwd FROM invocations {where_sql} ORDER BY cwd ASC",
            params,
        ).fetchall()
        known_cwds = [str(r["cwd"]) for r in cwd_rows if r["cwd"]]

        file_hits: Counter[str] = Counter()
        files_where = (
            f"{where_sql} AND changed_files_json IS NOT NULL"
            if where_sql
            else "WHERE changed_files_json IS NOT NULL"
        )
        for row in conn.execute(f"SELECT changed_files_json FROM invocations {files_where}", params):
            try:
                parsed = json.loads(row["changed_files_json"])
                if isinstance(parsed, list):
                    for fp in parsed:
                        file_hits[str(fp)] += 1
            except json.JSONDecodeError:
                continue

        rec_rows = conn.execute(
            f"SELECT * FROM invocations {where_sql} ORDER BY ts DESC LIMIT ?",
            [*params, max(1, min(int(recent_limit), 500))],
        ).fetchall()
        recent_events = [_row_to_event(r) for r in rec_rows]

        return {
            "db_path": str(target_db),
            "db_exists": exists,
            "db_size_bytes": size_bytes,
            "window_days": days,
            "total_calls": total,
            "executed_calls": executed,
            "completed_calls": completed,
            "rejected_calls": rejected,
            "failed_calls": failed,
            "success_rate_pct": success_rate,
            "reuse_hits": reuse_hits,
            "fork_calls": fork_calls,
            "reuse_rate_pct": reuse_rate,
            "avg_duration_sec": avg_dur,
            "p95_duration_sec": p95_dur,
            "write_runs": write_runs,
            "write_changed_collected": write_collected,
            "write_changed_missing": write_missing,
            "total_changed_files": total_changed,
            "by_direction": by_direction,
            "by_status": by_status,
            "by_role": by_role,
            "by_entrypoint": by_entrypoint,
            "by_reason_code": by_reason,
            "top_changed_files": [{"file": f, "hits": c} for f, c in file_hits.most_common(12)],
            "daily_series": daily_series,
            "known_cwds": known_cwds,
            "recent_events": recent_events,
            "writer_stats": get_audit_writer_stats(),
        }
    except sqlite3.Error:
        return empty_summary
    finally:
        conn.close()


def export_audit_jsonl(
    output_path: Path,
    *,
    days: int | None = None,
    limit: int | None = None,
    db_path: Path | None = None,
    registry_path: Path | None = None,
) -> int:
    """Stream audit records to UTF-8 JSONL atomically via temp file (refuses to overwrite state files)."""
    target_db = db_path or default_audit_db_path()
    resolved_out = Path(output_path).expanduser().resolve()
    assert_safe_export_target(resolved_out, db_path=target_db, registry_path=registry_path)

    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = resolved_out.parent / f".{resolved_out.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    count = 0
    try:
        if not target_db.is_file():
            with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.flush()
                os.fsync(fh.fileno())
        else:
            where_sql = ""
            params: list[Any] = []
            if days is not None and days > 0:
                cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).isoformat(timespec="seconds")
                where_sql = "WHERE ts >= ?"
                params.append(cutoff)

            conn = _connect(target_db, readonly=True)
            try:
                sql = f"SELECT * FROM invocations {where_sql} ORDER BY ts DESC"
                if limit is not None and limit > 0:
                    sql += " LIMIT ?"
                    params.append(int(limit))
                cur = conn.execute(sql, params)
                with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
                    while True:
                        batch = cur.fetchmany(500)
                        if not batch:
                            break
                        for row in batch:
                            fh.write(json.dumps(_row_to_event(row), ensure_ascii=False) + "\n")
                            count += 1
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                conn.close()
        assert_safe_export_target(resolved_out, db_path=target_db, registry_path=registry_path)
        os.replace(tmp_path, resolved_out)
        return count
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def prune_audit_events(
    *,
    older_than_days: int = 90,
    dry_run: bool = True,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Optional maintenance helper to prune audit rows older than `older_than_days`."""
    target_db = db_path or default_audit_db_path()
    if not target_db.is_file():
        return {"ok": True, "dry_run": dry_run, "candidates": 0, "pruned": 0}
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(older_than_days)))).isoformat(
        timespec="seconds"
    )
    try:
        conn = _connect(target_db, readonly=dry_run)
        try:
            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM invocations WHERE ts < ?",
                (cutoff,),
            ).fetchone()
            candidates = int(count_row["cnt"]) if count_row else 0
            pruned = 0
            if not dry_run and candidates > 0:
                cur = conn.execute("DELETE FROM invocations WHERE ts < ?", (cutoff,))
                conn.commit()
                pruned = int(cur.rowcount or 0)
            return {
                "ok": True,
                "dry_run": dry_run,
                "cutoff": cutoff,
                "candidates": candidates,
                "pruned": pruned,
            }
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"ok": False, "dry_run": dry_run, "error": str(exc), "candidates": 0, "pruned": 0}
