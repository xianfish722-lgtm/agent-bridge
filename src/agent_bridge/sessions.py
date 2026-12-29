"""Plan A session registry and project-scoped session discovery for agent-bridge.

Design invariants (Plan A):
- Bridge-owned task subsessions (`origin="bridge"` or `"bridge_fork"`) may be resumed or forked.
- Desktop main conversations (`origin="desktop"`) discovered under `~/.codex/sessions` are
  STRICTLY fork-only (`allowed_modes=["fork"]`) and NEVER directly resumed.
- All authorization, active-use marking, read-modify-write, and GC operations on `sessions.json`
  share a single OS-level sidecar file lock (`sessions.lock`) + unique atomic temp file (`fsync`
  + `os.replace`). Corrupt or unreadable registries fail closed (never overwritten, never fallback).
- GC-retired sessions are recorded in `retired` tombstones; normal writebacks never un-retire a
  tombstoned session, and GC never retires any session with a live `active_uses` lease (including
  read-only resumes with no worktree).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from agent_bridge.guards import (
    cross_process_file_lock,
    get_process_start_signature,
    is_process_alive,
    redact_sensitive_text,
)

SESSION_STORE_ENV = "AGENT_BRIDGE_SESSION_STORE"
CODEX_HOME_ENV = "CODEX_HOME"

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_INTERNAL_CODEX_TITLES = frozenset({"Guardian review"})
_MAX_ROLLOUT_FILES_SCAN = 200
_REGISTRY_LOCK = threading.RLock()
_LOCAL_UNCERTAIN_SESSIONS: set[tuple[str, str]] = set()
_REPLACE_RETRIES = 6

RegistryState = Literal["missing", "ok", "corrupt", "unreadable"]


class SessionRegistryError(RuntimeError):
    """Raised when `sessions.json` is corrupt or unreadable and must not be clobbered."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_iso_dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_session_id(session_id: str) -> str | None:
    """Return error string if `session_id` is unsafe/malformed, else None."""
    if not isinstance(session_id, str) or not session_id.strip():
        return "session_id is required"
    cleaned = session_id.strip()
    if not _SESSION_ID_RE.fullmatch(cleaned):
        return (
            "invalid session_id format: must start with alphanumeric and match "
            "^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$"
        )
    return None


def normalize_dir_key(path_str: str | Path) -> str:
    """Normalize directory path for cross-call matching (case-insensitive on Windows)."""
    try:
        resolved = str(Path(path_str).expanduser().resolve())
    except OSError:
        resolved = str(path_str)
    cleaned = resolved.replace("\\", "/").rstrip("/")
    return cleaned.lower() if os.name == "nt" else cleaned


def cwd_matches(session_cwd: str | None, filter_cwd: str | None) -> bool:
    """Match exact directory or ancestor/descendant within the same project tree."""
    if not filter_cwd:
        return True
    if not session_cwd:
        return False
    sess_key = normalize_dir_key(session_cwd)
    filt_key = normalize_dir_key(filter_cwd)
    return (
        sess_key == filt_key
        or sess_key.startswith(f"{filt_key}/")
        or filt_key.startswith(f"{sess_key}/")
    )


def default_registry_path() -> Path:
    override = os.environ.get(SESSION_STORE_ENV, "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".agent-bridge" / "sessions.json").resolve()


def _lock_path_for(registry_path: Path) -> Path:
    return registry_path.with_suffix(".lock")


def _registry_key(backend: str, session_id: str) -> str:
    return f"{backend}:{session_id}"


def _clean_active_uses(raw: Any) -> dict[str, dict[str, dict[str, Any]]]:
    if not isinstance(raw, dict):
        return {}
    cleaned: dict[str, dict[str, dict[str, Any]]] = {}
    for key, tokens in raw.items():
        if not isinstance(tokens, dict):
            continue
        live_tokens: dict[str, dict[str, Any]] = {}
        for tok, meta in tokens.items():
            if not isinstance(meta, dict):
                continue
            pid = meta.get("pid")
            sig = meta.get("sig")
            if isinstance(pid, int) and pid > 0:
                alive = is_process_alive(pid, sig if isinstance(sig, str) else None)
                if alive is False:
                    if not meta.get("requires_verified_exit"):
                        continue
                    meta = {**meta, "uncertain_exit": True}
            live_tokens[str(tok)] = dict(meta)
        if live_tokens:
            cleaned[str(key)] = live_tokens
    return cleaned


def _read_registry_payload_unlocked(
    path: Path,
) -> tuple[
    RegistryState,
    dict[str, dict[str, Any]],
    dict[str, str],
    dict[str, dict[str, dict[str, Any]]],
    str | None,
]:
    """Read registry distinguishing `missing`, `ok`, `corrupt`, and `unreadable`."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return "missing", {}, {}, {}, None
    except UnicodeDecodeError as exc:
        return "corrupt", {}, {}, {}, f"invalid UTF-8 in registry: {exc}"
    except OSError as exc:
        return "unreadable", {}, {}, {}, f"failed to read registry: {exc}"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return "corrupt", {}, {}, {}, f"invalid JSON in registry: {exc}"
    if not isinstance(data, dict):
        return "corrupt", {}, {}, {}, "registry root JSON value is not an object"
    entries = data.get("sessions")
    if not isinstance(entries, dict):
        return "corrupt", {}, {}, {}, "registry 'sessions' field is missing or not an object"
    if any(not isinstance(v, dict) for v in entries.values()):
        return "corrupt", {}, {}, {}, "invalid entry in session registry"
    clean_entries = dict(entries)
    if "retired" in data:
        retired_raw = data["retired"]
        if not isinstance(retired_raw, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in retired_raw.items()
        ):
            return "corrupt", {}, {}, {}, "registry 'retired' field must be an object mapping strings to strings"
        retired = dict(retired_raw)
    else:
        retired = {}
    if "active_uses" in data and not isinstance(data["active_uses"], dict):
        return "corrupt", {}, {}, {}, "registry 'active_uses' field must be an object"
    for tokens in data.get("active_uses", {}).values():
        if not isinstance(tokens, dict) or any(
            not isinstance(meta, dict) or type(meta.get("pid")) is not int or meta["pid"] <= 0
            for meta in tokens.values()
        ):
            return "corrupt", {}, {}, {}, "invalid active session protection record"
    active_uses = _clean_active_uses(data.get("active_uses"))
    return "ok", clean_entries, retired, active_uses, None


def _write_registry_payload_unlocked(
    path: Path,
    entries: dict[str, dict[str, Any]],
    retired: dict[str, str],
    active_uses: dict[str, dict[str, dict[str, Any]]] | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    payload: dict[str, Any] = {"version": 1, "sessions": entries}
    if retired:
        payload["retired"] = retired
    if active_uses:
        payload["active_uses"] = active_uses
    encoded = json.dumps(payload, ensure_ascii=False, indent=2)
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        last_err: OSError | None = None
        for attempt in range(_REPLACE_RETRIES):
            try:
                os.replace(tmp_path, path)
                return
            except OSError as exc:
                last_err = exc
                if attempt + 1 < _REPLACE_RETRIES:
                    time.sleep(0.02 * (attempt + 1))
        if last_err is not None:
            raise last_err
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def make_label_hint(prompt: str, max_chars: int = 72) -> str:
    """Produce a secret-redacted, single-line short label for session indexing."""
    return redact_sensitive_text(prompt, max_chars=max_chars)


def inspect_session_registry(registry_path: Path | None = None) -> dict[str, Any]:
    """Read-only diagnostic summary of `sessions.json` for `doctor` and `bridge-gc`."""
    path = registry_path or default_registry_path()
    try:
        with _REGISTRY_LOCK, cross_process_file_lock(_lock_path_for(path), timeout=5.0):
            state, entries, retired, active_uses, error = _read_registry_payload_unlocked(path)
    except (OSError, TimeoutError) as exc:
        return {
            "path": str(path),
            "state": "unreadable",
            "error": str(exc),
            "total": 0,
            "by_backend": {},
            "retired_count": 0,
            "active_uses_count": 0,
            "known_cwds": [],
        }

    by_backend: dict[str, int] = {}
    cwds: set[str] = set()
    for item in entries.values():
        b = str(item.get("backend") or "unknown")
        by_backend[b] = by_backend.get(b, 0) + 1
        cwd_val = item.get("cwd")
        if isinstance(cwd_val, str) and cwd_val.strip():
            cwds.add(cwd_val.strip())
    return {
        "path": str(path),
        "state": state,
        "error": error,
        "total": len(entries),
        "by_backend": by_backend,
        "retired_count": len(retired),
        "active_uses_count": len(active_uses),
        "known_cwds": sorted(cwds),
    }


def authorize_and_acquire_bridge_session(
    backend: str,
    session_id: str,
    *,
    fallback_checker: Callable[[], bool] | None = None,
    registry_path: Path | None = None,
) -> tuple[bool, str | None, str | None]:
    """Atomically authorize `(backend, session_id)` and register an active-use lease under `sessions.lock`.

    Returns `(authorized, lease_token, deny_reason)`.
    - Fails closed if the registry is corrupt or unreadable (never invokes `fallback_checker`).
    - Denies tombstoned (`retired`) sessions unconditionally.
    - When authorized, persists a live PID-bound token in `active_uses` before releasing the lock
      so concurrent `bridge-gc` cannot retire the session mid-flight (including read-only resumes).
    """
    path = registry_path or default_registry_path()
    key = _registry_key(backend, session_id)
    local_key = (normalize_dir_key(path), key)
    try:
        with _REGISTRY_LOCK:
            if local_key in _LOCAL_UNCERTAIN_SESSIONS:
                return False, None, "a previous use has unverified process exit"
            with cross_process_file_lock(_lock_path_for(path), timeout=10.0):
                state, entries, retired, active_uses, error = _read_registry_payload_unlocked(path)
                if state in ("corrupt", "unreadable"):
                    return False, None, f"session registry {state}: {error}"
                if key in retired:
                    return False, None, "session was retired by bridge-gc"
                if any(meta.get("uncertain_exit") for meta in active_uses.get(key, {}).values()):
                    return False, None, "a previous use has unverified process exit"
                if active_uses.get(key):
                    return False, None, "session is already in active use"
                allowed = key in entries
                if not allowed and fallback_checker is not None:
                    try:
                        allowed = bool(fallback_checker())
                    except Exception:  # noqa: BLE001
                        allowed = False
                if not allowed:
                    return False, None, "not_authorized"

                token = secrets.token_hex(8)
                pid = os.getpid()
                active_uses.setdefault(key, {})[token] = {
                    "pid": pid,
                    "sig": get_process_start_signature(pid),
                    "ts": _utc_now(),
                    "requires_verified_exit": True,
                }
                _write_registry_payload_unlocked(path, entries, retired, active_uses)
                return True, token, None
    except (OSError, TimeoutError) as exc:
        return False, None, f"failed to lock session registry: {exc}"


def release_bridge_session_use(
    backend: str,
    session_id: str,
    lease_token: str | None,
    *,
    uncertain_exit: bool = False,
    registry_path: Path | None = None,
) -> bool:
    """Release an active-use lease acquired by `authorize_and_acquire_bridge_session`."""
    if not lease_token:
        return True
    path = registry_path or default_registry_path()
    key = _registry_key(backend, session_id)
    local_key = (normalize_dir_key(path), key)

    def _record_local_uncertain() -> None:
        if uncertain_exit:
            with _REGISTRY_LOCK:
                _LOCAL_UNCERTAIN_SESSIONS.add(local_key)

    try:
        with _REGISTRY_LOCK, cross_process_file_lock(_lock_path_for(path), timeout=10.0):
            state, entries, retired, active_uses, _err = _read_registry_payload_unlocked(path)
            if state != "ok":
                _record_local_uncertain()
                if uncertain_exit:
                    print(
                        f"[agent-bridge] warning: failed to mark uncertain_exit for {key} (registry {state})",
                        file=sys.stderr,
                    )
                return False
            bucket = active_uses.get(key)
            if not isinstance(bucket, dict) or lease_token not in bucket:
                _record_local_uncertain()
                return False
            if uncertain_exit:
                bucket[lease_token]["uncertain_exit"] = True
            else:
                bucket.pop(lease_token, None)
            if not bucket:
                active_uses.pop(key, None)
            _write_registry_payload_unlocked(path, entries, retired, active_uses)
            return True
    except (OSError, TimeoutError) as exc:
        _record_local_uncertain()
        print(
            f"[agent-bridge] warning: failed to update active session lease for {key}: {exc}",
            file=sys.stderr,
        )
        return False


def record_bridge_session(
    *,
    backend: str,
    session_id: str,
    cwd: str,
    role: str = "reviewer",
    origin: str = "bridge",
    source_session_id: str | None = None,
    label: str | None = None,
    allow_unretire: bool = False,
    registry_path: Path | None = None,
) -> dict[str, Any]:
    """Create or update a bridge-owned session entry under a cross-process lock.

    By default (`allow_unretire=False`), late writebacks will NEVER revoke a `retired` tombstone.
    """
    path = registry_path or default_registry_path()
    now = _utc_now()
    key = _registry_key(backend, session_id)
    safe_label = redact_sensitive_text(label, max_chars=72) if label else ""
    try:
        resolved_cwd = str(Path(cwd).expanduser().resolve())
    except OSError:
        resolved_cwd = str(cwd)

    fallback_entry = {
        "session_id": session_id,
        "backend": backend,
        "origin": origin,
        "source_session_id": source_session_id,
        "cwd": resolved_cwd,
        "role": role,
        "label": safe_label,
        "created_at": now,
        "updated_at": now,
        "turn_count": 1,
    }
    try:
        with _REGISTRY_LOCK, cross_process_file_lock(_lock_path_for(path), timeout=10.0):
            state, entries, retired, active_uses, error = _read_registry_payload_unlocked(path)
            if state in ("corrupt", "unreadable"):
                print(
                    f"[agent-bridge] refusing to overwrite {state} session registry {path}: {error}",
                    file=sys.stderr,
                )
                return {**fallback_entry, "persisted": False, "registration_error": error or state}
            if key in retired:
                if not allow_unretire:
                    return {**fallback_entry, "persisted": False, "registration_error": "session was retired"}
                retired.pop(key, None)
            existing = entries.get(key)
            if existing:
                existing["updated_at"] = now
                existing["cwd"] = resolved_cwd
                existing["role"] = role or existing.get("role", "reviewer")
                existing["turn_count"] = int(existing.get("turn_count", 1)) + 1
                if safe_label and not existing.get("label"):
                    existing["label"] = safe_label
                entry = existing
            else:
                entry = dict(fallback_entry)
                entries[key] = entry
            _write_registry_payload_unlocked(path, entries, retired, active_uses)
            return {**entry, "persisted": True, "registration_error": None}
    except (OSError, TimeoutError) as exc:
        print(
            f"[agent-bridge] warning: failed to persist session registry {path}: {exc}",
            file=sys.stderr,
        )
        return {**fallback_entry, "persisted": False, "registration_error": str(exc)}


class SessionStoreError(RuntimeError):
    """Session ownership could not be determined from persistent storage."""


def get_bridge_session(
    backend: str,
    session_id: str,
    *,
    registry_path: Path | None = None,
) -> dict[str, Any] | None:
    path = registry_path or default_registry_path()
    try:
        with _REGISTRY_LOCK, cross_process_file_lock(_lock_path_for(path), timeout=5.0):
            state, entries, _retired, _active, err = _read_registry_payload_unlocked(path)
            if state not in ("ok", "missing"):
                raise SessionStoreError(f"session registry {state}: {err}")
            found = entries.get(_registry_key(backend, session_id))
            return dict(found) if isinstance(found, dict) else None
    except OSError as exc:
        raise SessionStoreError(f"session registry unreadable: {exc}") from exc


def is_bridge_session(
    backend: str,
    session_id: str,
    *,
    registry_path: Path | None = None,
) -> bool:
    return get_bridge_session(backend, session_id, registry_path=registry_path) is not None


def is_retired_bridge_session(
    backend: str,
    session_id: str,
    *,
    registry_path: Path | None = None,
) -> bool:
    """Return True if `session_id` was previously a bridge session pruned by GC."""
    path = registry_path or default_registry_path()
    try:
        with _REGISTRY_LOCK, cross_process_file_lock(_lock_path_for(path), timeout=5.0):
            state, _entries, retired, _active, err = _read_registry_payload_unlocked(path)
            if state not in ("ok", "missing"):
                raise SessionStoreError(f"session registry {state}: {err}")
            return _registry_key(backend, session_id) in retired
    except OSError as exc:
        raise SessionStoreError(f"session registry unreadable: {exc}") from exc


def list_bridge_sessions(
    backend: str,
    *,
    cwd: str | None = None,
    limit: int = 20,
    registry_path: Path | None = None,
) -> list[dict[str, Any]]:
    path = registry_path or default_registry_path()
    try:
        with _REGISTRY_LOCK, cross_process_file_lock(_lock_path_for(path), timeout=5.0):
            state, entries, _retired, _active, err = _read_registry_payload_unlocked(path)
            if state not in ("ok", "missing"):
                raise SessionStoreError(f"session registry {state}: {err}")
    except OSError as exc:
        raise SessionStoreError(f"session registry unreadable: {exc}") from exc
    results: list[dict[str, Any]] = []
    for item in entries.values():
        if not isinstance(item, dict) or item.get("backend") != backend:
            continue
        if not cwd_matches(item.get("cwd"), cwd):
            continue
        row = dict(item)
        row["allowed_modes"] = ["resume", "fork"] if backend == "codex" else ["continue"]
        results.append(row)
    results.sort(key=lambda x: str(x.get("updated_at", "")), reverse=True)
    return results[: max(1, limit)]


def prune_expired_bridge_sessions(
    *,
    max_age_days: int = 14,
    dry_run: bool = True,
    active_session_ids: set[str] | None = None,
    now: datetime | None = None,
    registry_path: Path | None = None,
) -> dict[str, Any]:
    """Prune expired bridge-session index entries under the shared cross-process lock.

    - Refuses to modify a corrupt or temporarily unreadable registry.
    - Re-reads `updated_at` and live `active_uses` inside the lock so active resumes
      (both read-only and worktree-backed) are never retired mid-flight.
    - Records pruned keys in `retired` tombstones.
    """
    path = registry_path or default_registry_path()
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=max(0, int(max_age_days)))
    protected_external = set(active_session_ids or set())

    try:
        with _REGISTRY_LOCK, cross_process_file_lock(_lock_path_for(path), timeout=10.0):
            state, entries, retired, active_uses, error = _read_registry_payload_unlocked(path)
            if state == "missing":
                return {
                    "ok": True,
                    "state": "missing",
                    "dry_run": dry_run,
                    "candidates": [],
                    "pruned": [],
                    "skipped_active": [],
                    "skipped_invalid_ts": [],
                    "remaining": 0,
                }
            if state in ("corrupt", "unreadable"):
                return {
                    "ok": False,
                    "state": state,
                    "error": error,
                    "dry_run": dry_run,
                    "candidates": [],
                    "pruned": [],
                    "skipped_active": [],
                    "skipped_invalid_ts": [],
                    "remaining": 0,
                }

            candidates: list[dict[str, Any]] = []
            skipped_active: list[str] = []
            skipped_invalid_ts: list[str] = []
            keys_to_prune: list[str] = []

            for key, item in entries.items():
                sid = str(item.get("session_id") or "")
                backend = str(item.get("backend") or "")
                scoped_key = _registry_key(backend, sid) if (backend and sid) else key
                if (
                    key in active_uses
                    or scoped_key in active_uses
                    or key in protected_external
                    or scoped_key in protected_external
                    or sid in protected_external
                ):
                    skipped_active.append(key)
                    continue
                updated_dt = _parse_iso_dt(item.get("updated_at") or item.get("created_at"))
                if updated_dt is None:
                    skipped_invalid_ts.append(key)
                    continue
                if updated_dt < cutoff:
                    candidates.append(
                        {
                            "key": key,
                            "backend": backend,
                            "session_id": sid,
                            "cwd": item.get("cwd"),
                            "updated_at": item.get("updated_at"),
                            "turn_count": item.get("turn_count", 1),
                        }
                    )
                    keys_to_prune.append(key)

            pruned: list[dict[str, Any]] = []
            if not dry_run and keys_to_prune:
                retired_at = _utc_now()
                for key in keys_to_prune:
                    entries.pop(key, None)
                    retired[key] = retired_at
                _write_registry_payload_unlocked(path, entries, retired, active_uses)
                pruned = list(candidates)

            return {
                "ok": True,
                "state": "ok",
                "dry_run": dry_run,
                "candidates": candidates,
                "pruned": pruned,
                "skipped_active": skipped_active,
                "skipped_invalid_ts": skipped_invalid_ts,
                "remaining": len(entries),
            }
    except (OSError, TimeoutError) as exc:
        return {
            "ok": False,
            "state": "unreadable",
            "error": str(exc),
            "dry_run": dry_run,
            "candidates": [],
            "pruned": [],
            "skipped_active": [],
            "skipped_invalid_ts": [],
            "remaining": 0,
        }


def _default_codex_home() -> Path:
    override = os.environ.get(CODEX_HOME_ENV, "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".codex").resolve()


def _load_codex_index(codex_home: Path) -> dict[str, dict[str, str]]:
    index_path = codex_home / "session_index.jsonl"
    result: dict[str, dict[str, str]] = {}
    if not index_path.is_file():
        return result
    try:
        with index_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                sid = obj.get("id")
                if isinstance(sid, str) and sid:
                    result[sid] = {
                        "thread_name": str(obj.get("thread_name") or ""),
                        "updated_at": str(obj.get("updated_at") or ""),
                    }
    except OSError:
        return result
    return result


def _read_rollout_meta(rollout_file: Path) -> tuple[str | None, str | None, str | None]:
    """Read ONLY line 1 (`session_meta`) of a Codex rollout JSONL file."""
    try:
        with rollout_file.open("r", encoding="utf-8", errors="replace") as fh:
            first_line = fh.readline(65536).strip()
    except OSError:
        return None, None, None
    if not first_line or not first_line.startswith("{"):
        return None, None, None
    try:
        obj = json.loads(first_line)
    except json.JSONDecodeError:
        return None, None, None
    payload = obj.get("payload") if isinstance(obj, dict) else None
    if not isinstance(payload, dict):
        return None, None, None
    sid = payload.get("id")
    cwd = payload.get("cwd")
    ts = payload.get("timestamp") or obj.get("timestamp")
    return (
        str(sid) if isinstance(sid, str) and sid else None,
        str(cwd) if isinstance(cwd, str) and cwd else None,
        str(ts) if isinstance(ts, str) and ts else None,
    )


def list_codex_sessions_for_project(
    *,
    cwd: str | None = None,
    include_desktop: bool = True,
    include_internal: bool = False,
    limit: int = 20,
    codex_home: Path | None = None,
    registry_path: Path | None = None,
) -> list[dict[str, Any]]:
    """List Codex sessions filtered by `cwd`, separating bridge-owned (resumable) vs desktop (fork-only)."""
    reg_path = registry_path or default_registry_path()
    bridge_rows = list_bridge_sessions(
        "codex", cwd=cwd, limit=limit, registry_path=reg_path,
    )
    excluded_codex_ids = {row["session_id"] for row in bridge_rows}
    try:
        with _REGISTRY_LOCK, cross_process_file_lock(_lock_path_for(reg_path), timeout=5.0):
            state, entries, retired, _active, _err = _read_registry_payload_unlocked(reg_path)
            if state == "ok":
                for item in entries.values():
                    if item.get("backend") == "codex" and item.get("session_id"):
                        excluded_codex_ids.add(str(item["session_id"]))
                for rkey in retired:
                    if rkey.startswith("codex:"):
                        excluded_codex_ids.add(rkey.split(":", 1)[1])
    except (OSError, TimeoutError):
        pass

    if not include_desktop:
        return bridge_rows[: max(1, limit)]

    home = codex_home or _default_codex_home()
    index_map = _load_codex_index(home)
    sessions_root = home / "sessions"
    desktop_rows: list[dict[str, Any]] = []

    if sessions_root.is_dir():
        try:
            rollout_files = list(sessions_root.rglob("rollout-*.jsonl"))
        except OSError:
            rollout_files = []
        rollout_files.sort(
            key=lambda p: p.stat().st_mtime if p.exists() else 0.0,
            reverse=True,
        )
        for rf in rollout_files[:_MAX_ROLLOUT_FILES_SCAN]:
            sid, sess_cwd, meta_ts = _read_rollout_meta(rf)
            if not sid or sid in excluded_codex_ids:
                continue
            if not cwd_matches(sess_cwd, cwd):
                continue
            idx_entry = index_map.get(sid, {})
            title = idx_entry.get("thread_name", "")
            if not include_internal and title in _INTERNAL_CODEX_TITLES:
                continue
            updated_at = idx_entry.get("updated_at") or meta_ts or ""
            desktop_rows.append(
                {
                    "session_id": sid,
                    "backend": "codex",
                    "origin": "desktop",
                    "cwd": sess_cwd,
                    "label": title or "(desktop session)",
                    "updated_at": updated_at,
                    "allowed_modes": ["fork"],
                }
            )
            if len(desktop_rows) >= limit:
                break

    combined = [*bridge_rows, *desktop_rows]
    combined.sort(key=lambda x: str(x.get("updated_at", "")), reverse=True)
    return combined[: max(1, limit)]
