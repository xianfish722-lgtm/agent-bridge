"""Shared safety guardrails: recursion blocking, concurrency caps, env scrubbing, and process-tree cleanup."""

from __future__ import annotations

import contextlib
import ctypes
from ctypes import wintypes
import os
import re
import signal
import subprocess
import time
from collections.abc import Iterator, Mapping
from pathlib import Path

CROSS_AGENT_DEPTH_ENV = "CROSS_AGENT_DEPTH"
AGY_CHILD_MARKER_ENV = "AGY_CLI_DISABLE_AUTO_UPDATE"
MAX_CONCURRENCY_ENV = "AGENT_BRIDGE_MAX_CONCURRENCY"
ENABLE_WRITE_ENV = "AGENT_BRIDGE_ENABLE_WRITE"

DEFAULT_MAX_CONCURRENCY = 2
HARD_MAX_CONCURRENCY = 2

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})

SCRUB_ENV_KEYS: tuple[str, ...] = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_PAT",
    "GITLAB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_OPENAI_API_KEY",
    "AZURE_CLIENT_SECRET",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "DATABASE_URL",
    "REDIS_URL",
)


def parse_bool_env(name: str, env: Mapping[str, str] | None = None, default: bool = False) -> bool:
    source = os.environ if env is None else env
    raw = source.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUE_VALUES


def is_write_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Phase 1 defaults to read-only unless AGENT_BRIDGE_ENABLE_WRITE=1 is explicitly set."""
    return parse_bool_env(ENABLE_WRITE_ENV, env=env, default=False)


def get_max_concurrency(env: Mapping[str, str] | None = None) -> int:
    """Return configured concurrency limit, clamped to 1..2 by default."""
    source = os.environ if env is None else env
    raw = source.get(MAX_CONCURRENCY_ENV)
    if not raw:
        return DEFAULT_MAX_CONCURRENCY
    try:
        value = int(raw.strip())
    except ValueError:
        return DEFAULT_MAX_CONCURRENCY
    if value < 1:
        return 1
    return min(value, HARD_MAX_CONCURRENCY)


def check_recursion_guard(env: Mapping[str, str] | None = None) -> str | None:
    """Return an error reason if the current process is already running as a delegated subagent."""
    source = os.environ if env is None else env
    raw_depth = source.get(CROSS_AGENT_DEPTH_ENV)
    if raw_depth is not None:
        try:
            depth = int(raw_depth)
        except ValueError:
            return (
                f"Recursive delegation blocked: invalid {CROSS_AGENT_DEPTH_ENV}={raw_depth!r} "
                "(禁止递归委派)"
            )
        if depth != 0:
            return (
                f"Recursive delegation blocked: {CROSS_AGENT_DEPTH_ENV}={depth} "
                "(子 Agent 禁止再次跨模型委派)"
            )

    if source.get(AGY_CHILD_MARKER_ENV, "").strip() == "1":
        return (
            f"Recursive delegation blocked: detected {AGY_CHILD_MARKER_ENV}=1 "
            "(当前运行在 agy-mcp 子进程内，禁止反调 Codex)"
        )

    return None


def next_recursion_depth(env: Mapping[str, str] | None = None) -> int:
    source = os.environ if env is None else env
    raw = source.get(CROSS_AGENT_DEPTH_ENV, "").strip()
    try:
        current = int(raw) if raw else 0
    except ValueError:
        current = 1
    return max(current, 0) + 1


def build_child_env(
    base_env: Mapping[str, str] | None = None,
    *,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Copy env, scrub sensitive keys, and stamp CROSS_AGENT_DEPTH>=1 to prevent recursion."""
    source = os.environ if base_env is None else base_env
    env = dict(source)
    for key in SCRUB_ENV_KEYS:
        if key in env:
            env.pop(key, None)
    if extra_env:
        for key, value in extra_env.items():
            if key not in SCRUB_ENV_KEYS:
                env[key] = value
    env[CROSS_AGENT_DEPTH_ENV] = str(next_recursion_depth(source))
    return env


def process_group_kwargs() -> dict[str, object]:
    """Return platform-appropriate subprocess kwargs for clean subtree termination."""
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _terminate_pid_win32(pid: int) -> bool:
    """Direct Win32 TerminateProcess fallback when `taskkill.exe` fails (e.g. restricted sandbox token)."""
    PROCESS_TERMINATE = 0x0001
    kernel32 = _get_win_kernel32()
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    handle = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not handle:
        return is_process_alive(pid) is False
    try:
        kernel32.TerminateProcess(handle, 1)
    finally:
        kernel32.CloseHandle(handle)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if is_process_alive(pid) is False:
            return True
        time.sleep(0.02)
    return is_process_alive(pid) is False


def kill_process_tree(pid: int) -> bool:
    """Terminate a subprocess and its children, returning True only when exit is verified."""
    if not isinstance(pid, int) or pid <= 0:
        return True
    if os.name == "nt":
        taskkill_ok = False
        try:
            proc = subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
            # 0 = killed, 128 = process not found (already exited)
            taskkill_ok = proc.returncode in (0, 128)
        except (OSError, subprocess.SubprocessError):
            taskkill_ok = False

        if taskkill_ok:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if is_process_alive(pid) is False:
                    return True
                time.sleep(0.02)
            return is_process_alive(pid) is False

        # `taskkill /T /F` failed (e.g., restricted sandbox token): terminate root immediately
        # so pipes close cleanly, but return False because descendant subtree exit is unverified.
        _terminate_pid_win32(pid)
        return False
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except OSError:
            return False
    return is_process_alive(pid) is False


_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:basic|bearer|token)?\s*[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"(?i)\b((?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|client[_-]?secret)\s*[:=]\s*)['\"]?([^\s'\",;]{4,})['\"]?"),
        r"\1[REDACTED]",
    ),
)


def strip_control_chars(text: str) -> str:
    """Remove ANSI escape sequences and control characters while preserving readable whitespace."""
    return _CONTROL_CHAR_RE.sub("", _ANSI_ESCAPE_RE.sub("", text))


def redact_sensitive_text(text: str | None, *, max_chars: int = 300) -> str:
    """Sanitize control chars, redact secret-shaped tokens, and cap length."""
    if not text:
        return ""
    cleaned = strip_control_chars(str(text))
    cleaned = " ".join(cleaned.split())
    for pattern, repl in _SECRET_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    if max_chars > 0 and len(cleaned) > max_chars:
        return cleaned[: max(1, max_chars - 1)].rstrip() + "…"
    return cleaned


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


def _get_win_kernel32():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    return kernel32


def get_process_start_signature(pid: int) -> str | None:
    """Return a stable process start signature (`win:<100ns_filetime>`) for PID reuse detection."""
    if not isinstance(pid, int) or pid <= 0:
        return None
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        kernel32 = _get_win_kernel32()
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return None
        try:
            creation = _FILETIME()
            exit_t = _FILETIME()
            kernel_t = _FILETIME()
            user_t = _FILETIME()
            ok = kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            )
            if not ok:
                return None
            ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
            return f"win:{ticks}" if ticks > 0 else None
        finally:
            kernel32.CloseHandle(handle)
    return None


def is_process_alive(pid: int, expected_signature: str | None = None) -> bool | None:
    """Check whether `pid` (matching optional `expected_signature`) is still alive.

    Returns:
      - `False`: provably exited or PID reused by a different process.
      - `True`: provably still running with matching identity.
      - `None`: indeterminate (e.g. access denied); callers like GC must treat `None` as alive.
    """
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        ERROR_INVALID_PARAMETER = 87
        kernel32 = _get_win_kernel32()
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            err = ctypes.get_last_error()
            if err == ERROR_INVALID_PARAMETER:
                return False
            if err == ERROR_ACCESS_DENIED:
                return None
            return None
        try:
            exit_code = wintypes.DWORD(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return None
            if exit_code.value != STILL_ACTIVE:
                return False
            if expected_signature and expected_signature.startswith("win:"):
                creation = _FILETIME()
                exit_t = _FILETIME()
                kernel_t = _FILETIME()
                user_t = _FILETIME()
                if kernel32.GetProcessTimes(
                    handle,
                    ctypes.byref(creation),
                    ctypes.byref(exit_t),
                    ctypes.byref(kernel_t),
                    ctypes.byref(user_t),
                ):
                    ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
                    current_sig = f"win:{ticks}"
                    if current_sig != expected_signature:
                        return False
            return True
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return None
    except OSError:
        return None


@contextlib.contextmanager
def cross_process_file_lock(lock_path: Path, *, timeout: float = 10.0) -> Iterator[None]:
    """Acquire an OS-level exclusive byte lock on `lock_path` across independent processes.

    On Windows, `msvcrt.locking` uses mandatory byte-range locking and supports locking offset 0
    even on a 0-byte file — never write to the lock file outside the lock or concurrent openers
    will hit `[Errno 13] Permission denied`.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(0.1, timeout)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0)
    fd: int | None = None
    locked = False
    try:
        while True:
            try:
                fd = os.open(str(lock_path), flags, 0o600)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out opening lock {lock_path}: {exc}") from exc
                time.sleep(0.02)

        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out acquiring lock {lock_path}: {exc}") from exc
                time.sleep(0.02)
        yield
    finally:
        if locked and fd is not None:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
