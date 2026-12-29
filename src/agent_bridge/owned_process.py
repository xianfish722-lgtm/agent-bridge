"""Own a CLI process and its descendants for the lifetime of a bridge call.

Platform boundary (CR-08):
- Windows: attaches each child (created suspended) to a no-breakaway Job Object
  with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before resuming it, providing
  verifiable whole-tree termination and exit accounting.
- POSIX: places the child in a new session (`start_new_session=True`) and checks
  the original process group (`os.killpg(pid, 0)`). Descendants that detach into
  a new session/process group via `setsid()` / `setpgid()` cannot be tracked
  after root exit; therefore write modes reject POSIX hosts (`supports_full_tree_ownership()`
  returns False) while read-only session resumes operate on a best-effort basis.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from contextlib import suppress
import os
import signal
import subprocess
import time
import weakref


class ProcessOwnershipError(OSError):
    """A failed spawn for which exit of the partially created process is unverified."""


def supports_full_tree_ownership() -> bool:
    """Return True only where kernel process-tree ownership survives setsid/setpgid (Windows)."""
    return os.name == "nt"


class _JobLimits(ctypes.Structure):
    _fields_ = [
        ("per_process_time_limit", ctypes.c_longlong),
        ("per_job_time_limit", ctypes.c_longlong),
        ("flags", wintypes.DWORD),
        ("minimum_working_set", ctypes.c_size_t),
        ("maximum_working_set", ctypes.c_size_t),
        ("active_process_limit", wintypes.DWORD),
        ("affinity", ctypes.c_size_t),
        ("priority_class", wintypes.DWORD),
        ("scheduling_class", wintypes.DWORD),
    ]


class _JobExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("basic", _JobLimits),
        ("io_counters", ctypes.c_ulonglong * 6),
        ("process_memory_limit", ctypes.c_size_t),
        ("job_memory_limit", ctypes.c_size_t),
        ("peak_process_memory_used", ctypes.c_size_t),
        ("peak_job_memory_used", ctypes.c_size_t),
    ]


class _JobAccounting(ctypes.Structure):
    _fields_ = [
        ("times", ctypes.c_longlong * 4),
        ("total_page_faults", wintypes.DWORD),
        ("total_processes", wintypes.DWORD),
        ("active_processes", wintypes.DWORD),
        ("terminated_processes", wintypes.DWORD),
    ]


class _ThreadEntry(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("usage", wintypes.DWORD),
        ("tid", wintypes.DWORD),
        ("owner_pid", wintypes.DWORD),
        ("base_priority", wintypes.LONG),
        ("delta_priority", wintypes.LONG),
        ("flags", wintypes.DWORD),
    ]


class _WindowsJob:
    def __init__(self) -> None:
        self._kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self._close_handle = self._bind("CloseHandle", wintypes.BOOL, wintypes.HANDLE)
        create = self._bind("CreateJobObjectW", wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCWSTR)
        self.handle = create(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        self.close = weakref.finalize(self, self._close_handle, self.handle)
        self.attached = False

        set_information = self._bind(
            "SetInformationJobObject", wintypes.BOOL,
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        )
        limits = _JobExtendedLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, with no breakaway flags.
        if not set_information(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def _bind(self, name: str, restype: type, *argtypes: type):
        function = getattr(self._kernel, name)
        function.restype = restype
        function.argtypes = argtypes
        return function

    def attach_and_resume(self, proc: subprocess.Popen) -> None:
        assign = self._bind("AssignProcessToJobObject", wintypes.BOOL, wintypes.HANDLE, wintypes.HANDLE)
        if not assign(self.handle, int(proc._handle)):
            raise ctypes.WinError(ctypes.get_last_error())
        self.attached = True

        # Popen closes the initial thread handle. Open the sole thread of this
        # still-suspended child using the documented Win32 snapshot APIs.
        snapshot = self._bind("CreateToolhelp32Snapshot", wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD)
        thread_first = self._bind("Thread32First", wintypes.BOOL, wintypes.HANDLE, ctypes.POINTER(_ThreadEntry))
        thread_next = self._bind("Thread32Next", wintypes.BOOL, wintypes.HANDLE, ctypes.POINTER(_ThreadEntry))
        snap = snapshot(0x00000004, 0)  # TH32CS_SNAPTHREAD
        if snap == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = _ThreadEntry(size=ctypes.sizeof(_ThreadEntry))
            found = thread_first(snap, ctypes.byref(entry))
            thread_ids: list[int] = []
            while found:
                if entry.owner_pid == proc.pid:
                    thread_ids.append(entry.tid)
                entry.size = ctypes.sizeof(_ThreadEntry)
                found = thread_next(snap, ctypes.byref(entry))
            if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            self._close_handle(snap)
        if len(thread_ids) != 1:
            raise OSError("could not identify the suspended process's initial thread")

        open_thread = self._bind("OpenThread", wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        get_owner = self._bind("GetProcessIdOfThread", wintypes.DWORD, wintypes.HANDLE)
        resume = self._bind("ResumeThread", wintypes.DWORD, wintypes.HANDLE)
        thread = open_thread(0x0802, False, thread_ids[0])  # QUERY_LIMITED_INFORMATION | SUSPEND_RESUME
        if not thread:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if get_owner(thread) != proc.pid:
                raise OSError("the suspended process's initial thread changed ownership")
            previous_count = resume(thread)
            if previous_count == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error())
            if previous_count != 1:
                raise OSError("unexpected suspension count for the initial thread")
        finally:
            self._close_handle(thread)

    def empty(self) -> bool:
        query = self._bind(
            "QueryInformationJobObject", wintypes.BOOL,
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, wintypes.LPVOID,
        )
        accounting = _JobAccounting()
        return bool(query(self.handle, 1, ctypes.byref(accounting), ctypes.sizeof(accounting), None)) and (
            accounting.active_processes == 0
        )

    def terminate(self) -> None:
        call = self._bind("TerminateJobObject", wintypes.BOOL, wintypes.HANDLE, wintypes.UINT)
        call(self.handle, 1)


class OwnedProcess(subprocess.Popen):
    """A Popen with a Windows Job Object or a POSIX process group.

    Callers must close_tree() in a finally block. A root exit code is not a
    tree exit proof. Query tree_exited() or terminate_tree() before closing.
    On POSIX these methods can verify only the original process group.
    """

    def __init__(self, *args, **kwargs) -> None:
        self._tree_verified = False
        self._tree_closed = False
        self._windows_job = _WindowsJob() if os.name == "nt" else None
        if self._windows_job is not None:
            kwargs["creationflags"] = kwargs.get("creationflags", 0) | 0x00000004  # CREATE_SUSPENDED
        else:
            kwargs["start_new_session"] = True

        try:
            super().__init__(*args, **kwargs)
            if self._windows_job is not None:
                self._windows_job.attach_and_resume(self)
        except BaseException as exc:
            try:
                if self._child_created:
                    if self._windows_job is not None and not self._windows_job.attached:
                        # The root was never resumed and has no descendants.
                        self.kill()
                        self.wait(timeout=2)
                    elif not self.terminate_tree():
                        raise OSError("job still has active processes")
            except Exception as cleanup_error:  # noqa: BLE001 - ownership could not be established
                raise ProcessOwnershipError(
                    f"could not verify exit after process setup failed: {exc}",
                ) from cleanup_error
            finally:
                self.close_tree()
                if self._child_created:
                    for stream in (self.stdin, self.stdout, self.stderr):
                        if stream is not None:
                            with suppress(OSError):
                                stream.close()
            raise

    def tree_exited(self) -> bool:
        """Verify child tree exit (exact via Job Object on Windows; process-group best-effort on POSIX)."""
        if self._tree_verified:
            return True
        if self._tree_closed:
            return False
        if super().poll() is None:
            return False
        if self._windows_job is not None:
            self._tree_verified = self._windows_job.empty()
        else:
            try:
                os.killpg(self.pid, 0)
            except ProcessLookupError:
                self._tree_verified = True
            except OSError:
                pass
        return self._tree_verified

    def terminate_tree(self, timeout: float = 2.0) -> bool:
        if self.tree_exited() or self._tree_closed:
            return self._tree_verified
        if self._windows_job is not None:
            self._windows_job.terminate()
        else:
            try:
                os.killpg(self.pid, signal.SIGKILL)
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while not self.tree_exited():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.02, remaining))
        return True

    def close_tree(self) -> None:
        if not self._tree_closed:
            self._tree_closed = True
            if self._windows_job is not None:
                self._windows_job.close()
