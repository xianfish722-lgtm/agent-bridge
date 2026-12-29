from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from agent_bridge import codex_mcp, gc_doctor, owned_process
from agent_bridge.audit import get_worktree_lease
from agent_bridge.codex_mcp import CodexSupervisor
from agent_bridge.guards import AGY_CHILD_MARKER_ENV, CROSS_AGENT_DEPTH_ENV, is_process_alive
from agent_bridge.owned_process import OwnedProcess, ProcessOwnershipError
from agent_bridge.sessions import get_bridge_session


def _assistant_message(text: str) -> dict:
    return {"type": "item.completed", "item": {"type": "agent_message", "text": text}}


def _fake_codex(
    monkeypatch: pytest.MonkeyPatch,
    events: list[dict],
    *,
    exit_code: int = 0,
    last_message: str = "",
) -> CodexSupervisor:
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)
    script = """
import json
import sys
from pathlib import Path

sys.stdin.read()
for event in json.loads(sys.argv[2]):
    print(json.dumps(event), flush=True)
if sys.argv[4]:
    Path(sys.argv[1]).write_text(sys.argv[4], encoding="utf-8")
sys.exit(int(sys.argv[3]))
"""
    return CodexSupervisor(
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            codex_bin, "-c", script, str(last_message_path), json.dumps(events), str(exit_code), last_message,
        ],
    )


def test_codex_reads_final_output_and_thread_id_after_display_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    visible_events = [
        {"type": "turn.started"},
        {"type": "progress", "session_id": "fallback"},
        _assistant_message("Interim answer"),
        *[{"type": "progress"} for _ in range(197)],
    ]
    supervisor = _fake_codex(monkeypatch, [
        *visible_events,
        {"type": "thread.started", "thread_id": "actual-thread"},
        _assistant_message("Final answer"),
        {"type": "item.updated", "item": {"type": "agent_message", "text": "Partial message"}},
        {"type": "turn.completed"},
    ])

    result = supervisor.run_sync(prompt="Review the code", cwd=str(tmp_path), session_mode="new")

    assert result["status"] == "completed"
    assert result["output"] == "Final answer"
    assert result["session_id"] == "actual-thread"
    assert result["session_persisted"] is True
    assert get_bridge_session("codex", "actual-thread") is not None
    assert get_bridge_session("codex", "fallback") is None
    assert supervisor.get_result(result["job_id"], include_events=True)["events"] == visible_events


def test_codex_reads_legacy_session_id_after_display_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    supervisor = _fake_codex(monkeypatch, [
        *[{"type": "progress"} for _ in range(200)],
        {"type": "agent_message", "session_id": "legacy-thread", "text": "Legacy answer"},
    ])

    result = supervisor.run_sync(prompt="Review the code", cwd=str(tmp_path), session_mode="new")

    assert result["status"] == "completed"
    assert result["output"] == "Legacy answer"
    assert result["session_id"] == "legacy-thread"
    assert get_bridge_session("codex", "legacy-thread") is not None


@pytest.mark.parametrize(
    ("terminal_events", "exit_code", "expected_error"),
    [
        ([{"type": "turn.failed", "error": {"message": "quota exceeded"}}], 0, "quota exceeded"),
        ([{"type": "turn.failed"}, {"type": "turn.completed"}], 0, "codex emitted turn.failed"),
        ([{"type": "turn.completed"}, {"type": "error"}], 0, "codex emitted an error event"),
        ([{"type": "error", "message": "backend rejected the request"}], 0, "backend rejected"),
        ([{"type": "turn.completed"}], 7, "codex exited with code 7"),
        ([], 0, "codex exited without a terminal turn event"),
    ],
)
def test_codex_does_not_settle_failed_or_incomplete_turn_as_success(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    terminal_events: list[dict],
    exit_code: int,
    expected_error: str,
) -> None:
    supervisor = _fake_codex(monkeypatch, [
        {"type": "thread.started", "thread_id": "failed-thread"},
        {"type": "turn.started"},
        *[{"type": "progress"} for _ in range(200)],
        *terminal_events,
    ], exit_code=exit_code, last_message="Existing output does not prove success")

    result = supervisor.run_sync(prompt="Review the code", cwd=str(tmp_path), session_mode="new")

    assert result["status"] == "failed"
    assert result["success"] is False
    assert result["exit_code"] == exit_code
    assert expected_error in result["error"]
    assert result["session_id"] == "failed-thread"
    assert get_bridge_session("codex", "failed-thread") is None


def test_codex_completes_after_retry_when_terminal_event_confirms_success(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    supervisor = _fake_codex(monkeypatch, [
        {"type": "turn.started"},
        {"type": "error", "message": "Reconnecting... 1/5"},
        *[{"type": "progress"} for _ in range(200)],
        _assistant_message("Recovered"),
        {"type": "turn.completed"},
    ])

    result = supervisor.run_sync(prompt="Review the code", cwd=str(tmp_path))

    assert result["status"] == "completed"
    assert result["output"] == "Recovered"
    assert result["error"] is None


def test_codex_rejects_an_empty_assistant_result(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    supervisor = _fake_codex(monkeypatch, [
        {"type": "turn.started"},
        _assistant_message("   "),
        {"type": "turn.completed"},
    ])

    result = supervisor.run_sync(prompt="Review the code", cwd=str(tmp_path))

    assert result["status"] == "failed"
    assert result["error"] == "codex returned no assistant output"


def _script_supervisor(monkeypatch: pytest.MonkeyPatch, script: str) -> CodexSupervisor:
    monkeypatch.delenv(CROSS_AGENT_DEPTH_ENV, raising=False)
    monkeypatch.delenv(AGY_CHILD_MARKER_ENV, raising=False)
    return CodexSupervisor(
        codex_bin_resolver=lambda: sys.executable,
        command_builder=lambda *, codex_bin, cwd, last_message_path, sandbox, model: [
            codex_bin, "-B", "-c", script,
        ],
    )


def _wait_until(predicate, *, timeout: float = 5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_codex_drains_output_before_writing_large_prompt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    supervisor = _script_supervisor(monkeypatch, """
import json
import sys

sys.stdout.write(("progress line\\n") * 20000)
sys.stdout.flush()
sys.stderr.write("Y" * 200000 + "stderr end")
sys.stderr.flush()
prompt = sys.stdin.read()
print(json.dumps({"type": "assistant", "text": str(prompt.count("x"))}), flush=True)
""")

    result = supervisor.run_sync(prompt="x" * 200_000, cwd=str(tmp_path), timeout=5)

    assert result["status"] == "completed"
    assert int(result["output"]) >= 200_000
    assert len(result["stderr_tail"]) == 8_000
    assert result["stderr_tail"].endswith("stderr end")


def test_malformed_jsonl_is_not_accepted_as_assistant_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    supervisor = _script_supervisor(monkeypatch, """print('{"type":', flush=True)""")

    result = supervisor.run_sync(prompt="Review the code", cwd=str(tmp_path))

    assert result["status"] == "failed"
    assert result["error"] == "codex returned no assistant output"


@pytest.mark.parametrize("cancel", [False, True])
def test_codex_timeout_and_cancel_can_interrupt_blocked_stdin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, cancel: bool,
) -> None:
    supervisor = _script_supervisor(monkeypatch, """
from pathlib import Path
import time

Path("stdin-is-blocked").touch()
time.sleep(45)
""")

    started_at = time.monotonic()
    if cancel:
        started = supervisor.start_job(prompt="x" * 200_000, cwd=str(tmp_path), timeout=30)
        assert started["success"] is True
        assert _wait_until((tmp_path / "stdin-is-blocked").is_file)
        job_id = started["job_id"]
        assert supervisor.cancel_job(job_id)["cancelled"] is True
        assert _wait_until(lambda: supervisor.get_status(job_id)["status"] != "running")
        result = supervisor.get_result(job_id)
    else:
        result = supervisor.run_sync(prompt="x" * 200_000, cwd=str(tmp_path), timeout=5)

    assert result["status"] == ("cancelled" if cancel else "timed_out")
    assert "could not be verified" not in result["error"]
    assert time.monotonic() - started_at < 9


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object proof")
def test_codex_reaps_descendant_before_finishing_after_root_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    supervisor = _script_supervisor(monkeypatch, """
import json
import subprocess
import sys

sys.stdin.read()
sidecar = subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(45)"])
print(json.dumps({"type": "assistant", "text": str(sidecar.pid)}), flush=True)
""")

    result = supervisor.run_sync(prompt="Review the code", cwd=str(tmp_path), timeout=5)

    assert result["status"] == "completed"
    assert is_process_alive(int(result["output"])) is False


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object kill-on-close")
def test_owned_process_tree_is_killed_if_launcher_exits_abruptly(tmp_path: Path) -> None:
    driver = """
import os
import subprocess
import sys

from agent_bridge.owned_process import OwnedProcess

cli = '''
import subprocess
import sys
import time

sidecar = subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(45)"])
print(sidecar.pid, flush=True)
time.sleep(45)
'''
proc = OwnedProcess([sys.executable, "-B", "-c", cli], stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
print(proc.pid, int(proc.stdout.readline()), flush=True)
os._exit(0)
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", driver],
        cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, check=True,
    )

    pids = [int(pid) for pid in result.stdout.split()]
    assert len(pids) == 2
    assert _wait_until(lambda: all(is_process_alive(pid) is False for pid in pids))


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object setup failure")
def test_owned_process_setup_raises_if_exit_cannot_be_proven(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attach_and_resume = owned_process._WindowsJob.attach_and_resume
    pids: list[int] = []

    def fail_after_attach(job, proc) -> None:
        pids.append(proc.pid)
        attach_and_resume(job, proc)
        raise OSError("injected post-attach error")

    monkeypatch.setattr(owned_process._WindowsJob, "attach_and_resume", fail_after_attach)
    monkeypatch.setattr(OwnedProcess, "terminate_tree", lambda self: False)

    with pytest.raises(ProcessOwnershipError, match="injected post-attach error"):
        OwnedProcess([sys.executable, "-B", "-c", "import time; time.sleep(45)"], stdin=subprocess.DEVNULL)

    assert len(pids) == 1
    assert _wait_until(lambda: is_process_alive(pids[0]) is False)


def _worker_repo(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    for args in (
        ["init", "-q"],
        ["-c", "user.name=Tests", "-c", "user.email=tests@example.invalid", "commit", "--allow-empty", "-qm", "init"],
    ):
        subprocess.run(["git", *args], cwd=repo, stdin=subprocess.DEVNULL, check=True, timeout=10)
    return repo


@pytest.mark.skipif(os.name != "nt", reason="worker mode requires Windows process-tree ownership")
def test_exception_before_drain_finishes_marks_unverified_worker_lease(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    repo = _worker_repo(monkeypatch, tmp_path)
    supervisor = _script_supervisor(monkeypatch, "import time; time.sleep(45)")

    class UnverifiedAfterException(OwnedProcess):
        def poll(self):
            raise RuntimeError("test exception in process supervision")

        def terminate_tree(self, timeout: float = 2.0) -> bool:
            super().terminate_tree(timeout)
            return False

    monkeypatch.setattr(codex_mcp, "OwnedProcess", UnverifiedAfterException)

    result = supervisor.run_sync(prompt="Edit files", cwd=str(repo), role="worker", timeout=5)

    assert result["status"] == "failed"
    assert "process tree exit could not be verified" in result["error"]
    assert "test exception in process supervision" in result["error"]
    job = supervisor._jobs[result["job_id"]]
    assert not job.diff_collected
    assert job.lease_id is not None
    assert get_worktree_lease(job.lease_id)["state"] == "uncertain_exit"
    assert supervisor.apply_job(job.job_id)["success"] is False
    assert supervisor.cleanup_job(job.job_id)["success"] is False


@pytest.mark.skipif(os.name != "nt", reason="worker mode requires Windows process-tree ownership")
def test_lease_write_rejection_cannot_publish_worker_success(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    repo = _worker_repo(monkeypatch, tmp_path)
    supervisor = _fake_codex(monkeypatch, [_assistant_message("Done"), {"type": "turn.completed"}])
    update_lease = codex_mcp.update_worktree_lease

    def refuse_completed_lease(lease_id: str, *, state: str, **kwargs) -> bool:
        if state == "no_changes":
            return False
        return update_lease(lease_id, state=state, **kwargs)

    monkeypatch.setattr(codex_mcp, "update_worktree_lease", refuse_completed_lease)

    result = supervisor.run_sync(prompt="Edit files", cwd=str(repo), role="worker", timeout=5)

    assert result["status"] == "failed"
    assert "worktree lease could not be finalized" in result["error"]
    assert supervisor.cleanup_job(result["job_id"])["success"] is False


def test_completed_codex_review_flags_unpersisted_session(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    registry = Path(os.environ["AGENT_BRIDGE_SESSION_STORE"])
    registry.write_text("{broken", encoding="utf-8")
    supervisor = _fake_codex(monkeypatch, [
        {"type": "thread.started", "thread_id": "unpersisted-thread"},
        _assistant_message("Review complete"),
        {"type": "turn.completed"},
    ])

    result = supervisor.run_sync(prompt="Review the code", cwd=str(tmp_path), session_mode="new")

    assert result["status"] == "completed"
    assert result["output"] == "Review complete"
    assert result["session_persisted"] is False
    assert result["session_id"] is None
    assert result["session_warning"]
    assert registry.read_text(encoding="utf-8") == "{broken"


def test_worker_refuses_spawn_without_full_tree_ownership(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    supervisor = _fake_codex(monkeypatch, [])
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.setattr(codex_mcp, "supports_full_tree_ownership", lambda: False)

    result = supervisor.start_job(prompt="Edit files", cwd=str(tmp_path), role="worker")

    assert result["success"] is False
    assert result["error"] == "Codex worker mode requires Windows process-tree ownership"
    assert supervisor.active_count() == 0


def test_codex_declines_cancellation_after_finalization_starts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    supervisor = _fake_codex(monkeypatch, [
        {"type": "thread.started", "thread_id": "new-thread"},
        _assistant_message("Done"),
        {"type": "turn.completed"},
    ])
    entered_registration = threading.Event()
    release_registration = threading.Event()
    register = codex_mcp.record_bridge_session

    def slow_register(**kwargs):
        entered_registration.set()
        assert release_registration.wait(timeout=5)
        return register(**kwargs)

    monkeypatch.setattr(codex_mcp, "record_bridge_session", slow_register)
    started = supervisor.start_job(prompt="Review the code", cwd=str(tmp_path), session_mode="new")
    assert started["success"] is True
    job_id = started["job_id"]

    try:
        assert entered_registration.wait(timeout=5)
        assert supervisor.get_status(job_id)["phase"] == "finalizing"
        assert supervisor.cancel_job(job_id)["cancelled"] is False
    finally:
        release_registration.set()

    assert _wait_until(lambda: supervisor.get_status(job_id)["status"] != "running")
    assert supervisor.get_result(job_id)["status"] == "completed"


@pytest.mark.skipif(os.name != "nt", reason="worker mode requires Windows process-tree ownership")
@pytest.mark.parametrize("mode", ["empty_commit", "net_zero_commit", "no_commit"])
def test_codex_worker_empty_commit_and_net_zero_commit_await_review(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str,
) -> None:
    repo = _worker_repo(monkeypatch, tmp_path)
    if mode == "empty_commit":
        script = (
            "import json, os, subprocess; "
            "env = {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_CONFIG_')}; "
            "subprocess.run(['git', '-c', 'user.name=T', '-c', 'user.email=t@e.invalid', "
            "'commit', '--allow-empty', '-qm', 'empty'], check=True, env=env); "
            "print(json.dumps({'type': 'assistant', 'text': 'empty commit'}), flush=True); "
            "print(json.dumps({'type': 'turn.completed'}), flush=True)"
        )
    elif mode == "net_zero_commit":
        script = (
            "import json, os, subprocess; from pathlib import Path; "
            "env = {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_CONFIG_')}; "
            "p = Path('temp_file.txt'); p.write_text('hello', encoding='utf-8'); "
            "subprocess.run(['git', 'add', 'temp_file.txt'], check=True, env=env); "
            "subprocess.run(['git', '-c', 'user.name=T', '-c', 'user.email=t@e.invalid', "
            "'commit', '-qm', 'add'], check=True, env=env); "
            "p.unlink(); "
            "subprocess.run(['git', 'add', '-A'], check=True, env=env); "
            "subprocess.run(['git', '-c', 'user.name=T', '-c', 'user.email=t@e.invalid', "
            "'commit', '-qm', 'revert'], check=True, env=env); "
            "print(json.dumps({'type': 'assistant', 'text': 'net zero'}), flush=True); "
            "print(json.dumps({'type': 'turn.completed'}), flush=True)"
        )
    else:
        script = (
            "import json; "
            "print(json.dumps({'type': 'assistant', 'text': 'no changes'}), flush=True); "
            "print(json.dumps({'type': 'turn.completed'}), flush=True)"
        )
    supervisor = _script_supervisor(monkeypatch, script)

    result = supervisor.run_sync(prompt="Inspect/edit", cwd=str(repo), role="worker", timeout=15)

    assert result["status"] == "completed", result.get("error")
    job = supervisor._jobs[result["job_id"]]
    lease = get_worktree_lease(job.lease_id)
    assert lease is not None
    if mode in ("empty_commit", "net_zero_commit"):
        assert job.worker_made_commits is True
        assert lease["state"] == "awaiting_review"
        assert lease["approved_delete_oid"] is None
        applied = supervisor.apply_job(job.job_id)
        assert applied["success"] is False
        assert "no net file diff" in applied["error"]
        gc_res = gc_doctor.run_gc(
            dry_run=False, worktree_hours=0,
            registry_path=tmp_path / "reg.json", roots=[str(repo)],
        )
        assert gc_res["worktrees"]["cleaned"] == []
        assert job.worktree is not None and job.worktree.worktree_path.is_dir()
    else:
        assert job.worker_made_commits is False
        assert lease["state"] == "no_changes"
        assert lease["approved_delete_oid"] == lease["base_commit"]


def test_posix_downgrade_boundary_allows_readonly_and_blocks_worker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    assert owned_process.supports_full_tree_ownership() is (os.name == "nt")
    supervisor = _fake_codex(monkeypatch, [_assistant_message("Readonly ok"), {"type": "turn.completed"}])
    monkeypatch.setenv("AGENT_BRIDGE_ENABLE_WRITE", "1")
    monkeypatch.setattr(codex_mcp, "supports_full_tree_ownership", lambda: False)

    readonly = supervisor.run_sync(prompt="Review code", cwd=str(tmp_path), role="reviewer")
    assert readonly["status"] == "completed"
    worker = supervisor.run_sync(prompt="Edit code", cwd=str(tmp_path), role="worker")
    assert worker["success"] is False


def test_codex_handles_large_jsonl_line_and_oversized_intermediate_event(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    large_events = tmp_path / "large_events.json"
    large_events.write_text(
        json.dumps([
            {"type": "progress", "payload": "A" * (512 * 1024)},
            _assistant_message("Large OK"),
            {"type": "turn.completed"},
        ]),
        encoding="utf-8",
    )
    large_supervisor = _script_supervisor(
        monkeypatch,
        (
            "from pathlib import Path; "
            "import json, sys; "
            f"events = json.loads(Path({str(large_events)!r}).read_text(encoding='utf-8')); "
            "sys.stdin.read(); "
            "[print(json.dumps(e), flush=True) for e in events]"
        ),
    )
    large_result = large_supervisor.run_sync(prompt="Review", cwd=str(tmp_path))
    assert large_result["status"] == "completed", large_result.get("error")
    assert large_result["output"] == "Large OK"

    monkeypatch.setattr(codex_mcp, "_MAX_JSONL_LINE_CHARS", 1024)
    completed_sup = _fake_codex(monkeypatch, [
        {"type": "turn.started"},
        {"type": "progress", "payload": "B" * 4096},
        _assistant_message("Recovered OK"),
        {"type": "turn.completed"},
    ])
    res_ok = completed_sup.run_sync(prompt="Review", cwd=str(tmp_path))
    assert res_ok["status"] == "completed"
    assert res_ok["output"] == "Recovered OK"

    incomplete_sup = _fake_codex(monkeypatch, [
        {"type": "progress", "payload": "C" * 4096},
        {"type": "assistant", "text": "Partial"},
    ])
    res_err = incomplete_sup.run_sync(prompt="Review", cwd=str(tmp_path))
    assert res_err["status"] == "failed"
    assert "exceeding the size limit" in res_err["error"]


def test_codex_ignores_windows_einval_on_early_exit_stdin_write(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    class EinvalStdin:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            raise OSError(errno.EINVAL, "Invalid argument")

        def write(self, _data: str) -> int:
            raise OSError(errno.EINVAL, "Invalid argument")

        def close(self) -> None:
            pass

    class EinvalOwnedProcess(OwnedProcess):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.stdin = EinvalStdin()

    monkeypatch.setattr(codex_mcp, "OwnedProcess", EinvalOwnedProcess)
    supervisor = _script_supervisor(monkeypatch, (
        "import json; "
        "print(json.dumps({'type': 'assistant', 'text': 'Fast reply'}), flush=True); "
        "print(json.dumps({'type': 'turn.completed'}), flush=True)"
    ))
    result = supervisor.run_sync(prompt="x" * 200_000, cwd=str(tmp_path), timeout=5)
    assert result["status"] == "completed"
    assert result["output"] == "Fast reply"
