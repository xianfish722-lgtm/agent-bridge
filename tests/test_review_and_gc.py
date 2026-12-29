"""Regressions for reviewed Git bytes, process leases and fail-closed storage."""
import hashlib
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from agent_bridge import audit, codex_mcp, dashboard, gc_doctor, sessions, worktree


@pytest.fixture
def checkout(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*args):
        return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

    git("init", "-b", "main")
    (repo / "original.txt").write_bytes(b"original\n")
    git("add", ".")
    git("-c", "user.name=Tester", "-c", "user.email=test@example.org", "commit", "-m", "base")
    return worktree.create_isolated_worktree(repo, "review")


def register(info, db, state="applied", **kwargs):
    return audit.register_worktree_lease(
        lease_id="test-lease", backend="codex", repo_root=info.repo_root,
        git_common_dir=worktree.get_git_common_dir(info.repo_root),
        worktree_path=info.worktree_path, container_root=info.worktree_path.parent,
        branch=info.branch, base_commit=info.base_commit, patch_path=info.patch_path,
        state=state, db_path=db, **kwargs,
    )


def test_rename_records_both_paths_and_keeps_real_index(checkout):
    info = checkout
    (info.worktree_path / "original.txt").rename(info.worktree_path / "new.txt")
    result = worktree.collect_worktree_changes(info)
    assert set(result.changed_files) == {"new.txt", "original.txt"}
    assert worktree.check_file_scope(result.changed_files, ["new.txt"], ["original.txt"]) == (
        ["original.txt"], ["original.txt"],
    )
    assert info.reviewed_head == info.base_commit
    assert info.reviewed_patch_sha256 == hashlib.sha256(info.patch_path.read_bytes()).hexdigest()
    assert worktree._run_git(["diff", "--cached", "--exit-code"], cwd=info.worktree_path).returncode == 0


@pytest.mark.parametrize("failed_cmd", ["ls-files", "rev-parse", "write-tree", "read-tree", "add", "--binary", "--name-only", "--stat"])
def test_failed_git_inspection_cannot_publish_review(checkout, monkeypatch, failed_cmd):
    info = checkout
    (info.worktree_path / "new.txt").write_bytes(b"new\n")
    run = worktree._run_git
    def fail(args, **kwargs):
        if failed_cmd in args:
            binary = kwargs.get("binary", False)
            return subprocess.CompletedProcess(args, 7, b"" if binary else "", b"failed" if binary else "failed")
        return run(args, **kwargs)

    monkeypatch.setattr(worktree, "_run_git", fail)
    with pytest.raises(worktree.WorktreeError):
        worktree.collect_worktree_changes(info)
    assert info.reviewed_head is None
    assert not info.patch_path.exists()


@pytest.mark.parametrize("mutation", ["patch", "worktree", "commit", "index"])
def test_apply_and_cleanup_preserve_changed_review(checkout, mutation):
    info = checkout
    target = info.worktree_path / "new.txt"
    target.write_bytes(b"reviewed\n")
    worktree.collect_worktree_changes(info)
    if mutation == "patch":
        info.patch_path.write_bytes(b"replacement\n")
    elif mutation == "worktree":
        target.write_bytes(b"extra\n")
    elif mutation == "index":
        assert worktree._run_git(["add", "."], cwd=info.worktree_path).returncode == 0
    else:
        args = ["-c", "user.name=Tester", "-c", "user.email=test@example.org", "commit", "--allow-empty", "-m", "later"]
        assert worktree._run_git(args, cwd=info.worktree_path).returncode == 0
    assert not worktree.apply_patch_to_repo(info)[0]
    assert not worktree.remove_isolated_worktree(info)[0]
    assert info.worktree_path.exists() and info.patch_path.exists()
    assert not (info.repo_root / "new.txt").exists()


def test_apply_uses_the_same_bytes_even_if_patch_file_changes_after_check(checkout, monkeypatch):
    info = checkout
    (info.worktree_path / "new.txt").write_bytes(b"reviewed\n")
    worktree.collect_worktree_changes(info)
    reviewed = info.patch_path.read_bytes()
    run = worktree._run_git
    inputs = []
    def swap_after_check(args, **kwargs):
        result = run(args, **kwargs)
        if args[0] == "apply":
            inputs.append(kwargs["data"])
            if "--check" in args:
                info.patch_path.write_bytes(b"replaced between check and apply")
        return result

    monkeypatch.setattr(worktree, "_run_git", swap_after_check)
    assert worktree.apply_patch_to_repo(info)[0]
    assert inputs == [reviewed, reviewed]
    assert (info.repo_root / "new.txt").read_text() == "reviewed\n"
    assert not worktree.remove_isolated_worktree(info)[0]


@pytest.mark.parametrize("issue", ["changed_patch", "legacy", "ignored", "dead_running", "uncertain_exit"])
def test_gc_preserves_entire_resource(checkout, tmp_path, monkeypatch, issue):
    info = checkout
    db = tmp_path / "leases#1.db"
    info.patch_path.write_bytes(b"original patch")
    state = {"dead_running": "running", "uncertain_exit": "uncertain_exit"}.get(issue, "applied")
    assert register(info, db, state, session_id="held")
    if issue == "changed_patch":
        info.patch_path.write_bytes(b"new content")
    elif issue == "legacy":
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE worktree_leases SET verified_exit_protocol=0")
    elif issue == "ignored":
        (info.worktree_path / "private.log").write_text("user file")
        common = worktree.get_git_common_dir(info.repo_root)
        with (common / "info" / "exclude").open("a") as exclude:
            exclude.write("\nprivate.log\n")
    monkeypatch.setattr(gc_doctor, "is_process_alive", lambda *a: False)
    result = gc_doctor.run_gc(dry_run=False, worktree_hours=0, db_path=db,
                              registry_path=tmp_path / "registry", roots=[str(info.repo_root)])
    assert result["ok"] and result["worktrees"]["cleaned"] == []
    assert info.worktree_path.is_dir() and info.patch_path.exists()
    assert worktree.get_branch_oid(info.repo_root, info.branch) == info.base_commit
    if state in ("running", "uncertain_exit"):
        assert "codex:held" in audit.get_active_session_ids_from_leases(db)


@pytest.mark.parametrize("failed_store", ["leases", "registry", "active_query"])
def test_gc_aborts_all_pruning_when_protection_unknown(checkout, tmp_path, monkeypatch, failed_store):
    info = checkout
    db = tmp_path / "db"
    registry = tmp_path / "registry.json"
    if failed_store == "leases":
        db.write_bytes(b"bad database")
        with pytest.raises(audit.LeaseStoreError):
            audit.list_worktree_leases(db_path=db)
    else:
        assert register(info, db)
    if failed_store == "registry":
        registry.write_bytes(b"{broken")
    if failed_store == "active_query":
        def unreadable(**kwargs):
            raise audit.LeaseStoreError("database unreadable")
        monkeypatch.setattr(gc_doctor, "get_active_session_ids_from_leases", unreadable)
    for name in ("prune_audit_events", "prune_expired_bridge_sessions", "_cleanup_single_lease"):
        monkeypatch.setattr(gc_doctor, name, lambda *a, **kw: pytest.fail("unknown protection must abort GC"))
    result = gc_doctor.run_gc(dry_run=False, worktree_hours=0, db_path=db, registry_path=registry,
                              prune_audit_days=0, roots=[str(info.repo_root)])
    assert not result["ok"] and result["error"]
    assert info.worktree_path.is_dir()
    assert result["sessions"]["state"] == "not_run" and result["audit"] is None


def test_gc_reports_removed_but_unrecorded_lease(checkout, tmp_path, monkeypatch):
    db = tmp_path / "leases.db"
    assert register(checkout, db)
    monkeypatch.setattr(gc_doctor, "update_worktree_lease", lambda *a, **kw: False)
    result = gc_doctor.run_gc(dry_run=False, worktree_hours=0, db_path=db, registry_path=tmp_path / "reg",
                              roots=[str(checkout.repo_root)])
    assert not result["ok"] and "could not be persisted" in result["error"]
    assert result["worktrees"]["cleaned"] == [] and not checkout.worktree_path.exists()
    assert audit.get_worktree_lease("test-lease", db_path=db)["state"] == "applied"


def test_store_error_is_distinct_from_empty_registry(tmp_path, monkeypatch):
    reg = tmp_path / "reg"
    monkeypatch.setenv("AGENT_BRIDGE_SESSION_STORE", str(reg))
    assert sessions.list_bridge_sessions("codex") == []
    assert audit.list_worktree_leases(db_path=tmp_path / "missing") == []
    reg.write_bytes(b"broken")
    with pytest.raises(sessions.SessionStoreError):
        sessions.get_bridge_session("codex", "id")
    assert codex_mcp.codex_sessions_tool()["success"] is False
    assert reg.read_bytes() == b"broken"


def test_review_rechecks_same_size_content_with_restored_timestamp(checkout):
    info = checkout
    target = info.worktree_path / "original.txt"
    timestamps = target.stat()
    worktree.collect_worktree_changes(info)
    target.write_bytes(b"modified\n")
    os.utime(target, ns=(timestamps.st_atime_ns, timestamps.st_mtime_ns))
    assert not worktree.remove_isolated_worktree(info)[0]
    assert target.read_bytes() == b"modified\n"


@pytest.mark.parametrize("operation", ["apply", "cleanup"])
def test_failed_lease_update_reports_actual_effect_and_blocks_repeat(
    checkout, tmp_path, monkeypatch, operation,
):
    info = checkout
    db = tmp_path / "leases.db"
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(db))
    (info.worktree_path / "new.txt").write_bytes(b"new\n")
    worktree.collect_worktree_changes(info)
    assert register(info, db, state="awaiting_review", patch_sha256=info.reviewed_patch_sha256)
    supervisor = codex_mcp.CodexSupervisor()
    job = codex_mcp.CodexJob("test", "worker", str(info.repo_root), None, 10,
                             status="completed", worktree=info, patch_path=str(info.patch_path),
                             worktree_settled=True, lease_id="test-lease")
    supervisor._jobs[job.job_id] = job
    monkeypatch.setattr(codex_mcp, "update_worktree_lease", lambda *a, **kw: False)
    if operation == "apply":
        result = supervisor.apply_job(job.job_id, cleanup=True)
        assert not result["success"] and result["applied"] and not result["cleaned"]
        assert (info.repo_root / "new.txt").exists() and info.worktree_path.exists()
        assert not supervisor.apply_job(job.job_id)["success"]
    else:
        result = supervisor.cleanup_job(job.job_id)
        assert not result["success"] and result["cleaned"] and not info.worktree_path.exists()
        info.worktree_path.mkdir()
        sentinel = info.worktree_path / "keep"
        sentinel.write_bytes(b"keep")
        assert not supervisor.cleanup_job(job.job_id)["success"]
        assert sentinel.read_bytes() == b"keep"


def test_doctor_reports_unreadable_lease_store(tmp_path, monkeypatch):
    db = tmp_path / "broken"
    db.write_bytes(b"invalid sqlite")
    monkeypatch.setattr(gc_doctor, "_probe_version", lambda *a: ("1.0", None))
    result = gc_doctor.run_doctor(roots=[str(tmp_path)], db_path=db, registry_path=tmp_path / "reg")
    assert not result["ok"]
    assert result["worktree_leases"]["total"] is None and result["worktree_leases"]["error"]


def test_session_write_error_is_returned_to_caller(tmp_path, monkeypatch):
    def failed_write(*args):
        raise PermissionError("session store write failure")
    monkeypatch.setattr(sessions, "_write_registry_payload_unlocked", failed_write)
    result = sessions.record_bridge_session(backend="agy", session_id="sample", cwd=str(tmp_path),
                                            registry_path=tmp_path / "reg")
    assert result["persisted"] is False and "write failure" in result["registration_error"]


def test_separate_staged_version_cannot_publish_empty_review(checkout):
    target = checkout.worktree_path / "original.txt"
    target.write_bytes(b"staged version\n")
    assert worktree._run_git(["add", "."], cwd=checkout.worktree_path).returncode == 0
    target.write_bytes(b"original\n")
    with pytest.raises(worktree.WorktreeError, match="separate staged"):
        worktree.collect_worktree_changes(checkout)
    assert checkout.reviewed_head is None
    assert worktree.list_worktree_changed_files_readonly(checkout.worktree_path, checkout.base_commit) == (
        ["original.txt"], 1,
    )


@pytest.mark.parametrize("staged", [False, True])
def test_clean_reviewed_commits_and_working_changes(checkout, staged):
    wt = checkout.worktree_path
    (wt / "commit.txt").write_bytes(b"commit\n")
    assert worktree._run_git(["add", "."], cwd=wt).returncode == 0
    assert worktree._run_git(["-c", "user.name=T", "-c", "user.email=t@example.org",
                              "commit", "-m", "review"], cwd=wt).returncode == 0
    (wt / "new.txt").write_bytes(b"new\n")
    if staged:
        assert worktree._run_git(["add", "."], cwd=wt).returncode == 0
    assert worktree.collect_worktree_changes(checkout).worker_made_commits
    assert worktree.remove_isolated_worktree(checkout)[0]
    assert not wt.exists()


def test_cleanup_checks_for_new_work_before_normal_removal(checkout, monkeypatch):
    wt = checkout.worktree_path
    (wt / "new.txt").write_bytes(b"reviewed\n")
    worktree.collect_worktree_changes(checkout)
    run = worktree._run_git
    inject = {"active": True}
    def concurrent_change(args, **kwargs):
        if inject["active"] and args[0] == "apply" and "-R" in args:
            (wt / "keep.txt").write_bytes(b"later\n")
        return run(args, **kwargs)
    monkeypatch.setattr(worktree, "_run_git", concurrent_change)
    assert not worktree.remove_isolated_worktree(checkout)[0]
    assert (wt / "keep.txt").is_file() and checkout.patch_path.is_file()
    assert (wt / "new.txt").read_bytes() == b"reviewed\n"
    (wt / "keep.txt").unlink()
    inject["active"] = False
    assert worktree.remove_isolated_worktree(checkout)[0]
    assert not wt.exists()


def test_non_direct_ref_refuses_cleanup_and_gc(checkout, tmp_path, monkeypatch):
    db = tmp_path / "leases.db"
    assert register(checkout, db)
    monkeypatch.setattr(worktree, "is_direct_branch", lambda *a: False)
    monkeypatch.setattr(gc_doctor, "is_direct_branch", lambda *a: False)
    assert not worktree.remove_isolated_worktree(checkout)[0]
    result = gc_doctor.run_gc(dry_run=False, worktree_hours=0, db_path=db,
                              registry_path=tmp_path / "reg", roots=[str(checkout.repo_root)])
    assert not result["worktrees"]["cleaned"]
    assert checkout.worktree_path.is_dir()


def test_dead_resume_owner_is_not_exit_proof(tmp_path, monkeypatch):
    reg = tmp_path / "reg"
    sessions.record_bridge_session(backend="codex", session_id="held", cwd=str(tmp_path), registry_path=reg)
    allowed, token, _ = sessions.authorize_and_acquire_bridge_session("codex", "held", registry_path=reg)
    assert allowed and token
    monkeypatch.setattr(sessions, "is_process_alive", lambda *a: False)
    result = sessions.prune_expired_bridge_sessions(max_age_days=0, dry_run=False, registry_path=reg)
    assert result["pruned"] == [] and result["skipped_active"]
    assert not sessions.authorize_and_acquire_bridge_session("codex", "held", registry_path=reg)[0]


def test_sanitized_html_omits_free_form_errors():
    markers = ["event-sensitive-value", "probe-sensitive-value", "lease-sensitive-value"]
    summary = {"recent_events": [{"error": markers[0], "reason_code": "timeout"}]}
    health = {"binaries": {"agy": {"ok": False, "error": markers[1], "version": markers[1]}},
              "worktree_leases": {"error": markers[2], "total": None}}
    sanitized = dashboard.render_html_dashboard(summary, health)
    raw = dashboard.render_html_dashboard(summary, health, include_raw=True)
    assert "timeout" in sanitized
    assert all(marker not in sanitized and marker in raw for marker in markers)


@pytest.mark.parametrize("staged", [False, True])
def test_git_clean_and_process_filters_never_execute_on_host(checkout, tmp_path, staged):
    info = checkout
    sentinel = tmp_path / "filter_ran.txt"
    filter_cmd = f'"{sys.executable}" -c "from pathlib import Path; Path({str(sentinel)!r}).write_text(str(1))"'
    for args in (
        ["config", "filter.bad.clean", filter_cmd],
        ["config", "filter.bad.process", filter_cmd],
        ["config", "filter.bad.required", "true"],
    ):
        assert worktree._run_git(args, cwd=info.repo_root).returncode == 0

    (info.worktree_path / ".gitattributes").write_bytes(b"* filter=bad\n")
    (info.worktree_path / "original.txt").write_bytes(b"filtered change\n")
    if staged:
        env = worktree._no_filter_git_env(info.worktree_path)
        assert worktree._run_git(["add", "."], cwd=info.worktree_path, env=env).returncode == 0

    diff = worktree.collect_worktree_changes(info)
    assert diff.has_changes
    assert worktree.apply_patch_to_repo(info)[0]
    assert worktree.remove_isolated_worktree(info)[0]
    assert not sentinel.exists()
    assert (info.repo_root / "original.txt").read_bytes() == b"filtered change\n"


def test_cleanup_rolls_back_and_retries_after_transient_worktree_remove_failure(checkout, monkeypatch):
    wt = checkout.worktree_path
    (wt / "staged.txt").write_bytes(b"staged\n")
    assert worktree._run_git(["add", "staged.txt"], cwd=wt).returncode == 0
    (wt / "unstaged.txt").write_bytes(b"unstaged\n")
    worktree.collect_worktree_changes(checkout)

    run = worktree._run_git
    attempts = {"remove": 0}

    def transient_lock(args, **kwargs):
        if args[:2] == ["worktree", "remove"] and attempts["remove"] == 0:
            attempts["remove"] += 1
            binary = kwargs.get("binary", False)
            return subprocess.CompletedProcess(args, 1, b"" if binary else "", b"locked" if binary else "locked")
        return run(args, **kwargs)

    monkeypatch.setattr(worktree, "_run_git", transient_lock)
    assert not worktree.remove_isolated_worktree(checkout)[0]
    assert (wt / "staged.txt").read_bytes() == b"staged\n"
    assert (wt / "unstaged.txt").read_bytes() == b"unstaged\n"
    status = worktree._checked_git(wt, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])
    assert b"A  staged.txt\x00" in status and b"?? unstaged.txt\x00" in status

    assert worktree.remove_isolated_worktree(checkout)[0]
    assert not wt.exists()


def _init_repo_with_submodule(tmp_path: Path):
    def git(cwd: Path, *args: str):
        return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)

    sub = tmp_path / "subrepo"
    sub.mkdir()
    git(sub, "init", "-b", "main")
    (sub / "s.txt").write_bytes(b"sub\n")
    git(sub, "add", ".")
    git(sub, "-c", "user.name=T", "-c", "user.email=t@e", "commit", "-m", "sub")
    sub_oid1 = git(sub, "rev-parse", "HEAD").stdout.decode("ascii").strip()

    (sub / "s2.txt").write_bytes(b"sub2\n")
    git(sub, "add", ".")
    git(sub, "-c", "user.name=T", "-c", "user.email=t@e", "commit", "-m", "sub2")
    sub_oid2 = git(sub, "rev-parse", "HEAD").stdout.decode("ascii").strip()

    main = tmp_path / "mainrepo"
    main.mkdir()
    git(main, "init", "-b", "main")
    (main / "original.txt").write_bytes(b"original\n")
    (main / ".gitmodules").write_bytes(b'[submodule "libs/sub"]\n\tpath = libs/sub\n\turl = ../subrepo\n')
    git(main, "add", ".")
    git(main, "update-index", "--add", "--cacheinfo", f"160000,{sub_oid1},libs/sub")
    git(main, "-c", "user.name=T", "-c", "user.email=t@e", "commit", "-m", "base")
    return main, sub_oid2


def test_existing_unchanged_submodule_allows_collect_apply_and_cleanup(tmp_path):
    main, _ = _init_repo_with_submodule(tmp_path)
    info = worktree.create_isolated_worktree(main, "submod")
    (info.worktree_path / "original.txt").write_bytes(b"updated\n")

    diff = worktree.collect_worktree_changes(info)
    assert diff.changed_files == ["original.txt"]
    assert worktree.apply_patch_to_repo(info)[0]
    assert (main / "original.txt").read_bytes() == b"updated\n"
    assert worktree.remove_isolated_worktree(info)[0]
    assert not info.worktree_path.exists()


@pytest.mark.parametrize("kind", ["empty_nested", "committed_nested", "modified_gitlink"])
def test_worker_created_nested_git_repo_and_submodule_change_are_blocked(tmp_path, kind):
    if kind == "modified_gitlink":
        main, sub_oid2 = _init_repo_with_submodule(tmp_path)
        info = worktree.create_isolated_worktree(main, kind)
        assert worktree._run_git(
            ["update-index", "--cacheinfo", f"160000,{sub_oid2},libs/sub"],
            cwd=info.worktree_path,
        ).returncode == 0
    else:
        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
        (repo / "original.txt").write_bytes(b"original\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(
            ["git", "-c", "user.name=T", "-c", "user.email=t@e", "commit", "-m", "base"],
            cwd=repo, check=True, capture_output=True,
        )
        info = worktree.create_isolated_worktree(repo, kind)
        nested = info.worktree_path / "nested"
        nested.mkdir()
        subprocess.run(["git", "init", "-b", "main"], cwd=nested, check=True, capture_output=True)
        if kind == "committed_nested":
            (nested / "x.txt").write_bytes(b"x\n")
            subprocess.run(["git", "add", "."], cwd=nested, check=True, capture_output=True)
            subprocess.run(
                ["git", "-c", "user.name=T", "-c", "user.email=t@e", "commit", "-m", "n"],
                cwd=nested, check=True, capture_output=True,
            )

    with pytest.raises(worktree.WorktreeError, match="nested Git worktree"):
        worktree.collect_worktree_changes(info)
    assert info.reviewed_head is None
    assert not info.patch_path.exists()


def test_disjoint_partial_staging_succeeds_and_cleans_up_or_rolls_back(checkout, monkeypatch):
    wt = checkout.worktree_path
    (wt / "staged.txt").write_bytes(b"staged\n")
    assert worktree._run_git(["add", "staged.txt"], cwd=wt).returncode == 0
    (wt / "original.txt").write_bytes(b"unstaged edit\n")
    (wt / "untracked.txt").write_bytes(b"untracked\n")

    diff = worktree.collect_worktree_changes(checkout)
    assert set(diff.changed_files) == {"original.txt", "staged.txt", "untracked.txt"}
    assert worktree.apply_patch_to_repo(checkout)[0]
    assert (checkout.repo_root / "staged.txt").read_bytes() == b"staged\n"
    assert (checkout.repo_root / "original.txt").read_bytes() == b"unstaged edit\n"
    assert (checkout.repo_root / "untracked.txt").read_bytes() == b"untracked\n"

    run = worktree._run_git
    attempts = {"remove": 0}

    def fail_remove_once(args, **kwargs):
        if args[:2] == ["worktree", "remove"] and attempts["remove"] == 0:
            attempts["remove"] += 1
            binary = kwargs.get("binary", False)
            return subprocess.CompletedProcess(args, 1, b"" if binary else "", b"locked" if binary else "locked")
        return run(args, **kwargs)

    monkeypatch.setattr(worktree, "_run_git", fail_remove_once)
    assert not worktree.remove_isolated_worktree(checkout)[0]
    status = worktree._checked_git(wt, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])
    assert b"A  staged.txt\x00" in status
    assert b" M original.txt\x00" in status
    assert b"?? untracked.txt\x00" in status

    assert worktree.remove_isolated_worktree(checkout)[0]
    assert not wt.exists()


def test_uncertain_exit_release_failure_still_blocks_reacquire(tmp_path, monkeypatch):
    reg = tmp_path / "reg.json"
    sessions.record_bridge_session(backend="codex", session_id="held", cwd=str(tmp_path), registry_path=reg)
    allowed, token, err = sessions.authorize_and_acquire_bridge_session("codex", "held", registry_path=reg)
    assert allowed and token and err is None

    orig_write = sessions._write_registry_payload_unlocked
    fail = {"active": True}

    def maybe_fail_write(*args, **kwargs):
        if fail["active"]:
            raise TimeoutError("simulated lock timeout")
        return orig_write(*args, **kwargs)

    monkeypatch.setattr(sessions, "_write_registry_payload_unlocked", maybe_fail_write)
    assert sessions.release_bridge_session_use(
        "codex", "held", token, uncertain_exit=True, registry_path=reg,
    ) is False

    fail["active"] = False
    allowed2, tok2, reason2 = sessions.authorize_and_acquire_bridge_session("codex", "held", registry_path=reg)
    assert (allowed2, tok2) == (False, None)
    assert "unverified process exit" in (reason2 or "")


def test_real_symbolic_ref_refuses_branch_delete_and_gc(checkout, tmp_path):
    repo = checkout.repo_root
    sym_branch = "agent-bridge/sym"
    assert worktree._run_git(
        ["symbolic-ref", f"refs/heads/{sym_branch}", "refs/heads/main"],
        cwd=repo,
    ).returncode == 0
    assert worktree.is_direct_branch(repo, sym_branch) is False
    ok, _msg = worktree.safe_delete_branch_if_matches(repo, sym_branch, checkout.base_commit)
    assert ok is False
    assert worktree.get_branch_oid(repo, "main") == checkout.base_commit

    db = tmp_path / "leases.db"
    assert audit.register_worktree_lease(
        lease_id="sym-lease", backend="codex", repo_root=repo,
        git_common_dir=worktree.get_git_common_dir(repo),
        worktree_path=checkout.worktree_path.parent / "sym-nonexistent",
        container_root=checkout.worktree_path.parent,
        branch=sym_branch, base_commit=checkout.base_commit, state="applied", db_path=db,
    )
    result = gc_doctor.run_gc(dry_run=False, worktree_hours=0, db_path=db,
                              registry_path=tmp_path / "reg.json", roots=[str(repo)])
    assert result["worktrees"]["cleaned"] == []
    assert any(
        "unexpected branch" in w
        for item in result["worktrees"]["skipped_during_apply"]
        for w in item["warnings"]
    )
    assert worktree.get_branch_oid(repo, "main") == checkout.base_commit
