"""Git worktree isolation, diff/patch capture, scope checking, and safe apply helpers for Phase 2A."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

_GIT_TIMEOUT_S = 30
_WORKTREE_ROOT_DIRNAME = ".agent-bridge-worktrees"
_PATCH_SUBDIR = ".patches"


class WorktreeError(RuntimeError):
    """Raised when git worktree creation, diffing, applying, or cleanup fails."""


@dataclass(slots=True)
class WorktreeInfo:
    repo_root: Path
    worktree_path: Path
    branch: str
    base_commit: str
    patch_path: Path
    reviewed_head: str | None = None
    reviewed_patch_sha256: str | None = None
    reviewed_index_tree: str | None = None


@dataclass(slots=True)
class WorktreeDiff:
    changed_files: list[str]
    diff_stat: str
    patch_path: Path | None
    has_changes: bool
    worker_made_commits: bool


def _run_git(
    args: list[str],
    *,
    cwd: Path,
    binary: bool = False,
    timeout: int = _GIT_TIMEOUT_S,
    data: bytes | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            stdin=subprocess.DEVNULL if data is None else None,
            input=data,
            env=env,
            capture_output=True,
            text=not binary,
            encoding=None if binary else "utf-8",
            errors=None if binary else "replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorktreeError(f"git {' '.join(args[:3])} failed to launch: {exc}") from exc


def get_git_root(cwd: Path) -> Path | None:
    """Return resolved Git repository root for `cwd`, or None if not in a Git repo."""
    if not cwd.exists() or not cwd.is_dir():
        return None
    proc = _run_git(["rev-parse", "--show-toplevel"], cwd=cwd)
    if proc.returncode != 0:
        return None
    raw = (proc.stdout or "").strip()
    return Path(raw).resolve() if raw else None


def get_head_commit(repo_root: Path) -> str:
    proc = _run_git(["rev-parse", "HEAD"], cwd=repo_root)
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        raise WorktreeError(f"Repository has no valid HEAD commit: {stderr}")
    return (proc.stdout or "").strip()


def ensure_local_git_exclude(repo_root: Path, pattern: str) -> None:
    """Ensure `pattern` exists in local `.git/info/exclude` without touching `.gitignore`."""
    proc = _run_git(["rev-parse", "--git-common-dir"], cwd=repo_root)
    if proc.returncode != 0:
        return
    common_raw = (proc.stdout or "").strip()
    if not common_raw:
        return
    common_dir = Path(common_raw)
    if not common_dir.is_absolute():
        common_dir = (repo_root / common_dir).resolve()
    info_dir = common_dir / "info"
    exclude_file = info_dir / "exclude"
    try:
        info_dir.mkdir(parents=True, exist_ok=True)
        existing = exclude_file.read_text(encoding="utf-8", errors="replace") if exclude_file.is_file() else ""
        lines = [line.strip() for line in existing.splitlines()]
        if pattern in lines:
            return
        prefix = "" if (not existing or existing.endswith("\n")) else "\n"
        with exclude_file.open("a", encoding="utf-8") as fh:
            fh.write(f"{prefix}{pattern}\n")
    except OSError:
        return


def create_isolated_worktree(repo_root: Path, job_id: str) -> WorktreeInfo:
    """Create a sibling Git worktree outside `repo_root` so the main working tree stays clean."""
    base_commit = get_head_commit(repo_root)
    container = repo_root.parent / _WORKTREE_ROOT_DIRNAME
    patches_dir = container / _PATCH_SUBDIR
    safe_repo_name = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in repo_root.name)[:40] or "repo"
    worktree_path = container / f"{safe_repo_name}-{job_id}"
    branch = f"agent-bridge/{job_id}"
    patch_path = patches_dir / f"{job_id}.patch"

    if (has_reparse_point_in_chain(worktree_path, container=container)
            or has_reparse_point_in_chain(patch_path, container=patches_dir)):
        raise WorktreeError("worktree or patch path failed containment checks")
    container.mkdir(parents=True, exist_ok=True)
    patches_dir.mkdir(parents=True, exist_ok=True)

    proc = _run_git(
        ["worktree", "add", "-b", branch, str(worktree_path), base_commit],
        cwd=repo_root,
    )
    if proc.returncode != 0:
        stderr = (proc.stderr or proc.stdout or "").strip()[:500]
        raise WorktreeError(f"git worktree add failed: {stderr}")

    return WorktreeInfo(
        repo_root=repo_root,
        worktree_path=worktree_path,
        branch=branch,
        base_commit=base_commit,
        patch_path=patch_path,
    )


def _checked_git(repo: Path, args: list[str], *, env: dict[str, str] | None = None) -> bytes:
    result = _run_git(args, cwd=repo, binary=True, env=env)
    if result.returncode:
        reason = result.stderr.decode("utf-8", "replace").strip()
        raise WorktreeError(f"git {args[0]} failed ({result.returncode}): {reason}")
    return result.stdout


def _no_filter_git_env(repo: Path, *, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a Git environment with external clean/process/smudge filters and fsmonitor disabled."""
    proc = _run_git(
        ["config", "--includes", "--null", "--get-regexp", r"^filter\..*\.(clean|process|smudge|required)$"],
        cwd=repo,
        binary=True,
        env=base_env,
    )
    if proc.returncode not in (0, 1):
        reason = (proc.stderr or b"").decode("utf-8", "replace").strip()
        raise WorktreeError(f"git config failed ({proc.returncode}): {reason}")
    keys = sorted({
        entry.split(b"\n", 1)[0].decode("utf-8", "surrogateescape")
        for entry in (proc.stdout or b"").split(b"\0")
        if entry
    })
    env = dict(os.environ if base_env is None else base_env)
    raw_count = env.get("GIT_CONFIG_COUNT", "0")
    try:
        idx = max(0, int(raw_count))
    except ValueError:
        idx = 0
    overrides: list[tuple[str, str]] = [("core.fsmonitor", "false")]
    for key in keys:
        overrides.append((key, "false" if key.endswith(".required") else ""))
    for key, val in overrides:
        env[f"GIT_CONFIG_KEY_{idx}"] = key
        env[f"GIT_CONFIG_VALUE_{idx}"] = val
        idx += 1
    env["GIT_CONFIG_COUNT"] = str(idx)
    return env


def _snapshot(wt: Path) -> tuple[str, str, str]:
    """Freeze index and working file contents without staging anything in the real checkout."""
    if not wt.is_dir():
        raise WorktreeError("worktree missing during inspection")
    head = get_head_commit(wt)
    base_env = _no_filter_git_env(wt)
    flags = _checked_git(wt, ["ls-files", "-v", "-z"], env=base_env).split(b"\0")
    if any(entry and not entry.startswith(b"H ") for entry in flags):
        raise WorktreeError("worktree has unresolved, skipped or assume-unchanged index entries")
    index_path = Path(_checked_git(wt, ["rev-parse", "--git-path", "index"], env=base_env).decode("utf-8").strip())
    with tempfile.TemporaryDirectory(prefix="bridge-index-") as tmp:
        temp_index = Path(tmp) / "index"
        shutil.copyfile(wt / index_path, temp_index)
        env = {**base_env, "GIT_INDEX_FILE": str(temp_index)}
        index_tree = _checked_git(wt, ["write-tree"], env=env).decode("ascii").strip()
        # Rebuild from the staged tree to force a content read even when size and mtime match.
        temp_index.unlink()
        _checked_git(wt, ["read-tree", index_tree], env=env)
        _checked_git(wt, ["add", "-A", "--", "."], env=env)
        tree = _checked_git(wt, ["write-tree"], env=env).decode("ascii").strip()
    if get_head_commit(wt) != head:
        raise WorktreeError("worktree HEAD changed during inspection")
    return head, index_tree, tree


def _registered_head(info: WorktreeInfo) -> str:
    registered = list_registered_git_worktrees(info.repo_root)
    ref = f"refs/heads/{info.branch}"
    if not is_direct_branch(info.repo_root, info.branch) or sum(row.get("branch") == ref for row in registered or ()) != 1:
        raise WorktreeError("branch is symbolic, shared or no longer registered")
    for row in registered or ():
        if row.get("worktree") and Path(row["worktree"]).resolve() == info.worktree_path.resolve():
            if row.get("branch") == f"refs/heads/{info.branch}" and "locked" not in row:
                oid = get_branch_oid(info.repo_root, info.branch)
                if oid and oid == row.get("HEAD"):
                    return oid
    raise WorktreeError("original worktree branch registration or OID could not be verified")


def _patch_bytes(
    info: WorktreeInfo,
    tree: str,
    *,
    base: str | None = None,
    env: dict[str, str] | None = None,
) -> bytes:
    return _checked_git(info.worktree_path, [
        "diff", "--binary", "--full-index", "--no-renames", "--no-ext-diff",
        "--no-textconv", base or info.base_commit, tree, "--",
    ], env=env)


def _gitlink_entries(wt: Path, rev: str, *, env: dict[str, str] | None = None) -> dict[bytes, bytes]:
    rows = _checked_git(wt, ["ls-tree", "-r", "-z", rev], env=env).split(b"\0")
    entries: dict[bytes, bytes] = {}
    for row in rows:
        if row.startswith(b"160000 "):
            meta, sep, path = row.partition(b"\t")
            parts = meta.split()
            if sep and len(parts) >= 3:
                entries[path] = parts[2]
    return entries


def _untracked_nested_git_dirs(wt: Path, *, env: dict[str, str] | None = None) -> list[bytes]:
    raw = _checked_git(wt, ["ls-files", "--others", "--exclude-standard", "-z"], env=env)
    return [entry for entry in raw.split(b"\0") if entry.endswith(b"/")]


def _ensure_no_nested_git_changes(
    info: WorktreeInfo,
    tree: str,
    index_tree: str,
    *,
    env: dict[str, str] | None = None,
) -> None:
    wt = info.worktree_path
    if _untracked_nested_git_dirs(wt, env=env):
        raise WorktreeError("nested Git worktree requires manual review")
    base_links = _gitlink_entries(wt, info.base_commit, env=env)
    tree_links = _gitlink_entries(wt, tree, env=env)
    index_links = _gitlink_entries(wt, index_tree, env=env)
    if tree_links != base_links or index_links != base_links:
        raise WorktreeError("nested Git worktree or submodule change requires manual review")


def _diff_tree_paths(
    wt: Path,
    left: str,
    right: str,
    *,
    env: dict[str, str] | None = None,
) -> set[bytes]:
    raw = _checked_git(wt, ["diff-tree", "--no-renames", "-r", "--name-only", "-z", left, right], env=env)
    return {entry for entry in raw.split(b"\0") if entry}


def _has_conflicting_staged_paths(
    wt: Path,
    head_tree: str,
    index_tree: str,
    tree: str,
    *,
    env: dict[str, str] | None = None,
) -> bool:
    if index_tree in (head_tree, tree):
        return False
    staged = _diff_tree_paths(wt, head_tree, index_tree, env=env)
    unstaged = _diff_tree_paths(wt, index_tree, tree, env=env)
    if staged & unstaged:
        return True
    for s_path in staged:
        for u_path in unstaged:
            if s_path.startswith(u_path + b"/") or u_path.startswith(s_path + b"/"):
                return True
    return False


def collect_worktree_changes(info: WorktreeInfo) -> WorktreeDiff:
    original_head = _registered_head(info)
    wt_env = _no_filter_git_env(info.worktree_path)
    if _untracked_nested_git_dirs(info.worktree_path, env=wt_env):
        raise WorktreeError("nested Git worktree requires manual review")
    head, index_tree, tree = _snapshot(info.worktree_path)
    head_tree = _checked_git(info.worktree_path, ["rev-parse", f"{head}^{{tree}}"], env=wt_env).decode("ascii").strip()
    if _has_conflicting_staged_paths(info.worktree_path, head_tree, index_tree, tree, env=wt_env):
        raise WorktreeError("index contains a separate staged version; preserving worktree for review")
    _ensure_no_nested_git_changes(info, tree, index_tree, env=wt_env)
    patch = _patch_bytes(info, tree, env=wt_env)
    names = _checked_git(info.worktree_path, [
        "diff", "--no-renames", "--name-only", "-z", info.base_commit, tree, "--",
    ], env=wt_env)
    changed_files = [p.decode("utf-8", "surrogateescape") for p in names.split(b"\0") if p]
    stat_text = _checked_git(info.worktree_path, [
        "diff", "--no-renames", "--stat", info.base_commit, tree, "--",
    ], env=wt_env).decode("utf-8", "replace").strip()
    if head != original_head or head != _registered_head(info):
        raise WorktreeError("worktree HEAD changed during collection")
    if bool(patch) != bool(changed_files):
        raise WorktreeError("inconsistent patch and file list")
    if patch:
        container = info.repo_root.parent / _WORKTREE_ROOT_DIRNAME / _PATCH_SUBDIR
        if has_reparse_point_in_chain(info.patch_path, container=container):
            raise WorktreeError("patch path failed containment checks")
        with info.patch_path.open("xb") as output:
            output.write(patch)
    info.reviewed_head = head
    info.reviewed_index_tree = index_tree
    info.reviewed_patch_sha256 = hashlib.sha256(patch).hexdigest()
    return WorktreeDiff(changed_files, stat_text, info.patch_path if patch else None,
                        bool(patch), head != info.base_commit)


def _normalize_rel(path_str: str) -> str:
    cleaned = path_str.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def _matches_rule(rel_path: str, rule: str) -> bool:
    norm_path = _normalize_rel(os.path.normcase(rel_path))
    norm_rule = _normalize_rel(os.path.normcase(rule.strip()))
    if not norm_rule:
        return False
    if any(ch in norm_rule for ch in ("*", "?", "[")):
        return fnmatch.fnmatch(norm_path, norm_rule)
    return norm_path == norm_rule or norm_path.startswith(f"{norm_rule}/")


def check_file_scope(
    changed_files: list[str],
    allowed_files: list[str] | None = None,
    forbidden_files: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Return `(violated_forbidden, outside_allowed)` file lists."""
    allowed = [item for item in (allowed_files or []) if item and item.strip()]
    forbidden = [item for item in (forbidden_files or []) if item and item.strip()]

    violated_forbidden: list[str] = []
    outside_allowed: list[str] = []

    for rel in changed_files:
        if forbidden and any(_matches_rule(rel, rule) for rule in forbidden):
            violated_forbidden.append(rel)
        if allowed and not any(_matches_rule(rel, rule) for rule in allowed):
            outside_allowed.append(rel)

    return violated_forbidden, outside_allowed


@dataclass
class _VerifiedWorktree:
    head: str
    patch: bytes
    staged_patch: bytes
    unstaged_patch: bytes


def _verified_review(info: WorktreeInfo, *, cleanup: bool) -> _VerifiedWorktree:
    wt = info.worktree_path
    container = info.repo_root.parent / _WORKTREE_ROOT_DIRNAME
    if (has_reparse_point_in_chain(wt, container=container)
            or has_reparse_point_in_chain(info.patch_path, container=container / _PATCH_SUBDIR)):
        raise WorktreeError("worktree or patch path changed identity")
    original_head = _registered_head(info)
    wt_env = _no_filter_git_env(wt)
    if cleanup and _untracked_nested_git_dirs(wt, env=wt_env):
        raise WorktreeError("nested Git worktree requires manual review")
    head, index_tree, tree = _snapshot(wt)
    expected = info.reviewed_head or info.base_commit
    if head != expected or original_head != expected:
        raise WorktreeError("worktree branch OID changed since review")
    patch = _patch_bytes(info, tree, env=wt_env)
    digest = info.reviewed_patch_sha256
    head_tree = _checked_git(wt, ["rev-parse", f"{head}^{{tree}}"], env=wt_env).decode("ascii").strip()
    if digest is None:
        if patch or head_tree != index_tree or info.patch_path.exists():
            raise WorktreeError("unreviewed changes or patch present")
    elif hashlib.sha256(patch).hexdigest() != digest or index_tree != info.reviewed_index_tree:
        raise WorktreeError("worktree contents or staged changes differ from review")
    if patch:
        saved = info.patch_path.read_bytes()
        if hashlib.sha256(saved).hexdigest() != digest:
            raise WorktreeError("saved patch differs from reviewed bytes")
        patch = saved
    elif info.patch_path.exists():
        raise WorktreeError("unexpected patch artifact")
    staged_patch = b""
    unstaged_patch = b""
    if cleanup:
        if _checked_git(wt, ["ls-files", "--others", "--ignored", "--exclude-standard", "-z"], env=wt_env):
            raise WorktreeError("ignored worktree files require manual review")
        _ensure_no_nested_git_changes(info, tree, index_tree, env=wt_env)
        if _has_conflicting_staged_paths(wt, head_tree, index_tree, tree, env=wt_env):
            raise WorktreeError("index contains a separate staged version; preserving worktree")
        if index_tree != head_tree:
            staged_patch = _patch_bytes(info, index_tree, base=head, env=wt_env)
            if not staged_patch:
                raise WorktreeError("staged changes could not be represented by a patch")
        if tree != index_tree:
            unstaged_patch = _patch_bytes(info, tree, base=index_tree, env=wt_env)
            if not unstaged_patch:
                raise WorktreeError("uncommitted changes could not be represented by a patch")
    return _VerifiedWorktree(expected, patch, staged_patch, unstaged_patch)


def apply_patch_to_repo(info: WorktreeInfo) -> tuple[bool, str]:
    try:
        patch = _verified_review(info, cleanup=False).patch
        if not patch:
            return False, "no reviewed patch"
        repo_env = _no_filter_git_env(info.repo_root)
        for options in (["--check"], []):
            proc = _run_git(["apply", *options, "--whitespace=nowarn", "-"],
                            cwd=info.repo_root, binary=True, data=patch, env=repo_env)
            if proc.returncode:
                return False, proc.stderr.decode("utf-8", "replace").strip() or "git apply failed"
    except (OSError, WorktreeError) as exc:
        return False, str(exc)
    return True, "reviewed patch applied to main working tree"


def remove_isolated_worktree(info: WorktreeInfo) -> tuple[bool, str]:
    try:
        review = _verified_review(info, cleanup=True)
        if _registered_head(info) != review.head:
            raise WorktreeError("worktree branch advanced during cleanup")
        if review.patch and hashlib.sha256(info.patch_path.read_bytes()).hexdigest() != info.reviewed_patch_sha256:
            raise WorktreeError("patch changed during cleanup; preserved")
        wt_env = _no_filter_git_env(info.worktree_path)
        repo_env = _no_filter_git_env(info.repo_root)
        reversed_unstaged = False
        reversed_staged = False
        try:
            if review.unstaged_patch:
                result = _run_git(["apply", "-R", "--whitespace=nowarn", "-"],
                                  cwd=info.worktree_path, binary=True, data=review.unstaged_patch, env=wt_env)
                if result.returncode:
                    raise WorktreeError("could not reverse the reviewed changes; patch and worktree retained")
                reversed_unstaged = True
            if review.staged_patch:
                result = _run_git(["apply", "-R", "--index", "--whitespace=nowarn", "-"],
                                  cwd=info.worktree_path, binary=True, data=review.staged_patch, env=wt_env)
                if result.returncode:
                    raise WorktreeError("could not reverse the reviewed changes; patch and worktree retained")
                reversed_staged = True
            status = _checked_git(info.worktree_path, [
                "status", "--porcelain=v1", "-z", "--ignored", "--untracked-files=all", "--ignore-submodules=none",
            ], env=wt_env)
            if status or _registered_head(info) != review.head:
                raise WorktreeError("branch or worktree changed during cleanup; patch and worktree retained")
            if review.patch and hashlib.sha256(info.patch_path.read_bytes()).hexdigest() != info.reviewed_patch_sha256:
                raise WorktreeError("patch changed during cleanup; preserved")
            _checked_git(info.repo_root, ["worktree", "remove", str(info.worktree_path)], env=repo_env)
        except (OSError, WorktreeError) as exc:
            rollback_failed = False
            if (reversed_staged or reversed_unstaged) and info.worktree_path.is_dir():
                if reversed_staged:
                    try:
                        res = _run_git(["apply", "--index", "--whitespace=nowarn", "-"],
                                       cwd=info.worktree_path, binary=True, data=review.staged_patch, env=wt_env)
                        if res.returncode:
                            rollback_failed = True
                    except (OSError, WorktreeError):
                        rollback_failed = True
                if reversed_unstaged:
                    try:
                        res = _run_git(["apply", "--whitespace=nowarn", "-"],
                                       cwd=info.worktree_path, binary=True, data=review.unstaged_patch, env=wt_env)
                        if res.returncode:
                            rollback_failed = True
                    except (OSError, WorktreeError):
                        rollback_failed = True
            message = str(exc)
            if rollback_failed:
                message += " (rollback of reversed changes failed; worktree may be partially reverted)"
            return False, message

        ok, message = safe_delete_branch_if_matches(info.repo_root, info.branch, review.head)
        if not ok:
            return False, message
        if review.patch:
            if hashlib.sha256(info.patch_path.read_bytes()).hexdigest() != info.reviewed_patch_sha256:
                return False, "patch changed during cleanup; preserved"
            info.patch_path.unlink()
    except (OSError, WorktreeError) as exc:
        return False, str(exc)
    return True, "worktree, approved branch and patch cleaned up"


def get_git_common_dir(repo_root: Path) -> Path | None:
    """Return resolved `--git-common-dir` for a Git repository, or None."""
    if not repo_root.exists():
        return None
    proc = _run_git(["rev-parse", "--git-common-dir"], cwd=repo_root)
    if proc.returncode != 0:
        return None
    raw = (proc.stdout or "").strip()
    if not raw:
        return None
    common = Path(raw)
    if not common.is_absolute():
        common = repo_root / common
    return common.resolve()


def list_worktree_changed_files_readonly(
    worktree_path: Path,
    base_commit: str,
    *,
    max_files: int = 50,
) -> tuple[list[str], int] | None:
    """Collect committed, modified, deleted, and untracked files WITHOUT mutating the index.

    Returns `(sample_files[:max_files], total_changed_count)` or `None` if inspection fails
    (strictly distinguishing collection failure from verified `([], 0)`).
    """
    if not worktree_path.is_dir():
        return None
    try:
        diff = _checked_git(worktree_path, ["diff", "--no-renames", "--name-only", "-z", base_commit, "--"])
        staged = _checked_git(worktree_path, ["diff", "--cached", "--no-renames", "--name-only", "-z", base_commit, "--"])
        untracked = _checked_git(worktree_path, ["ls-files", "--others", "--exclude-standard", "-z"])
    except WorktreeError:
        return None
    seen = dict.fromkeys(raw.decode("utf-8", "surrogateescape")
                         for raw in (diff + staged + untracked).split(b"\0") if raw)
    sample = list(seen)[:max_files]
    return sample, len(seen)


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if `path` is a symlink/Windows reparse point OR cannot be safely lstat'd."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        # Permission/sharing error -> fail closed (conservative: skip deletion)
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(file_attrs & reparse_flag)


def _has_reparse_in_ancestors(abs_path: Path) -> bool:
    """Walk from filesystem anchor down to `abs_path`, failing closed on any symlink/junction."""
    parts = abs_path.parts
    if not parts:
        return True
    cur = Path(parts[0])
    for part in parts[1:]:
        cur = cur / part
        if is_reparse_or_symlink(cur):
            return True
    return False


def has_reparse_point_in_chain(target: Path, *, container: Path) -> bool:
    """Verify full path chain (above `container` AND down to `target`) has no symlink/junction or escape."""
    abs_container = Path(os.path.abspath(str(container)))
    abs_target = Path(os.path.abspath(str(target)))
    try:
        abs_target.relative_to(abs_container)
    except ValueError:
        return True

    if _has_reparse_in_ancestors(abs_container):
        return True
    if _has_reparse_in_ancestors(abs_target):
        return True

    # Final containment check after resolving symlinks if both exist
    if abs_target.exists():
        try:
            abs_target.resolve().relative_to(abs_container.resolve())
        except (OSError, ValueError):
            return True
    return False


def list_registered_git_worktrees(repo_root: Path) -> list[dict[str, str]] | None:
    """Parse `git worktree list --porcelain -z` for `repo_root`, returning None on failure."""
    if not repo_root.is_dir():
        return None
    try:
        proc = _run_git(["worktree", "list", "--porcelain", "-z"], cwd=repo_root, binary=True)
    except WorktreeError:
        return None
    if proc.returncode != 0:
        return None
    raw_bytes: bytes = proc.stdout or b""
    tokens = [tok.decode("utf-8", errors="replace") for tok in raw_bytes.split(b"\x00")]
    entries: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for tok in tokens:
        if not tok:
            if current:
                entries.append(current)
                current = {}
            continue
        key, _, val = tok.partition(" ")
        current[key] = val
    if current:
        entries.append(current)
    return entries


def get_branch_oid(repo_root: Path, branch: str) -> str | None:
    """Return exact commit OID for `refs/heads/<branch>`, or None if branch does not exist."""
    try:
        proc = _run_git(["rev-parse", "--verify", "--quiet", f"refs/heads/{branch}"], cwd=repo_root)
    except WorktreeError:
        return None
    if proc.returncode != 0:
        return None
    oid = (proc.stdout or "").strip()
    return oid or None


def is_direct_branch(repo_root: Path, branch: str) -> bool:
    return _run_git(["symbolic-ref", "--quiet", f"refs/heads/{branch}"], cwd=repo_root).returncode == 1


def safe_delete_branch_if_matches(repo_root: Path, branch: str, expected_oid: str) -> tuple[bool, str]:
    """Conditionally delete `refs/heads/<branch>` ONLY if it still points to `expected_oid`."""
    try:
        if not is_direct_branch(repo_root, branch):
            return False, "ref is symbolic or unreadable"
        registered = list_registered_git_worktrees(repo_root)
        if registered is None or any(row.get("branch") == f"refs/heads/{branch}" for row in registered):
            return False, "branch still checked out or registration unreadable"
        proc = _run_git(
            ["update-ref", "--no-deref", "-d", f"refs/heads/{branch}", expected_oid],
            cwd=repo_root,
        )
    except WorktreeError as exc:
        return False, str(exc)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "update-ref -d failed").strip()
        return False, err
    return True, f"deleted refs/heads/{branch} at {expected_oid[:12]}"
