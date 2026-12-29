"""Git worktree isolation, diff/patch capture, scope checking, and safe apply helpers for Phase 2A."""

from __future__ import annotations

import fnmatch
import os
import shutil
import stat
import subprocess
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
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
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
    container = (repo_root.parent / _WORKTREE_ROOT_DIRNAME).resolve()
    patches_dir = container / _PATCH_SUBDIR
    safe_repo_name = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in repo_root.name)[:40] or "repo"
    worktree_path = container / f"{safe_repo_name}-{job_id}"
    branch = f"agent-bridge/{job_id}"
    patch_path = patches_dir / f"{job_id}.patch"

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


def collect_worktree_changes(info: WorktreeInfo) -> WorktreeDiff:
    """Capture modified, deleted, and newly created files as a binary-safe patch from base_commit."""
    if not info.worktree_path.is_dir():
        return WorktreeDiff(
            changed_files=[],
            diff_stat="",
            patch_path=None,
            has_changes=False,
            worker_made_commits=False,
        )

    current_head = get_head_commit(info.worktree_path)
    worker_made_commits = current_head != info.base_commit

    # Mark untracked non-ignored files with intent-to-add so `git diff` includes new files
    untracked_proc = _run_git(
        ["ls-files", "--others", "--exclude-standard", "-z"],
        cwd=info.worktree_path,
        binary=True,
    )
    if untracked_proc.returncode == 0 and untracked_proc.stdout:
        untracked_paths = [
            item.decode("utf-8", errors="replace")
            for item in untracked_proc.stdout.split(b"\x00")
            if item
        ]
        if untracked_paths:
            _run_git(["add", "-N", "--", *untracked_paths], cwd=info.worktree_path)

    names_proc = _run_git(
        ["-c", "core.quotepath=false", "diff", "--name-only", info.base_commit],
        cwd=info.worktree_path,
    )
    changed_files = [
        line.strip().replace("\\", "/")
        for line in (names_proc.stdout or "").splitlines()
        if line.strip()
    ]

    stat_proc = _run_git(
        ["-c", "core.quotepath=false", "diff", "--stat", info.base_commit],
        cwd=info.worktree_path,
    )
    diff_stat = (stat_proc.stdout or "").strip()

    patch_proc = _run_git(
        ["-c", "core.quotepath=false", "diff", "--binary", info.base_commit],
        cwd=info.worktree_path,
        binary=True,
    )
    patch_bytes: bytes = patch_proc.stdout or b""
    has_changes = bool(changed_files and patch_bytes)

    saved_patch: Path | None = None
    if has_changes:
        info.patch_path.parent.mkdir(parents=True, exist_ok=True)
        info.patch_path.write_bytes(patch_bytes)
        saved_patch = info.patch_path

    return WorktreeDiff(
        changed_files=changed_files,
        diff_stat=diff_stat,
        patch_path=saved_patch,
        has_changes=has_changes,
        worker_made_commits=worker_made_commits,
    )


def _normalize_rel(path_str: str) -> str:
    cleaned = path_str.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def _matches_rule(rel_path: str, rule: str) -> bool:
    norm_path = _normalize_rel(rel_path)
    norm_rule = _normalize_rel(rule)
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


def apply_patch_to_repo(repo_root: Path, patch_path: Path) -> tuple[bool, str]:
    """Verify with `git apply --check` before applying raw patch bytes to main repo (never commits)."""
    if not patch_path.is_file():
        return False, f"patch file not found: {patch_path}"

    check_proc = _run_git(
        ["apply", "--check", "--whitespace=nowarn", str(patch_path)],
        cwd=repo_root,
    )
    if check_proc.returncode != 0:
        err = (check_proc.stderr or check_proc.stdout or "git apply --check failed").strip()
        return False, f"git apply --check failed (main working tree untouched): {err}"

    apply_proc = _run_git(
        ["apply", "--whitespace=nowarn", str(patch_path)],
        cwd=repo_root,
    )
    if apply_proc.returncode != 0:
        err = (apply_proc.stderr or apply_proc.stdout or "git apply failed").strip()
        return False, f"git apply failed: {err}"

    return True, "patch applied cleanly to main working tree (no commit created)"


def remove_isolated_worktree(info: WorktreeInfo) -> tuple[bool, str]:
    """Remove worktree directory, temporary branch, and patch artifact idempotently."""
    warnings: list[str] = []

    worktree_gone = not info.worktree_path.exists()
    if info.worktree_path.exists():
        proc = _run_git(
            ["worktree", "remove", "--force", str(info.worktree_path)],
            cwd=info.repo_root,
        )
        if proc.returncode != 0:
            stderr = (proc.stderr or proc.stdout or "git worktree remove failed").strip()
            warnings.append(f"git worktree remove --force failed (preserved for inspection): {stderr}")
        else:
            worktree_gone = not info.worktree_path.exists()

    if worktree_gone:
        branch_proc = _run_git(["branch", "-D", info.branch], cwd=info.repo_root)
        if branch_proc.returncode != 0:
            stderr = (branch_proc.stderr or "").lower()
            if "not found" not in stderr:
                warnings.append(f"branch cleanup note: {(branch_proc.stderr or '').strip()}")

        if info.patch_path.exists():
            try:
                info.patch_path.unlink()
            except OSError as exc:
                warnings.append(f"patch cleanup note: {exc}")

    if warnings:
        return False, "; ".join(warnings)
    return True, "worktree, temporary branch, and patch cleaned up"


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
        diff_proc = _run_git(
            ["-c", "core.quotepath=false", "diff", "--name-only", base_commit],
            cwd=worktree_path,
        )
        if diff_proc.returncode != 0:
            return None
        untracked_proc = _run_git(
            ["-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
            cwd=worktree_path,
        )
        if untracked_proc.returncode != 0:
            return None
    except WorktreeError:
        return None

    seen: set[str] = set()
    sample: list[str] = []
    for raw in (diff_proc.stdout or "").splitlines() + (untracked_proc.stdout or "").splitlines():
        rel = raw.strip().replace("\\", "/")
        if rel and rel not in seen:
            seen.add(rel)
            if len(sample) < max_files:
                sample.append(rel)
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
        if os.path.lexists(cur):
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


def safe_delete_branch_if_matches(repo_root: Path, branch: str, expected_oid: str) -> tuple[bool, str]:
    """Conditionally delete `refs/heads/<branch>` ONLY if it still points to `expected_oid`."""
    try:
        proc = _run_git(
            ["update-ref", "-d", f"refs/heads/{branch}", expected_oid],
            cwd=repo_root,
        )
    except WorktreeError as exc:
        return False, str(exc)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "update-ref -d failed").strip()
        return False, err
    return True, f"deleted refs/heads/{branch} at {expected_oid[:12]}"
