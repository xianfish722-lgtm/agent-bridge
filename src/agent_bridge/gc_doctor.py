"""Environment doctor and lease-verified garbage collector (`bridge-gc`) for agent-bridge.

Safety invariants:
- `bridge-gc` defaults to `--dry-run` (read-only preview); `--apply` is required for deletion.
- Only lease-tracked resources with verified repo ownership, provably dead owner PID (if running),
  no symlink/junction reparse points, and non-reviewable/completed states are eligible for removal.
- Unowned/legacy directories under `.agent-bridge-worktrees/` or `.agy-mcp/worktrees/` are reported
  for operator visibility and NEVER blind-deleted.
- Worktree deletion uses normal `git worktree remove` (no `--force`, no `rmtree` fallback);
  branch deletion uses conditional `git update-ref -d <ref> <expected_oid>`.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent_bridge.agy_launcher import ensure_default_agy_bin
from agent_bridge.audit import (
    LeaseStoreError,
    default_audit_db_path,
    get_active_session_ids_from_leases,
    list_worktree_leases,
    prune_audit_events,
    summarize_audit,
    update_worktree_lease,
    worktree_resource_lock,
)
from agent_bridge.codex_mcp import resolve_native_codex_bin
from agent_bridge.guards import (
    ENABLE_WRITE_ENV,
    HARD_MAX_CONCURRENCY,
    MAX_CONCURRENCY_ENV,
    is_process_alive,
    is_write_enabled,
    parse_bool_env,
)
from agent_bridge.sessions import (
    default_registry_path,
    inspect_session_registry,
    normalize_dir_key,
    prune_expired_bridge_sessions,
)
from agent_bridge.worktree import (
    WorktreeError,
    _run_git,
    get_git_common_dir,
    get_git_root,
    get_head_commit,
    has_reparse_point_in_chain,
    is_direct_branch,
    list_registered_git_worktrees,
    safe_delete_branch_if_matches,
)

_SAFE_BRANCH_PREFIXES: tuple[str, ...] = ("agent-bridge/", "agy-mcp/")
_ELIGIBLE_TERMINAL_STATES: frozenset[str] = frozenset(
    {"applied", "discarded", "no_changes", "failed", "cancelled", "timed_out", "blocked"}
)
_PATCH_DELETABLE_STATES: frozenset[str] = frozenset({"applied", "discarded", "no_changes"})
AGY_MCP_CONFIG_ENV = "AGENT_BRIDGE_AGY_MCP_CONFIG"


def _resolve_agy_mcp_config_path(explicit: Path | None = None) -> Path:
    """Locate Antigravity `mcp_config.json` via explicit arg, env override, or standard paths."""
    if explicit is not None:
        return explicit
    env_override = os.environ.get(AGY_MCP_CONFIG_ENV, "").strip()
    if env_override:
        return Path(env_override).expanduser()
    candidates = (
        Path.home() / ".gemini" / "config" / "mcp_config.json",
        Path.home() / ".gemini" / "antigravity" / "mcp_config.json",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def _resolve_codex_config_path(explicit: Path | None = None) -> Path:
    """Locate Codex `config.toml` respecting `CODEX_HOME`."""
    if explicit is not None:
        return explicit
    codex_home = os.environ.get("CODEX_HOME", "").strip()
    if codex_home:
        return Path(codex_home).expanduser() / "config.toml"
    return Path.home() / ".codex" / "config.toml"


def _locate_bridge_script(name: str) -> str:
    """Locate an installed console script alongside `sys.executable`, on PATH, or bare name."""
    scripts_dir = Path(sys.executable).resolve().parent
    names = (f"{name}.exe", name) if os.name == "nt" else (name,)
    for candidate_name in names:
        candidate = scripts_dir / candidate_name
        if candidate.is_file():
            return str(candidate)
    for candidate_name in names:
        found = shutil.which(candidate_name)
        if found:
            return str(Path(found).resolve())
    return name


def generate_init_config(
    *,
    enable_write: bool = False,
    max_concurrency: int = HARD_MAX_CONCURRENCY,
) -> dict[str, Any]:
    """Generate copy-pasteable MCP config snippets without modifying any user config files."""
    clamped_concurrency = max(1, min(int(max_concurrency), HARD_MAX_CONCURRENCY))
    write_flag = "1" if enable_write else "0"

    codex_bridge_cmd = _locate_bridge_script("agent-bridge-codex")
    agy_bridge_cmd = _locate_bridge_script("agent-bridge-agy")
    codex_bin = resolve_native_codex_bin()
    agy_bin = ensure_default_agy_bin(dict(os.environ))

    agy_env: dict[str, str] = {
        MAX_CONCURRENCY_ENV: str(clamped_concurrency),
        ENABLE_WRITE_ENV: write_flag,
    }
    if codex_bin:
        agy_env["CODEX_BIN"] = codex_bin

    codex_env: dict[str, str] = {
        MAX_CONCURRENCY_ENV: str(clamped_concurrency),
        ENABLE_WRITE_ENV: write_flag,
    }
    if agy_bin:
        codex_env["AGY_BIN"] = agy_bin

    antigravity_snippet_dict: dict[str, Any] = {
        "mcpServers": {
            "codex-bridge": {
                "command": codex_bridge_cmd,
                "args": [],
                "env": agy_env,
            }
        }
    }
    antigravity_snippet_json = json.dumps(antigravity_snippet_dict, ensure_ascii=False, indent=2)

    toml_lines = [
        "[mcp_servers.agy-bridge]",
        f"command = {json.dumps(agy_bridge_cmd, ensure_ascii=False)}",
        "args = []",
        "",
        "[mcp_servers.agy-bridge.env]",
    ]
    for key, val in codex_env.items():
        toml_lines.append(f"{key} = {json.dumps(val, ensure_ascii=False)}")
    codex_snippet_toml = "\n".join(toml_lines)

    warnings: list[str] = []
    if codex_bin is None:
        warnings.append(
            "Native `codex` binary was not auto-detected. Install `@openai/codex` or set `CODEX_BIN` manually."
        )
    if agy_bin is None:
        warnings.append(
            "`agy` binary was not auto-detected. Install Antigravity CLI, add it to PATH, or set `AGY_BIN` manually."
        )

    return {
        "enable_write": bool(enable_write),
        "max_concurrency": clamped_concurrency,
        "antigravity_mcp_config_path": str(_resolve_agy_mcp_config_path()),
        "codex_config_path": str(_resolve_codex_config_path()),
        "antigravity_snippet_dict": antigravity_snippet_dict,
        "antigravity_snippet_json": antigravity_snippet_json,
        "codex_snippet_toml": codex_snippet_toml,
        "detected": {
            "codex_bridge_cmd": codex_bridge_cmd,
            "agy_bridge_cmd": agy_bridge_cmd,
            "codex_bin": codex_bin,
            "agy_bin": agy_bin,
        },
        "warnings": warnings,
    }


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


def _probe_version(binary: str | None, args: list[str]) -> tuple[str | None, str | None]:
    if not binary:
        return None, "binary not found"
    try:
        proc = subprocess.run(
            [binary, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        first_line = out[0].strip() if out else None
        if proc.returncode != 0:
            return first_line, f"exited {proc.returncode}"
        return first_line, None
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)


def _read_agy_mcp_config_status(config_path: Path) -> dict[str, Any]:
    """Read-only inspection of Antigravity `mcp_config.json` for `codex-bridge` write flag."""
    if not config_path.is_file():
        return {"path": str(config_path), "found": False, "configured": False, "write_enabled": None}
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"path": str(config_path), "found": True, "configured": False, "error": str(exc)}
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    entry = servers.get("codex-bridge") if isinstance(servers, dict) else None
    if not isinstance(entry, dict):
        return {"path": str(config_path), "found": True, "configured": False, "write_enabled": None}
    env_map = entry.get("env") if isinstance(entry.get("env"), dict) else {}
    str_env = {str(k): str(v) for k, v in env_map.items()}
    return {
        "path": str(config_path),
        "found": True,
        "configured": True,
        "disabled": bool(entry.get("disabled", False)),
        "write_enabled": parse_bool_env(ENABLE_WRITE_ENV, env=str_env, default=False),
        "raw_write_env": str_env.get(ENABLE_WRITE_ENV),
    }


def _read_codex_config_status(config_path: Path) -> dict[str, Any]:
    """Read-only inspection of Codex `config.toml` for `agy-bridge` write flag."""
    if not config_path.is_file():
        return {"path": str(config_path), "found": False, "configured": False, "write_enabled": None}
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return {"path": str(config_path), "found": True, "configured": False, "error": str(exc)}
    servers = data.get("mcp_servers") if isinstance(data, dict) else None
    entry = servers.get("agy-bridge") if isinstance(servers, dict) else None
    if not isinstance(entry, dict):
        return {"path": str(config_path), "found": True, "configured": False, "write_enabled": None}
    env_map = entry.get("env") if isinstance(entry.get("env"), dict) else {}
    str_env = {str(k): str(v) for k, v in env_map.items()}
    return {
        "path": str(config_path),
        "found": True,
        "configured": True,
        "enabled": bool(entry.get("enabled", True)),
        "write_enabled": parse_bool_env(ENABLE_WRITE_ENV, env=str_env, default=False),
        "raw_write_env": str_env.get(ENABLE_WRITE_ENV),
    }


def _discover_untracked_worktrees(
    roots: list[Path],
    tracked_paths: set[str],
) -> list[dict[str, Any]]:
    """Find legacy/untracked directories under `.agent-bridge-worktrees` and `.agy-mcp/worktrees`."""
    found: list[dict[str, Any]] = []
    seen_dirs: set[str] = set()

    def _scan_container(container: Path, kind: str) -> None:
        if not container.is_dir():
            return
        try:
            children = sorted(container.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for child in children:
            if child.name == ".patches" or not child.is_dir():
                continue
            key = normalize_dir_key(child)
            if key in tracked_paths or key in seen_dirs:
                continue
            seen_dirs.add(key)
            found.append(
                {
                    "kind": kind,
                    "path": str(child),
                    "note": "untracked by lease registry; inspect and remove manually via `git worktree remove` if obsolete",
                }
            )

    repo_roots: set[Path] = set()
    for root in roots:
        if not root.exists():
            continue
        git_root = get_git_root(root)
        if git_root is not None:
            repo_roots.add(git_root)
        else:
            _scan_container(root / ".agent-bridge-worktrees", "codex_legacy_container")

    for repo in sorted(repo_roots):
        _scan_container(repo.parent / ".agent-bridge-worktrees", "codex_sibling_worktree")
        _scan_container(repo / ".agy-mcp" / "worktrees", "agy_repo_worktree")

    return found


def _inspect_repo_head(root: Path) -> dict[str, Any]:
    git_root = get_git_root(root)
    if git_root is None:
        return {
            "path": str(root),
            "is_git_repo": False,
            "head_ready": False,
            "note": "not a Git repository (read-only bridge roles ok; worker worktree unavailable)",
        }
    try:
        head = get_head_commit(git_root)
        return {
            "path": str(git_root),
            "is_git_repo": True,
            "head_ready": True,
            "head": head[:12],
            "note": "ready for isolated worktree execution",
        }
    except WorktreeError:
        return {
            "path": str(git_root),
            "is_git_repo": True,
            "head_ready": False,
            "head": None,
            "note": "Git repository initialized without a HEAD commit yet; worker worktree unavailable until first commit",
        }


def run_doctor(
    *,
    roots: list[str] | None = None,
    db_path: Path | None = None,
    registry_path: Path | None = None,
    agy_mcp_config_path: Path | None = None,
    codex_config_path: Path | None = None,
) -> dict[str, Any]:
    """Run comprehensive read-only health check across binaries, MCP configs, repos, sessions, and leases."""
    codex_bin = resolve_native_codex_bin()
    codex_ver, codex_err = _probe_version(codex_bin, ["--version"])

    agy_env_copy = dict(os.environ)
    agy_bin = ensure_default_agy_bin(agy_env_copy)
    agy_ver, agy_err = _probe_version(agy_bin, ["--version"])

    git_bin = shutil.which("git")
    git_ver, git_err = _probe_version(git_bin, ["--version"])

    agy_cfg_path = _resolve_agy_mcp_config_path(agy_mcp_config_path)
    codex_cfg_path = _resolve_codex_config_path(codex_config_path)

    write_switches = {
        "current_process_env": {
            "write_enabled": is_write_enabled(),
            "raw_value": os.environ.get(ENABLE_WRITE_ENV),
        },
        "antigravity_codex_bridge": _read_agy_mcp_config_status(agy_cfg_path),
        "codex_agy_bridge": _read_codex_config_status(codex_cfg_path),
        "runtime_note": "Active MCP server processes reflect config edits only after restart/reload.",
    }

    reg_info = inspect_session_registry(registry_path)
    audit_summary = summarize_audit(days=30, recent_limit=5, db_path=db_path)
    lease_error = None
    try:
        leases = list_worktree_leases(db_path=db_path)
    except LeaseStoreError as exc:
        lease_error = str(exc)
        leases = []

    lease_counts: dict[str, int] = {}
    tracked_paths: set[str] = set()
    for lease in leases:
        st = str(lease.get("state") or "unknown")
        lease_counts[st] = lease_counts.get(st, 0) + 1
        if st != "cleaned" and lease.get("worktree_path"):
            tracked_paths.add(normalize_dir_key(str(lease["worktree_path"])))

    candidate_root_strs: set[str] = set(roots or [])
    if not candidate_root_strs:
        candidate_root_strs.add(str(Path.cwd()))
    candidate_root_strs.update(reg_info.get("known_cwds") or [])
    candidate_root_strs.update(audit_summary.get("known_cwds") or [])
    for lease in leases:
        if lease.get("repo_root"):
            candidate_root_strs.add(str(lease["repo_root"]))

    scan_roots = [Path(p).expanduser().resolve() for p in sorted(candidate_root_strs) if p]
    repo_checks = [_inspect_repo_head(Path(p).expanduser().resolve()) for p in (roots or [str(Path.cwd())])]
    untracked = _discover_untracked_worktrees(scan_roots, tracked_paths) if lease_error is None else []

    ok = (
        lease_error is None
        and codex_err is None
        and agy_err is None
        and git_err is None
        and reg_info.get("state") in ("ok", "missing")
    )
    return {
        "ok": ok,
        "binaries": {
            "codex": {
                "ok": codex_err is None,
                "path": codex_bin,
                "is_native_exe": bool(codex_bin and codex_bin.lower().endswith(".exe")),
                "version": codex_ver,
                "error": codex_err,
            },
            "agy": {
                "ok": agy_err is None,
                "path": agy_bin,
                "version": agy_ver,
                "error": agy_err,
            },
            "git": {
                "ok": git_err is None,
                "path": git_bin,
                "version": git_ver,
                "error": git_err,
            },
        },
        "write_switches": write_switches,
        "repositories": repo_checks,
        "session_registry": reg_info,
        "audit_db": {
            "path": audit_summary["db_path"],
            "exists": audit_summary["db_exists"],
            "size_bytes": audit_summary["db_size_bytes"],
            "calls_last_30d": audit_summary["total_calls"],
        },
        "worktree_leases": {
            "ok": lease_error is None,
            "error": lease_error,
            "total": len(leases) if lease_error is None else None,
            "by_state": lease_counts,
        },
        "untracked_worktrees": untracked,
    }


def _evaluate_lease_for_gc(
    lease: dict[str, Any],
    *,
    cutoff: datetime,
) -> tuple[bool, str]:
    """Return `(eligible, reason)` for a non-cleaned worktree lease."""
    state = str(lease.get("state") or "")
    if state == "cleaned":
        return False, "already_cleaned"
    if state == "awaiting_review":
        return False, "awaiting_review_preserved"
    if state == "uncertain_exit":
        return False, "uncertain_process_exit_preserved"

    updated_dt = _parse_iso_dt(lease.get("updated_at") or lease.get("created_at"))
    if updated_dt is None:
        return False, "invalid_timestamp"

    if state in ("creating", "running"):
        alive = is_process_alive(
            int(lease.get("owner_pid") or 0),
            lease.get("owner_start_sig"),
        )
        if alive is not False:
            return False, "owner_process_alive_or_uncertain"
        return False, "owner_dead_process_tree_unverified"

    if state in _ELIGIBLE_TERMINAL_STATES:
        if not lease.get("verified_exit_protocol"):
            return False, "legacy_process_tree_unverified"
        if updated_dt > cutoff:
            return False, "within_grace_window"
        return True, f"stale_{state}"

    return False, f"unknown_state_{state}"


def _cleanup_single_lease(
    lease: dict[str, Any],
    *,
    dry_run: bool,
) -> dict[str, Any]:
    """Verify containment, git identity, and remove a single eligible lease safely."""
    lease_id = str(lease["lease_id"])
    repo_root = Path(str(lease["repo_root"]))
    expected_common = str(lease["git_common_dir"])
    wt_path = Path(str(lease["worktree_path"]))
    container_root = Path(str(lease["container_root"]))
    branch = str(lease["branch"])
    base_commit = str(lease["base_commit"])
    patch_raw = lease.get("patch_path")
    patch_path = Path(str(patch_raw)) if patch_raw else None
    state = str(lease["state"])

    outcome: dict[str, Any] = {
        "lease_id": lease_id,
        "backend": lease.get("backend"),
        "state": state,
        "worktree_path": str(wt_path),
        "branch": branch,
        "action": "dry_run_candidate" if dry_run else "cleaned",
        "details": [],
        "warnings": [],
    }

    # 1. Verify container & reparse-point safety
    if has_reparse_point_in_chain(wt_path, container=container_root):
        outcome["action"] = "skipped"
        outcome["warnings"].append("reparse point / symlink or container escape detected")
        return outcome

    # 2. Verify repository common dir identity
    if not repo_root.is_dir():
        outcome["action"] = "skipped"
        outcome["warnings"].append(f"repo_root no longer exists: {repo_root}")
        return outcome
    actual_common = get_git_common_dir(repo_root)
    if actual_common is None or normalize_dir_key(actual_common) != normalize_dir_key(expected_common):
        outcome["action"] = "skipped"
        outcome["warnings"].append("git common-dir mismatch; refusing to touch worktree")
        return outcome

    # 3. Verify git worktree registration & check whether another worktree uses the branch
    registered = list_registered_git_worktrees(repo_root)
    if registered is None:
        outcome["action"] = "skipped"
        outcome["warnings"].append("failed to run `git worktree list --porcelain -z`")
        return outcome

    wt_key = normalize_dir_key(wt_path)
    branch_ref = f"refs/heads/{branch}"
    wt_registered = False
    wt_branch_matches = False
    branch_used_elsewhere = False
    for entry in registered:
        entry_wt = entry.get("worktree", "")
        entry_branch = entry.get("branch", "")
        if entry_wt and normalize_dir_key(entry_wt) == wt_key:
            wt_registered = True
            wt_branch_matches = (entry_branch == branch_ref)
        elif entry_branch == branch_ref:
            branch_used_elsewhere = True

    # Approved OID for conditional branch deletion: MUST be explicitly approved on release
    # or equal to base_commit; NEVER delete an arbitrary newly-advanced commit.
    approved_oid = str(lease.get("approved_delete_oid") or "").strip() or base_commit

    if wt_registered and not wt_branch_matches:
        outcome["action"] = "skipped"
        outcome["warnings"].append(
            f"registered worktree at {wt_path} is checked out on a different ref than {branch_ref}; refusing to touch"
        )
        return outcome

    def preserve(reason: str) -> dict[str, Any]:
        outcome["action"] = "partial" if outcome["details"] and not dry_run else "skipped"
        outcome["warnings"].append(reason)
        return outcome

    if not branch.startswith(_SAFE_BRANCH_PREFIXES) or branch_used_elsewhere or not is_direct_branch(repo_root, branch):
        return preserve("unexpected branch or branch checked out elsewhere")
    if wt_path.exists() != wt_registered:
        return preserve("worktree directory and Git registration disagree")
    # Distinguish an absent ref from a repository/command failure, even on retry.
    ref = _run_git(["rev-parse", "--verify", "--quiet", branch_ref], cwd=repo_root)
    if ref.returncode not in (0, 1):
        return preserve("could not inspect approved branch")
    oid = ref.stdout.strip() if ref.returncode == 0 else None
    if (wt_registered or oid) and oid != approved_oid:
        return preserve("branch OID differs from approved OID")
    if wt_registered:
        if get_head_commit(wt_path) != approved_oid:
            return preserve("worktree HEAD differs from approved OID")
        status = _run_git(["status", "--porcelain=v1", "-z", "--ignored", "--untracked-files=all",
                           "--ignore-submodules=none"], cwd=wt_path, binary=True)
        flags = _run_git(["ls-files", "-v", "-z"], cwd=wt_path, binary=True)
        if status.returncode or status.stdout or flags.returncode or any(
            item and not item.startswith(b"H ") for item in flags.stdout.split(b"\x00")
        ):
            return preserve("worktree dirty or unreadable; branch and patch preserved")

    def verified_patch() -> bool:
        if patch_path is None:
            return False
        if has_reparse_point_in_chain(patch_path, container=container_root):
            raise WorktreeError("patch failed containment/reparse check")
        try:
            patch_bytes = patch_path.read_bytes()
        except FileNotFoundError:
            return False
        if state not in _PATCH_DELETABLE_STATES or hashlib.sha256(patch_bytes).hexdigest() != lease.get("patch_sha256"):
            raise WorktreeError("patch has no matching approved digest; preserved")
        return True

    try:
        delete_patch = verified_patch()
        if dry_run:
            outcome["details"].append(f"verified worktree={wt_registered}, branch={bool(oid)}, patch={delete_patch}")
            return outcome
        if wt_registered:
            proc = _run_git(["worktree", "remove", str(wt_path)], cwd=repo_root)
            if proc.returncode:
                return preserve(f"git worktree remove refused: {proc.stderr.strip()}")
            outcome["details"].append("removed verified clean worktree")
        if oid:
            ok, message = safe_delete_branch_if_matches(repo_root, branch, approved_oid)
            if not ok:
                return preserve(message)
            outcome["details"].append(message)
        if delete_patch and verified_patch():
            patch_path.unlink()
            outcome["details"].append("removed verified patch")
    except (OSError, WorktreeError) as exc:
        return preserve(str(exc))
    return outcome


def run_gc(
    *,
    dry_run: bool = True,
    worktree_hours: float = 24.0,
    session_days: int = 14,
    prune_audit_days: int | None = None,
    roots: list[str] | None = None,
    now: datetime | None = None,
    db_path: Path | None = None,
    registry_path: Path | None = None,
) -> dict[str, Any]:
    """Run lease-verified worktree cleanup and expired session index pruning."""
    target_db = db_path or default_audit_db_path()
    target_reg = registry_path or default_registry_path()
    current_time = now or datetime.now(timezone.utc)
    wt_cutoff = current_time - timedelta(hours=max(0.0, float(worktree_hours)))

    worktree_results: list[dict[str, Any]] = []
    skipped_leases: list[dict[str, Any]] = []
    tracked_paths: set[str] = set()
    leases: list[dict[str, Any]] = []
    gc_error: str | None = None
    session_result: dict[str, Any] = {"ok": False, "state": "not_run", "dry_run": dry_run,
                                      "pruned": [], "candidates": [], "remaining": None}

    try:
        with worktree_resource_lock(target_db, timeout=10.0):
            reg_info = inspect_session_registry(target_reg)
            if reg_info["state"] not in ("ok", "missing"):
                raise LeaseStoreError(f"session registry {reg_info['state']}: {reg_info.get('error')}")
            leases = list_worktree_leases(db_path=target_db)
            active_sids = get_active_session_ids_from_leases(db_path=target_db)
            # Index all non-cleaned leases by normalized resource path and (common_dir, branch)
            # so an older stale lease can NEVER delete a worktree/branch superseded by a newer lease.
            non_cleaned_by_path: dict[str, list[dict[str, Any]]] = {}
            non_cleaned_by_ref: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for lease in leases:
                if lease.get("state") == "cleaned":
                    continue
                if lease.get("worktree_path"):
                    pkey = normalize_dir_key(str(lease["worktree_path"]))
                    tracked_paths.add(pkey)
                    non_cleaned_by_path.setdefault(pkey, []).append(lease)
                if lease.get("git_common_dir") and lease.get("branch"):
                    rkey = (normalize_dir_key(str(lease["git_common_dir"])), str(lease["branch"]))
                    non_cleaned_by_ref.setdefault(rkey, []).append(lease)

            def _is_superseded_by_other_lease(cur: dict[str, Any]) -> bool:
                cur_id = str(cur["lease_id"])
                cur_created = _parse_iso_dt(cur.get("created_at"))
                cur_updated = _parse_iso_dt(cur.get("updated_at")) or cur_created
                peers: list[dict[str, Any]] = []
                if cur.get("worktree_path"):
                    peers.extend(non_cleaned_by_path.get(normalize_dir_key(str(cur["worktree_path"])), []))
                if cur.get("git_common_dir") and cur.get("branch"):
                    peers.extend(
                        non_cleaned_by_ref.get(
                            (normalize_dir_key(str(cur["git_common_dir"])), str(cur["branch"])),
                            [],
                        )
                    )
                for other in peers:
                    if str(other["lease_id"]) == cur_id:
                        continue
                    # Any other non-eligible (active/protected) lease on same path/ref blocks deletion
                    other_eligible, _ = _evaluate_lease_for_gc(other, cutoff=wt_cutoff)
                    if not other_eligible:
                        return True
                    # Any newer lease generation on same path/ref supersedes this older row
                    other_created = _parse_iso_dt(other.get("created_at"))
                    other_updated = _parse_iso_dt(other.get("updated_at")) or other_created
                    if other_created and cur_created and other_created >= cur_created:
                        return True
                    if other_updated and cur_updated and other_updated >= cur_updated:
                        return True
                return False

            for lease in leases:
                eligible, reason = _evaluate_lease_for_gc(lease, cutoff=wt_cutoff)
                if not eligible:
                    if lease.get("state") != "cleaned":
                        skipped_leases.append(
                            {
                                "lease_id": lease["lease_id"],
                                "state": lease.get("state"),
                                "worktree_path": lease.get("worktree_path"),
                                "reason": reason,
                            }
                        )
                    continue
                if _is_superseded_by_other_lease(lease):
                    skipped_leases.append(
                        {
                            "lease_id": lease["lease_id"],
                            "state": lease.get("state"),
                            "worktree_path": lease.get("worktree_path"),
                            "reason": "superseded_by_newer_or_active_lease",
                        }
                    )
                    continue
                item_res = _cleanup_single_lease(lease, dry_run=dry_run)
                item_res["eligibility_reason"] = reason
                worktree_results.append(item_res)
                if item_res["action"] == "partial":
                    raise WorktreeError("; ".join(item_res["warnings"]))
                if not dry_run and item_res["action"] == "cleaned":
                    if not update_worktree_lease(
                        lease["lease_id"],
                        state="cleaned",
                        expected_states=(str(lease["state"]),),
                        db_path=target_db,
                    ):
                        item_res["action"] = "partial"
                        item_res["warnings"].append("resources removed; cleaned state could not be persisted")
                        raise LeaseStoreError(item_res["warnings"][-1])
            session_result = prune_expired_bridge_sessions(
                max_age_days=session_days, dry_run=dry_run, active_session_ids=active_sids,
                now=current_time, registry_path=target_reg,
            )
    except (LeaseStoreError, WorktreeError, OSError) as exc:
        gc_error = str(exc)
        session_result["error"] = gc_error

    audit_result: dict[str, Any] | None = None
    if prune_audit_days is not None and gc_error is None and session_result["ok"]:
        audit_result = prune_audit_events(
            older_than_days=prune_audit_days,
            dry_run=dry_run,
            db_path=target_db,
        )

    # Scan for untracked legacy worktrees (report-only, never deleted)
    scan_root_strs: set[str] = set(roots or [])
    if not scan_root_strs:
        scan_root_strs.add(str(Path.cwd()))
    for lease in leases:
        if lease.get("repo_root"):
            scan_root_strs.add(str(lease["repo_root"]))
    reg_info = inspect_session_registry(target_reg)
    scan_root_strs.update(reg_info.get("known_cwds") or [])
    scan_roots = [Path(p).expanduser().resolve() for p in sorted(scan_root_strs) if p]
    untracked = _discover_untracked_worktrees(scan_roots, tracked_paths) if gc_error is None else []

    cleaned_wt = [r for r in worktree_results if r["action"] == "cleaned"]
    candidate_wt = [r for r in worktree_results if r["action"] == "dry_run_candidate"]
    skipped_wt = [r for r in worktree_results if r["action"] in ("skipped", "partial")]

    return {
        "ok": (
            gc_error is None
            and bool(session_result.get("ok", True))
            and (audit_result is None or bool(audit_result.get("ok", True)))
        ),
        "error": gc_error,
        "dry_run": dry_run,
        "worktree_hours": worktree_hours,
        "session_days": session_days,
        "worktrees": {
            "candidates": candidate_wt,
            "cleaned": cleaned_wt,
            "skipped_during_apply": skipped_wt,
            "preserved_leases": skipped_leases,
            "untracked_reported": untracked,
        },
        "sessions": session_result,
        "audit": audit_result,
    }
