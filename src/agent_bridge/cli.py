"""Command-line interface for `agent-bridge`, `bridge-gc`, and `bridge-dashboard`."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from agent_bridge.audit import assert_safe_export_target, export_audit_jsonl, summarize_audit
from agent_bridge.dashboard import (
    render_html_dashboard,
    render_terminal_report,
    serve_dashboard,
)
from agent_bridge.gc_doctor import generate_init_config, run_doctor, run_gc
from agent_bridge.guards import strip_control_chars


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except OSError:
                pass


def _print_doctor_human(report: dict[str, Any]) -> None:
    print(f"=== Agent Bridge Doctor ({'OK' if report['ok'] else 'WARN'}) ===")
    print("Binaries:")
    for name, info in report["binaries"].items():
        status = "OK" if info["ok"] else "ERR"
        extra = ""
        if name == "codex" and info.get("path"):
            extra = f" (native_exe={info.get('is_native_exe')})"
        ver = strip_control_chars(str(info.get("version") or info.get("error") or "-"))
        print(f"  - {name:6}: [{status}] {ver}{extra}")
        if info.get("path"):
            print(f"            path: {strip_control_chars(str(info['path']))}")

    ws = report["write_switches"]
    print("\nWrite Switches (by source):")
    print(
        f"  - current_process_env     : write_enabled={ws['current_process_env']['write_enabled']} "
        f"(raw={ws['current_process_env']['raw_value']!r})"
    )
    agy_cfg = ws["antigravity_codex_bridge"]
    print(
        f"  - antigravity mcp_config  : configured={agy_cfg.get('configured')} "
        f"write_enabled={agy_cfg.get('write_enabled')} (raw={agy_cfg.get('raw_write_env')!r})"
    )
    codex_cfg = ws["codex_agy_bridge"]
    print(
        f"  - codex config.toml       : configured={codex_cfg.get('configured')} "
        f"write_enabled={codex_cfg.get('write_enabled')} (raw={codex_cfg.get('raw_write_env')!r})"
    )
    print(f"  - note                    : {ws['runtime_note']}")

    print("\nRepositories:")
    for repo in report.get("repositories") or []:
        tag = "READY" if repo.get("head_ready") else ("NO-HEAD" if repo.get("is_git_repo") else "NON-GIT")
        print(f"  - [{tag:7}] {strip_control_chars(str(repo['path']))} — {repo['note']}")

    reg = report["session_registry"]
    print(
        f"\nSession Registry: state={reg['state']} total={reg['total']} "
        f"retired={reg['retired_count']} by_backend={reg['by_backend']}"
    )
    if reg.get("error"):
        print(f"  ! registry error: {strip_control_chars(str(reg['error']))}")

    db = report["audit_db"]
    print(
        f"Audit DB: exists={db['exists']} size={db['size_bytes']}B "
        f"calls_30d={db['calls_last_30d']} path={strip_control_chars(str(db['path']))}"
    )
    leases = report["worktree_leases"]
    if leases.get("error"):
        print(f"Worktree leases unreadable: {strip_control_chars(str(leases['error']))}")
    else:
        print(f"Worktree Leases: total={leases['total']} by_state={leases['by_state']}")

    untracked = report.get("untracked_worktrees") or []
    print(f"Untracked Legacy Worktrees: {len(untracked)}")
    for item in untracked:
        print(f"  - [{item['kind']}] {strip_control_chars(str(item['path']))}")


def _print_gc_human(report: dict[str, Any]) -> None:
    mode = "DRY-RUN (preview only; pass --apply to delete)" if report["dry_run"] else "APPLY"
    print(f"=== Agent Bridge GC [{mode}] ===")
    if report.get("error"):
        print(f"Error: {strip_control_chars(str(report['error']))}")
    wt = report["worktrees"]
    if report["dry_run"]:
        print(f"Worktree candidates (> {report['worktree_hours']}h): {len(wt['candidates'])}")
        for item in wt["candidates"]:
            print(f"  - {item['lease_id']} ({item['state']}): {strip_control_chars(item['worktree_path'])}")
            for d in item.get("details") or []:
                print(f"      * {strip_control_chars(d)}")
    else:
        print(f"Worktrees cleaned: {len(wt['cleaned'])}")
        for item in wt["cleaned"]:
            print(f"  - {item['lease_id']}: {', '.join(item.get('details') or ['cleaned'])}")
            for w in item.get("warnings") or []:
                print(f"      ! {strip_control_chars(w)}")

    if wt["skipped_during_apply"]:
        print(f"Worktrees skipped during check/apply: {len(wt['skipped_during_apply'])}")
        for item in wt["skipped_during_apply"]:
            print(f"  - {item['lease_id']}: {'; '.join(item.get('warnings') or ['skipped'])}")

    if wt["preserved_leases"]:
        print(f"Preserved leases (active / awaiting review / within grace): {len(wt['preserved_leases'])}")
        for item in wt["preserved_leases"]:
            print(f"  - {item['lease_id']} [{item['state']}]: {item['reason']}")

    if wt["untracked_reported"]:
        print(f"Untracked legacy worktrees (report-only, not deleted): {len(wt['untracked_reported'])}")
        for item in wt["untracked_reported"]:
            print(f"  - [{item['kind']}] {strip_control_chars(item['path'])}")

    sess = report["sessions"]
    if not sess.get("ok"):
        print(f"\nSessions GC: ABORTED ({sess.get('state')}): {sess.get('error')}")
    elif report["dry_run"]:
        print(
            f"\nExpired sessions (> {report['session_days']}d): "
            f"{len(sess['candidates'])} candidate(s), {sess['remaining']} total, "
            f"{len(sess['skipped_active'])} active-protected"
        )
    else:
        print(
            f"\nExpired sessions pruned: {len(sess['pruned'])}, "
            f"{sess['remaining']} remaining, {len(sess['skipped_active'])} active-protected"
        )

    if report.get("audit") is not None:
        aud = report["audit"]
        if report["dry_run"]:
            print(f"Audit rows eligible for pruning: {aud.get('candidates', 0)}")
        else:
            print(f"Audit rows pruned: {aud.get('pruned', 0)}")


def _handle_init_config(args: argparse.Namespace) -> int:
    info = generate_init_config(
        enable_write=bool(args.enable_write),
        max_concurrency=int(args.max_concurrency),
    )
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    mode_label = "write-enabled (isolated git worktree)" if info["enable_write"] else "read-only (recommended default)"
    print("=== Agent Bridge Config Snippets (preview only — no files modified) ===")
    print(f"Mode: {mode_label} | max_concurrency={info['max_concurrency']}")
    for warning in info.get("warnings") or []:
        print(f"Warning: {strip_control_chars(str(warning))}")

    print(f"\n1) Antigravity MCP config ({info['antigravity_mcp_config_path']}):")
    print("   Merge the `codex-bridge` entry under `mcpServers`:")
    print(info["antigravity_snippet_json"])

    print(f"\n2) Codex config ({info['codex_config_path']}):")
    print("   Append these TOML tables:")
    print(info["codex_snippet_toml"])

    print("\nNext steps:")
    print("  - Reload/restart Antigravity and Codex after updating their config files.")
    print("  - Run `agent-bridge doctor` to verify binaries, config switches, and Git readiness.")
    return 0


def _handle_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(roots=args.roots or None)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_doctor_human(report)
    return 0 if report["ok"] else 1


def _handle_gc(args: argparse.Namespace) -> int:
    dry_run = not bool(args.apply)
    if args.doctor:
        doc = run_doctor(roots=args.roots or None)
        if not args.json:
            _print_doctor_human(doc)
            print("")
    report = run_gc(
        dry_run=dry_run,
        worktree_hours=args.worktree_hours,
        session_days=args.session_days,
        prune_audit_days=args.prune_audit_days,
        roots=args.roots or None,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_gc_human(report)
    return 0 if report["ok"] else 1


def _handle_dashboard(args: argparse.Namespace) -> int:
    days = None if args.days <= 0 else args.days
    if args.export_jsonl:
        out_jsonl = Path(args.export_jsonl).expanduser().resolve()
        try:
            count = export_audit_jsonl(out_jsonl, days=days)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"Exported {count} audit event(s) to {out_jsonl}")
        if not args.export and not args.serve and not args.terminal:
            return 0

    if args.serve:
        try:
            serve_dashboard(
                host=args.host,
                port=args.port,
                days=days or 30,
                open_browser=args.open,
                strict_port=args.strict_port,
            )
        except (ValueError, OSError) as exc:
            print(f"Error: failed to start dashboard server: {exc}", file=sys.stderr)
            return 2
        return 0

    summary = summarize_audit(days=days, recent_limit=100)
    health = run_doctor() if not args.no_health else None

    if args.export:
        out_html = Path(args.export).expanduser().resolve()
        try:
            assert_safe_export_target(out_html)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        html_doc = render_html_dashboard(
            summary,
            health,
            live_mode=False,
            include_raw=args.include_raw,
        )
        out_html.parent.mkdir(parents=True, exist_ok=True)
        tmp_html = out_html.parent / f".{out_html.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        try:
            with tmp_html.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(html_doc)
                fh.flush()
                os.fsync(fh.fileno())
            assert_safe_export_target(out_html)
            os.replace(tmp_html, out_html)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        finally:
            if tmp_html.exists():
                try:
                    tmp_html.unlink()
                except OSError:
                    pass
        mode_lbl = "raw" if args.include_raw else "sanitized"
        print(f"Exported {mode_lbl} HTML dashboard to {out_html}")
        return 0

    if args.json:
        print(json.dumps({"summary": summary, "health": health}, ensure_ascii=False, indent=2))
    else:
        print(render_terminal_report(summary, health))
    return 0


def _add_doctor_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--roots", nargs="*", help="Project directories to inspect for Git HEAD & legacy worktrees.")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")


def _add_gc_args(parser: argparse.ArgumentParser) -> None:
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Perform verified deletions. Without --apply, runs in safe --dry-run preview mode.",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview eligible cleanup candidates without deleting anything (default).",
    )
    parser.add_argument(
        "--worktree-hours",
        type=float,
        default=24.0,
        help="Minimum age in hours before stale lease-tracked worktrees become eligible (default: 24).",
    )
    parser.add_argument(
        "--session-days",
        type=int,
        default=14,
        help="Minimum inactivity in days before bridge session index entries expire (default: 14).",
    )
    parser.add_argument(
        "--prune-audit-days",
        type=int,
        default=None,
        help="Optional: also prune audit log rows older than N days (default: keep all).",
    )
    parser.add_argument("--roots", nargs="*", help="Additional project roots to scan for untracked legacy worktrees.")
    parser.add_argument("--doctor", action="store_true", help="Run environment doctor before GC.")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")


def _add_dashboard_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--terminal", action="store_true", help="Print efficiency summary in terminal (default).")
    parser.add_argument("--serve", action="store_true", help="Launch local read-only web dashboard on 127.0.0.1.")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=18765, help="Port for --serve (default: 18765; 0 for auto free port).")
    parser.add_argument(
        "--strict-port",
        action="store_true",
        help="Fail instead of falling back to an OS-assigned loopback port if --port is reserved/busy.",
    )
    parser.add_argument("--open", action="store_true", help="Open default browser when using --serve.")
    parser.add_argument("--export", metavar="HTML_PATH", help="Export self-contained static HTML dashboard.")
    parser.add_argument(
        "--include-raw",
        action="store_true",
        help="Include full local paths, session IDs, and prompt hints in --export HTML (default: sanitized).",
    )
    parser.add_argument("--export-jsonl", metavar="JSONL_PATH", help="Export audit events to a UTF-8 JSONL file.")
    parser.add_argument("--days", type=int, default=30, help="Lookback window in days (<=0 for all time; default: 30).")
    parser.add_argument("--no-health", action="store_true", help="Skip live doctor health check for faster stats.")
    parser.add_argument("--json", action="store_true", help="Output JSON summary instead of terminal table.")


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = argparse.ArgumentParser(
        prog="agent-bridge",
        description="Codex <-> Antigravity bridge engineering CLI (doctor, gc, stats, dashboard).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init-config",
        help="Print copy-pasteable MCP config snippets without modifying any global config files.",
    )
    p_init.add_argument(
        "--enable-write",
        action="store_true",
        help="Set AGENT_BRIDGE_ENABLE_WRITE=1 in generated snippets (default: 0 read-only).",
    )
    p_init.add_argument(
        "--max-concurrency",
        type=int,
        default=2,
        help="Max concurrent calls per bridge process (clamped to 1..2; default: 2).",
    )
    p_init.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p_init.set_defaults(func=_handle_init_config)

    p_doc = sub.add_parser("doctor", help="Inspect binaries, MCP configs, repos, sessions, and worktrees.")
    _add_doctor_args(p_doc)
    p_doc.set_defaults(func=_handle_doctor)

    p_gc = sub.add_parser("gc", help="Lease-verified cleanup for stale worktrees and expired bridge sessions.")
    _add_gc_args(p_gc)
    p_gc.set_defaults(func=_handle_gc)

    p_stats = sub.add_parser("stats", help="Show terminal collaboration efficiency summary.")
    _add_dashboard_args(p_stats)
    p_stats.set_defaults(func=_handle_dashboard)

    p_dash = sub.add_parser("dashboard", help="Terminal stats, static HTML export, or local 127.0.0.1 web UI.")
    _add_dashboard_args(p_dash)
    p_dash.set_defaults(func=_handle_dashboard)

    args = parser.parse_args(argv)
    return int(args.func(args))


def main_gc(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = argparse.ArgumentParser(
        prog="bridge-gc",
        description="Lease-verified garbage collector for agent-bridge worktrees and expired sessions.",
    )
    _add_gc_args(parser)
    args = parser.parse_args(argv)
    return _handle_gc(args)


def main_dashboard(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = argparse.ArgumentParser(
        prog="bridge-dashboard",
        description="Terminal efficiency summary, static HTML export, and local 127.0.0.1 web dashboard.",
    )
    _add_dashboard_args(parser)
    args = parser.parse_args(argv)
    return _handle_dashboard(args)


if __name__ == "__main__":
    raise SystemExit(main())
