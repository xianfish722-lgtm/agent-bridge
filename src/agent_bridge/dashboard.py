"""Terminal summary, static HTML export, and local read-only web dashboard for agent-bridge.

Security & privacy properties:
- Terminal output strips all control characters (prevents ANSI escape injection).
- HTML/JS rendering treats every filename, error message, cwd, and prompt hint as untrusted data
  (strict HTML escaping and textContent-only DOM assembly, never raw innerHTML).
- Static HTML export redacts local absolute paths, raw session IDs, and free-text prompt hints
  by default unless `include_raw=True` is explicitly requested.
- `--serve` binds exclusively to loopback (`127.0.0.1` / `::1` / `localhost`), validates the HTTP
  `Host` header against DNS rebinding, and serves only fixed read-only GET routes.
"""

from __future__ import annotations

import hashlib
import html
import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from agent_bridge.audit import query_audit_events, summarize_audit
from agent_bridge.gc_doctor import run_doctor
from agent_bridge.guards import strip_control_chars

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def _safe_term(val: Any, max_len: int = 80) -> str:
    text = strip_control_chars(str(val or "")).replace("\r", " ").replace("\n", " ").strip()
    if max_len > 0 and len(text) > max_len:
        return text[: max(1, max_len - 1)].rstrip() + "…"
    return text


def _mask_session_id(sid: str | None) -> str | None:
    if not sid:
        return None
    digest = hashlib.sha256(sid.encode("utf-8")).hexdigest()[:8]
    return f"sess_{digest}"


def _mask_cwd(cwd: str | None) -> str:
    if not cwd:
        return "-"
    name = Path(cwd).name
    return name or "root"


def sanitize_event_for_export(event: dict[str, Any], *, include_raw: bool = False) -> dict[str, Any]:
    """Return a copy of an audit event with privacy redaction for static export when `include_raw=False`."""
    row = dict(event)
    if include_raw:
        return row
    row["cwd"] = _mask_cwd(row.get("cwd"))
    row["session_id"] = _mask_session_id(row.get("session_id"))
    row["error"] = None
    row["prompt_hint"] = None
    if row.get("changed_files") is not None:
        row["changed_files"] = [Path(str(p)).name for p in row["changed_files"]]
    return row


def sanitize_summary_for_export(summary: dict[str, Any], *, include_raw: bool = False) -> dict[str, Any]:
    out = dict(summary)
    if not include_raw:
        out["db_path"] = Path(str(out.get("db_path") or "audit.db")).name
        out["known_cwds"] = sorted({_mask_cwd(p) for p in (out.get("known_cwds") or [])})
        out["top_changed_files"] = [
            {"file": Path(str(item["file"])).name, "hits": item["hits"]}
            for item in (out.get("top_changed_files") or [])
        ]
    out["recent_events"] = [
        sanitize_event_for_export(ev, include_raw=include_raw)
        for ev in (out.get("recent_events") or [])
    ]
    return out


def sanitize_health_for_export(health: dict[str, Any] | None, *, include_raw: bool = False) -> dict[str, Any] | None:
    if health is None:
        return None
    if include_raw:
        return health
    binaries: dict[str, Any] = {}
    for name, info in (health.get("binaries") or {}).items():
        binaries[name] = {
            "ok": bool(info.get("ok")),
            "version": info.get("version") if info.get("ok") else None,
            "is_native_exe": info.get("is_native_exe"),
        }
    ws = health.get("write_switches") or {}
    return {
        "ok": bool(health.get("ok")),
        "binaries": binaries,
        "write_switches": {
            "current_process_env": (ws.get("current_process_env") or {}).get("write_enabled"),
            "antigravity_codex_bridge": (ws.get("antigravity_codex_bridge") or {}).get("write_enabled"),
            "codex_agy_bridge": (ws.get("codex_agy_bridge") or {}).get("write_enabled"),
        },
        "session_registry": {
            "state": (health.get("session_registry") or {}).get("state"),
            "total": (health.get("session_registry") or {}).get("total", 0),
            "retired_count": (health.get("session_registry") or {}).get("retired_count", 0),
        },
        "worktree_leases": {key: (health.get("worktree_leases") or {}).get(key)
                           for key in ("total", "by_state")},
        "untracked_worktrees_count": len(health.get("untracked_worktrees") or []),
    }


def render_terminal_report(
    summary: dict[str, Any],
    health: dict[str, Any] | None = None,
) -> str:
    """Render a clean, control-char-safe terminal efficiency summary."""
    lines: list[str] = []
    win = summary.get("window_days")
    win_label = f"Last {win}d" if win else "All time"
    lines.append(f"=== Agent Bridge Efficiency Dashboard ({win_label}) ===")
    lines.append(
        f"Total calls: {summary['total_calls']}  |  Executed: {summary['executed_calls']}  |  "
        f"Completed: {summary['completed_calls']} ({summary['success_rate_pct']}%)  |  "
        f"Rejected (gates): {summary['rejected_calls']}"
    )
    lines.append(
        f"Latency: avg {summary['avg_duration_sec']}s / p95 {summary['p95_duration_sec']}s  |  "
        f"Session reuse: {summary['reuse_hits']} ({summary['reuse_rate_pct']}%, forks: {summary.get('fork_calls', 0)})  |  "
        f"Write runs: {summary['write_runs']} (files changed: {summary['total_changed_files']}, "
        f"uncollected: {summary['write_changed_missing']})"
    )

    by_dir = summary.get("by_direction") or {}
    lines.append("")
    lines.append("Direction Breakdown:")
    lines.append(f"  Antigravity -> Codex (agy->codex): {by_dir.get('agy->codex', 0)}")
    lines.append(f"  Codex -> Antigravity (codex->agy): {by_dir.get('codex->agy', 0)}")

    by_role = summary.get("by_role") or {}
    if by_role:
        role_parts = [f"{_safe_term(k, 24)}={v}" for k, v in sorted(by_role.items(), key=lambda kv: -kv[1])]
        lines.append("Roles: " + ", ".join(role_parts))

    by_status = summary.get("by_status") or {}
    if by_status:
        st_parts = [f"{_safe_term(k, 24)}={v}" for k, v in sorted(by_status.items(), key=lambda kv: -kv[1])]
        lines.append("Status: " + ", ".join(st_parts))

    by_reason = summary.get("by_reason_code") or {}
    if by_reason:
        r_parts = [f"{_safe_term(k, 32)}={v}" for k, v in by_reason.items()]
        lines.append("Reasons: " + ", ".join(r_parts))

    top_files = summary.get("top_changed_files") or []
    if top_files:
        lines.append("")
        lines.append("Top Changed Files:")
        for item in top_files[:8]:
            lines.append(f"  - {_safe_term(item['file'], 72)} ({item['hits']}x)")

    if health is not None:
        lines.append("")
        bins = health.get("binaries") or {}
        ws = health.get("write_switches") or {}
        lines.append(
            f"Doctor Health: {'OK' if health.get('ok') else 'WARN'}  |  "
            f"codex={'OK' if (bins.get('codex') or {}).get('ok') else 'ERR'}  "
            f"agy={'OK' if (bins.get('agy') or {}).get('ok') else 'ERR'}  "
            f"git={'OK' if (bins.get('git') or {}).get('ok') else 'ERR'}"
        )
        lines.append(
            "Write Switches: "
            f"env={((ws.get('current_process_env') or {}).get('write_enabled'))}, "
            f"agy-cfg={((ws.get('antigravity_codex_bridge') or {}).get('write_enabled'))}, "
            f"codex-cfg={((ws.get('codex_agy_bridge') or {}).get('write_enabled'))}"
        )
        lines.append(
            f"Sessions: {(health.get('session_registry') or {}).get('total', 0)} active / "
            f"{(health.get('session_registry') or {}).get('retired_count', 0)} retired  |  "
            f"Untracked legacy worktrees: {len(health.get('untracked_worktrees') or [])}"
        )

    recent = summary.get("recent_events") or []
    lines.append("")
    lines.append(f"Recent Invocations ({len(recent)}):")
    if not recent:
        lines.append("  (no recorded invocations yet)")
    else:
        lines.append(
            f"  {'TIMESTAMP':19}  {'DIR':10}  {'ROLE':10}  {'MODE':9}  {'STATUS':10}  {'DUR':7}  {'FILES':5}  DETAIL"
        )
        for ev in recent[:15]:
            ts = _safe_term(ev.get("ts"), 19).replace("T", " ")
            direction = _safe_term(ev.get("direction"), 10)
            role = _safe_term(ev.get("role"), 10)
            mode = _safe_term(ev.get("session_mode"), 9)
            status = _safe_term(ev.get("status"), 10)
            dur = f"{float(ev.get('duration_sec') or 0.0):.1f}s"
            cc = ev.get("changed_count")
            files_col = "N/A" if cc is None else str(cc)
            detail = ev.get("error") or ev.get("prompt_hint") or ev.get("cwd") or ""
            lines.append(
                f"  {ts:19}  {direction:10}  {role:10}  {mode:9}  {status:10}  {dur:7}  {files_col:5}  {_safe_term(detail, 46)}"
            )
    return "\n".join(lines)


def _safe_json_for_script_tag(payload: Any) -> str:
    """Serialize JSON safely for embedding inside a `<script type="application/json">` tag."""
    raw = json.dumps(payload, ensure_ascii=False)
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_html_dashboard(
    summary: dict[str, Any],
    health: dict[str, Any] | None = None,
    *,
    live_mode: bool = False,
    include_raw: bool = False,
) -> str:
    """Render a self-contained dark-mode HTML dashboard (zero external assets/CDN)."""
    eff_summary = summary if live_mode else sanitize_summary_for_export(summary, include_raw=include_raw)
    eff_health = health if live_mode else sanitize_health_for_export(health, include_raw=include_raw)

    bootstrap = {
        "live_mode": live_mode,
        "redacted_export": (not live_mode and not include_raw),
        "summary": eff_summary,
        "health": eff_health,
    }
    bootstrap_json = _safe_json_for_script_tag(bootstrap)
    title_badge = "LIVE · 127.0.0.1" if live_mode else ("EXPORT · RAW" if include_raw else "EXPORT · SANITIZED")

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Agent Bridge 协作看板</title>
<style>
  :root {{
    --bg: #0b1020;
    --panel: #131a2e;
    --panel-2: #19233d;
    --border: #263354;
    --text: #e6edf8;
    --muted: #8ea0c2;
    --accent: #5ea0ff;
    --accent-2: #8b7bff;
    --ok: #3ad29f;
    --warn: #f6b756;
    --err: #f26d7d;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: radial-gradient(circle at top right, #182342 0%, var(--bg) 52%);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1280px; margin: 0 auto; padding: 24px 20px 48px; }}
  header {{
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 16px;
  }}
  h1 {{ margin: 0; font-size: 22px; letter-spacing: 0.2px; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .toolbar {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .badge {{
    display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
    border-radius: 999px; font-size: 12px; font-weight: 600;
    background: var(--panel-2); border: 1px solid var(--border); color: var(--accent);
  }}
  .badge.ok {{ color: var(--ok); }}
  .badge.warn {{ color: var(--warn); }}
  button, select, input {{
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 11px; font-size: 13px; outline: none;
  }}
  button {{ cursor: pointer; font-weight: 600; }}
  button:hover {{ border-color: var(--accent); }}
  .kpi-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 12px; margin-bottom: 18px;
  }}
  .card {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 14px 16px;
  }}
  .kpi-label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 4px; font-family: var(--mono); }}
  .kpi-sub {{ color: var(--muted); font-size: 12px; margin-top: 3px; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; margin-bottom: 18px; }}
  .card h2 {{ margin: 0 0 12px; font-size: 15px; color: var(--text); }}
  .bar-row {{ margin-bottom: 10px; }}
  .bar-head {{ display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 4px; }}
  .bar-track {{ height: 9px; background: #0e1426; border-radius: 999px; overflow: hidden; border: 1px solid var(--border); }}
  .bar-fill {{ height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--accent), var(--accent-2)); }}
  .bar-fill.ok {{ background: var(--ok); }}
  .bar-fill.warn {{ background: var(--warn); }}
  .bar-fill.err {{ background: var(--err); }}
  .spark {{ display: flex; align-items: flex-end; gap: 6px; height: 90px; padding-top: 10px; }}
  .spark-col {{ flex: 1; display: flex; flex-direction: column; align-items: center; gap: 4px; min-width: 18px; }}
  .spark-bar {{ width: 100%; background: var(--accent); border-radius: 4px 4px 0 0; min-height: 3px; }}
  .spark-lbl {{ font-size: 10px; color: var(--muted); font-family: var(--mono); }}
  .health-strip {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 18px; }}
  .pill {{
    padding: 6px 12px; border-radius: 8px; font-size: 12px;
    background: var(--panel); border: 1px solid var(--border);
  }}
  .pill strong {{ color: var(--text); }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }}
  .filters input {{ flex: 1; min-width: 200px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; }}
  tr.event-row {{ cursor: pointer; }}
  tr.event-row:hover {{ background: rgba(94, 160, 255, 0.08); }}
  .mono {{ font-family: var(--mono); font-size: 12px; }}
  .tag {{
    display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 600;
    background: var(--panel-2); border: 1px solid var(--border);
  }}
  .tag.completed {{ color: var(--ok); border-color: rgba(58, 210, 159, 0.35); }}
  .tag.rejected, .tag.blocked {{ color: var(--warn); border-color: rgba(246, 183, 86, 0.35); }}
  .tag.failed, .tag.timed_out, .tag.cancelled {{ color: var(--err); border-color: rgba(242, 109, 125, 0.35); }}
  .detail-box {{
    margin-top: 6px; padding: 10px; border-radius: 8px; background: #0e1426;
    border: 1px solid var(--border); font-size: 12px; color: var(--muted);
  }}
  .muted {{ color: var(--muted); }}
  .empty {{ text-align: center; padding: 24px; color: var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Agent Bridge 双模型协作看板</h1>
      <div class="sub" id="subtitle">Antigravity ↔ Codex 跨模型调用审计与健康状态</div>
    </div>
    <div class="toolbar">
      <span class="badge" id="modeBadge">{html.escape(title_badge)}</span>
      <button id="refreshBtn" style="display:none;">刷新数据</button>
      <label id="autoLabel" style="display:none; font-size:12px; color:var(--muted);">
        <input type="checkbox" id="autoRefresh" /> 10s 自动刷新
      </label>
    </div>
  </header>

  <div class="health-strip" id="healthStrip"></div>
  <div class="kpi-grid" id="kpiGrid"></div>

  <div class="grid-2">
    <div class="card">
      <h2>方向与角色分布</h2>
      <div id="dirRoleBars"></div>
    </div>
    <div class="card">
      <h2>状态与门禁拦截</h2>
      <div id="statusReasonBars"></div>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <h2>近期每日调用趋势</h2>
      <div id="dailySpark"></div>
    </div>
    <div class="card">
      <h2>高频改动文件</h2>
      <div id="topFiles"></div>
    </div>
  </div>

  <div class="card">
    <h2>调用明细（点击行展开改动文件与报错详情）</h2>
    <div class="filters">
      <select id="fDir">
        <option value="">全部方向</option>
        <option value="agy->codex">Antigravity → Codex</option>
        <option value="codex->agy">Codex → Antigravity</option>
      </select>
      <select id="fStatus">
        <option value="">全部状态</option>
        <option value="completed">completed</option>
        <option value="rejected">rejected</option>
        <option value="failed">failed</option>
        <option value="blocked">blocked</option>
        <option value="timed_out">timed_out</option>
        <option value="cancelled">cancelled</option>
      </select>
      <select id="fRole">
        <option value="">全部角色</option>
      </select>
      <input type="search" id="fSearch" placeholder="按目录 / 摘要 / 错误 / 文件筛选…" />
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>时间 (UTC)</th>
            <th>方向</th>
            <th>入口 / 角色</th>
            <th>会话</th>
            <th>状态</th>
            <th>耗时</th>
            <th>改动文件</th>
            <th>项目 / 摘要</th>
          </tr>
        </thead>
        <tbody id="eventBody"></tbody>
      </table>
    </div>
  </div>
</div>

<script id="bootstrap-data" type="application/json">{bootstrap_json}</script>
<script>
(() => {{
  const boot = JSON.parse(document.getElementById("bootstrap-data").textContent);
  let state = {{
    summary: boot.summary || {{}},
    health: boot.health || null,
    events: (boot.summary && boot.summary.recent_events) || [],
    expanded: new Set(),
  }};

  function el(tag, attrs = {{}}, text = null) {{
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {{
      if (k === "className") node.className = v;
      else if (k === "style") node.setAttribute("style", v);
      else node.setAttribute(k, v);
    }}
    if (text !== null && text !== undefined) node.textContent = String(text);
    return node;
  }}

  function clear(node) {{ while (node.firstChild) node.removeChild(node.firstChild); }}

  function addBar(parent, label, count, maxVal, cls = "") {{
    const row = el("div", {{ className: "bar-row" }});
    const head = el("div", {{ className: "bar-head" }});
    head.appendChild(el("span", {{}}, label));
    head.appendChild(el("span", {{ className: "mono muted" }}, count));
    const track = el("div", {{ className: "bar-track" }});
    const pct = maxVal > 0 ? Math.max(2, Math.round((count / maxVal) * 100)) : 0;
    const fill = el("div", {{ className: "bar-fill " + cls, style: "width:" + pct + "%" }});
    track.appendChild(fill);
    row.appendChild(head);
    row.appendChild(track);
    parent.appendChild(row);
  }}

  function renderHealth() {{
    const strip = document.getElementById("healthStrip");
    clear(strip);
    const h = state.health;
    if (!h) return;
    const bins = h.binaries || {{}};
    const items = [
      ["总体状态", h.ok ? "健康 OK" : "需关注 WARN"],
      ["Codex CLI", (bins.codex && bins.codex.ok) ? (bins.codex.version || "OK") : "异常"],
      ["Agy CLI", (bins.agy && bins.agy.ok) ? (bins.agy.version || "OK") : "异常"],
      ["Git", (bins.git && bins.git.ok) ? (bins.git.version || "OK") : "异常"],
      ["活跃桥接会话", String((h.session_registry && h.session_registry.total) || 0)],
      ["未跟踪旧 Worktree", String(Array.isArray(h.untracked_worktrees) ? h.untracked_worktrees.length : (h.untracked_worktrees_count || 0))],
    ];
    for (const [k, v] of items) {{
      const p = el("div", {{ className: "pill" }});
      p.appendChild(el("span", {{ className: "muted" }}, k + ": "));
      p.appendChild(el("strong", {{}}, v));
      strip.appendChild(p);
    }}
  }}

  function renderKPIs() {{
    const grid = document.getElementById("kpiGrid");
    clear(grid);
    const s = state.summary;
    const cards = [
      ["总调用数", s.total_calls ?? 0, "实际执行 " + (s.executed_calls ?? 0) + " / 门禁拦截 " + (s.rejected_calls ?? 0)],
      ["执行成功率", (s.success_rate_pct ?? 0) + "%", "成功 " + (s.completed_calls ?? 0) + " / 异常 " + (s.failed_calls ?? 0)],
      ["平均 / P95 耗时", (s.avg_duration_sec ?? 0) + "s", "P95: " + (s.p95_duration_sec ?? 0) + "s"],
      ["续聊命中率", (s.reuse_rate_pct ?? 0) + "%", "续聊 " + (s.reuse_hits ?? 0) + " 次 / 分叉 " + (s.fork_calls ?? 0) + " 次"],
      ["Worktree 写入任务", s.write_runs ?? 0, "累计改动 " + (s.total_changed_files ?? 0) + " 文件 (未采集 " + (s.write_changed_missing ?? 0) + ")"],
    ];
    for (const [label, val, sub] of cards) {{
      const c = el("div", {{ className: "card" }});
      c.appendChild(el("div", {{ className: "kpi-label" }}, label));
      c.appendChild(el("div", {{ className: "kpi-val" }}, val));
      c.appendChild(el("div", {{ className: "kpi-sub" }}, sub));
      grid.appendChild(c);
    }}
  }}

  function renderCharts() {{
    const s = state.summary;
    const dirBox = document.getElementById("dirRoleBars");
    clear(dirBox);
    const byDir = s.by_direction || {{}};
    const maxDir = Math.max(1, byDir["agy->codex"] || 0, byDir["codex->agy"] || 0);
    addBar(dirBox, "Antigravity → Codex", byDir["agy->codex"] || 0, maxDir);
    addBar(dirBox, "Codex → Antigravity", byDir["codex->agy"] || 0, maxDir);
    const roles = Object.entries(s.by_role || {{}}).sort((a, b) => b[1] - a[1]);
    const maxRole = roles.length ? roles[0][1] : 1;
    for (const [r, cnt] of roles.slice(0, 6)) {{
      addBar(dirBox, "Role: " + r, cnt, maxRole);
    }}

    const stBox = document.getElementById("statusReasonBars");
    clear(stBox);
    const statuses = Object.entries(s.by_status || {{}}).sort((a, b) => b[1] - a[1]);
    const maxSt = statuses.length ? statuses[0][1] : 1;
    for (const [st, cnt] of statuses) {{
      const cls = st === "completed" ? "ok" : (st === "rejected" || st === "blocked" ? "warn" : "err");
      addBar(stBox, "Status: " + st, cnt, maxSt, cls);
    }}
    const reasons = Object.entries(s.by_reason_code || {{}}).slice(0, 5);
    const maxR = reasons.length ? reasons[0][1] : 1;
    for (const [rc, cnt] of reasons) {{
      addBar(stBox, "Reason: " + rc, cnt, maxR, "warn");
    }}

    const sparkBox = document.getElementById("dailySpark");
    clear(sparkBox);
    const series = s.daily_series || [];
    if (!series.length) {{
      sparkBox.appendChild(el("div", {{ className: "empty" }}, "暂无每日调用趋势数据"));
    }} else {{
      const spark = el("div", {{ className: "spark" }});
      const maxD = Math.max(1, ...series.map(d => d.count));
      for (const item of series) {{
        const col = el("div", {{ className: "spark-col", title: item.day + ": " + item.count }});
        col.appendChild(el("div", {{ className: "spark-lbl" }}, item.count));
        const h = Math.max(4, Math.round((item.count / maxD) * 58));
        col.appendChild(el("div", {{ className: "spark-bar", style: "height:" + h + "px" }}));
        col.appendChild(el("div", {{ className: "spark-lbl" }}, item.day.slice(5)));
        spark.appendChild(col);
      }}
      sparkBox.appendChild(spark);
    }}

    const filesBox = document.getElementById("topFiles");
    clear(filesBox);
    const tf = s.top_changed_files || [];
    if (!tf.length) {{
      filesBox.appendChild(el("div", {{ className: "empty" }}, "暂无 worktree 文件改动记录"));
    }} else {{
      const maxF = tf[0].hits || 1;
      for (const item of tf.slice(0, 8)) {{
        addBar(filesBox, item.file, item.hits + "x", maxF, "ok");
      }}
    }}
  }}

  function populateRoleFilter() {{
    const sel = document.getElementById("fRole");
    const cur = sel.value;
    const roles = Array.from(new Set(state.events.map(e => e.role).filter(Boolean))).sort();
    while (sel.options.length > 1) sel.remove(1);
    for (const r of roles) {{
      const opt = el("option", {{ value: r }}, r);
      sel.appendChild(opt);
    }}
    sel.value = cur;
  }}

  function renderTable() {{
    const body = document.getElementById("eventBody");
    clear(body);
    const fDir = document.getElementById("fDir").value;
    const fStatus = document.getElementById("fStatus").value;
    const fRole = document.getElementById("fRole").value;
    const q = document.getElementById("fSearch").value.trim().toLowerCase();

    const rows = state.events.filter(ev => {{
      if (fDir && ev.direction !== fDir) return false;
      if (fStatus && ev.status !== fStatus) return false;
      if (fRole && ev.role !== fRole) return false;
      if (q) {{
        const hay = [ev.cwd, ev.prompt_hint, ev.error, ev.reason_code, ev.role, ...(ev.changed_files || [])]
          .filter(Boolean).join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }}
      return true;
    }});

    if (!rows.length) {{
      const tr = el("tr");
      const td = el("td", {{ colspan: "8", className: "empty" }}, "没有匹配的调用记录");
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }}

    for (const ev of rows) {{
      const tr = el("tr", {{ className: "event-row" }});
      tr.addEventListener("click", () => {{
        if (state.expanded.has(ev.invocation_id)) state.expanded.delete(ev.invocation_id);
        else state.expanded.add(ev.invocation_id);
        renderTable();
      }});

      tr.appendChild(el("td", {{ className: "mono" }}, (ev.ts || "").replace("T", " ").slice(0, 19)));
      tr.appendChild(el("td", {{ className: "mono" }}, ev.direction || "-"));
      tr.appendChild(el("td", {{}}, (ev.entrypoint || "-") + " / " + (ev.role || "-")));
      const sessTxt = (ev.session_mode || "ephemeral") + (ev.session_reused ? " ★" : "");
      tr.appendChild(el("td", {{ className: "mono" }}, sessTxt));
      const tdSt = el("td");
      tdSt.appendChild(el("span", {{ className: "tag " + (ev.status || "") }}, ev.status || "-"));
      tr.appendChild(tdSt);
      tr.appendChild(el("td", {{ className: "mono" }}, Number(ev.duration_sec || 0).toFixed(2) + "s"));
      const cc = ev.changed_count;
      tr.appendChild(el("td", {{ className: "mono" }}, cc === null || cc === undefined ? (ev.write_mode ? "未采集" : "-") : String(cc)));

      const tdDet = el("td");
      tdDet.appendChild(el("div", {{}}, ev.cwd || "-"));
      if (ev.prompt_hint) tdDet.appendChild(el("div", {{ className: "muted" }}, ev.prompt_hint));
      if (state.expanded.has(ev.invocation_id)) {{
        const box = el("div", {{ className: "detail-box" }});
        box.appendChild(el("div", {{ className: "mono" }}, "invocation_id: " + (ev.invocation_id || "-")));
        if (ev.session_id) box.appendChild(el("div", {{ className: "mono" }}, "session_id: " + ev.session_id));
        if (ev.reason_code) box.appendChild(el("div", {{}}, "reason_code: " + ev.reason_code));
        if (ev.error) box.appendChild(el("div", {{ style: "color:var(--err)" }}, "error: " + ev.error));
        if (Array.isArray(ev.changed_files) && ev.changed_files.length) {{
          box.appendChild(el("div", {{}}, "changed_files: " + ev.changed_files.join(", ")));
        }}
        tdDet.appendChild(box);
      }}
      tr.appendChild(tdDet);
      body.appendChild(tr);
    }}
  }}

  function renderAll() {{
    renderHealth();
    renderKPIs();
    renderCharts();
    populateRoleFilter();
    renderTable();
  }}

  async function refreshLive() {{
    try {{
      const [sRes, eRes, hRes] = await Promise.all([
        fetch("/api/summary"),
        fetch("/api/events?limit=150"),
        fetch("/api/health"),
      ]);
      if (sRes.ok) state.summary = await sRes.json();
      if (eRes.ok) {{
        const ed = await eRes.json();
        state.events = ed.events || [];
      }}
      if (hRes.ok) state.health = await hRes.json();
      renderAll();
    }} catch (_e) {{
      // Ignore transient refresh errors
    }}
  }}

  for (const id of ["fDir", "fStatus", "fRole", "fSearch"]) {{
    document.getElementById(id).addEventListener("input", renderTable);
    document.getElementById(id).addEventListener("change", renderTable);
  }}

  if (boot.live_mode) {{
    const btn = document.getElementById("refreshBtn");
    const autoLbl = document.getElementById("autoLabel");
    const autoChk = document.getElementById("autoRefresh");
    btn.style.display = "inline-block";
    autoLbl.style.display = "inline-flex";
    btn.addEventListener("click", refreshLive);
    let timer = null;
    autoChk.addEventListener("change", () => {{
      if (autoChk.checked) timer = setInterval(refreshLive, 10000);
      else if (timer) {{ clearInterval(timer); timer = null; }}
    }});
  }}

  renderAll();
}})();
</script>
</body>
</html>
"""


def _is_valid_loopback_host_header(host_header: str | None) -> bool:
    """Protect localhost HTTP server from DNS rebinding attacks."""
    if not host_header:
        return False
    cleaned = host_header.strip().lower()
    if cleaned.startswith("[::1]"):
        rest = cleaned[5:]
        return rest == "" or (rest.startswith(":") and rest[1:].isdigit())
    hostname, sep, port_str = cleaned.partition(":")
    if sep and not port_str.isdigit():
        return False
    return hostname in _LOOPBACK_HOSTS


def create_dashboard_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    days: int = 30,
    db_path: Path | None = None,
    registry_path: Path | None = None,
) -> ThreadingHTTPServer:
    """Create a loopback-only, read-only ThreadingHTTPServer for the local dashboard."""
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(f"Dashboard server only binds to loopback hosts ({sorted(_LOOPBACK_HOSTS)}), got {host!r}")

    class _DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, payload: Any) -> None:
            self._send_bytes(
                status,
                "application/json; charset=utf-8",
                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            )

        def do_GET(self) -> None:  # noqa: N802
            if not _is_valid_loopback_host_header(self.headers.get("Host")):
                self._send_json(403, {"error": "forbidden host header"})
                return

            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path in ("/", "/index.html"):
                summary = summarize_audit(days=days, recent_limit=150, db_path=db_path)
                health = run_doctor(db_path=db_path, registry_path=registry_path)
                page = render_html_dashboard(summary, health, live_mode=True, include_raw=True)
                self._send_bytes(200, "text/html; charset=utf-8", page.encode("utf-8"))
                return

            if parsed.path == "/api/summary":
                req_days = days
                if "days" in qs and qs["days"]:
                    try:
                        req_days = max(1, min(365, int(qs["days"][0])))
                    except ValueError:
                        pass
                summary = summarize_audit(days=req_days, recent_limit=50, db_path=db_path)
                self._send_json(200, summary)
                return

            if parsed.path == "/api/events":
                limit = 150
                if "limit" in qs and qs["limit"]:
                    try:
                        limit = max(1, min(200, int(qs["limit"][0])))
                    except ValueError:
                        pass
                events = query_audit_events(
                    limit=limit,
                    days=days,
                    direction=(qs.get("direction") or [None])[0],
                    role=(qs.get("role") or [None])[0],
                    status=(qs.get("status") or [None])[0],
                    search=(qs.get("search") or [None])[0],
                    db_path=db_path,
                )
                self._send_json(200, {"count": len(events), "events": events})
                return

            if parsed.path == "/api/health":
                health = run_doctor(db_path=db_path, registry_path=registry_path)
                self._send_json(200, health)
                return

            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            self._send_json(405, {"error": "read-only dashboard"})

        def do_PUT(self) -> None:  # noqa: N802
            self._send_json(405, {"error": "read-only dashboard"})

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_json(405, {"error": "read-only dashboard"})

    return ThreadingHTTPServer((host, port), _DashboardHandler)


def bind_dashboard_server_with_fallback(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    days: int = 30,
    db_path: Path | None = None,
    registry_path: Path | None = None,
    strict_port: bool = False,
) -> tuple[ThreadingHTTPServer, str | None]:
    """Bind dashboard server on `(host, port)`, falling back to an OS-chosen loopback port on conflict/WinError 10013."""
    try:
        server = create_dashboard_server(
            host=host,
            port=port,
            days=days,
            db_path=db_path,
            registry_path=registry_path,
        )
        return server, None
    except OSError as exc:
        if strict_port or port == 0:
            raise
        # Windows Hyper-V / WSL2 `winnat` frequently reserves excluded TCP port ranges (WinError 10013),
        # or another local tool may already occupy the default port (WinError 10048 / EADDRINUSE).
        server = create_dashboard_server(
            host=host,
            port=0,
            days=days,
            db_path=db_path,
            registry_path=registry_path,
        )
        actual_port = server.server_address[1]
        note = (
            f"Note: port {port} is unavailable on {host} ({exc}); "
            f"automatically switched to free loopback port {actual_port}."
        )
        return server, note


def serve_dashboard(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    days: int = 30,
    db_path: Path | None = None,
    registry_path: Path | None = None,
    open_browser: bool = False,
    strict_port: bool = False,
) -> None:
    server, fallback_note = bind_dashboard_server_with_fallback(
        host=host,
        port=port,
        days=days,
        db_path=db_path,
        registry_path=registry_path,
        strict_port=strict_port,
    )
    if fallback_note:
        print(fallback_note)
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"Agent Bridge dashboard listening at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        server.server_close()
