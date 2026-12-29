# agent-bridge（Codex ↔ Antigravity 双向 MCP 桥）

- **Antigravity → Codex**：`agent-bridge-codex`（直调本机原生 `codex.exe`，绕开 Windows `.cmd` 坑，支持非 Git 只读目录、阶段 2A 独立 `git worktree` 写入、阶段 2B 方案 A 会话续聊/分叉，以及阶段 3 SQLite WAL 调用审计与 worktree 资源租约）。
- **Codex → Antigravity**：`agent-bridge-agy`（复用 `Boulea7/agy-mcp >=0.1.9,<0.2.0`，同步/后台共用 2 并发池，注入 `CROSS_AGENT_DEPTH=1` 递归门禁，始终移除 `agy_install_skill` 与 `agy_purge`，支持阶段 2B 方案 A 项目级桥接子会话筛选与主对话防污染保护，以及单次终态审计结算）。

## 阶段能力一览
- **阶段 1（默认，`AGENT_BRIDGE_ENABLE_WRITE=0`）**：只读角色（`explorer` / `web_researcher` / `reviewer`），并发硬上限 2，硬拦截递归委派。
- **阶段 2A（`AGENT_BRIDGE_ENABLE_WRITE=1`）**：
  - `codex-bridge` 放开 `role="worker"`：要求 Git 仓库、同级 `.agent-bridge-worktrees/` 隔离 worktree、支持 `allowed_files`/`forbidden_files` 越界拦截、`codex_apply` 审阅合入（不自动 commit）与 `codex_cleanup` 清理。
  - `agy-bridge` 放开 `mode="execute"` + `allow_write=True`：要求 Git 仓库且硬锁 `worktree=True`（显式 `worktree=False` 拒绝，自动写入 `.git/info/exclude`），写入走 `--sandbox --mode accept-edits`，只读保持 `--sandbox --mode plan`。
- **阶段 2B（方案 A：任务级子会话 `resume` + 主对话 `fork` 副本）**：
  - `codex-bridge`：`codex_ask` / `codex_start` 支持 `session_mode="ephemeral" | "new" | "resume" | "fork"`，`codex_sessions(cwd)` 列出桥接子会话（可 `resume`/`fork`）与桌面主对话（**仅允许 `fork`，禁止直接 `resume`**）。
  - `agy-bridge`：自动登记桥接创建的 `agy` 会话，`agy_task_sessions(cwd)` 按项目列出可续聊子会话，硬拒绝将外部桌面主对话或已 GC 退休的会话 ID 直接传给 `agy_continue`。
- **阶段 3（工程化底座：体检、租约安全 GC、审计与看板）**：
  - **跨进程并发安全**：`~/.agent-bridge/sessions.json` 采用 Windows 旁路字节锁（`msvcrt.locking`）+ 唯一临时文件 `fsync` + `os.replace`，损坏或暂不可读时拒绝覆写；已 GC 退休会话写入 `retired` 集合，防止 Codex 误将其重列为桌面会话或 Agy 回退授权。
  - **SQLite WAL 审计与租约**：`~/.agent-bridge/audit.db`（支持 `AGENT_BRIDGE_AUDIT_DB` 覆盖）采用单次终态结算、后台有界队列防阻塞、敏感信息脱敏，并预留 `schema_version` / `invocation_id` / `reason_code` / `workflow_run_id` / `parent_invocation_id` 关联字段。

## 平台与进程树安全边界
- **Windows（生产支持）**：子进程以挂起状态创建并立即绑定不可脱离的 Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），可对整棵进程树提供可验证退出证明；写任务（`worker` / `execute + allow_write`）与只读续聊均受完整保护。
- **POSIX（显式降级边界）**：非 Windows 平台仅能通过 `os.killpg` 追踪原始进程组，无法阻止或证明通过 `setsid()` / `setpgid()` 脱离进程组的后台孙进程已退出；因此写入工作树任务在非 Windows 上会被直接拒绝，只读续聊（`resume` / `agy_continue`）按进程组尽力而为（best-effort）降级运行。

## 常用运维命令（位于 `.venv\Scripts\`）

```powershell
# 1. 一键环境体检（二进制、双端 MCP 写开关、Git HEAD、会话与残留 worktree）
.\.venv\Scripts\agent-bridge.exe doctor

# 2. 安全预览孤儿 worktree 与过期桥接会话（默认 dry-run，不删除）
.\.venv\Scripts\bridge-gc.exe

# 3. 确认后执行租约校验清理（保留 running 与 awaiting_review，仅安全清理可验证已释放资源）
.\.venv\Scripts\bridge-gc.exe --apply --worktree-hours 24 --session-days 14

# 4. 终端查看双模型协作效率汇总
.\.venv\Scripts\bridge-dashboard.exe --terminal

# 5. 启动本地只读网页看板（仅绑定 127.0.0.1，校验 Host；若端口被 Windows 保留/占用会自动切换可用端口）
.\.venv\Scripts\bridge-dashboard.exe --serve --open

# 6. 导出脱敏静态 HTML 看板 / JSONL 原始审计日志
.\.venv\Scripts\bridge-dashboard.exe --export .\bridge-report.html
.\.venv\Scripts\bridge-dashboard.exe --export-jsonl .\audit-export.jsonl
```

## 测试

```powershell
.\.venv\Scripts\pytest.exe -v
```
