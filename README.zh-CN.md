# agent-bridge

**[English](README.md) | 简体中文**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Platform: Windows-first](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](#平台支持)
[![CI](https://github.com/xianfish722-lgtm/agent-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/xianfish722-lgtm/agent-bridge/actions/workflows/ci.yml)

**agent-bridge** 用于打通 **OpenAI Codex** 与 **Google Antigravity** 的双向协作。

当你同时使用这两个 AI Agent 时，本项目可以通过 MCP 桥接直接调起对方的命令行端（CLI）协同工作，并在一方额度耗尽时通过配套 Skill 无缝交接班：

- **双向只读互调与异构互审**：让另一模型独立读代码、做 Code Review 或排查疑难 Bug，内置硬防递归与并发上限护栏，避免无限互调烧额度。
- **隔离区并行开发**：在独立 `git worktree` 中完成修改并生成补丁，主端审阅后再手动合入，**绝不自动 `commit / push / merge`**。
- **安全续聊与上下文继承（方案 A）**：桥接创建的任务级子会话可直接续聊；Codex 桌面主对话默认受保护，支持无损 `fork` 继承上下文而不污染原对话。
- **额度耗尽无缝换班（`relay` Skill）**：当一方额度快用完时，通过配套 Skill 生成精简标准的 `HANDOFF.md` 交接文档，另一方核对代码现场后无缝接班。
- **自带运维与本地看板**：内置 `agent-bridge doctor` 一键体检、租约校验清理 `bridge-gc`（默认 `--dry-run`），以及 `bridge-dashboard` 终端统计与本地只读网页看板（仅绑 `127.0.0.1`）。

---

## 平台支持

> **Windows 优先**：生产环境支持 **Windows 10/11**。子进程以挂起状态启动并绑定不可脱离的 Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），可在清理 worktree 前提供可验证的整棵进程树退出证明。
>
> **macOS / Linux（只读降级模式）**：仅靠 POSIX 进程组无法追踪通过 `setsid()` / `setpgid()` 脱离的孙进程，因此非 Windows 平台会主动拒绝写入 worktree 任务，只读调用按进程组尽力而为（best-effort）运行。

---

## 架构总览

```mermaid
flowchart LR
    AGY["Google Antigravity"] <-->|MCP stdio| CB["agent-bridge-codex\n(直调原生 codex.exe)"]
    CB --> CCLI["codex exec"]

    CDX["OpenAI Codex"] <-->|MCP stdio| AB["agent-bridge-agy\n(加固版 agy-mcp==0.1.9)"]
    AB --> ACLI["agy CLI"]

    CB -.-> STATE["~/.agent-bridge/\nsessions.json + audit.db"]
    AB -.-> STATE
    STATE -.-> OPS["agent-bridge doctor / init-config\nbridge-gc / bridge-dashboard"]

    CB -.-> WT1["../.agent-bridge-worktrees/"]
    AB -.-> WT2["repo/.agy-mcp/worktrees/"]

    SKILLS["skills/relay & skills/cross-review"] -.-> AGY
    SKILLS -.-> CDX
```

---

## 前置要求

- **操作系统**：Windows 10/11（主要支持平台）
- **Python**：`>= 3.11`
- **Git**：已安装并可在 `PATH` 中调用
- **已安装并完成登录的双端 CLI**：
  - OpenAI Codex CLI（`codex`）— 通过 npm（`@openai/codex`）或其他包含原生 `codex.exe` 的方式安装
  - Google Antigravity CLI（`agy`）— 安装在 `%LOCALAPPDATA%\agy\bin\agy.exe` 或位于 `PATH` 中

---

## 5 分钟快速开始

### 1. 克隆并在虚拟环境中安装

```powershell
git clone https://github.com/xianfish722-lgtm/agent-bridge.git
cd agent-bridge
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

### 2. 自动生成双端 MCP 配置片段

```powershell
.\.venv\Scripts\agent-bridge.exe init-config
```

该命令为**纯只读预览**（不会修改你电脑上的任何全局配置），会自动探测 `.venv\Scripts\agent-bridge-*.exe`、`codex` 与 `agy` 路径，并打印可直接复制粘贴的配置代码：

- 将 JSON 片段合并到 **Antigravity** 的 `mcp_config.json`（默认探测 `~/.gemini/config/mcp_config.json` 或 `~/.gemini/antigravity/mcp_config.json`）。
- 将 TOML 片段追加到 **Codex** 的 `config.toml`（默认 `~/.codex/config.toml`）。

也可参考仓库内的脱敏模板：[examples/mcp_config.example.json](examples/mcp_config.example.json) 与 [examples/codex-config.example.toml](examples/codex-config.example.toml)。修改配置后请重启或重载两个客户端。

### 3. （可选）安装配套协作 Skill 与规则

- 将 `skills/relay` 与 `skills/cross-review` 复制到你的共享 Skill 目录（例如 `~/.agents/skills/`）。
- 将 `rules/codex-bridge-collab.md` 复制到 Antigravity 规则目录（例如 `~/.gemini/config/rules/`）。

### 4. 一键环境体检

```powershell
.\.venv\Scripts\agent-bridge.exe doctor
```

确认 `codex`、`agy`、`git` 均显示 `[OK]`，且双端 MCP 配置项已被识别。

### 5. 发起第一条只读调用

默认生成的配置为只读模式（`AGENT_BRIDGE_ENABLE_WRITE="0"`）。你可以直接尝试：

- 在 **Antigravity** 中：*“调用 `codex_ask`（`role="reviewer"`）对当前仓库结构做一次只读审查。”*
- 在 **Codex** 中：*“调用 `agy`（`mode="review"`, `sandbox=true`, `allow_write=false`）帮我排查这份差异的潜在风险。”*

### 6. （可选）开启隔离 `git worktree` 写入

当需要在至少有一次提交（`HEAD`）的 Git 仓库里允许隔离写入时：

1. 运行 `.\.venv\Scripts\agent-bridge.exe init-config --enable-write`（或在对应 MCP 环境的 `env` 中将 `AGENT_BRIDGE_ENABLE_WRITE` 设为 `"1"`）。
2. 重启或重载 Antigravity 与 Codex。
3. Codex `worker` 任务会在仓库同级 `../.agent-bridge-worktrees/` 中执行，必须通过 `codex_apply` / `codex_cleanup` 显式审阅合入与清理；Agy `execute + allow_write=True` 强制要求 `worktree=True`，工作区位于 `<repo>/.agy-mcp/worktrees/`（自动写入 `.git/info/exclude`）。

---

## MCP 工具一览

### `agent-bridge-codex`（Antigravity → Codex）

| 工具名 | 作用 |
| :--- | :--- |
| `codex_doctor` | 检查原生 `codex.exe` 路径、写开关、防递归状态与并发上限。 |
| `codex_ask` / `codex_start` | 同步或后台启动 Codex 子任务（`explorer` / `web_researcher` / `reviewer`，开启写入后支持 `worker`）；支持 `session_mode="ephemeral" \| "new" \| "resume" \| "fork"`。 |
| `codex_status` / `codex_result` / `codex_cancel` | 查询进度、获取结果与补丁路径，或取消并终止整棵 Windows 进程树。 |
| `codex_apply` / `codex_cleanup` | 通过 `git apply --check` 校验后应用已审阅补丁（不自动提交），或清理临时工作树。 |
| `codex_sessions` | 按项目 `cwd` 列出 Codex 会话；桥接子会话支持 `resume`/`fork`，桌面主对话仅允许 `fork`。 |

### `agent-bridge-agy`（Codex → Antigravity）

基于 `agy-mcp==0.1.9` 注入加固层：同步/后台共用 2 并发池、硬防递归、强制 `--sandbox` 与 `--mode`（只读 `plan` / 写入 `accept-edits`）、永久移除 `agy_install_skill` 与 `agy_purge`、单次终态审计落账，并新增 `agy_task_sessions(cwd)` 仅列出可续聊的桥接任务子会话。

---

## 常用运维命令与看板

命令均位于 `.venv\Scripts\`：

```powershell
# 环境体检（二进制、双端 MCP 写开关、Git HEAD、会话与 worktree 租约）
.\.venv\Scripts\agent-bridge.exe doctor

# 打印可直接粘贴的 MCP 配置片段（不修改任何全局文件）
.\.venv\Scripts\agent-bridge.exe init-config
.\.venv\Scripts\agent-bridge.exe init-config --enable-write

# 预览孤儿 worktree 与过期桥接会话（默认 dry-run，不删除）
.\.venv\Scripts\bridge-gc.exe

# 确认后执行租约校验清理（保留 running / awaiting_review / uncertain_exit）
.\.venv\Scripts\bridge-gc.exe --apply --worktree-hours 24 --session-days 14

# 终端查看协作效率汇总
.\.venv\Scripts\bridge-dashboard.exe --terminal

# 启动本地只读网页看板（仅绑 127.0.0.1，校验 Host 防 DNS 重绑定）
.\.venv\Scripts\bridge-dashboard.exe --serve --open

# 导出脱敏静态 HTML 报告 / 原始 JSONL 审计日志
.\.venv\Scripts\bridge-dashboard.exe --export .\bridge-report.html
.\.venv\Scripts\bridge-dashboard.exe --export-jsonl .\audit-export.jsonl
```

---

## 安全红线与保证

- **双向硬防递归**：向子进程注入 `CROSS_AGENT_DEPTH=1` 并对 Codex 传递 `--ignore-user-config`，防止无限互调烧额度。
- **单进程并发上限 `<= 2`**：每个 MCP 桥进程内的同步与后台任务共用并发池（注：多开 IDE 窗口时会各自运行独立的 MCP 进程）。
- **默认只读**：必须显式设置 `AGENT_BRIDGE_ENABLE_WRITE=1` 才会放行隔离写入。
- **三段式 worktree 校验**：检查与补丁阶段禁用 Git 外部过滤器与 `fsmonitor`，拦截嵌套 `.git`、符号链接与重解析点；`bridge-gc` 默认 `--dry-run` 且绝不使用 `--force`。
- **绝不自动操作 Git 历史**：不自动执行 `git commit`、`git push` 或 `git merge`。
- **方案 A 保护桌面主对话**：禁止直接 `resume` / `agy_continue` 接管桌面主对话。
- **隐私脱敏默认开启**：自动剥离常见 API Key 与云端凭据环境变量；默认关闭 `prompt_hint` 审计存储（`AGENT_BRIDGE_AUDIT_PROMPT_HINT=0`）；静态 HTML 导出默认隐藏本机绝对路径、原始会话 ID、错误文本与 `prompt_hint`（仅在显式加 `--include-raw` 时保留）。

完整威胁模型与漏洞反馈方式见 [SECURITY.md](SECURITY.md)。

---

## 常见问题与排错（FAQ）

- **仓库放在 OneDrive、云同步盘或符号链接目录下时，写入模式报错怎么办？**
  Windows 下 `worktree.py` 会从盘符根逐级检查 `FILE_ATTRIBUTE_REPARSE_POINT` 以防符号链接/Junction 越界；OneDrive 同步目录本身也带云占位重解析属性，因此使用写入模式时请把仓库放在普通本地盘目录下。
- **Codex 执行时报 Windows 沙箱相关错误怎么办？**
  `agent-bridge-codex` 默认传入 `CODEX_WINDOWS_SANDBOX="elevated"`。如果你的本机 Codex 环境使用其他模式，可在 MCP `env` 中覆盖（例如 `"unelevated"` 或 `""` 关闭该覆盖）。
- **`doctor` 找不到 `codex`、`agy` 或 Antigravity 的 `mcp_config.json` 怎么办？**
  - 设置 `CODEX_BIN` 指向原生 `codex.exe` 的完整路径。
  - 设置 `AGY_BIN` 指向 `agy.exe` 的完整路径（默认自动按 `AGY_BIN` → `%LOCALAPPDATA%\agy\bin\agy.exe` → `PATH` 顺序查找）。
  - 如配置文件不在 `~/.gemini/config/mcp_config.json` 或 `~/.gemini/antigravity/mcp_config.json`，可设置 `AGENT_BRIDGE_AGY_MCP_CONFIG`。
- **为什么将 `agy-mcp` 精确锁定为 `==0.1.9`？**
  `agy_launcher.py` 在运行时对 `agy-mcp` 内部模块注入安全钩子，启动时会校验版本号与关键符号，不匹配则 fail-closed 拒绝启动，确保所有用户装到的都是经验证的安全兼容版本。

---

## 仓库目录结构

```text
agent-bridge/
├── pyproject.toml                   # 打包元数据、锁定依赖与 5 个命令行入口
├── README.md / README.zh-CN.md      # 中英双语文档
├── LICENSE / SECURITY.md / CONTRIBUTING.md
├── .github/workflows/ci.yml         # Windows 自动测试（Python 3.11 & 3.12）
├── examples/                        # 脱敏的双端 MCP 配置示例
├── skills/                          # 配套 relay 与 cross-review Skill
├── rules/                           # 可选 Antigravity 协作触发规则模板
├── openspec/                        # OpenSpec 规格框架骨架
├── src/agent_bridge/                # 核心桥接、安全护栏、审计、GC 与看板源码
└── tests/                           # 单元与回归测试集
```

---

## 后续路线图（Roadmap）

- **原生 `agy` 适配器（v0.3+）**：直调 `agy` CLI，彻底摆脱对 `agy-mcp` 内部实现的运行时补丁。
- **macOS / Linux 写入隔离**：评估 Linux subreaper/cgroup 或容器化进程树方案。
- **精细化 Windows 重解析标签识别**：区分 OneDrive 云占位目录与真正的符号链接/Junction。
- **长驻进程任务缓存淘汰**：为 `CodexSupervisor` 已完成且已清理的历史任务增加数量上限。

---

## 致谢

- 基于 Model Context Protocol SDK（[`mcp`](https://github.com/modelcontextprotocol/python-sdk)）。
- Codex → Antigravity 方向基于并加固了 [`Boulea7/agy-mcp`](https://github.com/Boulea7/agy-mcp)（`0.1.9`，MIT 协议）。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
