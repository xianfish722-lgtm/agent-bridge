"""Unit tests for open-source readiness additions: binary fallback, version pinning, config discovery, init-config CLI, and examples."""

from __future__ import annotations

import importlib.metadata
import json
import shutil
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_bridge import agy_launcher, cli, gc_doctor


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def test_ensure_default_agy_bin_priority_and_path_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    local_app_data = tmp_path / "LocalAppData"
    default_agy = local_app_data / "agy" / "bin" / "agy.exe"
    path_agy = tmp_path / "custom-bin" / "agy.exe"
    path_agy.parent.mkdir(parents=True)
    path_agy.write_text("", encoding="utf-8")

    # 1. Explicit AGY_BIN always wins
    env_explicit = {"AGY_BIN": str(path_agy), "LOCALAPPDATA": str(local_app_data)}
    assert agy_launcher.ensure_default_agy_bin(env_explicit) == str(path_agy)

    # 2. LOCALAPPDATA default beats PATH when present
    default_agy.parent.mkdir(parents=True)
    default_agy.write_text("", encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name, path=None: str(path_agy))
    env_local = {"LOCALAPPDATA": str(local_app_data)}
    assert agy_launcher.ensure_default_agy_bin(env_local) == str(default_agy)
    assert env_local["AGY_BIN"] == str(default_agy)

    # 3. PATH fallback is used when AGY_BIN and LOCALAPPDATA default are absent
    default_agy.unlink()
    env_path = {"LOCALAPPDATA": str(local_app_data), "PATH": str(path_agy.parent)}
    assert agy_launcher.ensure_default_agy_bin(env_path) == str(path_agy.resolve())
    assert env_path["AGY_BIN"] == str(path_agy.resolve())

    # 4. Returns None when nothing is found
    monkeypatch.setattr(shutil, "which", lambda name, path=None: None)
    assert agy_launcher.ensure_default_agy_bin({"LOCALAPPDATA": str(local_app_data)}) is None


def test_verify_agy_mcp_compatibility_rejects_bad_version_and_missing_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    valid_modules = {
        "agy_adapter_mod": SimpleNamespace(_shutdown_cascade=object()),
        "agy_bridge_mod": SimpleNamespace(_select_backend=object()),
        "agy_safety_mod": SimpleNamespace(SafetyPolicy=SimpleNamespace(gate_request=object())),
        "agy_server_mod": SimpleNamespace(_bridge_run=object(), _build_request=object(), _ensure_adapters=object()),
        "agy_supervisor_mod": SimpleNamespace(
            Supervisor=SimpleNamespace(_finalize=object(), _start_reserved=object(), _run_job=object())
        ),
        "agy_worktree_mod": SimpleNamespace(create_worktree=object()),
    }

    # Matching version and targets succeed
    monkeypatch.setattr(importlib.metadata, "version", lambda name: agy_launcher.SUPPORTED_AGY_MCP_VERSION)
    assert agy_launcher._verify_agy_mcp_compatibility(**valid_modules) == agy_launcher.SUPPORTED_AGY_MCP_VERSION

    # Mismatched version fails closed
    monkeypatch.setattr(importlib.metadata, "version", lambda name: "0.1.10")
    with pytest.raises(RuntimeError, match="Unsupported agy-mcp version"):
        agy_launcher._verify_agy_mcp_compatibility(**valid_modules)

    # Missing hook target fails closed
    monkeypatch.setattr(importlib.metadata, "version", lambda name: agy_launcher.SUPPORTED_AGY_MCP_VERSION)
    broken_modules = {**valid_modules, "agy_bridge_mod": SimpleNamespace()}
    with pytest.raises(RuntimeError, match=r"agy_mcp\.bridge\._select_backend"):
        agy_launcher._verify_agy_mcp_compatibility(**broken_modules)


def test_resolve_agy_mcp_config_path_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = tmp_path / "home"
    cfg_primary = fake_home / ".gemini" / "config" / "mcp_config.json"
    cfg_alt = fake_home / ".gemini" / "antigravity" / "mcp_config.json"
    explicit = tmp_path / "explicit.json"
    env_cfg = tmp_path / "env.json"

    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv(gc_doctor.AGY_MCP_CONFIG_ENV, raising=False)

    # Default when neither exists
    assert gc_doctor._resolve_agy_mcp_config_path() == cfg_primary

    # Fallback to ~/.gemini/antigravity/mcp_config.json when primary is absent
    cfg_alt.parent.mkdir(parents=True)
    cfg_alt.write_text("{}", encoding="utf-8")
    assert gc_doctor._resolve_agy_mcp_config_path() == cfg_alt

    # Primary wins once present
    cfg_primary.parent.mkdir(parents=True)
    cfg_primary.write_text("{}", encoding="utf-8")
    assert gc_doctor._resolve_agy_mcp_config_path() == cfg_primary

    # Env override beats auto-detection
    monkeypatch.setenv(gc_doctor.AGY_MCP_CONFIG_ENV, str(env_cfg))
    assert gc_doctor._resolve_agy_mcp_config_path() == env_cfg

    # Explicit parameter wins over env override
    assert gc_doctor._resolve_agy_mcp_config_path(explicit) == explicit


def test_generate_init_config_and_cli_are_valid_and_readonly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv(gc_doctor.AGY_MCP_CONFIG_ENV, raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)

    fake_codex = r"C:\Tools\OpenAI\codex.exe"
    fake_agy = r"C:\Users\Demo User\AppData\Local\agy\bin\agy.exe"
    monkeypatch.setattr(gc_doctor, "resolve_native_codex_bin", lambda: fake_codex)
    monkeypatch.setattr(gc_doctor, "ensure_default_agy_bin", lambda env=None: fake_agy)

    # Default read-only JSON output
    rc = cli.main(["init-config", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["enable_write"] is False
    assert payload["max_concurrency"] == 2
    assert payload["warnings"] == []

    parsed_agy = json.loads(payload["antigravity_snippet_json"])
    codex_bridge = parsed_agy["mcpServers"]["codex-bridge"]
    assert codex_bridge["env"]["AGENT_BRIDGE_ENABLE_WRITE"] == "0"
    assert codex_bridge["env"]["AGENT_BRIDGE_MAX_CONCURRENCY"] == "2"
    assert codex_bridge["env"]["CODEX_BIN"] == fake_codex

    parsed_codex = tomllib.loads(payload["codex_snippet_toml"])
    agy_bridge = parsed_codex["mcp_servers"]["agy-bridge"]
    assert agy_bridge["env"]["AGENT_BRIDGE_ENABLE_WRITE"] == "0"
    assert agy_bridge["env"]["AGENT_BRIDGE_MAX_CONCURRENCY"] == "2"
    assert agy_bridge["env"]["AGY_BIN"] == fake_agy

    # Write-enabled and concurrency clamped to 1..2
    rc_write = cli.main(["init-config", "--enable-write", "--max-concurrency", "9", "--json"])
    assert rc_write == 0
    payload_write = json.loads(capsys.readouterr().out)
    assert payload_write["enable_write"] is True
    assert payload_write["max_concurrency"] == 2
    assert json.loads(payload_write["antigravity_snippet_json"])["mcpServers"]["codex-bridge"]["env"]["AGENT_BRIDGE_ENABLE_WRITE"] == "1"
    assert tomllib.loads(payload_write["codex_snippet_toml"])["mcp_servers"]["agy-bridge"]["env"]["AGENT_BRIDGE_ENABLE_WRITE"] == "1"

    # Human-readable output
    rc_text = cli.main(["init-config"])
    assert rc_text == 0
    text_out = capsys.readouterr().out
    assert "no files modified" in text_out
    assert "codex-bridge" in text_out
    assert "agy-bridge" in text_out

    # Strictly read-only: no files created inside fake_home
    assert list(fake_home.rglob("*")) == []


def test_example_config_templates_are_valid() -> None:
    root = _repo_root()
    agy_example = root / "examples" / "mcp_config.example.json"
    codex_example = root / "examples" / "codex-config.example.toml"

    agy_data = json.loads(agy_example.read_text(encoding="utf-8"))
    assert "codex-bridge" in agy_data["mcpServers"]
    assert agy_data["mcpServers"]["codex-bridge"]["env"]["AGENT_BRIDGE_ENABLE_WRITE"] == "0"

    codex_data = tomllib.loads(codex_example.read_text(encoding="utf-8"))
    assert "agy-bridge" in codex_data["mcp_servers"]
    assert codex_data["mcp_servers"]["agy-bridge"]["env"]["AGENT_BRIDGE_ENABLE_WRITE"] == "0"
