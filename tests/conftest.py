"""Global pytest isolation so tests never touch the user's real `~/.agent-bridge/` state."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_bridge.audit import flush_audit_queue


@pytest.fixture(autouse=True)
def _isolate_agent_bridge_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("AGENT_BRIDGE_AUDIT_DB", str(tmp_path / "_test_audit.db"))
    monkeypatch.setenv("AGENT_BRIDGE_SESSION_STORE", str(tmp_path / "_test_sessions.json"))
    yield
    flush_audit_queue(timeout=3.0)
