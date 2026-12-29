import pytest

from agent_bridge import cli


@pytest.mark.parametrize("entry, prefix", [(cli.main_gc, []), (cli.main, ["gc"])])
def test_conflicting_gc_modes_never_reach_gc(entry, prefix, monkeypatch):
    monkeypatch.setattr(cli, "run_gc", lambda **kwargs: pytest.fail("conflicting GC modes executed"))
    with pytest.raises(SystemExit) as error:
        entry([*prefix, "--dry-run", "--apply"])
    assert error.value.code == 2
