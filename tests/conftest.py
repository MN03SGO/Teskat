import os

import pytest

from teskat.core import legacy


@pytest.fixture(autouse=True)
def isolated_history(monkeypatch, tmp_path):
    # Never read or create the real ~/.config and ~/.local/share, and ignore the caller's environment.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
    for name in list(os.environ):
        if name.startswith((legacy.ENV_PREFIX, legacy.LEGACY_ENV_PREFIX)):
            monkeypatch.delenv(name)
    monkeypatch.setattr(legacy, "_warned", set())
    monkeypatch.setenv("TESKAT_DB", str(tmp_path / "data" / "history.db"))
