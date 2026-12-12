"""Compatibility with data, settings and variables saved under the former name, CyberMirror."""
import hashlib
import os
from pathlib import Path
import sqlite3
import stat

import pytest
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core import legacy
from teskat.core.models import AuditResult, Finding
from teskat.core.storage import database_path, save_run
from teskat.core.suppressions import default_suppressions_path
from teskat.core.user_config import default_config_path, load_user_config

CONFIG_TEXT = {"config.toml": 'profile = "deep"\n',
               "suppressions.toml": "",
               "scope.txt": "https://example.com\n"}


@pytest.fixture
def homes(monkeypatch, tmp_path):
    """Use the default database location (no TESKAT_DB) inside the test's XDG directories."""
    monkeypatch.delenv("TESKAT_DB")
    config, data = Path(os.environ["XDG_CONFIG_HOME"]), Path(os.environ["XDG_DATA_HOME"])
    config.mkdir()
    data.mkdir()
    return config, data


def make_legacy(config: Path, data: Path) -> None:
    old_config = config / "cybermirror"
    old_config.mkdir(mode=0o700)
    for name, text in CONFIG_TEXT.items():
        path = old_config / name
        path.write_text(text)
        path.chmod(0o600)
    old_data = data / "cybermirror"
    old_data.mkdir(mode=0o700)
    finding = Finding(module="web_inspector", check_id="web.strict_transport_security_missing", target="https://example.com",
                      subject="Strict-Transport-Security", title="t", description="d", severity="medium")
    save_run(AuditResult(target="https://example.com", findings=[finding]), old_data / "cybermirror.db", label="before")


def snapshot(*roots: Path) -> dict:
    state = {}
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                path = Path(dirpath) / name
                info = os.lstat(path)
                content = None
                if stat.S_ISREG(info.st_mode):
                    content = hashlib.sha256(path.read_bytes()).hexdigest()
                elif stat.S_ISLNK(info.st_mode):
                    content = os.readlink(path)
                state[str(path)] = (stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), content)
    return state


def migrate(*args):
    return CliRunner().invoke(app, ["migrate", *args])


def test_nothing_to_migrate(homes):
    config, data = homes
    result = migrate()
    assert result.exit_code == 0, result.output
    assert "Nothing to migrate" in result.stdout
    assert not (config / "teskat").exists() and not (data / "teskat").exists()


def test_full_migration_keeps_content_permissions_and_history(homes):
    config, data = homes
    make_legacy(config, data)
    old_db = (data / "cybermirror" / "cybermirror.db").read_bytes()

    result = migrate()

    assert result.exit_code == 0, result.output
    assert "Migrated 4 file(s)." in result.stdout
    assert not (config / "cybermirror").exists() and not (data / "cybermirror").exists()
    for name, text in CONFIG_TEXT.items():
        path = config / "teskat" / name
        assert path.read_text() == text and stat.S_IMODE(path.stat().st_mode) == 0o600
    new_db = data / "teskat" / "teskat.db"
    assert new_db.read_bytes() == old_db and stat.S_IMODE(new_db.stat().st_mode) == 0o600
    for directory in (config / "teskat", data / "teskat"):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    # The new default locations are the migrated ones and the history reads as before.
    assert database_path() == new_db
    assert default_config_path() == config / "teskat" / "config.toml"
    assert default_suppressions_path() == config / "teskat" / "suppressions.toml"
    assert load_user_config().values["profile"] == "deep"
    history = CliRunner().invoke(app, ["history"])
    assert history.exit_code == 0 and "https://example.com | before" in history.stdout


def test_existing_destination_is_never_overwritten(homes):
    config, data = homes
    make_legacy(config, data)
    (data / "teskat").mkdir(mode=0o700)
    (data / "teskat" / "teskat.db").write_bytes(b"newer history")
    before = snapshot(config, data)

    result = migrate()

    assert result.exit_code == 3
    assert "will not be overwritten" in result.stderr and "Nothing has been changed" in result.stderr
    assert snapshot(config, data) == before


@pytest.mark.parametrize("link", ["file", "directory", "destination"])
def test_symbolic_links_are_refused(homes, tmp_path, link):
    config, data = homes
    make_legacy(config, data)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    if link == "file":
        (config / "cybermirror" / "scope.txt").unlink()
        (elsewhere / "scope.txt").write_text("https://attacker.example\n")
        (config / "cybermirror" / "scope.txt").symlink_to(elsewhere / "scope.txt")
    elif link == "directory":
        (config / "cybermirror").rename(elsewhere / "cybermirror")
        (config / "cybermirror").symlink_to(elsewhere / "cybermirror")
    else:
        (data / "teskat").symlink_to(elsewhere)
    before = snapshot(config, data, elsewhere)

    result = migrate()

    assert result.exit_code == 3
    assert "symbolic link" in result.stderr
    assert snapshot(config, data, elsewhere) == before


def test_dry_run_changes_nothing(homes):
    config, data = homes
    make_legacy(config, data)
    before = snapshot(config, data)

    result = migrate("--dry-run")

    assert result.exit_code == 0, result.output
    assert f"Would move {data / 'cybermirror' / 'cybermirror.db'} -> {data / 'teskat' / 'teskat.db'}" in result.stdout
    assert f"Would create directory {config / 'teskat'} (mode 0700)" in result.stdout
    assert "nothing has been changed" in result.stdout
    assert snapshot(config, data) == before


def test_unknown_files_stay_in_place(homes):
    config, data = homes
    make_legacy(config, data)
    (config / "cybermirror" / "notes.txt").write_text("mine\n")

    result = migrate()

    assert result.exit_code == 0, result.output
    assert f"Not migrated, left in place: {config / 'cybermirror' / 'notes.txt'}" in result.stdout
    assert (config / "cybermirror" / "notes.txt").read_text() == "mine\n"
    assert (config / "teskat" / "scope.txt").exists() and not (data / "cybermirror").exists()


def test_open_journal_blocks_the_migration(homes):
    config, data = homes
    make_legacy(config, data)
    (data / "cybermirror" / "cybermirror.db-journal").write_bytes(b"journal")
    before = snapshot(config, data)

    result = migrate()

    assert result.exit_code == 3 and "SQLite journal" in result.stderr
    assert snapshot(config, data) == before


def test_notice_only_while_old_data_is_unmigrated(homes):
    config, data = homes
    assert "teskat migrate" not in CliRunner().invoke(app, ["version"]).stderr

    make_legacy(config, data)
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert "Move it with: teskat migrate" in result.stderr and str(data / "cybermirror") in result.stderr
    assert "Teskat" in result.stdout and "migrate" not in result.stdout
    assert "Move it with" not in migrate("--dry-run").stderr

    assert migrate().exit_code == 0
    assert "teskat migrate" not in CliRunner().invoke(app, ["version"]).stderr


def test_copy_fallback_keeps_mode_and_refuses_existing(tmp_path, monkeypatch):
    source, destination = tmp_path / "old.db", tmp_path / "new.db"
    source.write_bytes(b"history")
    source.chmod(0o600)

    def no_hard_links(*args, **kwargs):
        raise OSError(18, "Invalid cross-device link")

    monkeypatch.setattr(legacy.os, "link", no_hard_links)
    legacy._move_no_overwrite(source, destination)
    assert not source.exists() and destination.read_bytes() == b"history"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600

    source.write_bytes(b"other")
    with pytest.raises(FileExistsError):
        legacy._move_no_overwrite(source, destination)
    assert destination.read_bytes() == b"history" and source.exists()


def test_legacy_variables_are_read_with_a_warning(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("TESKAT_DB")
    monkeypatch.setenv("CYBERMIRROR_DB", str(tmp_path / "old.db"))
    monkeypatch.setenv("CYBERMIRROR_PROFILE", "basic")
    monkeypatch.setenv("CYBERMIRROR_CONFIG", str(tmp_path / "old-config.toml"))
    monkeypatch.setenv("CYBERMIRROR_SUPPRESSIONS", str(tmp_path / "old-suppressions.toml"))

    assert database_path() == tmp_path / "old.db"
    assert default_config_path() == tmp_path / "old-config.toml"
    assert default_suppressions_path() == tmp_path / "old-suppressions.toml"
    loaded = load_user_config()
    assert loaded.values["profile"] == "basic" and loaded.sources["profile"] == "env:CYBERMIRROR_PROFILE"
    err = capsys.readouterr().err
    for name in ("DB", "PROFILE", "CONFIG", "SUPPRESSIONS"):
        assert f"CYBERMIRROR_{name} is deprecated" in err and f"rename it to TESKAT_{name}" in err
    database_path()
    assert capsys.readouterr().err == "", "the warning is shown once per variable"


def test_new_variables_win_over_legacy_ones(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("TESKAT_DB", str(tmp_path / "new.db"))
    monkeypatch.setenv("CYBERMIRROR_DB", str(tmp_path / "old.db"))
    monkeypatch.setenv("TESKAT_SCOPE", str(tmp_path / "new-scope.txt"))
    monkeypatch.setenv("CYBERMIRROR_SCOPE", str(tmp_path / "old-scope.txt"))

    assert database_path() == tmp_path / "new.db"
    loaded = load_user_config()
    assert loaded.values["scope"] == str(tmp_path / "new-scope.txt") and loaded.sources["scope"] == "env:TESKAT_SCOPE"
    assert "deprecated" not in capsys.readouterr().err


def test_migrated_database_has_no_product_name(homes):
    config, data = homes
    make_legacy(config, data)
    assert migrate().exit_code == 0
    db = sqlite3.connect(data / "teskat" / "teskat.db")
    try:
        dump = "\n".join(db.iterdump()).lower()
    finally:
        db.close()
    assert "cybermirror" not in dump and "teskat" not in dump
