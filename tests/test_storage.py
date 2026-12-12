import os
import sqlite3
import stat

import pytest
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core.models import AuditResult, Finding, ModuleRun
from teskat.core.storage import DuplicateLabelError, connect, database_path, save_run


def sample():
    return AuditResult(target="https://EXAMPLE.test/", module_runs=[ModuleRun(module="web", status="ok")],
                       findings=[Finding(module="web", check_id="web.header", subject="csp",
                                         target="https://EXAMPLE.test/", title="Missing CSP",
                                         description="Review policy", severity="medium")])


def test_storage_saves_private_versioned_transaction(tmp_path):
    path = tmp_path / "private" / "history.db"
    run_id = save_run(sample(), path, "baseline")
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    db = connect(path)
    try:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert tuple(db.execute("SELECT target, label FROM runs WHERE id = ?", (run_id,)).fetchone()) == ("https://example.test", "baseline")
        assert db.execute("SELECT count(*) FROM findings").fetchone()[0] == 1
        assert db.execute("SELECT status FROM module_runs").fetchone()[0] == "ok"
        with db:
            db.execute("DELETE FROM runs WHERE id = ?", (run_id,))
        assert db.execute("SELECT count(*) FROM findings").fetchone()[0] == 0
    finally:
        db.close()


def test_duplicate_finding_rolls_back_run(tmp_path):
    path = tmp_path / "history.db"
    audit = sample()
    audit.findings.append(audit.findings[0])
    with pytest.raises(sqlite3.IntegrityError):
        save_run(audit, path)
    db = connect(path)
    try:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 0
    finally:
        db.close()


def test_database_precedence_and_no_save(monkeypatch, tmp_path):
    from teskat.modules.system_inspector.scanner import SystemSecurityInspector

    monkeypatch.setattr(SystemSecurityInspector, "scan", lambda self, target: [])
    monkeypatch.delenv("TESKAT_DB")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert database_path() == tmp_path / "xdg/teskat/teskat.db"
    monkeypatch.setenv("TESKAT_DB", str(tmp_path / "env.db"))
    assert database_path() == tmp_path / "env.db"
    assert database_path(tmp_path / "explicit.db") == tmp_path / "explicit.db"
    result = CliRunner().invoke(app, ["system", "--no-save"])
    assert result.exit_code in (0, 3), result.output
    assert not os.path.exists(tmp_path / "env.db")


def test_labels_unique_per_normalized_target(tmp_path):
    path = tmp_path / "history.db"
    save_run(sample(), path, "baseline")
    duplicate = sample().model_copy(update={"target": "https://example.test:443"})
    with pytest.raises(DuplicateLabelError):
        save_run(duplicate, path, "baseline")
    save_run(AuditResult(target="http://other.test"), path, "baseline")
    db = connect(path)
    try:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 2
    finally:
        db.close()


def test_scan_and_system_duplicate_labels_are_usage_errors(monkeypatch, tmp_path):
    from teskat.modules.system_inspector.scanner import SystemSecurityInspector
    from teskat.modules.web_inspector.scanner import WebSecurityInspector

    monkeypatch.setattr(SystemSecurityInspector, "scan", lambda self, target: [])
    monkeypatch.setattr(WebSecurityInspector, "scan", lambda self, target: [])
    runner = CliRunner()
    db = str(tmp_path / "history.db")
    for command in (["system"], ["scan", "http://localhost"]):
        args = command + ["--db", db, "--label", "initial"]
        assert runner.invoke(app, args).exit_code == 0
        result = runner.invoke(app, args)
        assert result.exit_code == 2 and "Label already used" in result.stderr
        unsaved = runner.invoke(app, args + ["--no-save"])
        assert unsaved.exit_code == 2 and "Label already used" in unsaved.stderr


def test_duplicate_label_is_rejected_before_scan(monkeypatch, tmp_path):
    from teskat.modules.web_inspector.scanner import WebSecurityInspector

    runner = CliRunner()
    db = str(tmp_path / "history.db")
    monkeypatch.setattr(WebSecurityInspector, "scan", lambda self, target: [])
    args = ["scan", "http://localhost", "--db", db, "--label", "initial"]
    assert runner.invoke(app, args).exit_code == 0
    monkeypatch.setattr(WebSecurityInspector, "scan", lambda *args: pytest.fail("A duplicate label must not run a scan"))
    assert runner.invoke(app, args).exit_code == 2


def test_system_history_uses_local_hostname(monkeypatch, tmp_path):
    from teskat.core import models
    from teskat.core.checks import check
    from teskat.modules.system_inspector.scanner import SystemSecurityInspector

    monkeypatch.setattr(models.socket, "gethostname", lambda: "LINUX-UNO")
    monkeypatch.setattr(SystemSecurityInspector, "scan", lambda self, target: [
        check("system_inspector", target, "sys.test", "test", "pass")])
    db = str(tmp_path / "history.db")
    runner = CliRunner()
    result = runner.invoke(app, ["system", "--db", db, "--label", "initial", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert '"target": "host:linux-uno"' in result.stdout
    monkeypatch.setattr(models.socket, "gethostname", lambda: "LINUX-DOS")
    assert runner.invoke(app, ["system", "--db", db, "--label", "initial"]).exit_code == 0
    conn = connect(tmp_path / "history.db")
    try:
        assert [row[0] for row in conn.execute("SELECT target FROM runs ORDER BY id")] == ["host:linux-uno", "host:linux-dos"]
    finally:
        conn.close()


def test_migration_from_v3_keeps_check_results(tmp_path):
    from teskat.core.storage import CHECK_SCHEMA, SCHEMA

    path = tmp_path / "v3.db"
    db = sqlite3.connect(path)
    db.executescript(SCHEMA + CHECK_SCHEMA + "ALTER TABLE runs ADD COLUMN test_root TEXT; PRAGMA user_version = 3;")
    db.execute("INSERT INTO runs(id, started_at, target, tool_ver, test_root) VALUES (1, '2026-01-01', 'test-root:/fixture', '0.1', '/fixture')")
    db.execute("INSERT INTO check_results(run_id, fingerprint, module, check_id, subject, status, detail) VALUES (1, 'fp', 'system', 'c', 's', 'pass', 'ok')")
    db.commit()
    db.close()
    migrated = connect(path)
    try:
        assert migrated.execute("PRAGMA user_version").fetchone()[0] == 5
        assert migrated.execute("SELECT test_root FROM runs").fetchone()[0] == "/fixture"
        assert migrated.execute("SELECT status, metadata FROM check_results").fetchone()[:] == ("pass", "{}")
    finally:
        migrated.close()


def _legacy_v4_database(path):
    """A database written before per-subject results, with one aggregated listener result."""
    from teskat.core.models import check_fingerprint
    from teskat.core.storage import CHECK_SCHEMA, SCHEMA

    db = sqlite3.connect(path)
    db.executescript(SCHEMA + CHECK_SCHEMA + "ALTER TABLE runs ADD COLUMN test_root TEXT;"
                     "ALTER TABLE check_results ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}';"
                     "PRAGMA user_version = 4;")
    db.execute("INSERT INTO runs(id, started_at, finished_at, target, tool_ver, label) "
               "VALUES (1, '2026-11-01T00:00:00+00:00', '2026-11-01T00:00:01+00:00', 'localhost', '0.9', 'old')")
    rows = [("sys.network.exposed_listeners", "ss -tlnp", "fail", "Exposed listeners:\n0.0.0.0:22 sshd\n0.0.0.0:8080 app"),
            ("sys.files.world_writable_directories", "world-writable", "fail", "/srv/shared"),
            ("sys.kernel.auditd", "auditd", "fail", "auditd is not installed")]
    for check_id, subject, status, detail in rows:
        fp = check_fingerprint("system_inspector", check_id, "localhost", subject)
        db.execute("INSERT INTO check_results(run_id, fingerprint, module, check_id, subject, status, detail) "
                   "VALUES (1, ?, 'system_inspector', ?, ?, ?, ?)", (fp, check_id, subject, status, detail))
        db.execute("INSERT INTO findings(run_id, fingerprint, module, check_id, subject, severity, title, data) "
                   "VALUES (1, ?, 'system_inspector', ?, ?, 'medium', ?, '{}')", (fp, check_id, subject, check_id))
    db.commit()
    db.close()


def _snapshot(path):
    db = sqlite3.connect(path)
    try:
        return (db.execute("SELECT * FROM check_results WHERE run_id = 1 ORDER BY fingerprint").fetchall(),
                db.execute("SELECT * FROM findings WHERE run_id = 1 ORDER BY fingerprint").fetchall())
    finally:
        db.close()


def test_migration_to_v5_preserves_aggregated_history_and_diff_marks_old_subjects_unknown(tmp_path):
    from teskat.core.checks import check
    from teskat.core.comparison import compare

    path = tmp_path / "legacy.db"
    _legacy_v4_database(path)
    before = _snapshot(path)

    def fail(check_id, subject):
        return check("system_inspector", "localhost", check_id, subject, "fail", title=check_id,
                     description="d", severity="medium")

    new_checks = [fail("sys.network.exposed_listeners", "tcp:0.0.0.0:22"),
                  fail("sys.network.exposed_listeners", "tcp:0.0.0.0:8080"),
                  check("system_inspector", "localhost", "sys.files.world_writable_directories", "world-writable",
                        "pass", detail="Inspected 10 entries; no unsafe world-writable directories found"),
                  fail("sys.kernel.auditd", "auditd")]
    save_run(AuditResult(target="localhost", check_results=new_checks,
                         findings=[c.finding for c in new_checks if c.finding]), path, label="new")

    db = connect(path)
    try:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5
        formats = dict(db.execute("SELECT label, result_format FROM runs").fetchall())
    finally:
        db.close()
    assert formats == {"old": 1, "new": 2}
    assert _snapshot(path) == (before[0], before[1])  # old rows are neither rewritten nor reinterpreted

    changes = {(c["before_check"] or c["after_check"])["subject"]: c["status"]
               for c in compare(path, "old", "new")["changes"]}
    assert changes == {
        "ss -tlnp": "unknown",            # aggregated subject is not reported as resolved
        "tcp:0.0.0.0:22": "unknown",      # nor are its granular successors reported as new
        "tcp:0.0.0.0:8080": "unknown",
        "world-writable": "resolved",     # an explicit pass of the same identity is still a resolution
        "auditd": "persistent",
    }
    result = CliRunner().invoke(app, ["diff", "old", "new", "--db", str(path)])
    assert result.exit_code == 0
    assert "UNKNOWN: sys.network.exposed_listeners [ss -tlnp]" in result.stdout
    assert "UNKNOWN: sys.network.exposed_listeners [tcp:0.0.0.0:22]" in result.stdout
    assert "RESOLVED: sys.network.exposed_listeners" not in result.stdout


def test_granular_runs_compare_normally_after_migration(tmp_path):
    from teskat.core.checks import check
    from teskat.core.comparison import compare

    path = tmp_path / "legacy.db"
    _legacy_v4_database(path)

    def run(subjects):
        checks = [check("system_inspector", "localhost", "sys.network.exposed_listeners", subject, "fail",
                        title="t", description="d", severity="low") for subject in subjects]
        return AuditResult(target="localhost", check_results=checks, findings=[c.finding for c in checks])

    save_run(run(["tcp:0.0.0.0:22", "tcp:0.0.0.0:8080"]), path, label="g1")
    save_run(run(["tcp:0.0.0.0:22", "tcp:0.0.0.0:9000"]), path, label="g2")
    changes = {(c["before_check"] or c["after_check"])["subject"]: c["status"]
               for c in compare(path, "g1", "g2")["changes"]}
    assert changes == {"tcp:0.0.0.0:22": "persistent", "tcp:0.0.0.0:8080": "resolved", "tcp:0.0.0.0:9000": "new"}
