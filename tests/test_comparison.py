import json

import pytest
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core.comparison import compare
from teskat.core.models import AuditResult, CheckResult, Finding, ModuleRun
from teskat.core.storage import save_run


def finding(check_id, module="ok", severity="low"):
    return Finding(module=module, check_id=check_id, subject="subject", target="http://example.test/",
                   title=check_id, description="test", severity=severity)


def test_diff_classifies_changes_and_unverified_modules(tmp_path):
    db = tmp_path / "history.db"
    a = AuditResult(target="http://EXAMPLE.test/", findings=[
        finding("persistent"), finding("resolved"), finding("unknown_failed", "failed"),
        finding("unknown_skipped", "skipped")])
    b = AuditResult(target="http://example.test", findings=[finding("persistent", severity="high"), finding("new")],
                    check_results=[CheckResult(module="ok", check_id="resolved", subject="subject", status="pass")],
                    module_runs=[ModuleRun(module="ok", status="ok"), ModuleRun(module="failed", status="error"),
                                 ModuleRun(module="skipped", status="skipped")])
    save_run(a, db, "before")
    save_run(b, db, "after")
    comparison = compare(db, "before", "after")
    rows = {(row["after"] or row["before"])["check_id"]: row for row in comparison["changes"]}
    assert rows["persistent"]["status"] == "persistent" and rows["persistent"]["severity_changed"]
    assert rows["new"]["status"] == "new"
    assert rows["resolved"]["status"] == "resolved"
    assert rows["unknown_failed"]["status"] == rows["unknown_skipped"]["status"] == "unknown"
    result = CliRunner().invoke(app, ["diff", "--db", str(db), "--format", "json"])
    assert result.exit_code == 1
    assert len(json.loads(result.stdout)["changes"]) == 5
    result = CliRunner().invoke(app, ["history", "--db", str(db), "--target", "http://EXAMPLE.test/", "--limit", "1"])
    assert result.exit_code == 0 and "after" in result.stdout and "before" not in result.stdout


def test_diff_rejects_different_targets_and_ambiguous_labels(tmp_path):
    db = tmp_path / "history.db"
    save_run(AuditResult(target="localhost"), db, "duplicate")
    save_run(AuditResult(target="http://example.test"), db, "duplicate")
    with pytest.raises(ValueError, match="ambiguous"):
        compare(db, "duplicate", "2")
    with pytest.raises(ValueError, match="same"):
        compare(db, "1", "2")


def test_diff_distinguishes_missing_and_ambiguous_labels(tmp_path):
    db = tmp_path / "history.db"
    save_run(AuditResult(target="localhost"), db, "shared")
    save_run(AuditResult(target="http://example.test"), db, "shared")
    with pytest.raises(ValueError, match="No run exists with label: missing"):
        compare(db, "missing", "2")
    with pytest.raises(ValueError, match="Label is ambiguous: shared"):
        compare(db, "shared", "2")
    result = CliRunner().invoke(app, ["diff", "missing", "2", "--db", str(db)])
    assert result.exit_code == 2 and "No run exists with label: missing" in result.stderr


def test_diff_text_hides_unchanged_persistent_findings_unless_all(tmp_path):
    from datetime import date, timedelta

    from teskat.core.checks import check
    from teskat.core.models import AuditResult
    from teskat.core.storage import save_run

    db = tmp_path / "history.db"
    ident = "sys.network.exposed_listeners"

    def run(items):
        checks = [check("system_inspector", "localhost", cid, subject, status, title=f"{cid} title",
                        description="d", severity=severity, detail="x")
                  for cid, subject, status, severity in items]
        return AuditResult(target="localhost", check_results=checks, findings=[c.finding for c in checks if c.finding])

    save_run(run([(ident, "tcp:0.0.0.0:1", "fail", "low"), (ident, "tcp:0.0.0.0:2", "fail", "low"),
                  (ident, "tcp:0.0.0.0:3", "fail", "low"), (ident, "tcp:0.0.0.0:4", "fail", "low"),
                  ("sys.mount.tmp", "/tmp", "fail", "low"), ("sys.kernel.auditd", "auditd", "pass", "low"),
                  ("sys.files.cron_permissions", "/etc/crontab", "fail", "high")]), db, label="a")
    save_run(run([(ident, "tcp:0.0.0.0:1", "fail", "low"), (ident, "tcp:0.0.0.0:2", "fail", "low"),
                  (ident, "tcp:0.0.0.0:3", "fail", "medium"), (ident, "tcp:0.0.0.0:5", "fail", "low"),
                  ("sys.mount.tmp", "/tmp", "fail", "low"), ("sys.kernel.auditd", "auditd", "fail", "low")]),
             db, label="b")
    suppressions = tmp_path / "suppressions.toml"
    later = (date.today() + timedelta(days=30)).isoformat()
    suppressions.write_text(f'[[suppressions]]\ncheck_id = "sys.mount.tmp"\nreason = "ok"\nexpires = "{later}"\n')
    suppressions.chmod(0o600)

    args = ["diff", "a", "b", "--db", str(db), "--suppressions", str(suppressions)]
    default = CliRunner().invoke(app, args)
    lines = default.stdout.splitlines()
    assert default.exit_code == 1  # new and regression still fail the command
    assert f"NEW: {ident} title [tcp:0.0.0.0:5]" in lines
    assert f"RESOLVED: {ident} title [tcp:0.0.0.0:4]" in lines
    assert "SUPPRESSED: sys.mount.tmp title [/tmp]" in lines
    assert f"PERSISTENT: {ident} title [tcp:0.0.0.0:3] (severity changed)" in lines
    assert "UNKNOWN: sys.files.cron_permissions title [/etc/crontab]" in lines
    assert "REGRESSION: sys.kernel.auditd title [auditd]" in lines
    assert not any("[tcp:0.0.0.0:1]" in line or "[tcp:0.0.0.0:2]" in line for line in lines)
    assert lines[-1] == "2 persistent (use --all to list)"

    full = CliRunner().invoke(app, args + ["--all"]).stdout.splitlines()
    assert f"PERSISTENT: {ident} title [tcp:0.0.0.0:1]" in full and f"PERSISTENT: {ident} title [tcp:0.0.0.0:2]" in full
    assert not any("use --all" in line for line in full)

    data = json.loads(CliRunner().invoke(app, args + ["--format", "json"]).stdout)
    assert sum(change["status"] == "persistent" for change in data["changes"]) == 3  # JSON is always complete
