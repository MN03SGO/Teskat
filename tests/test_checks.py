import json
import sqlite3

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core.checks import check
from teskat.core.comparison import compare
from teskat.core.models import AuditResult, CheckResult, ModuleRun, check_fingerprint
from teskat.core.storage import SCHEMA, connect, save_run
from teskat.modules.system_inspector import scanner as system_scanner


def test_check_result_requires_matching_failure_data():
    with pytest.raises(ValidationError):
        CheckResult(module="m", check_id="c", subject="s", status="fail")
    failure = check("m", "localhost", "c", "s", "fail", title="Failure", description="Bad", severity="high")
    with pytest.raises(ValidationError):
        CheckResult(module="m", check_id="other", subject="s", status="fail", finding=failure.finding)
    with pytest.raises(ValidationError):
        CheckResult(module="m", check_id="c", subject="s", status="pass", finding=failure.finding)


def test_check_transitions_are_based_on_individual_outcomes(tmp_path):
    path = tmp_path / "history.db"
    target = "http://example.test"
    def result(ident, status):
        return check("web", target, ident, ident, status, title=ident, description="Review", severity="low")
    old = [result("regression", "pass"), result("resolved", "fail"), result("uncertain", "fail"),
           result("absent", "fail"), result("persistent", "fail")]
    new = [result("regression", "fail"), result("resolved", "pass"), result("uncertain", "unknown"),
           result("persistent", "fail")]
    save_run(AuditResult(target=target, check_results=old, module_runs=[ModuleRun(module="web", status="ok")]), path)
    save_run(AuditResult(target=target, check_results=new, module_runs=[ModuleRun(module="web", status="error", error="partial")]), path)
    changes = compare(path)["changes"]
    assert {(row["after_check"] or row["before_check"])["check_id"]: row["status"] for row in changes} == {
        "regression": "regression", "resolved": "resolved", "uncertain": "unknown",
        "absent": "unknown", "persistent": "persistent"}
    cli = CliRunner().invoke(app, ["diff", "--db", str(path), "--format", "json"])
    assert cli.exit_code == 1 and "regression" in cli.stdout


@pytest.mark.parametrize("fmt", ["text", "md", "jsonl", "sarif"])
def test_only_failures_are_rendered_as_findings(tmp_path, fmt):
    target = "localhost"
    passed = check("m", target, "pass.check", "s", "pass", detail="SECRET_PASS_MARKER")
    unknown = check("m", target, "unknown.check", "s", "unknown", detail="SECRET_UNKNOWN_MARKER")
    failed = check("m", target, "fail.check", "s", "fail", title="Failure marker", description="Bad", severity="low")
    report = AuditResult(target=target, findings=[failed.finding], check_results=[passed, unknown, failed])
    path = tmp_path / "report.json"
    path.write_text(report.model_dump_json())
    args = ["report", str(path), "--format", fmt]
    if fmt == "jsonl":
        args.append("--include-results")
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0
    assert "SECRET_PASS_MARKER" not in result.stdout or fmt == "jsonl"
    assert "SECRET_UNKNOWN_MARKER" in result.stdout
    assert "Failure marker" in result.stdout or '"ruleId": "fail.check"' in result.stdout
    if fmt == "jsonl":
        records = [json.loads(line) for line in result.stdout.splitlines()]
        assert records[0]["type"] == "finding"
        assert {r["type"] for r in records[1:]} == {"check_result"}
        assert {r["status"] for r in records[1:]} == {"pass", "unknown"}


def test_system_permissions_use_same_identity_for_pass_fail_and_unknown(monkeypatch, tmp_path):
    monkeypatch.setattr(system_scanner.platform, "system", lambda: "Linux")
    root = tmp_path / "fixture"
    (root / "etc").mkdir(parents=True)
    passwd = root / "etc" / "passwd"
    passwd.write_text("root:x:0:0:root:/root:/bin/bash\n")
    passwd.chmod(0o666)
    failing = system_scanner.SystemSecurityInspector(root=root).scan("localhost")
    passwd.chmod(0o600)
    passing = system_scanner.SystemSecurityInspector(root=root).scan("localhost")
    def permission(items):
        return next(item for item in items if item.subject == "/etc/passwd")
    assert permission(failing).status == "fail" and permission(passing).status == "pass"
    assert permission(failing).check_id == permission(passing).check_id
    assert not any(item.finding and "Permissions checked" in item.finding.title for item in passing)


def test_migrate_v1_preserves_history_and_only_infers_known_checks(tmp_path):
    path = tmp_path / "legacy.db"
    db = sqlite3.connect(path)
    db.executescript(SCHEMA + "PRAGMA user_version = 1;")
    db.execute("INSERT INTO runs VALUES (1, '2026-01-01', '2026-01-01', 'http://example.test', '0.1', 'old')")
    rows = [
        (1, check_fingerprint("web_inspector", "web.content_security_policy_missing", "http://example.test", "content-security-policy"),
         "web_inspector", "web.content_security_policy_missing", "content-security-policy", "medium", "Missing CSP"),
        (1, "old-response", "web_inspector", "web.http_response", "response", "informational", "HTTP response received"),
        (1, "old-perms", "system_inspector", "sys.permissions_checked", "/etc/passwd", "informational", "Permissions checked"),
    ]
    for run_id, fp, module, check_id, subject, severity, title in rows:
        db.execute("INSERT INTO findings(run_id, fingerprint, module, check_id, subject, severity, title, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (run_id, fp, module, check_id, subject, severity, title, '{}'))
    db.commit()
    db.close()
    migrated = connect(path)
    try:
        assert migrated.execute("PRAGMA user_version").fetchone()[0] == 5
        assert migrated.execute("SELECT count(*) FROM findings").fetchone()[0] == 3
        checks = {(row["check_id"], row["subject"]): row["status"] for row in migrated.execute("SELECT * FROM check_results")}
        assert checks[("web.content_security_policy_missing", "content-security-policy")] == "fail"
        assert checks[("web.http_response", "response")] == "pass"
        assert checks[("sys.unsafe_permissions", "/etc/passwd")] == "pass"
        assert ("web.referrer_policy_missing", "referrer-policy") not in checks
    finally:
        migrated.close()
    current = check("web_inspector", "http://example.test", "web.content_security_policy_missing",
                    "content-security-policy", "pass")
    save_run(AuditResult(target="http://example.test", check_results=[current]), path)
    changes = compare(path)["changes"]
    assert len(changes) == 1 and changes[0]["status"] == "resolved"


def test_failed_migration_is_rolled_back(tmp_path):
    path = tmp_path / "broken.db"
    db = sqlite3.connect(path)
    db.execute("PRAGMA user_version = 1")
    db.close()
    with pytest.raises(sqlite3.OperationalError):
        connect(path)
    db = sqlite3.connect(path)
    try:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='check_results'").fetchone()
    finally:
        db.close()
