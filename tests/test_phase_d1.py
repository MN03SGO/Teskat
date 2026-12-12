"""Tests for items 7, 8, and Phase D1 (config.toml and suppressions.toml)."""
from datetime import date, timedelta
import json
import sqlite3

import pytest
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core.checks import check
from teskat.core.comparison import compare
from teskat.core.models import AuditResult, ModuleError, ModuleRun
from teskat.core.scope import ScopeError, ScopeSyntaxError, check_scope
from teskat.core.storage import save_run
from teskat.core.suppressions import SuppressionError, load_suppressions, validate_entry
from teskat.core.user_config import UserConfigError, load_user_config


# --- Item 7: Scope ---

def test_scope_accepts_host_port_and_valid_formats(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text(
        "# comment\n"
        "example.test\n"
        "api.test:8443\n"
        "http://web.test:8080/app\n"
        "192.0.2.10\n"
        "198.51.100.0/24\n"
        "[2001:db8::1]:9443\n"
    )
    check_scope("https://example.test/", scope)
    check_scope("https://api.test:8443/", scope)
    check_scope("http://web.test:8080/app/status", scope)
    check_scope("http://192.0.2.10/", scope)
    check_scope("http://198.51.100.5/", scope)
    check_scope("https://[2001:db8::1]:9443/", scope)

    with pytest.raises(ScopeError) as exc:
        check_scope("https://api.test:443/", scope)
    assert not isinstance(exc.value, ScopeSyntaxError)
    assert "outside authorized scope" in str(exc.value)


@pytest.mark.parametrize("bad_entry", [
    "not a valid host",
    "host:99999",
    "http://user@example.test/",
    "example.test/extra",
])
def test_scope_syntax_error_is_distinct_and_names_line(tmp_path, bad_entry):
    scope = tmp_path / "scope.txt"
    scope.write_text(f"# header\n{bad_entry}\n")
    with pytest.raises(ScopeSyntaxError) as exc:
        check_scope("https://example.test/", scope)
    msg = str(exc.value)
    assert "invalid scope entry on line 2:" in msg
    assert bad_entry in msg
    assert "expected a URL like http://host:port, a hostname, an IP or a CIDR" in msg
    assert "out of scope" not in msg.lower()


def test_scope_empty_file_fails_closed(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("# only comments\n\n")
    with pytest.raises(ScopeError) as exc:
        check_scope("https://example.test/", scope)
    assert not isinstance(exc.value, ScopeSyntaxError)


# --- Item 8: JSONL ---

def test_jsonl_finding_type_and_include_results(tmp_path):
    target = "localhost"
    f = check("m", target, "c.fail", "s", "fail", title="F", description="D", severity="medium")
    p = check("m", target, "c.pass", "s", "pass", detail="ok")
    u = check("m", target, "c.unknown", "s", "unknown", detail="why")
    report = AuditResult(target=target, findings=[f.finding], check_results=[f, p, u])
    path = tmp_path / "r.json"
    path.write_text(report.model_dump_json())

    default_res = CliRunner().invoke(app, ["report", str(path), "--format", "jsonl"])
    assert default_res.exit_code == 0
    rows = [json.loads(line) for line in default_res.stdout.splitlines()]
    assert len(rows) == 1
    assert rows[0]["type"] == "finding"

    inc_res = CliRunner().invoke(app, ["report", str(path), "--format", "jsonl", "--include-results"])
    assert inc_res.exit_code == 0
    rows = [json.loads(line) for line in inc_res.stdout.splitlines()]
    assert len(rows) == 3
    assert rows[0]["type"] == "finding"
    assert [r["type"] for r in rows[1:]] == ["check_result", "check_result"]
    assert {r["status"] for r in rows[1:]} == {"pass", "unknown"}


# --- D1.1: Config ---

def test_config_strict_unknown_key_reports_line(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('profile = "deep"\nbogus_key = true\n')
    with pytest.raises(UserConfigError, match="Unknown configuration key 'bogus_key' on line 2"):
        load_user_config(cfg)


def test_config_precedence_and_show(monkeypatch, tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('profile = "basic"\nfail_on = "high"\nwalk_max_entries = 500\n')
    cfg.chmod(0o644)
    monkeypatch.setenv("TESKAT_CONFIG", str(cfg))
    monkeypatch.setenv("TESKAT_FAIL_ON", "medium")
    loaded = load_user_config(cli_overrides={"profile": "deep"})
    assert loaded.values["profile"] == "deep" and loaded.sources["profile"] == "cli"
    assert loaded.values["fail_on"] == "medium" and loaded.sources["fail_on"] == "env:TESKAT_FAIL_ON"
    assert loaded.values["walk_max_entries"] == 500 and loaded.sources["walk_max_entries"].startswith("config:")
    assert loaded.sources["walk_max_seconds"] == "default"

    res = CliRunner().invoke(app, ["config", "show"])
    assert res.exit_code == 0
    assert 'profile = "basic"' in res.stdout
    assert "[env:TESKAT_FAIL_ON]" in res.stdout


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o660, 0o666])
def test_config_group_or_world_writable_warns(tmp_path, mode):
    cfg = tmp_path / "config.toml"
    cfg.write_text('profile = "standard"\n')
    cfg.chmod(mode)
    loaded = load_user_config(cfg)
    assert any("group- or world-writable" in w for w in loaded.warnings)


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o660, 0o666])
def test_suppressions_group_or_world_writable_not_applied(tmp_path, mode):
    sup_file = tmp_path / "suppressions.toml"
    later = (date.today() + timedelta(days=30)).isoformat()
    sup_file.write_text(
        f'[[suppressions]]\ncheck_id = "sys.mount.tmp"\nreason = "accepted"\nexpires = "{later}"\n'
    )
    sup_file.chmod(mode)
    active, warnings = load_suppressions(sup_file)
    assert active == []
    assert any("will NOT be applied" in w and "group- or world-writable" in w for w in warnings)


def test_config_allowed_listener_ports_supports_ranges(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('allowed_listener_ports = [80, "443", "1714-1716"]\n')
    loaded = load_user_config(cfg)
    assert loaded.values["allowed_listener_ports"] == [80, 443, 1714, 1715, 1716]

    bad = tmp_path / "bad.toml"
    bad.write_text('allowed_listener_ports = ["2000-1000"]\n')
    with pytest.raises(UserConfigError, match="invalid port range"):
        load_user_config(bad)


# --- D1.2: Suppressions ---

def test_suppression_validation_rules():
    today = date.today()
    with pytest.raises(SuppressionError, match="wildcard"):
        validate_entry({"check_id": "*", "reason": "nope", "expires": (today + timedelta(days=10)).isoformat()})
    with pytest.raises(SuppressionError, match="365 days"):
        validate_entry({
            "check_id": "sys.kernel.kptr_restrict",
            "reason": "too long",
            "created": today.isoformat(),
            "expires": (today + timedelta(days=366)).isoformat(),
        })


def test_suppression_exact_glob_expired_and_cli_crud(tmp_path):
    sup_file = tmp_path / "suppressions.toml"
    cli = CliRunner()
    today = date.today()
    soon = (today + timedelta(days=10)).isoformat()
    later = (today + timedelta(days=90)).isoformat()
    past = (today - timedelta(days=5)).isoformat()
    created_past = (today - timedelta(days=30)).isoformat()

    assert cli.invoke(app, ["suppress", "add", "--file", str(sup_file), "--check-id", "sys.mount.tmp",
                            "--reason", "desktop needs exec", "--expires", soon]).exit_code == 0
    assert cli.invoke(app, ["suppress", "add", "--file", str(sup_file), "--check-id", "sys.network.exposed_listeners",
                            "--subject", "ss*", "--reason", "kde connect", "--expires", later]).exit_code == 0

    sup_file.write_text(sup_file.read_text() + (
        f'\n[[suppressions]]\ncheck_id = "old.check"\nreason = "expired"\n'
        f'expires = "{past}"\ncreated = "{created_past}"\n'
    ))
    sup_file.chmod(0o600)

    listed = cli.invoke(app, ["suppress", "list", "--file", str(sup_file)])
    assert listed.exit_code == 0
    assert "EXPIRING SOON" in listed.stdout
    assert "ACTIVE" in listed.stdout
    assert "EXPIRED" in listed.stdout

    active, warnings = load_suppressions(sup_file, today=today)
    assert len(active) == 2
    assert len(warnings) == 1 and "expired" in warnings[0].lower()
    assert active[1].matches("sys.network.exposed_listeners", "ss -tlnp", "localhost")

    pruned = cli.invoke(app, ["suppress", "prune", "--file", str(sup_file)])
    assert pruned.exit_code == 0 and "Pruned 1 expired" in pruned.stdout

    removed = cli.invoke(app, ["suppress", "remove", "1", "--file", str(sup_file)])
    assert removed.exit_code == 0 and "Removed suppression #1" in removed.stdout


def test_suppressions_in_outputs_fail_on_diff_and_db_unchanged(tmp_path):
    target = "localhost"
    sup_file = tmp_path / "suppressions.toml"
    later = (date.today() + timedelta(days=60)).isoformat()
    sup_file.write_text(
        f'[[suppressions]]\ncheck_id = "sys.mount.tmp"\nreason = "accepted"\nexpires = "{later}"\n'
    )
    sup_file.chmod(0o600)

    f = check("system_inspector", target, "sys.mount.tmp", "/tmp", "fail",
              title="/tmp missing noexec", description="desc", severity="medium")
    u = check("system_inspector", target, "sys.kernel.auditd", "auditd", "unknown", detail="no root")
    audit = AuditResult(target=target, findings=[f.finding], check_results=[f, u])
    report_path = tmp_path / "report.json"
    report_path.write_text(audit.model_dump_json())

    # --fail-on ignores suppressed findings (exit 0)
    cli = CliRunner()
    text_res = cli.invoke(app, ["report", str(report_path), "--suppressions", str(sup_file), "--fail-on", "medium"])
    assert text_res.exit_code == 0
    assert "1 suppressed" in text_res.stdout
    assert "/tmp missing noexec" not in text_res.stdout
    assert "no root" in text_res.stdout  # unknown never hidden

    shown_res = cli.invoke(app, ["report", str(report_path), "--suppressions", str(sup_file), "--show-suppressed"])
    assert "[SUPPRESSED]" in shown_res.stdout

    md_res = cli.invoke(app, ["report", str(report_path), "--suppressions", str(sup_file), "--format", "md"])
    assert "1 suppressed" in md_res.stdout and "/tmp missing noexec" not in md_res.stdout

    jsonl_res = cli.invoke(app, ["report", str(report_path), "--suppressions", str(sup_file), "--format", "jsonl"])
    assert jsonl_res.stdout.strip() == ""

    sarif_res = cli.invoke(app, ["report", str(report_path), "--suppressions", str(sup_file), "--format", "sarif"])
    sarif = json.loads(sarif_res.stdout)
    assert sarif["runs"][0]["results"][0]["suppressions"][0]["status"] == "accepted"

    # Module errors are never hidden
    err_audit = AuditResult(
        target=target,
        findings=[f.finding],
        check_results=[f],
        errors=[ModuleError(module="system_inspector", message="boom")],
        module_runs=[ModuleRun(module="system_inspector", status="error", error="boom")],
    )
    err_path = tmp_path / "err.json"
    err_path.write_text(err_audit.model_dump_json())
    assert cli.invoke(app, ["report", str(err_path), "--suppressions", str(sup_file), "--fail-on", "medium"]).exit_code == 3

    # SQLite stores real unsuppressed findings; diff shows SUPPRESSED, never RESOLVED
    db_path = tmp_path / "history.db"
    save_run(audit, db_path, label="r1")
    save_run(audit, db_path, label="r2")
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("SELECT count(*) FROM findings").fetchone()[0] == 2
    finally:
        conn.close()
    active, _ = load_suppressions(sup_file)
    diff = compare(db_path, "r1", "r2", suppressions=active)
    assert diff["changes"][0]["status"] == "suppressed"
    diff_cli = cli.invoke(app, ["diff", "r1", "r2", "--db", str(db_path), "--suppressions", str(sup_file)])
    assert diff_cli.exit_code == 0
    assert "SUPPRESSED:" in diff_cli.stdout
    assert "RESOLVED:" not in diff_cli.stdout



def test_writable_suppressions_are_ignored_end_to_end_with_reason(tmp_path):
    target = "localhost"
    sup_file = tmp_path / "suppressions.toml"
    later = (date.today() + timedelta(days=60)).isoformat()
    sup_file.write_text(f'[[suppressions]]\ncheck_id = "sys.mount.tmp"\nreason = "accepted"\nexpires = "{later}"\n')
    sup_file.chmod(0o664)
    f = check("system_inspector", target, "sys.mount.tmp", "/tmp", "fail",
              title="/tmp missing noexec", description="desc", severity="medium")
    audit = AuditResult(target=target, findings=[f.finding], check_results=[f])
    report_path = tmp_path / "report.json"
    report_path.write_text(audit.model_dump_json())
    db_path = tmp_path / "history.db"
    save_run(AuditResult(target=target), db_path, label="r1")
    save_run(audit, db_path, label="r2")

    cli = CliRunner()
    report = cli.invoke(app, ["report", str(report_path), "--suppressions", str(sup_file), "--fail-on", "medium"])
    assert report.exit_code == 1 and "/tmp missing noexec" in report.stdout
    assert "suppressed" not in report.stdout
    assert "will NOT be applied" in report.stderr and "other users could hide findings" in report.stderr
    assert f"chmod go-w {sup_file}" in report.stderr

    diff = cli.invoke(app, ["diff", "r1", "r2", "--db", str(db_path), "--suppressions", str(sup_file)])
    assert diff.exit_code == 1 and "NEW:" in diff.stdout and "SUPPRESSED:" not in diff.stdout
    assert "will NOT be applied" in diff.stderr

    listed = cli.invoke(app, ["suppress", "list", "--file", str(sup_file)])
    assert listed.exit_code == 0 and "will NOT be applied" in listed.stderr


def test_writable_config_warns_but_is_still_used(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('profile = "deep"\n')
    cfg.chmod(0o666)
    result = CliRunner().invoke(app, ["config", "show", "--config", str(cfg)])
    assert result.exit_code == 0
    assert "group- or world-writable" in result.stderr and f"chmod go-w {cfg}" in result.stderr
    assert 'profile = "deep"' in result.stdout


def test_suppress_add_creates_private_file_despite_permissive_umask(tmp_path):
    import os
    sup_file = tmp_path / "suppressions.toml"
    later = (date.today() + timedelta(days=30)).isoformat()
    previous = os.umask(0o002)
    try:
        result = CliRunner().invoke(app, ["suppress", "add", "--check-id", "sys.mount.tmp", "--reason", "ok",
                                          "--expires", later, "--file", str(sup_file)])
    finally:
        os.umask(previous)
    assert result.exit_code == 0
    assert sup_file.stat().st_mode & 0o777 == 0o600
    active, warnings = load_suppressions(sup_file)
    assert len(active) == 1 and warnings == []
