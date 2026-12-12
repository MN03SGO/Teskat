import json
import subprocess

import pytest
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core.engine import AuditEngine
from teskat.core.storage import connect, save_run
from teskat.modules.system_inspector.scanner import SystemSecurityInspector


@pytest.fixture
def fixture_root(tmp_path):
    root = tmp_path / "root"
    etc = root / "etc"
    etc.mkdir(parents=True)
    passwd = etc / "passwd"
    passwd.write_text("fixture\n")
    passwd.chmod(0o666)
    shadow = etc / "shadow"
    shadow.write_text("fixture\n")
    shadow.chmod(0o600)
    return root


class FakeRunner:
    def __init__(self):
        self.calls = []

    def which(self, name):
        return f"/fake/{name}" if name in ("systemctl", "apt") else None

    def run(self, args, *, timeout):
        self.calls.append((list(args), timeout))
        if args[0] == "systemctl":
            return subprocess.CompletedProcess(args, 0, "service-one\nservice-two\n", "")
        return subprocess.CompletedProcess(args, 0, "Listing...\npackage/stable 1.2 amd64 [upgradable]\n", "")


def test_fake_root_and_injected_commands_are_used(fixture_root):
    runner = FakeRunner()
    results = SystemSecurityInspector(timeout=3, root=fixture_root, runner=runner, privileged=True).scan("localhost")
    checks = {(result.check_id, result.subject): result for result in results}
    passwd = checks[("sys.unsafe_permissions", "/etc/passwd")]
    shadow = checks[("sys.unsafe_permissions", "/etc/shadow")]
    assert passwd.status == "fail" and passwd.finding.evidence == "Mode: 0666"
    assert shadow.status == "pass" and shadow.detail == "Mode: 0600"
    assert checks[("sys.package_updates", "apt")].status == "fail"
    assert [args[0][0] for args in runner.calls] == ["apt"]
    assert all(timeout == 3 for _, timeout in runner.calls)


def test_missing_fixture_file_and_disabled_commands_are_unknown(monkeypatch, fixture_root):
    (fixture_root / "etc" / "shadow").unlink()
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("Host command must not execute"))
    monkeypatch.setattr("teskat.modules.system_inspector.scanner.shutil.which",
                        lambda *args: pytest.fail("Host PATH must not be inspected"))
    results = SystemSecurityInspector(root=fixture_root, privileged=True).scan("localhost")
    checks = {(item.check_id, item.subject): item for item in results}
    assert checks[("sys.unsafe_permissions", "/etc/passwd")].status == "fail"
    assert checks[("sys.unsafe_permissions", "/etc/shadow")].status == "unknown"
    assert checks[("sys.package_updates", "apt")].status == "unknown"
    assert "disabled" in checks[("sys.package_updates", "apt")].detail.lower()


def test_fixture_refuses_symlink_to_host_path(tmp_path, fixture_root):
    outside = tmp_path / "outside"
    outside.write_text("outside\n")
    path = fixture_root / "etc" / "passwd"
    path.unlink()
    path.symlink_to(outside)
    result = next(item for item in SystemSecurityInspector(root=fixture_root).scan("localhost")
                  if item.subject == "/etc/passwd")
    assert result.status == "unknown" and "PermissionError" in result.detail


def test_injected_timeout_and_missing_command_are_unknown(fixture_root):
    class Runner(FakeRunner):
        def which(self, name):
            return "apt" if name == "apt" else None

        def run(self, args, *, timeout):
            raise subprocess.TimeoutExpired(args, timeout)

    checks = {item.subject: item for item in SystemSecurityInspector(root=fixture_root, runner=Runner()).scan("localhost")}
    assert checks["apt"].status == "unknown" and "TimeoutExpired" in checks["apt"].detail
    assert checks["auditd"].status == "fail"


def test_cli_root_uses_fixture_and_never_saves_host_history(monkeypatch, tmp_path, fixture_root):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("Host command must not execute"))
    db = tmp_path / "history.db"
    result = CliRunner().invoke(app, ["system", "--root", str(fixture_root), "--db", str(db), "--format", "json"])
    assert result.exit_code == 0, result.output  # Unknown checks do not fail the module.
    audit = json.loads(result.stdout)
    assert any(item["subject"] == "/etc/passwd" and item["status"] == "fail" for item in audit["check_results"])
    assert not db.exists() and "history saving are disabled" in result.stderr
    assert CliRunner().invoke(app, ["system", "--root", str(fixture_root), "--label", "test"]).exit_code == 2


@pytest.mark.parametrize("root", ["/", "/nonexistent-teskat-fixture"])
def test_cli_rejects_invalid_test_roots(root):
    result = CliRunner().invoke(app, ["system", "--root", root])
    assert result.exit_code == 2 and "root" in result.stderr


def test_missing_file_is_unknown_without_module_error(fixture_root):
    (fixture_root / "etc" / "shadow").unlink()
    inspector = SystemSecurityInspector(root=fixture_root, runner=FakeRunner(), privileged=True)
    engine = AuditEngine()
    engine.register(inspector)
    audit = engine.run(f"test-root:{inspector.root}")
    checks = {(item.check_id, item.subject): item for item in audit.check_results}
    assert checks[("sys.unsafe_permissions", "/etc/shadow")].status == "unknown" and "FileNotFoundError" in checks[("sys.unsafe_permissions", "/etc/shadow")].detail
    assert checks[("sys.unsafe_permissions", "/etc/passwd")].status == "fail" and checks[("sys.package_updates", "apt")].status == "fail"
    assert audit.module_runs[0].status == "ok" and audit.errors == []


@pytest.mark.parametrize("fmt", ["text", "json", "jsonl", "md", "sarif"])
def test_root_is_identified_in_every_output(fmt, tmp_path, fixture_root):
    output = tmp_path / "export.json"
    args = ["system", "--root", str(fixture_root), "--format", fmt, "--output", str(output)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    target = f"test-root:{fixture_root}"
    assert str(fixture_root) in result.stdout
    exported = json.loads(output.read_text())
    assert exported["target"] == target and exported["test_root"] == str(fixture_root)
    if fmt == "json":
        assert json.loads(result.stdout)["test_root"] == str(fixture_root)
    elif fmt == "jsonl":
        metadata = json.loads(result.stdout.splitlines()[0])
        assert metadata["target"] == target and metadata["test_root"] == str(fixture_root)
    elif fmt == "sarif":
        run = json.loads(result.stdout)["runs"][0]
        assert run["properties"]["test_root"] == str(fixture_root)
        assert "this is not an audit of the real system" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]
    else:
        assert "this is not an audit of the real system" in result.stdout


def test_fixture_and_host_have_distinct_targets(monkeypatch, fixture_root):
    monkeypatch.setattr(SystemSecurityInspector, "scan", lambda self, target: [])
    runner = CliRunner()
    real = json.loads(runner.invoke(app, ["system", "--no-save", "--format", "json"]).stdout)
    fake = json.loads(runner.invoke(app, ["system", "--root", str(fixture_root), "--format", "json"]).stdout)
    assert real["target"].startswith("host:") and real["test_root"] is None
    assert fake["target"] == f"test-root:{fixture_root}" and fake["test_root"] == str(fixture_root)
    assert real["target"] != fake["target"]


def test_explicit_storage_preserves_fixture_root(tmp_path, fixture_root):
    inspector = SystemSecurityInspector(root=fixture_root, runner=FakeRunner())
    engine = AuditEngine()
    engine.register(inspector)
    audit = engine.run(f"test-root:{inspector.root}")
    path = tmp_path / "history.db"
    run_id = save_run(audit, path)
    db = connect(path)
    try:
        assert db.execute("SELECT test_root FROM runs WHERE id = ?", (run_id,)).fetchone()[0] == str(fixture_root)
    finally:
        db.close()
