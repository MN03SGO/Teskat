import json

import pytest
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core.models import AuditResult, Finding, ModuleError, ModuleRun


@pytest.mark.parametrize("fmt", ["text", "json", "jsonl", "md", "sarif"])
def test_report_formats_keep_logs_off_stdout(tmp_path, fmt):
    audit = AuditResult(target="localhost", findings=[Finding(module="system", check_id="sys.example",
                        subject="/etc/example", target="localhost", title="Example", description="Details",
                        severity="high")], errors=[ModuleError(module="system", message="failed")],
                        module_runs=[ModuleRun(module="system", status="error", error="failed")])
    path = tmp_path / "audit.json"
    path.write_text(audit.model_dump_json())
    result = CliRunner().invoke(app, ["report", str(path), "--format", fmt, "--verbose"])
    assert result.exit_code == 3
    assert "failed" in result.stderr
    if fmt == "json":
        assert json.loads(result.stdout)["findings"][0]["check_id"] == "sys.example"
    elif fmt == "jsonl":
        assert json.loads(result.stdout)["check_id"] == "sys.example"
    elif fmt == "sarif":
        payload = json.loads(result.stdout)
        assert payload["version"] == "2.1.0"
        assert payload["runs"][0]["results"][0]["ruleId"] == "sys.example"
    else:
        assert "Example" in result.stdout


def test_quiet_and_verbose_are_exclusive():
    result = CliRunner().invoke(app, ["system", "--quiet", "--verbose"])
    assert result.exit_code == 2
