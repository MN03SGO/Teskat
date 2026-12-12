"""The check catalog is complete, self-describing and matches the README."""
import json
from pathlib import Path
import re
import subprocess
import sys

from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.modules.catalog import all_check_specs
from teskat.modules.system_inspector.hardening import all_rules

ROOT = Path(__file__).resolve().parent.parent
SEVERITIES = ("informational", "low", "medium", "high", "critical")


def test_every_check_declares_verify_remediation_and_a_reference():
    specs = all_check_specs()
    assert len({spec.check_id for spec in specs}) == len(specs)
    for spec in specs:
        assert spec.verify.strip(), spec.check_id
        assert spec.remediation.strip(), spec.check_id
        assert spec.references and all(ref.strip() for ref in spec.references), spec.check_id
        assert spec.severity in SEVERITIES and set(spec.severities) <= set(SEVERITIES), spec.check_id
        assert not spec.severities or spec.severity in spec.severities, spec.check_id
        assert spec.confidence in ("high", "medium", "low"), spec.check_id
        assert spec.enabled_by.strip() and spec.title.strip(), spec.check_id


def test_catalog_matches_the_checks_the_modules_can_emit():
    catalog = {spec.check_id for spec in all_check_specs()}
    web_source = (ROOT / "teskat/modules/web_inspector/scanner.py").read_text(encoding="utf-8")
    emitted_web = set(re.findall(r'"(web\.[a-z_]+)"', web_source))
    system_source = (ROOT / "teskat/modules/system_inspector/scanner.py").read_text(encoding="utf-8")
    emitted_system = {rule.check_id for rule in all_rules("deep")} | set(re.findall(r'"(sys\.[a-z_]+)"', system_source))
    assert catalog == emitted_web | emitted_system


def test_checks_list_formats():
    runner = CliRunner()
    text = runner.invoke(app, ["checks", "list"])
    assert text.exit_code == 0
    assert "sys.accounts.sudo_nopasswd\n  module: system_inspector | severity: high | confidence: medium | root: yes" in text.stdout
    assert "verify: curl -sI <URL> | grep -i strict-transport-security" in text.stdout
    md = runner.invoke(app, ["checks", "list", "--format", "md"])
    assert md.stdout.startswith("| check_id | Module | Severity | Confidence | Root | Enabled by | Verify |")
    assert "| `sys.network.exposed_listeners` | system_inspector | low (varies: low, medium) |" in md.stdout
    data = json.loads(runner.invoke(app, ["checks", "list", "--format", "json"]).stdout)
    by_id = {item["check_id"]: item for item in data}
    assert by_id["web.tls_legacy_protocols"]["enabled_by"] == "HTTPS URL or in-scope HTTPS final URL, with --profile deep"
    assert by_id["sys.network.firewall"]["requires_root"] is True
    assert by_id["sys.files.cron_permissions"]["enabled_by"] == "profiles: standard, deep"
    assert runner.invoke(app, ["checks", "list", "--format", "xml"]).exit_code == 2


def test_readme_checks_table_is_up_to_date():
    for name in ("README.md", "README.en.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "<!-- checks:start -->" in text and "<!-- checks:end -->" in text, name
    result = subprocess.run([sys.executable, str(ROOT / "scripts/gen_checks_doc.py"), "--check"],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr


def test_doc_generator_detects_a_stale_table(tmp_path):
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import gen_checks_doc
    finally:
        sys.path.pop(0)
    stale = "intro\n<!-- checks:start -->\n| old |\n<!-- checks:end -->\nrest\n"
    updated = gen_checks_doc.expected(stale)
    assert updated != stale and updated.startswith("intro\n<!-- checks:start -->\n| check_id |")
    assert updated.endswith("<!-- checks:end -->\nrest\n") and gen_checks_doc.expected(updated) == updated
