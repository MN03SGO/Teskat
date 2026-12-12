"""Repository automation and metadata stay consistent with the project."""
from pathlib import Path
import re
import tomllib

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/ci.yml"


def _workflow():
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    # PyYAML parses the bare key `on` as True.
    data["on"] = data.pop(True, data.get("on"))
    return data


def _supported_minors():
    requires = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["requires-python"]
    minimum = re.fullmatch(r">=3\.(\d+)", requires)
    assert minimum, requires
    return int(minimum.group(1))


def test_ci_runs_tests_and_ruff_on_push_and_pr_with_minimal_permissions():
    data = _workflow()
    assert set(data["on"]) == {"push", "pull_request"}
    assert data["permissions"] == {"contents": "read"}
    test = data["jobs"]["test"]
    assert test["runs-on"] == "ubuntu-latest"
    commands = "\n".join(step.get("run", "") for step in test["steps"])
    assert "pytest" in commands and "ruff check" in commands
    assert "continue-on-error" not in test


def test_ci_matrix_covers_every_supported_python_from_requires_python():
    versions = _workflow()["jobs"]["test"]["strategy"]["matrix"]["python-version"]
    minors = [int(version.split(".")[1]) for version in versions]
    assert minors[0] == _supported_minors()
    assert minors == list(range(minors[0], minors[-1] + 1))


def test_bandit_blocks_on_medium_findings_and_pip_audit_stays_informational():
    security = _workflow()["jobs"]["security"]
    assert "continue-on-error" not in security
    steps = {step.get("name"): step for step in security["steps"]}
    bandit = steps["Bandit"]
    assert "continue-on-error" not in bandit
    assert bandit["run"].startswith("bandit -c pyproject.toml -r teskat")
    assert re.search(r"(^|\s)-ll(\s|$)", bandit["run"]) and "-lll" not in bandit["run"]
    assert steps["pip-audit"]["continue-on-error"] is True and "pip-audit" in steps["pip-audit"]["run"]


def test_bandit_config_skips_no_rules():
    bandit = _pyproject()["tool"]["bandit"]
    assert "tests" in bandit["exclude_dirs"]
    assert not bandit.get("skips") and not bandit.get("tests")


def test_actions_are_pinned_to_full_commit_shas_with_the_tag_in_a_comment():
    lines = [line for line in WORKFLOW.read_text(encoding="utf-8").splitlines() if "uses:" in line]
    assert lines
    for line in lines:
        assert re.fullmatch(r"\s*-?\s*uses: [\w.-]+/[\w.-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+", line), line


def test_dependabot_updates_actions_and_pip():
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    assert config["version"] == 2
    ecosystems = {entry["package-ecosystem"]: entry for entry in config["updates"]}
    assert set(ecosystems) == {"github-actions", "pip"}
    assert all(entry["directory"] == "/" and entry["schedule"]["interval"] for entry in ecosystems.values())


def _pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_pyproject_metadata_is_complete():
    from teskat import __version__
    project = _pyproject()["project"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)
    assert project["dynamic"] == ["version"]
    assert _pyproject()["tool"]["setuptools"]["dynamic"]["version"] == {"attr": "teskat.__version__"}
    assert project["description"] and project["license"] == "MIT" and project["readme"] == "README.en.md"
    assert project["scripts"] == {"teskat": "teskat.cli.main:app"}
    assert {"Homepage", "Source", "Issues", "Changelog"} <= set(project["urls"])
    assert "Topic :: Security" in project["classifiers"]


def test_python_classifiers_match_the_ci_matrix():
    classifiers = _pyproject()["project"]["classifiers"]
    declared = {item.rsplit(" ", 1)[1] for item in classifiers
                if re.fullmatch(r"Programming Language :: Python :: 3\.\d+", item)}
    assert declared == set(_workflow()["jobs"]["test"]["strategy"]["matrix"]["python-version"])


def test_changelog_follows_keep_a_changelog_and_documents_the_release():
    from teskat import __version__
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "Keep a Changelog" in text and "## [Unreleased]" in text
    assert re.search(rf"^## \[{re.escape(__version__)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", text, re.M)
    release = text.split(f"## [{__version__}]", 1)[1].split("\n## [", 1)[0]
    assert release.strip()
    mvp_break = text.split("## [0.2.0]", 1)[1].split("\n## [", 1)[0]
    assert "Supabase" in mvp_break and "### Eliminado" in mvp_break
    assert f"[{__version__}]: https://github.com/" in text


def test_issue_and_pr_templates_and_contributing_contract_exist():
    templates = ROOT / ".github/ISSUE_TEMPLATE"
    for name in ("bug_report.yml", "check_proposal.yml", "config.yml"):
        assert isinstance(yaml.safe_load((templates / name).read_text(encoding="utf-8")), dict), name
    assert (ROOT / ".github/pull_request_template.md").read_text(encoding="utf-8").strip()
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "## Cómo añadir una comprobación" in contributing
    for term in ("check_id", "severity", "confidence", "evidence", "remediation", "verify", "references",
                 "un `CheckResult` por sujeto", "`pass`, `fail` y `unknown`"):
        assert term in contributing, term


def test_runtime_does_not_depend_on_yaml():
    dependencies = _pyproject()["project"]["dependencies"]
    assert not any(dep.lower().startswith("pyyaml") for dep in dependencies)
    for path in (ROOT / "teskat").rglob("*.py"):
        assert not re.search(r"^\s*(import yaml|from yaml)", path.read_text(encoding="utf-8"), re.M), path
