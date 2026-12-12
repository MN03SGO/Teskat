"""Explicit catalog of built-in modules and their supported scope."""
from dataclasses import dataclass

from cybermirror.core.checks import CheckSpec
from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector, check_specs as system_check_specs
from cybermirror.modules.web_inspector.scanner import WEB_CHECKS, WebSecurityInspector


@dataclass(frozen=True)
class ModuleInfo:
    name: str
    description: str
    target: str
    command: str
    checks: tuple[str, ...]


# New built-in modules are registered here, without dynamic imports or plugins.
BUILTIN_MODULES = (
    ModuleInfo(
        name=WebSecurityInspector.name,
        description="Passive HTTP, TLS and security header checks.",
        target="One authorized HTTP(S) URL",
        command="cybermirror scan <URL>",
        checks=("HTTP availability", "HTTPS and TLS certificate", "HTTP security headers"),
    ),
    ModuleInfo(
        name=SystemSecurityInspector.name,
        description="Read-only checks on the local Linux system.",
        target="Local Linux system",
        command="cybermirror system",
        checks=("SSH and account settings", "Linux sysctl hardening", "Listening services and firewall",
                "Mount options and audit services", "Bounded SUID/SGID and writable-directory checks"),
    ),
)


def all_check_specs() -> list[CheckSpec]:
    """Every built-in check, web first, in a stable order."""
    return [*WEB_CHECKS, *system_check_specs()]


def _md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def render_checks(specs: list[CheckSpec], output_format: str) -> str:
    import json

    if output_format == "json":
        return json.dumps([spec.to_dict() for spec in specs], ensure_ascii=False, indent=2)
    if output_format == "md":
        lines = ["| check_id | Module | Severity | Confidence | Root | Enabled by | Verify |",
                 "| --- | --- | --- | --- | --- | --- | --- |"]
        for spec in specs:
            lines.append(f"| `{spec.check_id}` | {spec.module} | {spec.severity_text()} | {spec.confidence} | "
                         f"{'yes' if spec.requires_root else 'no'} | {_md_cell(spec.enabled_by)} | "
                         f"`{_md_cell(spec.verify)}` |")
        return "\n".join(lines)
    if output_format != "text":
        raise ValueError(f"Unsupported format: {output_format}")
    blocks = []
    for spec in specs:
        blocks.append("\n".join([
            spec.check_id,
            f"  module: {spec.module} | severity: {spec.severity_text()} | confidence: {spec.confidence} | "
            f"root: {'yes' if spec.requires_root else 'no'}",
            f"  enabled by: {spec.enabled_by}",
            f"  verify: {spec.verify}",
        ]))
    return "\n\n".join(blocks)
