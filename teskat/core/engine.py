"""Run explicitly registered modules and collect validated results."""
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Protocol

from .models import AuditResult, CheckResult, Finding, ModuleError, ModuleIssue, ModuleMetadata, ModuleRun, utc_now
from .scope import check_scope


class AuditModule(Protocol):
    name: str

    def scan(self, target: str) -> Iterable[CheckResult | Finding | ModuleIssue | ModuleMetadata | dict[str, Any]]: ...


class AuditEngine:
    def __init__(self) -> None:
        self._modules: dict[str, AuditModule] = {}

    def register(self, module: AuditModule) -> None:
        name = getattr(module, "name", None)
        if not isinstance(name, str) or not name.strip() or not callable(getattr(module, "scan", None)):
            raise ValueError("A module needs a nonempty name and a scan method")
        if name in self._modules:
            raise ValueError(f"Module already registered: {name}")
        self._modules[name] = module

    def run(self, target: str, modules: list[str] | None = None, scope: Path | None = None) -> AuditResult:
        selected = list(self._modules) if modules is None else modules
        unknown = set(selected) - self._modules.keys()
        if unknown:
            raise ValueError(f"Unknown modules: {', '.join(sorted(unknown))}")
        roots = [getattr(self._modules[name], "root", None) for name in selected]
        fixture_root = roots[0] if len(roots) == 1 else None
        if fixture_root is not None:
            if target != f"test-root:{fixture_root}":
                raise ValueError("Test-root scans require their own test-root target")
        else:
            check_scope(target, scope)
        result = AuditResult(target=target, test_root=str(fixture_root) if fixture_root is not None else None)
        for name in selected:
            before_errors = len(result.errors)
            issues = []
            seen = set()
            try:
                for item in self._modules[name].scan(target):
                    if isinstance(item, ModuleIssue):
                        issues.append(item.message)
                        continue
                    if isinstance(item, ModuleMetadata):
                        result.metadata.setdefault(name, {})[item.key] = item.value
                        continue
                    try:
                        # Override provenance: a module cannot claim another module or target.
                        if isinstance(item, CheckResult):
                            data = item.model_dump()
                            data["module"] = name
                            if data["finding"]:
                                data["finding"].update(module=name, target=target)
                            check = CheckResult.model_validate(data)
                        else:
                            data = item.model_dump() if isinstance(item, Finding) else dict(item)
                            data.update(module=name, target=target)
                            finding = Finding.model_validate(data)
                            check = CheckResult(module=name, check_id=finding.check_id, subject=finding.subject,
                                                status="fail", finding=finding)
                        key = (check.check_id, check.subject)
                        if key in seen:
                            raise ValueError("Duplicate check identity")
                        seen.add(key)
                        result.check_results.append(check)
                        if check.finding:
                            result.findings.append(check.finding)
                    except (ValueError, TypeError) as exc:
                        result.errors.append(ModuleError(module=name, message=f"Invalid finding: {exc}"))
            except Exception as exc:
                result.errors.append(ModuleError(module=name, message=f"Module failed: {type(exc).__name__}: {exc}"))
            errors = result.errors[before_errors:]
            status = "error" if errors or issues else "ok"
            messages = [e.message for e in errors] + issues
            message = "; ".join(messages) if messages else None
            result.module_runs.append(ModuleRun(module=name, status=status, error=message))
        result.completed_at = utc_now()
        return result
