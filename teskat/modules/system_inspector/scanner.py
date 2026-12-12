"""Small, read-only local Linux inspection; no privilege escalation."""
import os
import math
import platform
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Protocol

from cybermirror.core.checks import CheckSpec, check
from cybermirror.core.models import CheckResult, local_host_target
from cybermirror.modules.system_inspector.hardening import CIS, PROFILE_LABELS, all_rules, outcome, rule_specs, run_checks

MODULE = "system_inspector"
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def run_command(args: list[str], timeout: float = 8.0) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env={"PATH": SYSTEM_PATH, "LC_ALL": "C"})


class CommandRunner(Protocol):
    """Provide command availability and execution for a system inspection."""

    def which(self, name: str) -> str | None: ...

    def run(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess: ...


class LocalCommandRunner:
    def which(self, name: str) -> str | None:
        return shutil.which(name, path=SYSTEM_PATH)

    def run(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess:
        return run_command(args, timeout=timeout)


class FixtureCommandRunner:
    """Do not execute host commands when inspecting an alternative test root."""

    disabled_reason = "Commands are disabled for the test root"

    def which(self, name: str) -> str | None:
        return None

    def run(self, args: list[str], *, timeout: float) -> subprocess.CompletedProcess:
        raise RuntimeError("Commands are disabled for the test root")


class SystemSecurityInspector:
    name = MODULE

    def __init__(self, timeout: float = 8.0, *, root: Path | None = None,
                 runner: CommandRunner | None = None, profile: str = "standard",
                 privileged: bool | None = None, suid_allowlist: Path | None = None,
                 max_entries: int = 2000000, max_seconds: float = 120.0,
                 service_allowlist: Path | None = None, exclude_paths: tuple[Path, ...] = (),
                 listener_allowlist: Path | None = None, suid_baseline: tuple[str, ...] = (),
                 service_exceptions: tuple[str, ...] = (), listener_ports: tuple[int, ...] = (),
                 listener_processes: tuple[str, ...] = (), pruned_names: tuple[str, ...] = ()) -> None:
        from cybermirror.core.config import SystemSettings
        self.timeout = SystemSettings(timeout_seconds=timeout).timeout_seconds
        self.root = None
        if root is not None:
            try:
                resolved = Path(root).resolve(strict=True)
                if not resolved.is_dir() or resolved == Path(resolved.anchor):
                    raise ValueError("Test root must be an existing directory other than the system root")
                self.root = resolved
            except (OSError, RuntimeError) as exc:
                raise ValueError("Test root must be an accessible existing directory") from exc
        self.runner = runner if runner is not None else (FixtureCommandRunner() if self.root is not None else LocalCommandRunner())
        if profile not in ("basic", "standard", "deep"):
            raise ValueError("Invalid inspection profile")
        self.profile = profile
        self.privileged = os.geteuid() == 0 if privileged is None else privileged
        self.suid_allowlist = suid_allowlist
        self.service_allowlist = service_allowlist
        self.listener_allowlist = listener_allowlist
        self.suid_baseline = tuple(suid_baseline)
        self.service_exceptions = tuple(service_exceptions)
        self.listener_ports = tuple(listener_ports)
        self.listener_processes = tuple(listener_processes)
        if any(not name or "/" in name or name in (".", "..") for name in pruned_names):
            raise ValueError("Pruned names must be single path components")
        self.pruned_names = tuple(pruned_names)
        if max_entries < 1 or not math.isfinite(max_seconds) or max_seconds <= 0:
            raise ValueError("Traversal limits must be positive and finite")
        self.max_entries = max_entries
        self.max_seconds = max_seconds
        self.exclude_paths = []
        for path in exclude_paths:
            expanded = Path(path).expanduser()
            if not expanded.is_absolute() or ".." in expanded.parts:
                raise ValueError("Excluded paths must be absolute and cannot contain '..'")
            self.exclude_paths.append(str(expanded))

    def _path(self, path: str) -> Path:
        """Map a logical absolute path to the test root without following escapes."""
        logical = Path(path)
        if not logical.is_absolute() or ".." in logical.parts:
            raise ValueError("Inspection paths must be absolute and must not traverse upwards")
        if self.root is None:
            return logical
        result = self.root
        for part in logical.relative_to("/").parts:
            result = result / part
            try:
                mode = result.lstat().st_mode
            except FileNotFoundError:
                break
            if stat.S_ISLNK(mode):
                raise PermissionError("Symbolic links are not followed in the test root")
        return self.root / logical.relative_to("/")

    def scan(self, target: str) -> list[CheckResult]:
        valid_targets = ("localhost", local_host_target()) if self.root is None else ("localhost", f"test-root:{self.root}")
        if target not in valid_targets:
            raise ValueError("The system inspector only supports the local host")
        results = []
        if platform.system() != "Linux":
            results.extend(outcome(rule, target, "unknown", "Linux checks unavailable")
                           for rule in all_rules(self.profile))
            for path in ("/etc/passwd", "/etc/shadow"):
                results.append(check(MODULE, target, "sys.unsafe_permissions", path, "unknown", severity="high",
                                     confidence="high", evidence="Linux checks unavailable", detail="Linux checks unavailable",
                                     remediation=f"Run chmod {'644' if path == '/etc/passwd' else '640'} {path}.",
                                     verify=f"stat -c '%a %U:%G' {path}", references=("CIS Distribution Independent Linux Benchmark",)))
            if self.profile != "basic":
                results.append(check(MODULE, target, "sys.package_updates", "apt", "unknown", severity="low", confidence="medium",
                                     evidence="Linux checks unavailable", detail="Linux checks unavailable", verify="apt list --upgradable",
                                     remediation="Run sudo apt update && sudo apt upgrade after reviewing the changes.",
                                     references=("CIS Distribution Independent Linux Benchmark",)))
            return results
        for path, unsafe in (("/etc/passwd", 0o022), ("/etc/shadow", 0o007)):
            remediation = f"Run chmod {'644' if path == '/etc/passwd' else '640'} {path}."
            verify = f"stat -c '%a %U:%G' {path}"
            try:
                mode = stat.S_IMODE(self._path(path).stat().st_mode)
                results.append(check(MODULE, target, "sys.unsafe_permissions", path, "fail" if mode & unsafe else "pass",
                                     title=f"Unsafe permissions on {path}",
                                     description="File permissions allow access beyond the expected baseline; review local requirements.",
                                     severity="high", evidence=f"Mode: {mode:04o}",
                                     remediation=remediation, verify=verify, confidence="high",
                                     references=("CIS Distribution Independent Linux Benchmark",), detail=f"Mode: {mode:04o}"))
            except OSError as exc:
                results.append(check(MODULE, target, "sys.unsafe_permissions", path, "unknown", severity="high",
                                     remediation=remediation, verify=verify, confidence="high",
                                     references=("CIS Distribution Independent Linux Benchmark",),
                                     evidence=f"Cannot read metadata: {type(exc).__name__}: {exc}",
                                     detail=f"Cannot read metadata: {type(exc).__name__}: {exc}"))
        if self.profile != "basic" and self.runner.which("apt"):
            try:
                proc = self.runner.run(["apt", "list", "--upgradable"], timeout=self.timeout)
                if proc.returncode == 0:
                    count = sum(bool(line.strip()) and not line.startswith("Listing") for line in proc.stdout.splitlines())
                    results.append(check(MODULE, target, "sys.package_updates", "apt", "fail" if count else "pass",
                                         title="Pending package updates", description="APT's local package lists were inspected without refreshing them; results may be stale.",
                                         severity="low", evidence=f"Upgradable packages: {count}", confidence="medium",
                                         remediation="Review the packages and run sudo apt update && sudo apt upgrade using your change process.",
                                         verify="apt list --upgradable", references=("CIS Distribution Independent Linux Benchmark",),
                                         detail=f"Upgradable packages: {count}"))
                else:
                    results.append(check(MODULE, target, "sys.package_updates", "apt", "unknown", severity="low", confidence="medium", evidence=f"apt exit code: {proc.returncode}", remediation="Run sudo apt update && sudo apt upgrade after reviewing the changes.", verify="apt list --upgradable", references=("CIS Distribution Independent Linux Benchmark",), detail=f"apt exit code: {proc.returncode}"))
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append(check(MODULE, target, "sys.package_updates", "apt", "unknown", severity="low", confidence="medium", evidence=type(exc).__name__, remediation="Run sudo apt update && sudo apt upgrade after reviewing the changes.", verify="apt list --upgradable", references=("CIS Distribution Independent Linux Benchmark",), detail=type(exc).__name__))
        elif self.profile != "basic":
            detail = "Commands disabled for test root" if isinstance(self.runner, FixtureCommandRunner) else "apt not found"
            results.append(check(MODULE, target, "sys.package_updates", "apt", "unknown", severity="low", confidence="medium", evidence=detail, remediation="Run sudo apt update && sudo apt upgrade after reviewing the changes.", verify="apt list --upgradable", references=("CIS Distribution Independent Linux Benchmark",), detail=detail))
        results.extend(run_checks(self, target, self.profile, self.privileged, self.suid_allowlist,
                                  self.max_entries, self.max_seconds, self.service_allowlist, self.exclude_paths,
                                  self.listener_allowlist, self.suid_baseline, self.service_exceptions,
                                  self.listener_ports, self.listener_processes))
        return results


SYSTEM_CHECKS = (
    CheckSpec(check_id="sys.unsafe_permissions", module=MODULE, title="Unsafe permissions on /etc/passwd or /etc/shadow",
              severity="high", confidence="high", requires_root=False, enabled_by=PROFILE_LABELS["basic"],
              verify="stat -c '%a %U:%G' /etc/passwd /etc/shadow",
              remediation="Run chmod 644 /etc/passwd and chmod 640 /etc/shadow.", references=CIS,
              subject="/etc/passwd, /etc/shadow"),
    CheckSpec(check_id="sys.package_updates", module=MODULE, title="Pending package updates", severity="low",
              confidence="medium", requires_root=False, enabled_by=PROFILE_LABELS["standard"],
              verify="apt list --upgradable",
              remediation="Review the packages and run sudo apt update && sudo apt upgrade using your change process.",
              references=CIS, subject="apt"),
)


def check_specs() -> list[CheckSpec]:
    return [*SYSTEM_CHECKS[:1], *rule_specs(), *SYSTEM_CHECKS[1:]]
