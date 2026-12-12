"""Teskat command line."""
from dataclasses import asdict
from enum import Enum
from datetime import date
import json
import os
import sys
from pathlib import Path
import sqlite3
from typing import Optional

import typer
from pydantic import ValidationError

from teskat import __version__
from teskat.core import legacy, safe_files
from teskat.core.comparison import compare, history as read_history
from teskat.core.engine import AuditEngine
from teskat.core.models import AuditResult, Severity, local_host_target, normalize_target
from teskat.core.output import render, sanitize_text
from teskat.core.scope import SCOPE_HELP, ScopeError, ScopeSyntaxError
from teskat.core.storage import DuplicateLabelError, database_path, save_run
from teskat.core.suppressions import (
    SuppressionError,
    default_suppressions_path,
    load_all_suppressions,
    load_suppressions,
    partition_findings,
    save_suppressions,
    validate_entry,
    writable_warning,
)
from teskat.core.user_config import UserConfigError, load_user_config
from teskat.modules.catalog import BUILTIN_MODULES, all_check_specs, render_checks
from teskat.modules.system_inspector.scanner import SystemSecurityInspector
from teskat.modules.web_inspector.scanner import WebSecurityInspector, validate_url

app = typer.Typer(no_args_is_help=True, help="Teskat — Open Source Security Toolkit. Scan only authorized targets.")
class ReportFormat(str, Enum):
    TEXT = "text"
    JSON = "json"
    JSONL = "jsonl"
    MD = "md"
    SARIF = "sarif"


class ChecksFormat(str, Enum):
    TEXT = "text"
    MD = "md"
    JSON = "json"


class DiffFormat(str, Enum):
    TEXT = "text"
    JSON = "json"


class SystemProfile(str, Enum):
    BASIC = "basic"
    STANDARD = "standard"
    DEEP = "deep"


class DiffFailOn(str, Enum):
    NEW = "new"
    ANY = "any"


modules_app = typer.Typer(no_args_is_help=True, help="Inspect available built-in modules.")
app.add_typer(modules_app, name="modules")
config_app = typer.Typer(no_args_is_help=True, help="Inspect effective Teskat configuration.")
app.add_typer(config_app, name="config")
suppress_app = typer.Typer(no_args_is_help=True, help="Manage accepted-risk suppressions.")
app.add_typer(suppress_app, name="suppress")
checks_app = typer.Typer(no_args_is_help=True, help="Describe the built-in checks.")
app.add_typer(checks_app, name="checks")


@checks_app.command("list")
def checks_list(output_format: ChecksFormat = typer.Option(ChecksFormat.TEXT, "--format",
                                                           help="Output format: text, md or json.")) -> None:
    """List every check with its module, default severity, confidence, privileges, activation and verify command."""
    typer.echo(render_checks(all_check_specs(), output_format.value))


@config_app.command("show")
def config_show(config: Optional[Path] = typer.Option(None, "--config", help="Path to config.toml.")) -> None:
    """Show effective configuration values and where each value came from."""
    try:
        loaded = load_user_config(config)
    except UserConfigError as exc:
        typer.echo(f"Config error: {exc}", err=True)
        raise typer.Exit(2) from exc
    for warning in loaded.warnings:
        typer.echo(warning, err=True)
    typer.echo(f"Config file: {loaded.path}" + (" (exists)" if loaded.path.exists() else " (not found)"))
    for key in sorted(loaded.values):
        typer.echo(f"{key} = {json.dumps(loaded.values[key])}  [{loaded.sources[key]}]")


@suppress_app.command("add")
def suppress_add(
    check_id: str = typer.Option(..., "--check-id", help="Exact check ID to suppress."),
    reason: str = typer.Option(..., "--reason", help="Why this finding is accepted."),
    expires: str = typer.Option(..., "--expires", help="Expiration date (YYYY-MM-DD, max 365 days)."),
    subject: Optional[str] = typer.Option(None, "--subject", help="Optional subject or glob pattern."),
    target: Optional[str] = typer.Option(None, "--target", help="Optional exact target."),
    suppressions_file: Optional[Path] = typer.Option(None, "--file", help="Path to suppressions.toml."),
) -> None:
    """Add an accepted-risk suppression entry."""
    path = suppressions_file or default_suppressions_path()
    try:
        existing = load_all_suppressions(path)
        raw = {"check_id": check_id, "reason": reason, "expires": expires, "created": date.today().isoformat()}
        if subject is not None:
            raw["subject"] = subject
        if target is not None:
            raw["target"] = target
        entry = validate_entry(raw, index=len(existing) + 1)
        existing.append(entry)
        save_suppressions(existing, path)
    except SuppressionError as exc:
        typer.echo(f"Suppression error: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"Added suppression for {entry.check_id} (expires {entry.expires.isoformat()}) to {path}")


@suppress_app.command("list")
def suppress_list(
    suppressions_file: Optional[Path] = typer.Option(None, "--file", help="Path to suppressions.toml."),
) -> None:
    """List suppressions, marking expired and expiring-soon entries."""
    path = suppressions_file or default_suppressions_path()
    try:
        entries = load_all_suppressions(path)
    except SuppressionError as exc:
        typer.echo(f"Suppression error: {exc}", err=True)
        raise typer.Exit(2) from exc
    warning = writable_warning(path) if path.exists() else None
    if warning:
        typer.echo(warning, err=True)
    if not entries:
        typer.echo(f"No suppressions in {path}")
        return
    today = date.today()
    for idx, entry in enumerate(entries, 1):
        if entry.is_expired(today):
            state = "EXPIRED"
        elif entry.is_expiring_soon(today):
            state = f"EXPIRING SOON ({entry.days_remaining(today)}d)"
        else:
            state = "ACTIVE"
        parts = [f"#{idx}", f"[{state}]", entry.check_id]
        if entry.subject is not None:
            parts.append(f"subject={entry.subject}")
        if entry.target is not None:
            parts.append(f"target={entry.target}")
        parts.append(f"expires={entry.expires.isoformat()}")
        parts.append(f"reason={entry.reason!r}")
        typer.echo(" ".join(parts))


@suppress_app.command("remove")
def suppress_remove(
    index: int = typer.Argument(..., min=1, help="1-based suppression index from 'suppress list'."),
    suppressions_file: Optional[Path] = typer.Option(None, "--file", help="Path to suppressions.toml."),
) -> None:
    """Remove a suppression by its 1-based index."""
    path = suppressions_file or default_suppressions_path()
    try:
        entries = load_all_suppressions(path)
    except SuppressionError as exc:
        typer.echo(f"Suppression error: {exc}", err=True)
        raise typer.Exit(2) from exc
    if index > len(entries):
        typer.echo(f"Suppression index out of range: {index}", err=True)
        raise typer.Exit(2)
    removed = entries.pop(index - 1)
    save_suppressions(entries, path)
    typer.echo(f"Removed suppression #{index} ({removed.check_id}) from {path}")


@suppress_app.command("prune")
def suppress_prune(
    suppressions_file: Optional[Path] = typer.Option(None, "--file", help="Path to suppressions.toml."),
) -> None:
    """Remove all expired suppressions."""
    path = suppressions_file or default_suppressions_path()
    try:
        entries = load_all_suppressions(path)
    except SuppressionError as exc:
        typer.echo(f"Suppression error: {exc}", err=True)
        raise typer.Exit(2) from exc
    today = date.today()
    kept = [entry for entry in entries if not entry.is_expired(today)]
    removed = len(entries) - len(kept)
    save_suppressions(kept, path)
    typer.echo(f"Pruned {removed} expired suppression(s); {len(kept)} remaining in {path}")


@app.callback()
def _startup(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand != "migrate":
        notice = legacy.migration_notice()
        if notice:
            typer.echo(notice, err=True)


@app.command()
def version() -> None:
    """Show the installed version."""
    typer.echo(f"Teskat {__version__}")


@app.command()
def info() -> None:
    """Show the toolkit's purpose and included modules."""
    typer.echo("Teskat — Open Source Security Toolkit\nThink like an attacker. Defend like a professional.\nModules: web_inspector, system_inspector\nScan only systems you own or are authorized to test.")


@modules_app.command("list")
def list_modules(as_json: bool = typer.Option(False, "--json", help="Output module metadata as JSON.")) -> None:
    """List the built-in modules and their scope."""
    if as_json:
        typer.echo(json.dumps([asdict(module) for module in BUILTIN_MODULES], indent=2))
        return
    for module in BUILTIN_MODULES:
        typer.echo(f"{module.name} — {module.description}\n  Target: {module.target}\n  Run: {module.command}")


@modules_app.command("info")
def module_info(name: str = typer.Argument(..., help="Module name from modules list.")) -> None:
    """Show the checks and supported target of a module."""
    module = next((item for item in BUILTIN_MODULES if item.name == name), None)
    if module is None:
        typer.echo(f"Unknown module: {name}. Run 'teskat modules list'.", err=True)
        raise typer.Exit(2)
    typer.echo(f"{module.name}\n{module.description}\nTarget: {module.target}\nRun: {module.command}\nChecks:")
    for check in module.checks:
        typer.echo(f"  - {check}")


def _load_active_suppressions(path: Optional[Path]):
    try:
        active, warnings = load_suppressions(path)
    except SuppressionError as exc:
        typer.echo(f"Suppression error: {exc}", err=True)
        raise typer.Exit(2) from exc
    for warning in warnings:
        typer.echo(warning, err=True)
    return active


def check_exit_status(result: AuditResult, fail_on: Optional[Severity], suppressions: Optional[list] = None) -> None:
    """Prioritize execution errors over a configured severity threshold."""
    if result.errors or any(module.status == "error" for module in result.module_runs):
        raise typer.Exit(3)
    if fail_on is not None:
        active_findings, _ = partition_findings(result.findings, suppressions or [])
        levels = list(Severity)
        threshold = levels.index(fail_on)
        if any(levels.index(item.severity) >= threshold for item in active_findings):
            raise typer.Exit(1)


def display_and_export(result: AuditResult, output: Optional[Path], fail_on: Optional[Severity] = None,
                       output_format: ReportFormat = ReportFormat.TEXT, verbose: bool = False,
                       include_results: bool = False, suppressions: Optional[list] = None,
                       show_suppressed: bool = False) -> None:
    text = render(result, output_format.value, include_results=include_results,
                  suppressions=suppressions, show_suppressed=show_suppressed)
    if text:
        if output_format == ReportFormat.TEXT and sys.stdout.isatty() and "NO_COLOR" not in os.environ:
            text = typer.style(text, fg=typer.colors.GREEN)
        typer.echo(text)
    for error in result.errors:
        typer.echo(f"Error [{error.module}]: {error.message}", err=True)
    for module in result.module_runs:
        if module.status == "error" or verbose:
            typer.echo(f"Module {module.module}: {module.status}" + (f" ({module.error})" if module.error else ""), err=True)
    if output is not None:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            # Reports are sensitive: never follow a symlink, and create new files as 0600.
            safe_files.write_text(output, result.model_dump_json(indent=2) + "\n")
        except safe_files.SymlinkError as exc:
            typer.echo(f"Could not write report: output path must not be a symlink: {output}", err=True)
            raise typer.Exit(3) from exc
        except OSError as exc:
            typer.echo(f"Could not write report: {exc}", err=True)
            raise typer.Exit(3) from exc
    check_exit_status(result, fail_on, suppressions=suppressions)


def save_if_requested(result: AuditResult, db: Optional[Path], no_save: bool, label: Optional[str], quiet: bool) -> None:
    if not no_save:
        if label is not None and (not label.strip() or label.isdecimal()):
            raise typer.BadParameter("Labels must be nonempty and cannot be numeric", param_hint="--label")
        try:
            run_id = save_run(result, db, label)
        except DuplicateLabelError as exc:
            raise typer.BadParameter(str(exc), param_hint="--label") from exc
        except (OSError, sqlite3.Error, ValueError) as exc:
            typer.echo(f"Could not save audit: {exc}", err=True)
            raise typer.Exit(3) from exc
        if not quiet:
            typer.echo(f"Saved run: {run_id}", err=True)


def validate_label(target: str, db: Optional[Path], label: Optional[str]) -> None:
    """Reject duplicate labels before running checks without creating a history file."""
    if label is None:
        return
    if not label.strip() or label.isdecimal():
        raise typer.BadParameter("Labels must be nonempty and cannot be numeric", param_hint="--label")
    path = database_path(db)
    if os.path.islink(path) or os.path.islink(path.parent):
        typer.echo(f"Could not read history: database path must not be a symlink: {path}", err=True)
        raise typer.Exit(3)
    if not path.exists():
        return
    try:
        connection = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)
        try:
            duplicate = connection.execute("SELECT 1 FROM runs WHERE target = ? AND label = ? LIMIT 1",
                                           (normalize_target(target), label)).fetchone()
        finally:
            connection.close()
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(f"Could not read history: {exc}", err=True)
        raise typer.Exit(3) from exc
    if duplicate:
        raise typer.BadParameter(f"Label already used for this target: {label}", param_hint="--label")


def _load_cli_config(config_path: Optional[Path], **cli_overrides):
    try:
        loaded = load_user_config(config_path, cli_overrides=cli_overrides)
    except UserConfigError as exc:
        typer.echo(f"Config error: {exc}", err=True)
        raise typer.Exit(2) from exc
    for warning in loaded.warnings:
        typer.echo(warning, err=True)
    return loaded


@app.command()
def scan(url: str = typer.Argument(..., help="Authorized HTTP(S) URL."),
         profile: Optional[SystemProfile] = typer.Option(None, "--profile", help="Web check profile."),
         follow_redirects: bool = typer.Option(False, "--follow-redirects", help="Follow up to 5 in-scope HTTP(S) redirects."),
         crawl: bool = typer.Option(False, "--crawl", help="Same-origin passive crawl (requires --profile deep)."),
         crawl_max_depth: int = typer.Option(2, "--crawl-max-depth", min=1, max=5, help="Maximum crawl depth."),
         crawl_max_requests: int = typer.Option(10, "--crawl-max-requests", min=1, max=50, help="Maximum crawl requests."),
         crawl_delay: float = typer.Option(0.25, "--crawl-delay", min=0.0, max=5.0, help="Minimum pause between crawl requests."),
         output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
         scope: Optional[Path] = typer.Option(None, "--scope", help=SCOPE_HELP),
         config: Optional[Path] = typer.Option(None, "--config", help="Path to config.toml."),
         suppressions: Optional[Path] = typer.Option(None, "--suppressions", help="Path to suppressions.toml."),
         show_suppressed: bool = typer.Option(False, "--show-suppressed", help="Display suppressed findings."),
         include_results: bool = typer.Option(False, "--include-results", help="Include pass/unknown check_result records in JSONL."),
         db: Optional[Path] = typer.Option(None, "--db", help="SQLite history path."),
         no_save: bool = typer.Option(False, "--no-save", help="Do not save this run."),
         label: Optional[str] = typer.Option(None, "--label", help="Label this run."),
         output_format: ReportFormat = typer.Option(ReportFormat.TEXT, "--format"),
         quiet: bool = typer.Option(False, "--quiet"),
         verbose: bool = typer.Option(False, "--verbose"),
         fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 1 at or above this severity.")) -> None:
    """Inspect a single authorized web URL."""
    if quiet and verbose:
        raise typer.BadParameter("--quiet and --verbose cannot be combined")
    loaded = _load_cli_config(
        config,
        profile=profile.value if profile is not None else None,
        fail_on=fail_on.value if fail_on is not None else None,
        db=str(db) if db is not None else None,
        scope=str(scope) if scope is not None else None,
    )
    eff_profile = loaded.values["profile"]
    eff_fail_on = Severity(loaded.values["fail_on"]) if loaded.values["fail_on"] else None
    eff_db = Path(loaded.values["db"]) if loaded.values["db"] else None
    eff_scope = Path(loaded.values["scope"]) if loaded.values["scope"] else None
    if crawl and eff_profile != "deep":
        raise typer.BadParameter("--crawl requires --profile deep", param_hint="--crawl")
    try:
        target = validate_url(url)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="URL") from exc
    validate_label(target, eff_db, label)
    active_suppressions = _load_active_suppressions(suppressions)
    engine = AuditEngine()
    engine.register(WebSecurityInspector(
        profile=eff_profile,
        follow_redirects=follow_redirects,
        crawl=crawl,
        scope=eff_scope,
        crawl_max_depth=crawl_max_depth,
        crawl_max_requests=crawl_max_requests,
        crawl_delay=crawl_delay,
        cert_warn_days=loaded.values["cert_warn_days"],
        cert_critical_days=loaded.values["cert_critical_days"],
        hsts_min_max_age=loaded.values["hsts_min_max_age"],
    ))
    try:
        result = engine.run(target, scope=eff_scope)
    except ScopeSyntaxError as exc:
        typer.echo(f"Scope syntax error: {exc}", err=True)
        raise typer.Exit(2) from exc
    except ScopeError as exc:
        typer.echo(f"Scope denied: {exc}", err=True)
        raise typer.Exit(4) from exc
    save_if_requested(result, eff_db, no_save, label, quiet)
    display_and_export(result, output, eff_fail_on, output_format, verbose,
                       include_results=include_results, suppressions=active_suppressions,
                       show_suppressed=show_suppressed)


@app.command()
def system(output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the audit as JSON."),
           scope: Optional[Path] = typer.Option(None, "--scope", help=SCOPE_HELP),
           config: Optional[Path] = typer.Option(None, "--config", help="Path to config.toml."),
           suppressions: Optional[Path] = typer.Option(None, "--suppressions", help="Path to suppressions.toml."),
           show_suppressed: bool = typer.Option(False, "--show-suppressed", help="Display suppressed findings."),
           include_results: bool = typer.Option(False, "--include-results", help="Include pass/unknown check_result records in JSONL."),
           root: Optional[Path] = typer.Option(None, "--root", help="Test fixture root; host commands and history saving are disabled."),
           profile: Optional[SystemProfile] = typer.Option(None, "--profile", help="Linux check profile."),
           suid_allowlist: Optional[Path] = typer.Option(None, "--suid-allowlist", help="File of allowed SUID/SGID paths for standard/deep scans."),
           service_allowlist: Optional[Path] = typer.Option(None, "--service-account-allowlist", help="File of exempt service accounts."),
           listener_allowlist: Optional[Path] = typer.Option(None, "--listener-allowlist", help="File of allowed listener ports or processes."),
           walk_max_entries: Optional[int] = typer.Option(None, "--walk-max-entries", min=1, help="Maximum filesystem entries."),
           walk_timeout: Optional[float] = typer.Option(None, "--walk-timeout", min=0.01, help="Maximum traversal time in seconds."),
           exclude_path: Optional[list[Path]] = typer.Option(None, "--exclude-path", help="Absolute path to exclude; repeatable."),
           db: Optional[Path] = typer.Option(None, "--db", help="SQLite history path."),
           no_save: bool = typer.Option(False, "--no-save", help="Do not save this run."),
           label: Optional[str] = typer.Option(None, "--label", help="Label this run."),
           output_format: ReportFormat = typer.Option(ReportFormat.TEXT, "--format"),
           quiet: bool = typer.Option(False, "--quiet"),
           verbose: bool = typer.Option(False, "--verbose"),
           fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 1 at or above this severity.")) -> None:
    """Inspect security settings on this Linux machine."""
    if quiet and verbose:
        raise typer.BadParameter("--quiet and --verbose cannot be combined")
    loaded = _load_cli_config(
        config,
        profile=profile.value if profile is not None else None,
        fail_on=fail_on.value if fail_on is not None else None,
        db=str(db) if db is not None else None,
        scope=str(scope) if scope is not None else None,
        walk_max_entries=walk_max_entries,
        walk_max_seconds=walk_timeout,
    )
    eff_profile = loaded.values["profile"]
    eff_fail_on = Severity(loaded.values["fail_on"]) if loaded.values["fail_on"] else None
    eff_db = Path(loaded.values["db"]) if loaded.values["db"] else None
    eff_scope = Path(loaded.values["scope"]) if loaded.values["scope"] else None
    eff_walk_entries = loaded.values["walk_max_entries"]
    eff_walk_seconds = loaded.values["walk_max_seconds"]
    if root is not None:
        if label is not None:
            raise typer.BadParameter("--label cannot be used with a test root", param_hint="--label")
        no_save = True
        if not quiet:
            typer.echo("Test root: host commands and history saving are disabled.", err=True)
    active_suppressions = _load_active_suppressions(suppressions)
    try:
        inspector = SystemSecurityInspector(root=root, profile=eff_profile, suid_allowlist=suid_allowlist,
                                            service_allowlist=service_allowlist, max_entries=eff_walk_entries,
                                            max_seconds=eff_walk_seconds, exclude_paths=tuple(exclude_path or ()),
                                            listener_allowlist=listener_allowlist,
                                            suid_baseline=tuple(loaded.values["suid_baseline"]),
                                            service_exceptions=tuple(loaded.values["service_shell_exceptions"]),
                                            listener_ports=tuple(loaded.values["allowed_listener_ports"]),
                                            listener_processes=tuple(loaded.values["allowed_listener_processes"]),
                                            pruned_names=tuple(loaded.values["walk_pruned_names"]))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    target = f"test-root:{inspector.root}" if inspector.root is not None else local_host_target()
    validate_label(target, eff_db, label)
    engine = AuditEngine()
    engine.register(inspector)
    try:
        result = engine.run(target, scope=eff_scope)
    except ScopeSyntaxError as exc:
        typer.echo(f"Scope syntax error: {exc}", err=True)
        raise typer.Exit(2) from exc
    except ScopeError as exc:
        typer.echo(f"Scope denied: {exc}", err=True)
        raise typer.Exit(4) from exc
    save_if_requested(result, eff_db, no_save, label, quiet)
    display_and_export(result, output, eff_fail_on, output_format, verbose,
                       include_results=include_results, suppressions=active_suppressions,
                       show_suppressed=show_suppressed)


def load_report(path: Path) -> AuditResult:
    """Read a complete audit without inventing missing report fields."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        required = {"target", "started_at", "completed_at", "findings", "errors"}
        if not isinstance(data, dict) or not required.issubset(data):
            raise ValueError("Missing audit fields")
        return AuditResult.model_validate(data)
    except (OSError, ValueError, ValidationError) as exc:
        typer.echo("Could not read a valid Teskat JSON report.", err=True)
        raise typer.Exit(3) from exc


@app.command()
def report(path: Path = typer.Argument(..., help="Existing Teskat JSON report."),
           severity: Optional[Severity] = typer.Option(None, "--severity", help="Show only findings of this severity."),
           suppressions: Optional[Path] = typer.Option(None, "--suppressions", help="Path to suppressions.toml."),
           show_suppressed: bool = typer.Option(False, "--show-suppressed", help="Display suppressed findings."),
           include_results: bool = typer.Option(False, "--include-results", help="Include pass/unknown check_result records in JSONL."),
           output_format: ReportFormat = typer.Option(ReportFormat.TEXT, "--format"),
           quiet: bool = typer.Option(False, "--quiet"),
           verbose: bool = typer.Option(False, "--verbose"),
           fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Exit 1 at or above this severity.")) -> None:
    """Review a local JSON report without a new scan."""
    result = load_report(path)
    if quiet and verbose:
        raise typer.BadParameter("--quiet and --verbose cannot be combined")
    if severity is not None:
        result = result.model_copy(update={"findings": [item for item in result.findings if item.severity == severity]})
    active_suppressions = _load_active_suppressions(suppressions)
    display_and_export(result, None, fail_on, output_format, verbose,
                       include_results=include_results, suppressions=active_suppressions,
                       show_suppressed=show_suppressed)


@app.command()
def history(target: Optional[str] = typer.Option(None, "--target"),
            limit: int = typer.Option(20, "--limit", min=1, max=1000),
            db: Optional[Path] = typer.Option(None, "--db")) -> None:
    """List saved local runs, most recent first."""
    try:
        rows = read_history(db, target, limit)
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(f"Could not read history: {exc}", err=True)
        raise typer.Exit(3) from exc
    for row in rows:
        typer.echo(f"{row['id']} | {row['started_at']} | {row['target']} | {row['label'] or ''}")


@app.command()
def diff(a: Optional[str] = typer.Argument(None), b: Optional[str] = typer.Argument(None),
         target: Optional[str] = typer.Option(None, "--target"),
         suppressions: Optional[Path] = typer.Option(None, "--suppressions", help="Path to suppressions.toml."),
         output_format: DiffFormat = typer.Option(DiffFormat.TEXT, "--format"),
         fail_on: DiffFailOn = typer.Option(DiffFailOn.NEW, "--fail-on"),
         show_all: bool = typer.Option(False, "--all", help="Also list persistent findings whose severity did not change."),
         db: Optional[Path] = typer.Option(None, "--db")) -> None:
    """Compare two runs of the same target by stable identity."""
    active_suppressions = _load_active_suppressions(suppressions)
    try:
        result = compare(db, a, b, target, suppressions=active_suppressions)
    except ValueError as exc:
        typer.echo(f"Could not compare runs: {exc}", err=True)
        raise typer.Exit(2) from exc
    except (OSError, sqlite3.Error) as exc:
        typer.echo(f"Could not compare runs: {exc}", err=True)
        raise typer.Exit(3) from exc
    if output_format == DiffFormat.JSON:
        typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        typer.echo(f"Target: {result['target']} | Runs: {result['older']['id']} -> {result['newer']['id']}")
        hidden = 0
        for change in result["changes"]:
            # Unchanged persistent findings are noise by default; every other status is always shown.
            if change["status"] == "persistent" and not change["severity_changed"] and not show_all:
                hidden += 1
                continue
            item = change["after"] or change["before"]
            ref = change["after_check"] or change["before_check"]
            suffix = " (severity changed)" if change["severity_changed"] else ""
            subject = sanitize_text(ref["subject"]).replace("\n", " ")
            typer.echo(f"{change['status'].upper()}: {item['title']} [{subject}]{suffix}")
        if hidden:
            typer.echo(f"{hidden} persistent (use --all to list)")
        if result["module_errors"]:
            typer.echo("\nModules with errors:")
            for module in result["module_errors"]:
                typer.echo(f"  - {module['module']}: {module['error'] or 'No error details'}")
    statuses = {change["status"] for change in result["changes"]}
    if statuses.intersection({"new", "regression"}) or (fail_on == DiffFailOn.ANY and "persistent" in statuses):
        raise typer.Exit(1)


if __name__ == "__main__":
    app()


@app.command()
def migrate(dry_run: bool = typer.Option(False, "--dry-run", help="Show what would be moved without changing anything.")) -> None:
    """Move the configuration and history saved under the former name, CyberMirror."""
    plan = legacy.plan_migration()
    create, move_verb = ("Would create", "Would move") if dry_run else ("Create", "Move")
    if not plan.sources:
        typer.echo(f"Nothing to migrate: no {legacy.LEGACY_APP_DIR} directory in "
                   f"{legacy.config_home()} or {legacy.data_home()}.")
        return
    for directory in plan.create_dirs:
        typer.echo(f"{create} directory {directory} (mode 0700)")
    for move in plan.moves:
        typer.echo(f"{move_verb} {move.source} -> {move.destination}")
    for path in plan.leftovers:
        typer.echo(f"Not migrated, left in place: {path}")
    for problem in plan.problems:
        typer.echo(f"Error: {problem}", err=True)
    if plan.problems:
        typer.echo("Nothing has been changed.", err=True)
        raise typer.Exit(3)
    if not plan.moves:
        typer.echo("Nothing to migrate.")
        return
    if dry_run:
        typer.echo("Dry run: nothing has been changed. Run without --dry-run to apply it.")
        return
    try:
        removed = legacy.run_migration(plan)
    except (OSError, legacy.MigrationError) as exc:
        typer.echo(f"Migration stopped: {exc}", err=True)
        raise typer.Exit(3) from exc
    for directory in removed:
        typer.echo(f"Removed empty directory {directory}")
    typer.echo(f"Migrated {len(plan.moves)} file(s).")
