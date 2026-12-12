"""Accepted-risk suppressions stored in suppressions.toml."""
from dataclasses import dataclass
from datetime import date
from fnmatch import fnmatchcase
import os
from pathlib import Path
import stat
import tomllib

from cybermirror.core import safe_files
from cybermirror.core.models import Finding

MAX_SUPPRESSION_DAYS = 365
EXPIRING_SOON_DAYS = 30
ALLOWED_FIELDS = frozenset({"check_id", "subject", "target", "reason", "expires", "created"})


class SuppressionError(ValueError):
    """Invalid suppression file or entry."""


@dataclass(frozen=True)
class Suppression:
    check_id: str
    reason: str
    expires: date
    created: date
    subject: str | None = None
    target: str | None = None

    def is_expired(self, today: date | None = None) -> bool:
        ref = today or date.today()
        return self.expires < ref

    def days_remaining(self, today: date | None = None) -> int:
        ref = today or date.today()
        return (self.expires - ref).days

    def is_expiring_soon(self, today: date | None = None) -> bool:
        remaining = self.days_remaining(today)
        return 0 <= remaining <= EXPIRING_SOON_DAYS

    def matches(self, check_id: str, subject: str, target: str) -> bool:
        if check_id != self.check_id:
            return False
        if self.subject is not None and not fnmatchcase(subject, self.subject):
            return False
        if self.target is not None and target != self.target:
            return False
        return True

    def to_dict(self) -> dict[str, str]:
        data = {
            "check_id": self.check_id,
            "reason": self.reason,
            "expires": self.expires.isoformat(),
            "created": self.created.isoformat(),
        }
        if self.subject is not None:
            data["subject"] = self.subject
        if self.target is not None:
            data["target"] = self.target
        return data


def writable_warning(path: Path, mode: int | None = None) -> str | None:
    """Explain why a suppressions file that others can modify is ignored."""
    if mode is None:
        try:
            mode = path.stat().st_mode
        except OSError:
            return None
    if not mode & (stat.S_IWGRP | stat.S_IWOTH):
        return None
    return (f"Warning: suppressions file is group- or world-writable ({oct(stat.S_IMODE(mode))}) "
            f"and will NOT be applied, because other users could hide findings with it: {path}; "
            f"run chmod go-w {path}")


def default_suppressions_path() -> Path:
    override = os.environ.get("CYBERMIRROR_SUPPRESSIONS")
    if override:
        return Path(override).expanduser()
    base = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")).expanduser()
    return base / "cybermirror" / "suppressions.toml"


def _parse_iso_date(value: object, field_name: str, index: int) -> date:
    if not isinstance(value, str):
        raise SuppressionError(f"Suppression #{index}: '{field_name}' must be an ISO date string (YYYY-MM-DD)")
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise SuppressionError(f"Suppression #{index}: invalid ISO date for '{field_name}': {value}") from exc


def validate_entry(raw: dict, index: int = 1, today: date | None = None) -> Suppression:
    if not isinstance(raw, dict):
        raise SuppressionError(f"Suppression #{index}: expected a TOML table")
    unknown = set(raw) - ALLOWED_FIELDS
    if unknown:
        raise SuppressionError(f"Suppression #{index}: unknown field(s): {', '.join(sorted(unknown))}")
    check_id = raw.get("check_id")
    if not isinstance(check_id, str) or not check_id.strip():
        raise SuppressionError(f"Suppression #{index}: 'check_id' is required")
    check_id = check_id.strip()
    if check_id == "*" or set(check_id) <= {"*", "?", "."}:
        raise SuppressionError(f"Suppression #{index}: 'check_id' cannot be a wildcard")
    if "*" in check_id or "?" in check_id:
        raise SuppressionError(f"Suppression #{index}: 'check_id' must be an exact check ID (no wildcards)")
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise SuppressionError(f"Suppression #{index}: 'reason' is required")
    reason = reason.strip()
    if "expires" not in raw:
        raise SuppressionError(f"Suppression #{index}: 'expires' is required")
    expires = _parse_iso_date(raw["expires"], "expires", index)
    created = _parse_iso_date(raw["created"], "created", index) if "created" in raw else (today or date.today())
    if expires < created:
        raise SuppressionError(f"Suppression #{index}: 'expires' cannot be earlier than 'created'")
    if (expires - created).days > MAX_SUPPRESSION_DAYS:
        raise SuppressionError(f"Suppression #{index}: 'expires' cannot be more than {MAX_SUPPRESSION_DAYS} days after 'created'")
    subject = raw.get("subject")
    if subject is not None:
        if not isinstance(subject, str) or not subject.strip():
            raise SuppressionError(f"Suppression #{index}: 'subject' must be a non-empty string")
        subject = subject.strip()
    target = raw.get("target")
    if target is not None:
        if not isinstance(target, str) or not target.strip():
            raise SuppressionError(f"Suppression #{index}: 'target' must be a non-empty string")
        target = target.strip()
    return Suppression(check_id=check_id, reason=reason, expires=expires, created=created, subject=subject, target=target)


def load_suppressions(path: Path | None = None, today: date | None = None) -> tuple[list[Suppression], list[str]]:
    """Return (active_suppressions, warning_messages)."""
    sup_path = path if path is not None else default_suppressions_path()
    if not safe_files.exists(sup_path):
        return [], []
    if safe_files.is_symlink(sup_path):
        raise SuppressionError(f"Suppressions file must not be a symbolic link: {sup_path}")
    try:
        mode = sup_path.stat().st_mode
    except OSError:
        mode = 0
    warning = writable_warning(sup_path, mode)
    if warning:
        return [], [warning]
    try:
        text = safe_files.read_text(sup_path)
    except (OSError, UnicodeError) as exc:
        raise SuppressionError(f"Cannot read suppressions file {sup_path}: {exc}") from exc
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise SuppressionError(f"Invalid TOML in {sup_path}: {exc}") from exc
    extra_top = set(data) - {"suppressions"}
    if extra_top:
        raise SuppressionError(f"Unknown top-level key(s) in {sup_path}: {', '.join(sorted(extra_top))}")
    entries = data.get("suppressions", [])
    if not isinstance(entries, list):
        raise SuppressionError(f"'suppressions' in {sup_path} must be an array of tables ([[suppressions]])")
    active: list[Suppression] = []
    warnings: list[str] = []
    ref = today or date.today()
    for idx, raw in enumerate(entries, 1):
        entry = validate_entry(raw, index=idx, today=ref)
        if entry.is_expired(ref):
            warnings.append(
                f"Warning: suppression #{idx} for {entry.check_id}"
                + (f" ({entry.subject})" if entry.subject else "")
                + f" expired on {entry.expires.isoformat()} and is no longer applied"
            )
        else:
            active.append(entry)
    return active, warnings


def load_all_suppressions(path: Path | None = None, today: date | None = None) -> list[Suppression]:
    """Load both active and expired suppressions for management commands."""
    sup_path = path if path is not None else default_suppressions_path()
    if not safe_files.exists(sup_path):
        return []
    try:
        text = safe_files.read_text(sup_path)
        data = tomllib.loads(text)
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise SuppressionError(f"Cannot read suppressions file {sup_path}: {exc}") from exc
    extra_top = set(data) - {"suppressions"}
    if extra_top:
        raise SuppressionError(f"Unknown top-level key(s) in {sup_path}: {', '.join(sorted(extra_top))}")
    entries = data.get("suppressions", [])
    if not isinstance(entries, list):
        raise SuppressionError(f"'suppressions' in {sup_path} must be an array of tables ([[suppressions]])")
    ref = today or date.today()
    return [validate_entry(raw, index=idx, today=ref) for idx, raw in enumerate(entries, 1)]


def _toml_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


def save_suppressions(entries: list[Suppression], path: Path | None = None) -> Path:
    sup_path = path if path is not None else default_suppressions_path()
    sup_path.parent.mkdir(parents=True, exist_ok=True)
    blocks = []
    for entry in entries:
        lines = [
            "[[suppressions]]",
            f'check_id = "{_toml_escape(entry.check_id)}"',
        ]
        if entry.subject is not None:
            lines.append(f'subject = "{_toml_escape(entry.subject)}"')
        if entry.target is not None:
            lines.append(f'target = "{_toml_escape(entry.target)}"')
        lines.append(f'reason = "{_toml_escape(entry.reason)}"')
        lines.append(f'expires = "{entry.expires.isoformat()}"')
        lines.append(f'created = "{entry.created.isoformat()}"')
        blocks.append("\n".join(lines))
    content = "\n\n".join(blocks) + ("\n" if blocks else "")
    # New files are private so a permissive umask cannot make them ignored; existing modes are kept.
    try:
        safe_files.write_text(sup_path, content)
    except OSError as exc:
        raise SuppressionError(f"Cannot write suppressions file {sup_path}: {exc}") from exc
    return sup_path


def find_suppression(finding: Finding, suppressions: list[Suppression]) -> Suppression | None:
    for entry in suppressions:
        if entry.matches(finding.check_id, finding.subject, finding.target):
            return entry
    return None


def partition_findings(findings: list[Finding], suppressions: list[Suppression]) -> tuple[list[Finding], list[tuple[Finding, Suppression]]]:
    active: list[Finding] = []
    suppressed: list[tuple[Finding, Suppression]] = []
    for finding in findings:
        match = find_suppression(finding, suppressions)
        if match is not None:
            suppressed.append((finding, match))
        else:
            active.append(finding)
    return active, suppressed

