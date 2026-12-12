"""Private local SQLite audit history."""
import errno
import json
import os
from pathlib import Path
import sqlite3
import stat

from teskat import __version__
from teskat.core import legacy
from teskat.core.models import AuditResult, CheckResult, check_fingerprint, fingerprint, normalize_target


# 1: legacy runs with one aggregated result per check; 2: one result per subject (granular).
LEGACY_RESULT_FORMAT = 1
RESULT_FORMAT = 2
SCHEMA_VERSION = 5


class UnsafeStoragePath(PermissionError):
    """The database path could expose or redirect the history (symlink, foreign owner, shared directory)."""


class DuplicateLabelError(ValueError):
    """A label is already assigned to this target."""


def database_path(path: Path | None = None) -> Path:
    if path is not None:
        return path.expanduser()
    override = legacy.getenv("TESKAT_DB")
    if override:
        return Path(override).expanduser()
    return default_data_dir() / "teskat.db"


def default_data_dir() -> Path:
    data = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share").expanduser()
    return data / "teskat"


SCHEMA = """
CREATE TABLE runs (
 id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT,
 target TEXT NOT NULL, tool_ver TEXT NOT NULL, label TEXT
);
CREATE TABLE module_runs (
 run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
 module TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('ok','error','skipped')),
 error TEXT, PRIMARY KEY (run_id, module)
);
CREATE TABLE findings (
 id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
 fingerprint TEXT NOT NULL, module TEXT NOT NULL, check_id TEXT NOT NULL,
 subject TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, data TEXT NOT NULL,
 schema_ver INTEGER NOT NULL DEFAULT 1, UNIQUE (run_id, fingerprint)
);
CREATE INDEX idx_findings_fp ON findings(fingerprint);
"""


CHECK_SCHEMA = """
CREATE TABLE check_results (
 run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
 fingerprint TEXT NOT NULL, module TEXT NOT NULL, check_id TEXT NOT NULL,
 subject TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pass','fail','unknown')),
 detail TEXT NOT NULL DEFAULT '', PRIMARY KEY (run_id, fingerprint)
);
"""


def migrate_checks(db: sqlite3.Connection) -> None:
    """Backfill only statuses explicitly supported by old evidence; preserve old findings."""
    rows = db.execute("""SELECT f.run_id, f.module, f.check_id, f.subject, f.severity, r.target
                         FROM findings f JOIN runs r ON r.id = f.run_id ORDER BY f.id""").fetchall()
    mapping = {
        "sys.permissions_checked": ("sys.unsafe_permissions", "pass"),
        "sys.permissions_unavailable": ("sys.unsafe_permissions", "unknown"),
        "sys.services_unavailable": ("sys.services_inventoried", "unknown"),
        "sys.updates_unavailable": ("sys.package_updates", "unknown"),
        "web.http_failed": ("web.http_response", "unknown"),
        "web.http_response": ("web.http_response", "pass"),
        "sys.services_inventoried": ("sys.services_inventoried", "pass"),
    }
    for run_id, module, old_id, subject, severity, target in rows:
        if old_id == "web.tls_verified":
            entries = [("web.tls_invalid", "pass"), ("web.tls_expiring", "pass")]
        elif old_id == "web.tls_unavailable":
            entries = [("web.tls_invalid", "unknown"), ("web.tls_expiring", "unknown")]
        elif old_id in mapping:
            entries = [mapping[old_id]]
        elif old_id == "sys.package_updates" and severity == "informational":
            entries = [(old_id, "pass")]
        elif severity != "informational":
            entries = [(old_id, "fail")]
        else:
            continue
        for check_id, status in entries:
            fp = check_fingerprint(module, check_id, target, subject)
            db.execute("INSERT OR IGNORE INTO check_results VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (run_id, fp, module, check_id, subject, status, "Imported from version 1"))


def _prepare_directory(directory: Path) -> None:
    """Keep the data directory private: 0700 when it is ours, never writable by others otherwise."""
    if os.path.islink(directory):
        raise UnsafeStoragePath(f"Database directory must not be a symlink: {directory}")
    created = not directory.exists()
    if created:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.stat()
    if not stat.S_ISDIR(info.st_mode):
        raise UnsafeStoragePath(f"Database directory is not a directory: {directory}")
    if created or directory == default_data_dir():
        if info.st_uid != os.geteuid():
            raise UnsafeStoragePath(f"Database directory is owned by another user: {directory}")
        os.chmod(directory, 0o700)
    elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not info.st_mode & stat.S_ISVTX:
        # Another user could replace the database with a symlink between the checks and the open.
        raise UnsafeStoragePath(f"Database directory is writable by other users: {directory}")


def _prepare_file(path: Path) -> None:
    """Create or reopen the database without following symlinks and force mode 0600."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafeStoragePath(f"Database path must not be a symlink: {path}") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafeStoragePath(f"Database path is not a regular file: {path}")
        if info.st_uid != os.geteuid():
            raise UnsafeStoragePath(f"Database file is owned by another user: {path}")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def connect(path: Path | None = None) -> sqlite3.Connection:
    path = database_path(path)
    _prepare_directory(path.parent)
    _prepare_file(path)
    db = sqlite3.connect(path)
    try:
        db.execute("PRAGMA foreign_keys = ON")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            db.executescript("BEGIN;\n" + SCHEMA + "\nPRAGMA user_version = 1;\nCOMMIT;")
            version = 1
        if version == 1:
            # execute(), unlike executescript(), keeps the backfill and schema in one transaction.
            with db:
                db.execute("BEGIN IMMEDIATE")
                current_version = db.execute("PRAGMA user_version").fetchone()[0]
                if current_version == 1:
                    db.execute(CHECK_SCHEMA)
                    migrate_checks(db)
                    db.execute("PRAGMA user_version = 2")
                elif current_version != 2:
                    if current_version not in (3, 4, 5):
                        raise ValueError(f"Unsupported database version: {current_version}")
                version = current_version if current_version in (3, 4, 5) else 2
        if version == 2:
            with db:
                db.execute("BEGIN IMMEDIATE")
                current_version = db.execute("PRAGMA user_version").fetchone()[0]
                if current_version == 2:
                    db.execute("ALTER TABLE runs ADD COLUMN test_root TEXT")
                    db.execute("PRAGMA user_version = 3")
                elif current_version not in (3, 4, 5):
                    raise ValueError(f"Unsupported database version: {current_version}")
                version = current_version if current_version in (4, 5) else 3
        if version == 3:
            with db:
                db.execute("BEGIN IMMEDIATE")
                current_version = db.execute("PRAGMA user_version").fetchone()[0]
                if current_version == 3:
                    db.execute("ALTER TABLE check_results ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}'")
                    db.execute("PRAGMA user_version = 4")
                elif current_version not in (4, 5):
                    raise ValueError(f"Unsupported database version: {current_version}")
                version = current_version if current_version == 5 else 4
        if version == 4:
            with db:
                db.execute("BEGIN IMMEDIATE")
                current_version = db.execute("PRAGMA user_version").fetchone()[0]
                if current_version == 4:
                    # Existing runs keep their rows untouched and are marked as aggregated.
                    db.execute(f"ALTER TABLE runs ADD COLUMN result_format INTEGER NOT NULL DEFAULT {LEGACY_RESULT_FORMAT}")
                    db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                elif current_version != 5:
                    raise ValueError(f"Unsupported database version: {current_version}")
        elif version != 5:
            raise ValueError(f"Unsupported database version: {version}")
        db.row_factory = sqlite3.Row
        return db
    except Exception:
        db.close()
        raise


def save_run(result: AuditResult, path: Path | None = None, label: str | None = None) -> int:
    db = connect(path)
    try:
        with db:
            # Serialize the check and insert so concurrent scans cannot reuse a label.
            db.execute("BEGIN IMMEDIATE")
            target = normalize_target(result.target)
            if label is not None and db.execute(
                "SELECT 1 FROM runs WHERE target = ? AND label = ? LIMIT 1", (target, label)
            ).fetchone():
                raise DuplicateLabelError(f"Label already used for this target: {label}")
            cursor = db.execute(
                "INSERT INTO runs(started_at, finished_at, target, tool_ver, label, test_root, result_format)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (result.started_at.isoformat(), result.completed_at.isoformat(), target, __version__, label,
                 result.test_root, RESULT_FORMAT),
            )
            run_id = cursor.lastrowid
            for module in result.module_runs:
                db.execute("INSERT INTO module_runs VALUES (?, ?, ?, ?)",
                           (run_id, module.module, module.status, module.error))
            findings = list(result.findings)
            check_by_identity = {(c.module, c.check_id, c.subject): c for c in result.check_results}
            for item in findings:
                if normalize_target(item.target) != target:
                    raise ValueError("Finding target does not match the run")
                existing = check_by_identity.get((item.module, item.check_id, item.subject))
                if existing and (existing.status != "fail" or existing.finding != item):
                    raise ValueError("Finding conflicts with its check result")
            present = {(item.module, item.check_id, item.subject) for item in findings}
            for checked in result.check_results:
                if checked.finding and normalize_target(checked.finding.target) != target:
                    raise ValueError("Finding target does not match the run")
                if checked.finding and (checked.module, checked.check_id, checked.subject) not in present:
                    findings.append(checked.finding)
                    present.add((checked.module, checked.check_id, checked.subject))
            for item in findings:
                data = json.dumps({"description": item.description, "evidence": item.evidence,
                                   "remediation": item.remediation, "confidence": item.confidence,
                                   "verify": item.verify, "references": item.references, "note": item.note}, ensure_ascii=False)
                db.execute("""INSERT INTO findings(run_id, fingerprint, module, check_id, subject, severity,
                               title, data, schema_ver) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                           (run_id, fingerprint(item), item.module, item.check_id, item.subject,
                            item.severity.value, item.title, data, item.schema_version))
            checks = list(result.check_results)
            # Reports created by older callers can contain findings without check results.
            known = {(c.module, c.check_id, c.subject) for c in checks}
            for item in findings:
                if (item.module, item.check_id, item.subject) not in known:
                    checks.append(CheckResult(module=item.module, check_id=item.check_id, subject=item.subject,
                                              status="fail", finding=item))
            for item in checks:
                fp = check_fingerprint(item.module, item.check_id, result.target, item.subject)
                metadata = json.dumps({"severity": item.severity.value, "confidence": item.confidence,
                                       "evidence": item.evidence, "remediation": item.remediation,
                                       "verify": item.verify, "references": item.references}, ensure_ascii=False)
                db.execute("""INSERT INTO check_results(run_id, fingerprint, module, check_id, subject, status, detail, metadata)
                              VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                           (run_id, fp, item.module, item.check_id, item.subject, item.status, item.detail, metadata))
        return run_id
    finally:
        db.close()
