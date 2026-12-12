"""Compatibility with CyberMirror, the name Teskat had before 0.3.0.

Everything that still knows the old name lives in this module, so that it can be removed in one place:
deprecated CYBERMIRROR_* environment variables, and moving the old configuration and history to the
new locations (`teskat migrate`). Finding identities never contained the product name, so the moved
history keeps working as it is.
"""
from dataclasses import dataclass, field
import errno
import os
from pathlib import Path
import shutil
import stat
import sys

ENV_PREFIX = "TESKAT_"
LEGACY_ENV_PREFIX = "CYBERMIRROR_"
APP_DIR = "teskat"
LEGACY_APP_DIR = "cybermirror"
DB_NAME = "teskat.db"
LEGACY_DB_NAME = "cybermirror.db"
CONFIG_FILES = ("config.toml", "suppressions.toml", "scope.txt")
SQLITE_SIDECARS = ("-journal", "-wal", "-shm")
MIGRATE_COMMAND = "teskat migrate"

_warned: set[str] = set()


class MigrationError(RuntimeError):
    """The migration cannot be done safely; nothing has been changed."""


def lookup_env(name: str) -> tuple[str | None, str]:
    """Return (value, variable used) for a TESKAT_* variable, falling back to its CYBERMIRROR_* name.

    The deprecated name is only read when the new one is not defined at all, and it warns once per process.
    """
    if not name.startswith(ENV_PREFIX):
        raise ValueError(f"Not a {ENV_PREFIX}* variable: {name}")
    value = os.environ.get(name)
    if value is not None:
        return value, name
    legacy_name = LEGACY_ENV_PREFIX + name[len(ENV_PREFIX):]
    legacy_value = os.environ.get(legacy_name)
    if legacy_value is None or legacy_value == "":
        return None, name
    if legacy_name not in _warned:
        _warned.add(legacy_name)
        print(f"Warning: {legacy_name} is deprecated and will be removed in a future version; "
              f"rename it to {name}.", file=sys.stderr)
    return legacy_value, legacy_name


def getenv(name: str) -> str | None:
    return lookup_env(name)[0]


def config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config").expanduser()


def data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share").expanduser()


def migration_notice() -> str | None:
    """Warn when only the old directories exist, with the exact command that moves them."""
    old = [path for path in (config_home() / LEGACY_APP_DIR, data_home() / LEGACY_APP_DIR) if os.path.lexists(path)]
    new = (config_home() / APP_DIR, data_home() / APP_DIR)
    if not old or any(os.path.lexists(path) for path in new):
        return None
    return (f"Warning: Teskat was called CyberMirror before 0.3.0 and found its old data in {' and '.join(map(str, old))}, "
            f"which is no longer read. Move it with: {MIGRATE_COMMAND}  (preview: {MIGRATE_COMMAND} --dry-run). "
            "Do it before the next scan: a scan creates a new, empty history, and the migration never overwrites it.")


@dataclass
class Move:
    source: Path
    destination: Path


@dataclass
class MigrationPlan:
    sources: list[Path] = field(default_factory=list)
    create_dirs: list[Path] = field(default_factory=list)
    moves: list[Move] = field(default_factory=list)
    leftovers: list[Path] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.moves and not self.problems


def _is_regular(path: Path) -> bool:
    return stat.S_ISREG(os.lstat(path).st_mode)


def plan_migration() -> MigrationPlan:
    """Inspect the old and new locations without changing anything."""
    plan = MigrationPlan()
    database = {LEGACY_DB_NAME: DB_NAME}
    groups = (
        (config_home() / LEGACY_APP_DIR, config_home() / APP_DIR, {name: name for name in CONFIG_FILES}, ()),
        (data_home() / LEGACY_APP_DIR, data_home() / APP_DIR, database,
         tuple(LEGACY_DB_NAME + suffix for suffix in SQLITE_SIDECARS)),
    )
    for old_dir, new_dir, names, blockers in groups:
        if not os.path.lexists(old_dir):
            continue
        plan.sources.append(old_dir)
        if old_dir.is_symlink():
            plan.problems.append(f"Refusing to migrate a symbolic link: {old_dir}")
            continue
        if not old_dir.is_dir():
            plan.problems.append(f"Not a directory: {old_dir}")
            continue
        if new_dir.is_symlink():
            plan.problems.append(f"Refusing to migrate into a symbolic link: {new_dir}")
            continue
        if os.path.lexists(new_dir) and not new_dir.is_dir():
            plan.problems.append(f"Destination exists and is not a directory: {new_dir}")
            continue
        for blocker in blockers:
            if os.path.lexists(old_dir / blocker):
                plan.problems.append(f"SQLite journal found, the database may be in use or was not closed cleanly: "
                                     f"{old_dir / blocker}; close any running scan, open the history once with "
                                     "the old version and retry")
        moves = []
        for old_name, new_name in names.items():
            source, destination = old_dir / old_name, new_dir / new_name
            if not os.path.lexists(source):
                continue
            if source.is_symlink():
                plan.problems.append(f"Refusing to migrate a symbolic link: {source}")
            elif not _is_regular(source):
                plan.problems.append(f"Not a regular file: {source}")
            elif os.path.lexists(destination):
                plan.problems.append(f"Destination already exists and will not be overwritten: {destination}; "
                                     f"move it aside or merge it by hand, then retry")
            else:
                moves.append(Move(source, destination))
        if moves and not new_dir.exists():
            plan.create_dirs.append(new_dir)
        plan.moves.extend(moves)
        plan.leftovers.extend(sorted(path for path in old_dir.iterdir()
                                     if path.name not in names and path.name not in blockers))
    return plan


def _copy_exclusive(source: Path, destination: Path) -> None:
    """Copy without following symlinks or replacing anything, keeping the mode and timestamps."""
    mode = stat.S_IMODE(os.lstat(source).st_mode)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    out_fd = os.open(destination, flags, 0o600)
    try:
        in_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(in_fd, "rb") as src, os.fdopen(out_fd, "wb", closefd=False) as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(out_fd)
        os.fchmod(out_fd, mode)
        os.close(out_fd)
        shutil.copystat(source, destination, follow_symlinks=False)
    except BaseException:
        try:
            os.close(out_fd)
        except OSError:
            pass
        destination.unlink(missing_ok=True)
        raise


def _move_no_overwrite(source: Path, destination: Path) -> None:
    """Hard-link then unlink, so an existing destination is never replaced (unlike os.rename)."""
    try:
        os.link(source, destination, follow_symlinks=False)
    except OSError as exc:
        if exc.errno == errno.EEXIST:
            raise MigrationError(f"Destination appeared during the migration, not overwritten: {destination}") from exc
        if exc.errno not in (errno.EXDEV, errno.EPERM, errno.EMLINK, errno.EOPNOTSUPP):
            raise
        _copy_exclusive(source, destination)
    os.unlink(source)


def run_migration(plan: MigrationPlan) -> list[Path]:
    """Apply a plan with no problems. Returns the old directories that were removed because they ended empty."""
    if plan.problems:
        raise MigrationError("The migration has problems; nothing has been changed")
    for directory in plan.create_dirs:
        directory.mkdir(mode=0o700, exist_ok=False)
        os.chmod(directory, 0o700)
    for move in plan.moves:
        _move_no_overwrite(move.source, move.destination)
    removed = []
    for old_dir in plan.sources:
        try:
            old_dir.rmdir()
        except OSError:
            continue
        removed.append(old_dir)
    return removed
