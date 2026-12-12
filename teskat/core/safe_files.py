"""File access that never follows a symbolic link in the final path component."""
import errno
import os
from pathlib import Path
import stat

MAX_TEXT_BYTES = 1024 * 1024


class SymlinkError(OSError):
    """A path that must be a regular file is a symbolic link."""


def is_symlink(path: Path) -> bool:
    return os.path.islink(path)


def exists(path: Path) -> bool:
    """Like Path.exists() but true for dangling symlinks, so they are rejected instead of ignored."""
    return os.path.lexists(path)


def _open_nofollow(path: Path, flags: int, mode: int = 0o600) -> int:
    try:
        return os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SymlinkError(errno.ELOOP, "must not be a symbolic link", str(path)) from exc
        raise


def read_text(path: Path, max_bytes: int = MAX_TEXT_BYTES) -> str:
    """Read a UTF-8 regular file without following a symlink."""
    fd = _open_nofollow(Path(path), os.O_RDONLY)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError(errno.EINVAL, "must be a regular file", str(path))
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OSError(errno.EFBIG, f"file is larger than {max_bytes} bytes", str(path))
    return data.decode("utf-8")


def write_text(path: Path, content: str, mode: int = 0o600) -> None:
    """Write a regular file without following a symlink; new files get `mode`, existing files keep theirs."""
    fd = _open_nofollow(Path(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError(errno.EINVAL, "must be a regular file", str(path))
        stream.write(content)
