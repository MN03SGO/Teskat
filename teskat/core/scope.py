"""Fail-closed authorization boundaries for remote audit targets."""
import ipaddress
import os
from pathlib import Path
from urllib.parse import urlsplit

from cybermirror.core import safe_files
from cybermirror.core.models import local_host_target


class ScopeError(ValueError):
    """The requested target is outside the configured authorization scope."""


class ScopeSyntaxError(ScopeError):
    """A scope file contains a syntactically invalid entry."""


SCOPE_HELP = (
    "Authorized scope file; loopback targets are exempt. "
    "Accepted entry formats: URL (http://host:port/path), host:port, hostname, IP, or CIDR."
)


def default_scope_path() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config").expanduser()
    return base / "cybermirror" / "scope.txt"


def parse_url(value: str):
    if not value or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ScopeError("Invalid target URL")
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ScopeError("Invalid target URL") from exc
    if (parts.scheme.lower() not in ("http", "https") or not host or parts.username is not None
            or parts.password is not None or parts.query or parts.fragment or "\\" in value
            or "%" in parts.netloc or "%" in parts.path or any(p in (".", "..") for p in parts.path.split("/"))):
        raise ScopeError("Invalid target URL or unsafe path")
    try:
        hostname = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise ScopeError("Invalid hostname") from exc
    return parts.scheme.lower(), hostname, port if port is not None else (443 if parts.scheme.lower() == "https" else 80), parts.path.rstrip("/")


def _invalid_entry(number: int, entry: str) -> ScopeSyntaxError:
    return ScopeSyntaxError(
        f"invalid scope entry on line {number}: {entry}; "
        "expected a URL like http://host:port, a hostname, an IP or a CIDR"
    )


def _parse_host_port(entry: str, number: int) -> tuple[str, int]:
    if entry.startswith("["):
        host_part, sep, rest = entry[1:].partition("]")
        if not sep or not rest.startswith(":") or not rest[1:].isdecimal():
            raise _invalid_entry(number, entry)
        port = int(rest[1:])
        try:
            addr = ipaddress.ip_address(host_part)
        except ValueError:
            raise _invalid_entry(number, entry) from None
        if not 1 <= port <= 65535:
            raise _invalid_entry(number, entry)
        return str(addr).lower(), port
    host_part, sep, port_part = entry.rpartition(":")
    if not sep or not host_part or not port_part.isdecimal():
        raise _invalid_entry(number, entry)
    port = int(port_part)
    if not 1 <= port <= 65535 or any(c in host_part for c in "/:@?[]\\%") or any(c.isspace() for c in host_part):
        raise _invalid_entry(number, entry)
    try:
        normalized_host = host_part.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        raise _invalid_entry(number, entry) from None
    if not normalized_host:
        raise _invalid_entry(number, entry)
    return normalized_host, port


def check_scope(target: str, path: Path | None = None) -> None:
    """Allow localhost or targets matching an explicit host, host:port, URL base, or literal IP network."""
    if target in ("localhost", local_host_target()):
        return
    scheme, host, port, url_path = parse_url(target)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if host == "localhost" or (address is not None and address.is_loopback):
        return
    scope_path = path if path is not None else default_scope_path()
    try:
        lines = safe_files.read_text(scope_path).splitlines()
    except safe_files.SymlinkError as exc:
        raise ScopeError(f"Scope file must not be a symbolic link: {scope_path}") from exc
    except (OSError, UnicodeError) as exc:
        raise ScopeError(f"Cannot read scope file: {scope_path}") from exc
    allowed = False
    for number, raw in enumerate(lines, 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        if "://" in entry:
            try:
                base_scheme, base_host, base_port, base_path = parse_url(entry)
            except ScopeError as exc:
                raise _invalid_entry(number, entry) from exc
            if ((scheme, host, port) == (base_scheme, base_host, base_port)
                    and (not base_path or url_path == base_path or url_path.startswith(base_path + "/"))):
                allowed = True
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            if ":" in entry:
                allowed_host, allowed_port = _parse_host_port(entry, number)
                allowed |= host == allowed_host and port == allowed_port
                continue
            if any(c in entry for c in "/:@?[]\\%") or any(c.isspace() for c in entry):
                raise _invalid_entry(number, entry) from None
            try:
                allowed_host = entry.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError as exc:
                raise _invalid_entry(number, entry) from exc
            if not allowed_host:
                raise _invalid_entry(number, entry)
            allowed |= host == allowed_host
        else:
            allowed |= address is not None and address in network
    if not allowed:
        raise ScopeError(f"Target is outside authorized scope: {target}")
