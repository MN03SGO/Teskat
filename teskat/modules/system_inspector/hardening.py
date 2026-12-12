"""Read-only Linux hardening checks. Each rule returns pass, fail or unknown."""
from dataclasses import dataclass, field, replace
from collections import deque
import configparser
from functools import cached_property
from fnmatch import fnmatchcase
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import time

from cybermirror.core.checks import CheckSpec, check
from cybermirror.core.models import OVERFLOW_SUFFIX

MODULE = "system_inspector"
CIS = ("CIS Distribution Independent Linux Benchmark",)
SSH_REF = ("CIS Distribution Independent Linux Benchmark", "https://www.openssh.com/manual.html")
KERNEL_REF = ("CIS Distribution Independent Linux Benchmark", "https://docs.kernel.org/admin-guide/sysctl/")
DEFAULT_SUID = frozenset({
    "/usr/bin/passwd", "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/mount", "/usr/bin/umount",
    "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/gpasswd", "/usr/bin/newgrp",
    "/usr/bin/pkexec", "/usr/sbin/unix_chkpwd", "/usr/bin/crontab", "/usr/bin/chage",
    "/usr/bin/expiry", "/usr/bin/ssh-agent", "/usr/bin/dotlockfile", "/usr/bin/fusermount3",
    "/usr/lib/polkit-1/polkit-agent-helper-1", "/usr/lib/xorg/Xorg.wrap",
    "/usr/lib/openssh/ssh-keysign", "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
})
# Part of the default baseline only when dpkg confirms a package owns the file; an unowned or
# unverifiable copy is still reported. VirtualBox helpers are deliberately not listed (stay low).
PACKAGED_SUID_BASELINE = (
    "/opt/*/chrome-sandbox",
    "/usr/share/*/chrome-sandbox",
    "/usr/*/nvidia-modprobe",
    "/usr/*/spice-client-glib-usb-acl-helper",
)
DEFAULT_SERVICE_ACCOUNTS = frozenset({"postgres", "sync", "shutdown", "halt"})
NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "9p", "ceph", "glusterfs", "fuse.sshfs", "sshfs"}
PRUNED_NAMES = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".cache", ".cargo", "target"})
SENSITIVE_PORTS = frozenset({22, 23, 3389, 5432, 3306, 6379, 27017})
SENSITIVE_PROCESSES = frozenset({"sshd", "ssh", "sshd-session", "telnetd", "in.telnetd", "xrdp", "xvnc",
                                 "xtigervnc", "vncserver", "postgres", "postmaster", "mysqld", "mariadbd",
                                 "redis-server", "mongod"})
MAX_EVIDENCE_ITEMS = 20
# Paths and addresses that are the object of the audit: they are read, walked or compared, never
# used to create temporary files or to bind sockets.
AUDITED_TMP = "/tmp"  # nosec B108 # - audited mount point and walk root, not a temp file this tool creates
AUDITED_VAR_TMP = "/var/tmp"  # nosec B108 # - audited mount point and walk root, not a temp file this tool creates
AUDITED_DEV_SHM = "/dev/shm"  # nosec B108 # - audited mount point, never written by this tool
IPV4_ANY = "0.0.0.0"  # nosec B104 # - wildcard address parsed from ss output and compared; nothing is bound
IPV6_ANY = "::"  # Wildcard address parsed from ss output and compared; bandit does not flag it.
MAX_GRANULAR_RESULTS = 200


class Unknown(Exception):
    """A check could not establish the effective value."""


def offenders_evidence(items):
    shown = items[:MAX_EVIDENCE_ITEMS]
    remaining = len(items) - len(shown)
    return "\n".join(shown + ([f"and {remaining} more"] if remaining else []))


@dataclass(frozen=True)
class Rule:
    check_id: str
    subject: str
    severity: str
    confidence: str
    description: str
    remediation: str
    verify: str
    references: tuple[str, ...] = CIS
    privileged: bool = False
    profile: str = "basic"


def outcome(rule, target, status, evidence, confidence=None, remediation=None, note=""):
    return check(MODULE, target, rule.check_id, rule.subject, status,
                 title=rule.description, description=rule.description, severity=rule.severity,
                 evidence=evidence, detail=evidence + ("\n" + note if note else ""), remediation=remediation or rule.remediation,
                 confidence=confidence or rule.confidence, verify=rule.verify, references=rule.references, note=note)


def evaluate(rule, target, context, function):
    if rule.privileged and not context.privileged:
        if rule.check_id == "sys.kernel.auditd" and not getattr(context.inspector.runner, "disabled_reason", None):
            missing = [name for name in ("auditd", "auditctl") if not context.inspector.runner.which(name)]
            if missing:
                return outcome(rule, target, "fail", ", ".join(missing) + " is not installed or not found in the system paths")
        return outcome(rule, target, "unknown", "Root privileges are required")
    try:
        status, evidence, *confidence = function()
        if len(confidence) > 2 and confidence[2] is not None:
            rule = replace(rule, severity=confidence[2])
        return outcome(rule, target, status, evidence, confidence[0] if confidence else None,
                       confidence[1] if len(confidence) > 1 else None, confidence[3] if len(confidence) > 3 else "")
    except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        return outcome(rule, target, "unknown", f"{type(exc).__name__}: {exc}")


class Context:
    def __init__(self, inspector, privileged, suid_allowlist=None, max_entries=2000000, max_seconds=120.0,
                 service_allowlist=None, exclude_paths=(), listener_allowlist=None, suid_baseline=(),
                 service_exceptions=(), listener_ports=(), listener_processes=()):
        self.inspector = inspector
        self.privileged = privileged
        self.allowlist = suid_allowlist
        self.max_entries = max_entries
        self.max_seconds = max_seconds
        self.service_allowlist = service_allowlist
        self.exclude_paths = exclude_paths
        self.listener_allowlist = listener_allowlist
        self.suid_baseline = tuple(suid_baseline)
        self.service_exceptions = tuple(service_exceptions)
        self.listener_ports = tuple(listener_ports)
        self.listener_processes = tuple(listener_processes)

    def read(self, path):
        with self.inspector._path(path).open("r", encoding="utf-8") as stream:
            content = stream.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024:
            raise Unknown(f"File too large: {path}")
        return content

    def command(self, args):
        if not self.inspector.runner.which(args[0]):
            raise Unknown(f"Tool unavailable: {args[0]}")
        proc = self.inspector.runner.run(args, timeout=self.inspector.timeout)
        if proc.returncode != 0:
            raise Unknown(f"{args[0]} exited with code {proc.returncode}")
        return proc.stdout

    def cached_command(self, args):
        if not hasattr(self, "_command_cache"):
            self._command_cache = {}
        key = tuple(args)
        if key not in self._command_cache:
            try:
                self._command_cache[key] = self.command(args)
            except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
                self._command_cache[key] = exc
        value = self._command_cache[key]
        if isinstance(value, Exception):
            raise value
        return value

    @property
    def ssh(self):
        if not hasattr(self, "_ssh_cached"):
            try:
                self._ssh_cached = self._read_ssh()
            except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
                self._ssh_cached = exc
        if isinstance(self._ssh_cached, Exception):
            raise self._ssh_cached
        return self._ssh_cached

    def _read_ssh(self):
        if not self.privileged:
            raise Unknown("Root privileges are required to inspect effective SSH settings")
        if self.inspector.runner.which("sshd"):
            text = self.command(["sshd", "-T"])
            values = {}
            for line in text.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2:
                    values[parts[0].lower()] = parts[1].strip().lower()
            return values, "high", set()
        values, conditional = self._read_ssh_file()
        return values, "medium", conditional

    def _read_ssh_file(self):
        # sshd's first obtained global value wins. Match blocks cannot be evaluated without -T.
        values, conditional, active, seen = {}, set(), True, set()

        def parse(logical, depth=0):
            nonlocal active
            if depth > 8 or logical in seen:
                raise Unknown("SSH includes are cyclic or too deeply nested")
            seen.add(logical)
            text = self.read(logical)
            for line in text.splitlines():
                try:
                    tokens = shlex.split(line, comments=True)
                except ValueError as exc:
                    raise Unknown(f"Invalid SSH directive in {logical}") from exc
                if not tokens:
                    continue
                if "=" in tokens[0]:
                    key, first = tokens[0].split("=", 1)
                    arguments = ([first] if first else []) + tokens[1:]
                else:
                    key, arguments = tokens[0], tokens[1:]
                    if arguments and arguments[0].startswith("="):
                        first = arguments[0][1:]
                        arguments = ([first] if first else []) + arguments[1:]
                if not key or not arguments:
                    raise Unknown(f"Invalid SSH directive in {logical}")
                key, raw_value = key.lower(), " ".join(arguments)
                value = raw_value.lower()
                if key == "match":
                    active = False
                elif key == "include":
                    if not active:
                        raise Unknown("Cannot evaluate Include inside Match without sshd -T")
                    if any(any(char.isspace() for char in arg) for arg in arguments):
                        raise Unknown("SSH Include paths containing spaces are not supported")
                    for pattern in arguments:
                        if not pattern.startswith("/"):
                            pattern = "/etc/ssh/" + pattern
                        if ".." in Path(pattern).parts:
                            raise Unknown("Invalid SSH Include path")
                        parent = Path(pattern).parent
                        if any(char in str(parent) for char in "*?["):
                            raise Unknown("SSH Include with wildcard directories is not supported")
                        directory = self.inspector._path(str(parent))
                        try:
                            with os.scandir(directory) as entries:
                                names = sorted(entry.name for entry in entries if fnmatchcase(entry.name, Path(pattern).name))
                        except FileNotFoundError:
                            names = []
                        except OSError as exc:
                            raise Unknown(f"Cannot read SSH Include {parent}: {exc}") from exc
                        for name in names:
                            parse(str(parent / name), depth + 1)
                elif active:
                    values.setdefault(key, value)
                else:
                    conditional.add(key)
        parse("/etc/ssh/sshd_config")
        return values, conditional

    @cached_property
    def accounts(self):
        rows = []
        for line in self.read("/etc/passwd").splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) != 7 or not fields[2].isdigit():
                raise Unknown("Invalid entry in /etc/passwd")
            rows.append(fields)
        if not rows:
            raise Unknown("/etc/passwd is empty")
        return rows

    @cached_property
    def mounts(self):
        rows = []
        for line in self.read("/proc/mounts").splitlines():
            parts = line.split()
            if len(parts) < 4:
                raise Unknown("Invalid entry in /proc/mounts")
            path = parts[1].replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")
            rows.append((path, parts[2], set(parts[3].split(","))))
        if not rows:
            raise Unknown("Mount information is unavailable")
        return rows

    @property
    def walk(self):
        if not hasattr(self, "_walk_cached"):
            try:
                self._walk_cached = self._walk()
            except (Unknown, OSError, UnicodeError) as exc:
                self._walk_cached = exc
        if isinstance(self._walk_cached, Exception):
            raise self._walk_cached
        return self._walk_cached

    def _resolve_walk_path(self, logical):
        """Resolve root aliases inside a fixture without resolving into the host."""
        base = self.inspector.root
        if base is None:
            resolved = Path(os.path.realpath(logical))
            return str(resolved), resolved
        pending = deque(Path(logical).parts[1:])
        resolved = []
        links = 0
        while pending:
            part = pending.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                if not resolved:
                    raise Unknown(f"Root alias escapes the test root: {logical}")
                resolved.pop()
                continue
            path = base.joinpath(*resolved, part)
            try:
                info = path.lstat()
            except FileNotFoundError:
                return None
            if stat.S_ISLNK(info.st_mode):
                links += 1
                if links > 40:
                    raise Unknown(f"Too many symbolic links in root: {logical}")
                destination = Path(os.readlink(path))
                if destination.is_absolute():
                    resolved = []
                pending.extendleft(reversed([p for p in destination.parts if p != "/"]))
            else:
                resolved.append(part)
        return "/" + "/".join(resolved), base.joinpath(*resolved)

    def _walk(self):
        if self.max_entries <= 0 or self.max_seconds <= 0:
            raise Unknown("Invalid traversal limit")
        started = time.monotonic()
        self.walk_deadline = started + self.max_seconds
        mounts = self.mounts
        network_mounts = [path for path, kind, _ in mounts if kind in NETWORK_FS or kind.startswith("fuse.")]
        root = self.inspector.root or Path("/")
        bad_suid, bad_dirs, incomplete = [], [], []
        if self.allowlist is None:
            allowlist = DEFAULT_SUID
        else:
            try:
                with Path(self.allowlist).open("r", encoding="utf-8") as stream:
                    text = stream.read(1024 * 1024 + 1)
                if len(text) > 1024 * 1024:
                    raise Unknown("SUID allowlist is too large")
                allowlist = set()
                for line in text.splitlines():
                    value = line.split("#", 1)[0].strip()
                    if value:
                        if not value.startswith("/") or ".." in Path(value).parts:
                            raise Unknown("Invalid path in SUID allowlist")
                        allowlist.add(value)
            except (OSError, UnicodeError) as exc:
                raise Unknown(f"Cannot read SUID allowlist: {exc}") from exc
        for value in self.suid_baseline:
            if not value.startswith("/") or ".." in Path(value).parts:
                raise Unknown(f"Invalid path in suid_baseline: {value}")
        allowlist = (*allowlist, *self.suid_baseline)
        try:
            with os.scandir(root) as entries:
                libraries = sorted("/" + item.name for item in entries if item.name.startswith("lib"))
        except OSError as exc:
            raise Unknown(f"Cannot enumerate /lib* roots: {exc}") from exc
        requested = ["/usr", "/bin", "/sbin", *libraries, "/opt", "/etc"]
        if self.inspector.profile == "deep":
            requested.extend(("/home", AUDITED_TMP, AUDITED_VAR_TMP))
        candidates = []
        for logical in requested:
            try:
                resolved = self._resolve_walk_path(logical)
                if resolved is None:
                    continue
                canonical, path = resolved
                info = path.stat()
            except FileNotFoundError:
                continue
            except (Unknown, OSError) as exc:
                incomplete.append(f"Cannot resolve root {logical}: {exc}")
                continue
            if stat.S_ISDIR(info.st_mode):
                candidates.append((canonical, path, info))
        # A parent root already covers its nested aliases on the same filesystem.
        roots = []
        for candidate in sorted(candidates, key=lambda item: (len(Path(item[0]).parts), item[0])):
            canonical, _path, info = candidate
            if any((canonical == parent or canonical.startswith(parent.rstrip("/") + "/"))
                   and info.st_dev == parent_info.st_dev for parent, _, parent_info in roots):
                continue
            roots.append(candidate)
        excluded = list(network_mounts) + list(self.exclude_paths)
        pruned = PRUNED_NAMES | frozenset(getattr(self.inspector, "pruned_names", ()))
        for path in self.exclude_paths:
            try:
                resolved = self._resolve_walk_path(path)
                if resolved is not None:
                    excluded.append(resolved[0])
            except (Unknown, OSError) as exc:
                incomplete.append(f"Cannot resolve excluded path {path}: {exc}")

        def is_excluded(logical):
            return any(logical == value or logical.startswith(value.rstrip("/") + "/") for value in excluded)

        states = deque()
        for logical, path, info in roots:
            if is_excluded(logical):
                continue
            state = {"root": logical, "device": info.st_dev, "count": 1, "stack": [(logical, path)], "started": False}
            if info.st_mode & stat.S_IWOTH and not info.st_mode & stat.S_ISVTX:
                bad_dirs.append(logical)
            states.append(state)
        total = 0
        while states:
            if time.monotonic() - started >= self.max_seconds:
                interrupted = [state["root"] for state in states if state["started"]]
                not_started = [state["root"] for state in states if not state["started"]]
                if interrupted:
                    incomplete.append("Time limit reached; interrupted roots: " + ", ".join(interrupted))
                if not_started:
                    incomplete.append("Time limit reached; roots not scanned: " + ", ".join(not_started))
                break
            state = states.popleft()
            state["started"] = True
            logical, path = state["stack"].pop()
            stopped = False
            try:
                with os.scandir(path) as iterator:
                    for entry in iterator:
                        if time.monotonic() - started >= self.max_seconds:
                            incomplete.append(f"Time limit reached; interrupted root: {state['root']}")
                            state["stack"].clear()
                            stopped = True
                            break
                        if state["count"] >= self.max_entries:
                            incomplete.append(f"Entry limit reached for root {state['root']}: {state['count']} entries")
                            state["stack"].clear()
                            stopped = True
                            break
                        state["count"] += 1
                        child = logical.rstrip("/") + "/" + entry.name
                        if entry.name in pruned or is_excluded(child):
                            continue
                        try:
                            if entry.is_symlink():
                                continue
                            is_dir = entry.is_dir(follow_symlinks=False)
                            if not is_dir and not entry.is_file(follow_symlinks=False):
                                continue
                            info = entry.stat(follow_symlinks=False)
                        except OSError as exc:
                            incomplete.append(f"Cannot inspect {child} in root {state['root']}: {exc}")
                            continue
                        if info.st_dev != state["device"]:
                            continue
                        if is_dir:
                            if info.st_mode & stat.S_IWOTH and not info.st_mode & stat.S_ISVTX:
                                bad_dirs.append(child)
                            state["stack"].append((child, Path(entry.path)))
                        elif info.st_mode & (stat.S_ISUID | stat.S_ISGID) and not matches_any(child, allowlist):
                            bad_suid.append(child)
            except OSError as exc:
                incomplete.append(f"Cannot list {logical} in root {state['root']}: {exc}")
            if stopped or not state["stack"]:
                total += state["count"]
            else:
                states.append(state)
        total += sum(state["count"] for state in states)
        if not roots:
            incomplete.append("No paths are available for traversal")
        return bad_suid, bad_dirs, total, incomplete

    def package_owners(self, paths):
        """Index only requested paths from dpkg metadata, once per audit."""
        if hasattr(self, "_package_owners_cached"):
            return self._package_owners_cached
        aliases = {path: path for path in paths}
        for name in ("/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"):
            try:
                resolved = self._resolve_walk_path(name)
            except (OSError, Unknown):
                continue
            if resolved is None:
                continue
            canonical = resolved[0].rstrip("/")
            for path in paths:
                if path.startswith(canonical + "/"):
                    aliases[name + path[len(canonical):]] = path
        owners = {}
        complete, problems, files = True, [], 0
        try:
            directory = self.inspector._path("/var/lib/dpkg/info")
            with os.scandir(directory) as entries:
                lists = sorted((entry for entry in entries if entry.name.endswith(".list")), key=lambda entry: entry.name)
        except OSError as exc:
            self._package_owners_cached = ({}, False, f"dpkg package metadata unavailable: {exc}")
            return self._package_owners_cached
        if not lists:
            self._package_owners_cached = ({}, False, "No dpkg package lists are available")
            return self._package_owners_cached
        for entry in lists:
            if time.monotonic() >= self.walk_deadline:
                complete = False
                problems.append("Package metadata lookup exceeded the traversal time limit")
                break
            try:
                if not entry.is_file(follow_symlinks=False):
                    raise OSError("Package list is not a regular file")
                timed_out = False
                with open(entry.path, "r", encoding="utf-8", errors="surrogateescape") as stream:
                    for line in stream:
                        if time.monotonic() >= self.walk_deadline:
                            complete = False
                            timed_out = True
                            problems.append("Package metadata lookup exceeded the traversal time limit")
                            break
                        logical = line.rstrip("\n")
                        if logical in aliases:
                            owners.setdefault(aliases[logical], set()).add(entry.name[:-5])
                files += 1
                if timed_out:
                    break
            except OSError as exc:
                complete = False
                problems.append(f"Cannot read package list {entry.name}: {exc}")
        if not files:
            complete = False
        self._package_owners_cached = (owners, complete, "; ".join(problems) or "dpkg metadata unavailable")
        return self._package_owners_cached


SYSCTL_KEYS = {
    "kernel.randomize_va_space": (2, "eq"), "kernel.kptr_restrict": (1, "min"),
    "kernel.yama.ptrace_scope": (1, "min"), "net.ipv4.conf.all.rp_filter": (1, "min"),
    "net.ipv4.tcp_syncookies": (1, "eq"), "fs.suid_dumpable": (0, "eq"),
}
SYSCTL_VALUES = {
    "kernel.randomize_va_space": {0, 1, 2}, "kernel.kptr_restrict": {0, 1, 2},
    "kernel.yama.ptrace_scope": {0, 1, 2, 3}, "net.ipv4.conf.all.rp_filter": {0, 1, 2},
    "net.ipv4.tcp_syncookies": {0, 1, 2}, "fs.suid_dumpable": {0, 1, 2},
}


SSH_RULES = (
    Rule("sys.ssh.permit_root_login", "PermitRootLogin", "high", "high", "SSH permits direct root login",
         "Set PermitRootLogin no in /etc/ssh/sshd_config and reload sshd using your normal procedure.", "sshd -T | grep '^permitrootlogin '", SSH_REF, True),
    Rule("sys.ssh.password_authentication", "PasswordAuthentication", "medium", "high", "SSH permits password authentication",
         "Set PasswordAuthentication no in /etc/ssh/sshd_config and reload sshd after verifying key access.", "sshd -T | grep '^passwordauthentication '", SSH_REF, True),
    Rule("sys.ssh.empty_passwords", "PermitEmptyPasswords", "high", "high", "SSH permits empty passwords",
         "Set PermitEmptyPasswords no in /etc/ssh/sshd_config and reload sshd.", "sshd -T | grep '^permitemptypasswords '", SSH_REF, True),
    Rule("sys.ssh.x11_forwarding", "X11Forwarding", "low", "high", "SSH permits X11 forwarding",
         "Set X11Forwarding no in /etc/ssh/sshd_config and reload sshd.", "sshd -T | grep '^x11forwarding '", SSH_REF, True),
    Rule("sys.ssh.max_auth_tries", "MaxAuthTries", "low", "high", "SSH permits too many authentication attempts",
         "Set MaxAuthTries 4 in /etc/ssh/sshd_config and reload sshd.", "sshd -T | grep '^maxauthtries '", SSH_REF, True),
    Rule("sys.ssh.weak_algorithms", "algorithms", "high", "high", "SSH advertises weak cryptographic algorithms",
         "Set Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com; MACs hmac-sha2-256-etm@openssh.com; and KexAlgorithms curve25519-sha256 in sshd_config. Verify compatibility with sshd -t before reloading.",
         "sshd -T | grep -E '^(ciphers|macs|kexalgorithms) '", SSH_REF, True),
)


def ssh_value(context, key, predicate):
    values, confidence, conditional = context.ssh
    if key in conditional:
        raise Unknown(f"Directive {key} has unevaluated Match conditions")
    if key not in values:
        raise Unknown(f"Cannot determine the effective value of {key}")
    value = values[key]
    allowed = {"permitrootlogin": {"yes", "no", "prohibit-password", "without-password", "forced-commands-only"},
               "passwordauthentication": {"yes", "no"}, "permitemptypasswords": {"yes", "no"},
               "x11forwarding": {"yes", "no"}}
    if key in allowed and value not in allowed[key]:
        raise Unknown(f"Unrecognized value for {key}: {value}")
    try:
        passed = predicate(value)
    except ValueError as exc:
        raise Unknown(f"Invalid value for {key}: {value}") from exc
    return ("pass" if passed else "fail", f"{key}={value}", confidence)


def ssh_algorithms(context):
    values, confidence, conditional = context.ssh
    keys = ("ciphers", "macs", "kexalgorithms")
    if any(key in conditional or key not in values for key in keys):
        raise Unknown("Cannot determine all effective algorithms")
    if confidence == "medium" and any(values[key].startswith(("+", "-", "^")) for key in keys):
        raise Unknown("Cannot resolve a relative algorithm list without sshd -T")
    weak = [(key, name) for key in keys for name in values[key].split(",")
            if any(pattern in name for pattern in ("-cbc", "arcfour", "3des", "-md5", "-sha1"))]
    if not weak:
        return "pass", "Weak algorithms: none", confidence
    broken = [(key, name) for key, name in weak if any(pattern in name for pattern in ("-cbc", "arcfour", "3des", "-md5"))
              or (key == "kexalgorithms" and "sha1" in name)]
    if broken:
        severity = "high"
        provenance = "clearly broken algorithm"
    else:
        if confidence == "medium":
            configured, conditional = values, set()
        else:
            try:
                configured, conditional = context._read_ssh_file()
            except (Unknown, OSError, UnicodeError) as exc:
                raise Unknown(f"Cannot determine algorithm provenance: {exc}") from exc
        if any(key in conditional for key, _ in weak):
            raise Unknown("Cannot determine provenance because of Match conditions")
        explicit = any(key in configured for key, _ in weak)
        severity = "high" if explicit else "low"
        provenance = "explicitly configured" if explicit else "default setting"
    return "fail", "Weak algorithms (" + provenance + "): " + ", ".join(name for _, name in weak), confidence, None, severity


def ssh_results(ctx, target):
    predicates = (
        lambda: ssh_value(ctx, "permitrootlogin", lambda v: v in ("no", "without-password", "prohibit-password", "forced-commands-only")),
        lambda: ssh_value(ctx, "passwordauthentication", lambda v: v == "no"),
        lambda: ssh_value(ctx, "permitemptypasswords", lambda v: v == "no"),
        lambda: ssh_value(ctx, "x11forwarding", lambda v: v == "no"),
        lambda: ssh_value(ctx, "maxauthtries", lambda v: 1 <= int(v) <= 4),
        lambda: ssh_algorithms(ctx),
    )
    fallback = ctx.privileged and not ctx.inspector.runner.which("sshd")
    return [evaluate(replace(rule, confidence="medium") if fallback else rule, target, ctx, fn)
            for rule, fn in zip(SSH_RULES, predicates)]


FILE_RULES = (
    Rule("sys.ssh.directory_permissions", "/etc/ssh", "medium", "high", "Unsafe permissions on /etc/ssh",
         "Run chmod 755 /etc/ssh and chown root:root /etc/ssh.", "stat -c '%a %U:%G' /etc/ssh", SSH_REF),
    Rule("sys.ssh.host_key_permissions", "/etc/ssh/ssh_host_*_key", "high", "high", "Unsafe SSH private host key permissions",
         "Run chmod 600 /etc/ssh/ssh_host_*_key and chown root:root /etc/ssh/ssh_host_*_key.",
         "stat -c '%a %U:%G' /etc/ssh/ssh_host_*_key", SSH_REF),
    Rule("sys.files.cron_permissions", "/etc/cron*", "high", "high", "Cron files are writable by other users",
         "For each listed PATH, run chown root:root PATH and chmod go-w PATH.",
         "stat -c '%a %U:%G %n' /etc/crontab /etc/cron.d /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* 2>/dev/null", CIS, False, "standard"),
)


def ssh_directory(ctx):
    info = ctx.inspector._path("/etc/ssh").stat()
    mode = stat.S_IMODE(info.st_mode)
    return ("pass" if stat.S_ISDIR(info.st_mode) and not mode & 0o022 and info.st_uid == 0 else "fail",
            f"/etc/ssh mode {mode:04o}, uid {info.st_uid}")


ACCOUNT_RULES = (
    Rule("sys.accounts.uid_zero", "/etc/passwd", "high", "high", "Additional accounts have UID 0",
         "After reviewing its files, change each non-root account UID with usermod -u USER_UID USER.",
         "awk -F: '$3 == 0 {print $1}' /etc/passwd"),
    Rule("sys.accounts.empty_passwords", "/etc/shadow", "critical", "high", "Accounts have empty passwords",
         "Lock each affected account with passwd -l USER and set a strong password if appropriate.",
         "sudo awk -F: '$2 == \"\" {print $1}' /etc/shadow", CIS, True),
    Rule("sys.accounts.service_shells", "/etc/passwd", "medium", "medium", "Service accounts have interactive shells",
         "Run usermod -s /usr/sbin/nologin USER for each service account that does not require interactive access.",
         "awk -F: '$3 > 0 && $3 < 1000 {print $1, $3, $7}' /etc/passwd"),
    Rule("sys.accounts.sudo_nopasswd", "/etc/sudoers", "high", "medium", "Sudo NOPASSWD rules are present",
         "Edit affected rules with visudo and replace NOPASSWD: with PASSWD: where appropriate.",
         "sudo grep -R -n NOPASSWD /etc/sudoers /etc/sudoers.d", CIS, True),
)


def uid_zero(ctx):
    roots = [row[0] for row in ctx.accounts if int(row[2]) == 0]
    if "root" not in roots:
        raise Unknown("The root account with UID 0 was not found")
    extra = [name for name in roots if name != "root"]
    return ("fail" if extra else "pass", "UID 0: " + ", ".join(roots))


def empty_passwords(ctx):
    empty = []
    rows = ctx.read("/etc/shadow").splitlines()
    if not rows:
        raise Unknown("/etc/shadow is empty")
    for row in rows:
        fields = row.split(":")
        if len(fields) < 2 or not fields[0]:
            raise Unknown("Invalid entry in /etc/shadow")
        if fields[1] == "":
            empty.append(fields[0])
    return ("fail" if empty else "pass", "Accounts with empty passwords: " + (", ".join(empty) if empty else "none"))


def sudo_nopasswd(ctx):
    paths = ["/etc/sudoers"]
    directory = ctx.inspector._path("/etc/sudoers.d")
    try:
        paths += ["/etc/sudoers.d/" + p.name for p in sorted(directory.iterdir()) if "." not in p.name and not p.name.endswith("~")]
    except FileNotFoundError:
        pass
    matches = []
    for path in paths:
        for number, raw in enumerate(ctx.read(path).splitlines(), 1):
            stripped = raw.strip()
            include = re.match(r"^(?:#|@)include(dir)?\s+(\S+)", stripped, re.I)
            if include and (not include.group(1) or include.group(2) != "/etc/sudoers.d"):
                raise Unknown("Sudoers includes require further evaluation")
            if stripped.endswith("\\"):
                raise Unknown("Sudoers continuations require further evaluation")
            if re.search(r"\bNOPASSWD\s*:", raw.split("#", 1)[0], re.I):
                matches.append(f"{path}:{number}")
    return ("fail" if matches else "pass", "NOPASSWD rules: " + (", ".join(matches) if matches else "none"))


NETWORK_RULES = (
    Rule("sys.network.exposed_listeners", "ss -tlnp", "low", "high", "TCP ports listen on all interfaces",
         "Configure each listed service to listen on 127.0.0.1 or ::1 when remote access is unnecessary.",
         "ss -tln", CIS, False, "standard"),
    Rule("sys.network.firewall", "firewall", "medium", "medium", "Firewall has no restrictive default inbound policy",
         "Configure a default inbound DROP or REJECT policy and allow only authorized services.",
         "sudo nft list ruleset; sudo ufw status; sudo iptables -S", CIS, True, "standard"),
)


@dataclass
class FirewallPolicy:
    state: str
    ports: set[int] = field(default_factory=set)
    allow_all: bool = False
    restricted: dict[int, set[str]] = field(default_factory=dict)
    unknown_ports: set[int] = field(default_factory=set)
    unknown_all: bool = False
    warnings: list[str] = field(default_factory=list)


def _ports_from_spec(value):
    ports = set()
    for part in value.split(","):
        bounds = [item.strip() for item in part.strip().split(":")]
        if len(bounds) not in (1, 2) or any(not number.isdecimal() for number in bounds):
            raise Unknown(f"Cannot interpret firewall port specification: {value}")
        start, end = int(bounds[0]), int(bounds[-1])
        if not 1 <= start <= end <= 65535:
            raise Unknown(f"Invalid firewall port specification: {value}")
        ports.update(range(start, end + 1))
    return ports


def _ufw_profile_ports(raw_ports):
    tcp_ports = set()
    for part in raw_ports.split("|"):
        spec = part.strip()
        if not spec:
            continue
        parsed = re.fullmatch(r"(\d+(?:[:,]\d+)*)(?:/(tcp|udp))?", spec, re.I)
        if not parsed:
            raise Unknown(f"Cannot interpret UFW profile port specification: {spec}")
        ports = _ports_from_spec(parsed.group(1))
        if (parsed.group(2) or "tcp").lower() == "tcp":
            tcp_ports.update(ports)
    return tcp_ports


def _load_ufw_profiles(ctx):
    profiles = {}
    try:
        directory = ctx.inspector._path("/etc/ufw/applications.d")
        if not directory.is_dir():
            return profiles
        entries = sorted(directory.iterdir())
    except (OSError, ValueError):
        return profiles
    for entry in entries:
        if entry.name.startswith("."):
            continue
        try:
            logical = f"/etc/ufw/applications.d/{entry.name}"
            path = ctx.inspector._path(logical)
            if not path.is_file():
                continue
            content = ctx.read(logical)
        except (OSError, UnicodeError, Unknown, ValueError):
            continue
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(content)
        except configparser.Error:
            continue
        for section in parser.sections():
            raw_ports = parser.get(section, "ports", fallback="").strip()
            if raw_ports:
                profiles[section.strip().lower()] = raw_ports
    return profiles


def _ufw_source_scope(raw_source):
    source = re.sub(r"\s+\(v6\)$", "", raw_source.strip(), flags=re.I).strip()
    if source.lower() in ("anywhere", "any"):
        return "any", None
    try:
        network = ipaddress.ip_network(source, strict=False)
    except ValueError:
        return "unknown", source
    if network.prefixlen == 0:
        return "any", None
    return "restricted", source


def _ufw_inbound_policy(text, profiles=None):
    state = re.search(r"(?im)^status:\s*(active|inactive)\s*$", text)
    if not state:
        raise Unknown("Cannot interpret UFW status")
    if state.group(1).lower() == "inactive":
        return FirewallPolicy("inactive")
    policy_match = re.search(r"(?im)^default:\s*(deny|reject|allow)\s*\(incoming\)", text)
    if not policy_match:
        raise Unknown("Cannot determine the default UFW inbound policy")
    if policy_match.group(1).lower() == "allow":
        return FirewallPolicy("allow", allow_all=True)
    result = FirewallPolicy("deny")
    profile_map = {k.lower(): v for k, v in (profiles or {}).items()}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.match(r"(?i)^(status:|logging:|default:|new profiles:|to\s+action\s+from|[-\s]+$)", line):
            continue
        line = re.sub(r"^\[\s*\d+\]\s*", "", line)
        line = re.sub(r"\s+#.*$", "", line).strip()
        if not line:
            continue
        match = re.match(r"(?i)^(.*?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT))?\s+(.+)$", line)
        if not match:
            result.unknown_all = True
            result.warnings.append(f"Cannot interpret UFW rule: {line}")
            continue
        target, action, direction, raw_source = (
            match.group(1).strip(),
            match.group(2).lower(),
            (match.group(3) or "in").lower(),
            match.group(4).strip(),
        )
        if direction == "out" or action in ("deny", "reject"):
            continue
        target = re.sub(r"\s+\(v6\)$", "", target, flags=re.I).strip()
        source_kind, source_value = _ufw_source_scope(raw_source)
        if target.lower() in ("anywhere", "any"):
            if source_kind == "any":
                result.allow_all = True
            elif source_kind == "restricted":
                result.warnings.append(f"UFW allow rule for any port is restricted to {source_value}")
            else:
                result.unknown_all = True
                result.warnings.append(f"Cannot determine source scope for UFW rule: {line}")
            continue
        parsed = re.fullmatch(r"(\d+(?:[:,]\d+)*)(?:/(tcp|udp))?", target, re.I)
        if parsed:
            try:
                rule_ports = _ports_from_spec(parsed.group(1))
            except Unknown as exc:
                result.unknown_all = True
                result.warnings.append(str(exc))
                continue
            if (parsed.group(2) or "tcp").lower() == "udp":
                continue
        elif target.lower() in profile_map:
            try:
                rule_ports = _ufw_profile_ports(profile_map[target.lower()])
            except Unknown as exc:
                result.unknown_all = True
                result.warnings.append(f"Cannot map UFW allow rule {target}: {exc}")
                continue
            if not rule_ports:
                continue
        else:
            result.unknown_all = True
            result.warnings.append(f"Cannot map UFW allow rule to a TCP port: {target}")
            continue
        if source_kind == "any":
            result.ports.update(rule_ports)
        elif source_kind == "restricted":
            for port in rule_ports:
                result.restricted.setdefault(port, set()).add(source_value)
        else:
            result.unknown_ports.update(rule_ports)
            result.warnings.append(f"Cannot determine source scope for UFW rule: {line}")
    return result


def _iptables_inbound_policy(text):
    if not re.search(r"(?m)^-P INPUT (DROP|REJECT)\s*$", text):
        return "not-deny", set(), False
    ports, allow_all = set(), False
    for line in text.splitlines():
        if not line.startswith("-A INPUT "):
            continue
        tokens = shlex.split(line)
        if "-j" not in tokens:
            raise Unknown("Cannot interpret iptables INPUT rule without a verdict")
        index = tokens.index("-j")
        if index + 1 >= len(tokens):
            raise Unknown("Cannot interpret iptables INPUT verdict")
        verdict = tokens[index + 1].upper()
        if verdict in ("DROP", "REJECT", "RETURN", "LOG", "NFLOG"):
            continue
        if verdict != "ACCEPT":
            raise Unknown("Cannot resolve an iptables INPUT jump")
        if "!" in tokens:
            allow_all = True
            continue
        protocol = tokens[tokens.index("-p") + 1].lower() if "-p" in tokens and tokens.index("-p") + 1 < len(tokens) else "all"
        if protocol == "udp":
            continue
        if protocol not in ("tcp", "all"):
            raise Unknown("Cannot interpret an iptables allow protocol")
        option = next((name for name in ("--dport", "--destination-port", "--dports") if name in tokens), None)
        if option is None:
            allow_all = True
        else:
            index = tokens.index(option)
            if index + 1 >= len(tokens):
                raise Unknown("Cannot interpret an iptables allow port")
            ports.update(_ports_from_spec(tokens[index + 1]))
    return "deny", ports, allow_all


def _firewall_reachability(ctx):
    if not ctx.privileged:
        return FirewallPolicy("unknown"), False, "Firewall status unavailable without root privileges"
    try:
        if ctx.inspector.runner.which("ufw"):
            profiles = _load_ufw_profiles(ctx)
            policy = _ufw_inbound_policy(ctx.cached_command(["ufw", "status", "verbose"]), profiles=profiles)
            ipv6 = False
            if policy.state == "deny":
                try:
                    settings = ctx.read("/etc/default/ufw")
                    ipv6 = bool(re.search(r"(?im)^\s*IPV6\s*=\s*[\"']?yes[\"']?\s*(?:#.*)?$", settings))
                except (OSError, UnicodeError, Unknown):
                    pass
            return policy, ipv6, f"UFW inbound policy: {policy.state}"
        if ctx.inspector.runner.which("nft"):
            text = ctx.cached_command(["nft", "list", "ruleset"])
            if re.search(r"hook\s+input\b[^\n}]*\bpolicy\s+drop\b", text, re.I):
                raise Unknown("Cannot establish the address family and effective nftables rules")
        if ctx.inspector.runner.which("iptables"):
            state, ports, allow_all = _iptables_inbound_policy(ctx.cached_command(["iptables", "-S"]))
            return FirewallPolicy(state, ports, allow_all), False, f"iptables INPUT policy: {state}"
        raise Unknown("No supported firewall policy could be read")
    except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired, ValueError) as exc:
        return FirewallPolicy("unknown"), False, f"Firewall status or rules unavailable: {exc}"


def _parse_ss_listeners(output):
    rows = []
    for line in output.splitlines():
        fields = line.split()
        if not fields or fields[0].lower() in ("state", "netid"):
            continue
        if len(fields) < 5:
            raise Unknown("Incomplete ss output")
        address = fields[3]
        host, separator, port = address.rpartition(":")
        if not separator or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise Unknown(f"Unrecognized listening address: {address}")
        host = host.strip("[]")
        if host in (IPV4_ANY, IPV6_ANY, "*"):
            names = {name.lower() for name in re.findall(r'\("([^"\n]+)",pid=', line)}
            rows.append((host, int(port), names))
    return rows


def _firewall_failure_severity(ctx):
    try:
        rows = _parse_ss_listeners(ctx.cached_command(["ss", "-tln"]))
    except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired):
        return "medium"
    if any(port in SENSITIVE_PORTS or 5900 <= port <= 5999 or names.intersection(SENSITIVE_PROCESSES)
           for _host, port, names in rows):
        return "high"
    if any(not names for _host, _port, names in rows):
        try:
            proc_rows = _parse_ss_listeners(ctx.cached_command(["ss", "-tlnp"]))
        except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired):
            return "medium"
        if any(port in SENSITIVE_PORTS or 5900 <= port <= 5999 or names.intersection(SENSITIVE_PROCESSES)
               for _host, port, names in proc_rows):
            return "high"
    return "medium"


def firewall(ctx):
    inactive, uncertainty = [], []
    checked = set()
    if ctx.inspector.runner.which("ufw"):
        try:
            text = ctx.cached_command(["ufw", "status", "verbose"])
        except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
            text = ""
            uncertainty.append(f"ufw: {exc}")
        match = re.search(r"(?im)^status:\s*(active|inactive)\s*$", text)
        if match and match.group(1).lower() == "inactive":
            inactive.append("ufw: inactive")
        elif match:
            policy = re.search(r"(?im)^default:\s*(deny|reject|allow)\s*\(incoming\)", text)
            if policy:
                inbound = policy.group(1).lower()
                if inbound == "allow":
                    return "fail", "ufw active; inbound: allow", None, None, _firewall_failure_severity(ctx)
                return "pass", "ufw active; inbound: " + inbound
            uncertainty.append("Cannot determine the ufw inbound policy")
        elif text:
            uncertainty.append("Cannot interpret the ufw status")
    if ctx.inspector.runner.which("nft"):
        try:
            text = ctx.cached_command(["nft", "list", "ruleset"])
        except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
            text = None
            uncertainty.append(f"nft: {exc}")
        if text is None:
            pass
        elif re.search(r"hook\s+input\b[^\n}]*\bpolicy\s+drop\b", text, re.I):
            return "pass", "nftables: input policy drop"
        elif not text.strip():
            checked.add("nft")
            inactive.append("nftables: empty ruleset")
        else:
            uncertainty.append("Cannot establish a restrictive nftables inbound policy")
    if ctx.inspector.runner.which("iptables"):
        try:
            text = ctx.cached_command(["iptables", "-S"])
        except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
            text = None
            uncertainty.append(f"iptables: {exc}")
        if text is None:
            pass
        elif re.search(r"(?m)^-P INPUT (DROP|REJECT)\s*$", text):
            return "pass", "iptables: restrictive INPUT policy"
        elif re.search(r"(?m)^-P INPUT ACCEPT\s*$", text) and not re.search(r"(?m)^-A INPUT\b", text):
            checked.add("iptables")
            inactive.append("iptables: INPUT ACCEPT with no inbound rules")
        else:
            uncertainty.append("Cannot establish a restrictive iptables inbound policy")
    if uncertainty:
        raise Unknown("; ".join(uncertainty))
    if inactive:
        if checked != {"nft", "iptables"}:
            raise Unknown("; ".join(inactive) + "; not all firewall backends could be verified")
        return "fail", "; ".join(inactive), None, None, _firewall_failure_severity(ctx)
    raise Unknown("nft, ufw, and iptables were not found")


SYSCTL_TRADEOFFS = {
    "kernel.kptr_restrict": "May restrict kernel diagnostics and profiling tools.",
    "kernel.yama.ptrace_scope": "May prevent debuggers from attaching to other processes.",
    "net.ipv4.conf.all.rp_filter": "Strict filtering may interfere with asymmetric routing.",
    "fs.suid_dumpable": "systemd-coredump may set this value to 2 to manage core dumps.",
}
SYSCTL_RULES = tuple(
    Rule("sys.kernel." + key.replace(".", "_"), key, "low" if key in SYSCTL_TRADEOFFS else "medium", "high", f"Unsafe value for {key}",
         f"Add '{key} = {expected}' to /etc/sysctl.d/99-cybermirror.conf and apply it with sysctl --system. " + SYSCTL_TRADEOFFS.get(key, ""),
         f"cat /proc/sys/{key.replace('.', '/')}", KERNEL_REF)
    for key, (expected, _mode) in SYSCTL_KEYS.items()
)


def sysctl_value(ctx, key):
    expected, mode = SYSCTL_KEYS[key]
    raw = ctx.read("/proc/sys/" + key.replace(".", "/")).strip()
    try:
        value = int(raw)
    except ValueError:
        return "fail", f"Non-numeric sysctl value for {key}: {raw!r}"
    if value not in SYSCTL_VALUES[key]:
        return "fail", f"Out-of-range sysctl value for {key}: {value}"
    passed = value == expected if mode == "eq" else value >= expected
    return ("pass" if passed else "fail", f"{key}={value}; expected {'>=' if mode == 'min' else '='}{expected}")


MOUNT_RULES = tuple(
    Rule("sys.mount." + name, path, "low", "high", f"Insufficient mount options for {path}",
         f"Configure nodev,nosuid,noexec for {path} in /etc/fstab and remount using your normal procedure.",
         f"findmnt -no TARGET,OPTIONS --target {path}", CIS, False, "standard")
    for name, path in (("tmp", AUDITED_TMP), ("var_tmp", AUDITED_VAR_TMP), ("dev_shm", AUDITED_DEV_SHM))
)


def mount_options(ctx, target):
    matches = [(path, kind, options) for path, kind, options in ctx.mounts
               if target == path or target.startswith(path.rstrip("/") + "/") or path == "/"]
    if not matches:
        raise Unknown(f"No effective mount was found for {target}")
    path, _kind, options = max(reversed(matches), key=lambda row: len(row[0]))
    missing = {"nodev", "nosuid", "noexec"} - options
    note = "; only noexec is missing" if missing == {"noexec"} else ""
    if target == AUDITED_VAR_TMP and path != target:
        note += "; /var/tmp is not a separate mount"
        remediation = ("Create a bind mount for /var/tmp with sudo mount --bind /var/tmp /var/tmp and "
                       "sudo mount -o remount,bind,nodev,nosuid,noexec /var/tmp, or use a dedicated partition; "
                       "configure the persistent option in /etc/fstab.")
        return ("fail" if missing else "pass", f"{target}: mount {path}; options {','.join(sorted(options))}; missing {','.join(sorted(missing)) or 'none'}" + note,
                None, remediation)
    return ("fail" if missing else "pass", f"{target}: mount {path}; options {','.join(sorted(options))}; missing {','.join(sorted(missing)) or 'none'}" + note)


SERVICE_RULES = (
    Rule("sys.kernel.mac_enforcement", "AppArmor/SELinux", "high", "medium", "An active MAC policy could not be confirmed",
         "Enable AppArmor with systemctl enable --now apparmor, or run setenforce 1 and set SELINUX=enforcing in /etc/selinux/config.",
         "sudo aa-status --json; getenforce", CIS, False, "standard"),
    Rule("sys.kernel.auditd", "auditd", "low", "high", "Kernel auditing is not enabled",
         "Enable the service with systemctl enable --now auditd and configure audit=1 at boot.",
         "sudo auditctl -s", CIS, True, "standard"),
    Rule("sys.system.automatic_updates", "APT", "medium", "medium", "Automatic APT updates are not enabled",
         "In /etc/apt/apt.conf.d/20auto-upgrades set APT::Periodic::Update-Package-Lists \"1\"; and APT::Periodic::Unattended-Upgrade \"1\";.",
         "apt-config dump | grep -E 'Update-Package-Lists|Unattended-Upgrade'", CIS, False, "standard"),
)


def mac_enforcement(ctx):
    if not ctx.privileged:
        try:
            enabled = ctx.read("/sys/module/apparmor/parameters/enabled").strip().upper()
        except (OSError, UnicodeError, Unknown):
            enabled = ""
        if enabled == "Y":
            return "unknown", "AppArmor enabled; profile modes require root"
    negative, uncertainty = [], []
    if ctx.inspector.runner.which("aa-status"):
        try:
            data = json.loads(ctx.command(["aa-status", "--json"]))
            profiles = data.get("profiles")
            if not isinstance(profiles, dict):
                raise Unknown("Cannot obtain AppArmor profiles")
            states = [state.lower() for state in profiles.values() if isinstance(state, str)]
            if len(states) != len(profiles) or any(state not in ("enforce", "complain", "kill", "unconfined") for state in states):
                raise Unknown("Cannot interpret AppArmor profiles")
            evidence = (f"AppArmor: enforce={states.count('enforce')}, kill={states.count('kill')}, "
                        f"complain={states.count('complain')}, unconfined={states.count('unconfined')}")
            if any(state in ("enforce", "kill") for state in states):
                return "pass", evidence
            negative.append(evidence)
        except (Unknown, ValueError, AttributeError, OSError, subprocess.TimeoutExpired) as exc:
            uncertainty.append(f"AppArmor: {exc}")
    if ctx.inspector.runner.which("getenforce"):
        try:
            value = ctx.command(["getenforce"]).strip().lower()
            if value not in ("enforcing", "permissive", "disabled"):
                raise Unknown("Unrecognized SELinux status")
            if value == "enforcing":
                return "pass", "; ".join(negative + uncertainty + ["SELinux: enforcing"])
            negative.append("SELinux: " + value)
        except (Unknown, OSError, subprocess.TimeoutExpired) as exc:
            uncertainty.append(f"SELinux: {exc}")
    if uncertainty:
        raise Unknown("; ".join(uncertainty + negative))
    if negative:
        return "fail", "; ".join(negative)
    raise Unknown("Cannot verify AppArmor or SELinux")


def auditd(ctx):
    if getattr(ctx.inspector.runner, "disabled_reason", None):
        raise Unknown(ctx.inspector.runner.disabled_reason)
    missing = [name for name in ("auditd", "auditctl") if not ctx.inspector.runner.which(name)]
    if missing:
        return "fail", ", ".join(missing) + " is not installed or not found in the system paths"
    text = ctx.command(["auditctl", "-s"])
    match = re.search(r"(?m)^enabled\s+([012])\s*$", text)
    if not match:
        raise Unknown("Unrecognized audit status")
    enabled = match.group(1)
    if enabled == "0":
        return "fail", "audit enabled=0"
    pid = re.search(r"(?m)^pid\s+(\d+)\s*$", text)
    if not pid:
        raise Unknown("Cannot determine the auditd process")
    return ("pass" if int(pid.group(1)) > 0 else "fail", f"audit enabled={enabled}; pid={pid.group(1)}")


def automatic_updates(ctx):
    if getattr(ctx.inspector.runner, "disabled_reason", None):
        raise Unknown(ctx.inspector.runner.disabled_reason)
    if not ctx.inspector.runner.which("unattended-upgrade"):
        return "fail", "unattended-upgrade is not installed or not found in the system paths"
    text = ctx.command(["apt-config", "dump"])
    values = {}
    for line in text.splitlines():
        line = line.split("//", 1)[0].strip()
        match = re.fullmatch(r'APT::Periodic::(Update-Package-Lists|Unattended-Upgrade)\s+"?(\d+)"?\s*;', line, re.I)
        if match:
            values[match.group(1).lower()] = int(match.group(2))
        elif re.match(r'APT::Periodic::(Update-Package-Lists|Unattended-Upgrade)\b', line, re.I):
            raise Unknown("Cannot interpret the automatic APT update setting")
    missing = {"update-package-lists", "unattended-upgrade"} - set(values)
    if missing:
        return "fail", "Missing automatic APT update settings: " + ", ".join(sorted(missing))
    return ("pass" if all(value > 0 for value in values.values()) else "fail", f"APT configuration: {values}")


WALK_RULES = (
    Rule("sys.files.unexpected_suid_sgid", "suid/sgid", "high", "medium", "SUID/SGID files are outside the baseline",
         "Review each listed file; if it does not require privileges, run chmod u-s,g-s PATH.",
         "find /usr /opt /etc -xdev -type f -perm /6000 -print", CIS, False, "standard"),
    Rule("sys.files.world_writable_directories", "world-writable", "high", "high", "World-writable directories lack the sticky bit",
         "For each listed shared directory run chmod +t PATH; if it should not be public, run chmod o-w PATH.",
         "find /usr /opt /etc -xdev -type d -perm -0002 ! -perm -1000 -print", CIS, False, "standard"),
)


def all_rules(profile):
    rules = [*SSH_RULES, *FILE_RULES, *ACCOUNT_RULES, *NETWORK_RULES, *SYSCTL_RULES, *MOUNT_RULES, *SERVICE_RULES, *WALK_RULES]
    levels = {"basic": 0, "standard": 1, "deep": 2}
    return [rule for rule in rules if levels[rule.profile] <= levels[profile]]


SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")
GRANULAR_CHECK_IDS = frozenset({
    "sys.ssh.host_key_permissions", "sys.files.cron_permissions", "sys.accounts.service_shells",
    "sys.network.exposed_listeners", "sys.files.unexpected_suid_sgid", "sys.files.world_writable_directories",
})


class Inconclusive(Unknown):
    """An unknown result whose message is already a complete explanation."""


def matches_any(value, patterns):
    """Allowlists and baselines match a subject exactly or with a shell-style glob."""
    return any(fnmatchcase(value, pattern) for pattern in patterns)


def granular_results(rule, target, offenders, noun, overflow_subject=None):
    """Return one fail per subject, capped, plus a summary result for the rest.

    offenders: list of (subject, evidence, overrides) where overrides may set severity,
    confidence and note for that subject.
    """
    results = []
    for subject, evidence, extra in offenders[:MAX_GRANULAR_RESULTS]:
        item_rule = replace(rule, subject=subject, severity=extra.get("severity", rule.severity))
        results.append(outcome(item_rule, target, "fail", evidence, confidence=extra.get("confidence"),
                               note=extra.get("note", "")))
    rest = offenders[MAX_GRANULAR_RESULTS:]
    if rest:
        worst = max((extra.get("severity", rule.severity) for _subject, _evidence, extra in rest),
                    key=SEVERITY_ORDER.index)
        evidence = (f"and {len(rest)} more {noun} beyond the {MAX_GRANULAR_RESULTS}-result limit:\n"
                    + offenders_evidence([subject for subject, _evidence, _extra in rest]))
        results.append(outcome(replace(rule, subject=overflow_subject or f"{rule.subject}{OVERFLOW_SUFFIX}", severity=worst),
                               target, "fail", evidence))
    return results


def granular_check(rule, target, collect, noun, overflow_subject=None):
    """collect() returns (offenders, pass_evidence) or raises Unknown."""
    try:
        offenders, pass_evidence = collect()
    except Inconclusive as exc:
        return [outcome(rule, target, "unknown", str(exc))]
    except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        return [outcome(rule, target, "unknown", f"{type(exc).__name__}: {exc}")]
    if not offenders:
        return [outcome(rule, target, "pass", pass_evidence)]
    return granular_results(rule, target, offenders, noun, overflow_subject)


def host_key_offenders(ctx):
    directory = ctx.inspector._path("/etc/ssh")
    keys = sorted(path for path in directory.iterdir() if re.fullmatch(r"ssh_host_.*_key", path.name))
    if not keys:
        raise Unknown("No SSH private host keys were found")
    bad = []
    for path in keys:
        logical = "/etc/ssh/" + path.name
        info = ctx.inspector._path(logical).stat()
        mode = stat.S_IMODE(info.st_mode)
        if not stat.S_ISREG(info.st_mode) or mode & 0o077 or info.st_uid != 0:
            bad.append((logical, f"{logical}: {mode:04o} uid={info.st_uid}", {}))
    return bad, f"Inspected {len(keys)} SSH host keys; none have unsafe permissions"


def cron_offenders(ctx):
    paths = ("/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly")
    observed, bad = 0, []
    for logical in paths:
        try:
            info = ctx.inspector._path(logical).stat()
        except FileNotFoundError:
            continue
        mode = stat.S_IMODE(info.st_mode)
        observed += 1
        if mode & 0o022 or info.st_uid != 0:
            bad.append((logical, f"{logical}: {mode:04o} uid={info.st_uid}", {}))
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(ctx.inspector._path(logical).iterdir()):
                item = logical + "/" + child.name
                meta = ctx.inspector._path(item).stat()
                observed += 1
                if meta.st_mode & 0o022 or meta.st_uid != 0:
                    bad.append((item, f"{item}: {stat.S_IMODE(meta.st_mode):04o} uid={meta.st_uid}", {}))
    if not observed:
        raise Unknown("No cron files or directories were found")
    return bad, f"Inspected {observed} cron paths; none have unsafe permissions"


NON_INTERACTIVE_SHELLS = frozenset({"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false",
                                    "/bin/sync", "/usr/bin/sync", "/sbin/halt", "/sbin/shutdown", ""})
ACCOUNT_PATTERN = re.compile(r"[A-Za-z0-9_.*?\[\]!-]+\$?")


def service_shell_offenders(ctx):
    try:
        definitions = ctx.read("/etc/login.defs")
    except FileNotFoundError:
        minimum = 1000
    else:
        match = re.search(r"(?m)^\s*UID_MIN\s+(\d+)\s*(?:#.*)?$", definitions)
        if not match:
            raise Unknown("Cannot determine UID_MIN in /etc/login.defs")
        minimum = int(match.group(1))
    exceptions = set(DEFAULT_SERVICE_ACCOUNTS)
    if ctx.service_allowlist is not None:
        try:
            with Path(ctx.service_allowlist).open("r", encoding="utf-8") as stream:
                text = stream.read(1024 * 1024 + 1)
            if len(text) > 1024 * 1024:
                raise Unknown("Service account allowlist is too large")
            exceptions = set()
            for line in text.splitlines():
                name = line.split("#", 1)[0].strip()
                if name:
                    if not ACCOUNT_PATTERN.fullmatch(name):
                        raise Unknown("Invalid account in the allowlist")
                    exceptions.add(name)
        except (OSError, UnicodeError) as exc:
            raise Unknown(f"Cannot read service account allowlist: {exc}") from exc
    for name in ctx.service_exceptions:
        if not ACCOUNT_PATTERN.fullmatch(name):
            raise Unknown(f"Invalid account in service_shell_exceptions: {name}")
        exceptions.add(name)
    bad = [(row[0], f"{row[0]} (uid={row[2]}) has interactive shell {row[6]}", {})
           for row in ctx.accounts
           if 0 < int(row[2]) < minimum and not matches_any(row[0], exceptions) and row[6] not in NON_INTERACTIVE_SHELLS]
    return bad, (f"UID 1–{minimum - 1} with interactive shells: none; exceptions: "
                 + (", ".join(sorted(exceptions)) or "none"))


def listener_allowlist(ctx):
    """Return (ports, processes, subject patterns) from the allowlist file and configuration."""
    ports, processes, subjects = set(ctx.listener_ports), set(), set()
    for name in ctx.listener_processes:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
            raise Unknown(f"Invalid process in allowed_listener_processes: {name}")
        processes.add(name.lower())
    if ctx.listener_allowlist is None:
        return ports, processes, subjects
    try:
        with Path(ctx.listener_allowlist).open("r", encoding="utf-8") as stream:
            text = stream.read(1024 * 1024 + 1)
    except (OSError, UnicodeError) as exc:
        raise Unknown(f"Cannot read listener allowlist: {exc}") from exc
    if len(text) > 1024 * 1024:
        raise Unknown("Listener allowlist is too large")
    for number, raw in enumerate(text.splitlines(), 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        key, sep, value = entry.partition(":")
        port_range = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", value) if sep and key == "port" else None
        if port_range:
            start = int(port_range.group(1))
            end = int(port_range.group(2) or start)
            if not 1 <= start <= end <= 65535:
                raise Unknown(f"Invalid listener allowlist entry, line {number}")
            ports.update(range(start, end + 1))
        elif sep and key == "process" and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
            processes.add(value.lower())
        elif sep and key == "subject" and re.fullmatch(r"\S{1,256}", value):
            subjects.add(value)
        else:
            raise Unknown(f"Invalid listener allowlist entry, line {number}")
    return ports, processes, subjects


def listener_offenders(ctx):
    text = ctx.command(["ss", "-tln"])
    if not text.strip():
        raise Unknown("ss output is empty")
    ports, allowed_processes, allowed_subjects = listener_allowlist(ctx)
    rows = _parse_ss_listeners(text)
    extra, missing_processes = {}, set()
    if any(not names for _host, _port, names in rows):
        try:
            for host, port, names in _parse_ss_listeners(ctx.cached_command(["ss", "-tlnp"])):
                extra.setdefault((host, port), set()).update(names)
                if not names:
                    missing_processes.add((host, port))
        except (Unknown, OSError, UnicodeError, subprocess.TimeoutExpired):
            pass  # Process details are optional when permissions or the tool do not allow them.
    exposed, seen = [], set()
    for host, port, names in rows:
        names = names or extra.get((host, port), set())
        display = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        subject = f"tcp:{display}"
        if (port in ports or matches_any(subject, allowed_subjects)
                or (names and names.issubset(allowed_processes) and (host, port) not in missing_processes)):
            continue
        if subject in seen:
            continue
        seen.add(subject)
        process_text = ", ".join(sorted(names)) if names else "process unavailable"
        if names and (host, port) in missing_processes:
            process_text += ", other processes unavailable"
        by_process = bool(names.intersection(SENSITIVE_PROCESSES))
        by_port = port in SENSITIVE_PORTS or 5900 <= port <= 5999
        exposed.append((host, port, subject, f"{display} {process_text}", by_process, by_port))
    if not exposed:
        return [], "No non-exempt exposed listeners"
    policy, ipv6, firewall_note = _firewall_reachability(ctx)
    offenders = []
    for host, port, subject, line, by_process, by_port in exposed:
        restricted = policy.restricted.get(port, set())
        allowed_from_any = policy.allow_all or port in policy.ports
        scope_unknown = policy.unknown_all or port in policy.unknown_ports
        blocked = (policy.state == "deny" and not allowed_from_any and not scope_unknown
                   and (host == IPV4_ANY or ipv6))
        if blocked and restricted:
            evidence, severity, confidence = f"{line} — restricted to {', '.join(sorted(restricted))}", "low", "high"
        elif blocked:
            evidence, severity, confidence = f"{line} — listening but not reachable from the network by default", "low", "high"
        else:
            note = f" — restricted to {', '.join(sorted(restricted))}" if restricted and not allowed_from_any else ""
            evidence = line + note
            severity = "medium" if by_process or by_port else "low"
            confidence = "medium" if by_port and not by_process else "high"
        notes = []
        if policy.state != "deny":
            notes.append(firewall_note)
        elif policy.warnings:
            notes.extend(policy.warnings)
        if policy.state == "deny" and host != IPV4_ANY and not ipv6:
            notes.append("IPv6 firewall coverage could not be verified")
        offenders.append((subject, evidence, {"severity": severity, "confidence": confidence, "note": "; ".join(notes)}))
    return offenders, "No non-exempt exposed listeners"


def walk_offenders(ctx, index):
    suid, directories, count, incomplete = ctx.walk
    affected = (suid, directories)[index]
    kind = "SUID/SGID files" if index == 0 else "world-writable directories"
    traversal_note = "Incomplete traversal: " + "; ".join(incomplete) if incomplete else ""
    if not affected:
        if incomplete:
            raise Inconclusive(f"Inspected {count} entries; {traversal_note}")
        return [], f"Inspected {count} entries; no unsafe {kind} found"
    owners, complete, reason = ctx.package_owners(affected) if index == 0 else ({}, True, "")
    accepted = 0
    if index == 0 and ctx.allowlist is None:
        packaged = [path for path in affected if path in owners and matches_any(path, PACKAGED_SUID_BASELINE)]
        accepted = len(packaged)
        affected = [path for path in affected if path not in packaged]
        if not affected:
            if incomplete:
                raise Inconclusive(f"Inspected {count} entries; {traversal_note}")
            return [], (f"Inspected {count} entries; no unsafe {kind} found; "
                        f"{accepted} packaged baseline file(s) accepted")
    offenders = []
    for path in affected:
        notes = [traversal_note] if traversal_note else []
        extra = {}
        if index == 0:
            if path in owners:
                detail = f"{path} (package: {', '.join(sorted(owners[path]))})"
                extra = {"severity": "low", "confidence": "high"}
            elif complete:
                detail = f"{path} (no owning package)"
                extra = {"severity": "high", "confidence": "high"}
            else:
                detail = f"{path} (package origin unknown)"
                extra = {"severity": "medium", "confidence": "low"}
                if reason:
                    notes.insert(0, reason)
        else:
            detail = path
        extra["note"] = "; ".join(notes)
        offenders.append((path, detail, extra))
    return offenders, ""


def run_checks(inspector, target, profile, privileged, suid_allowlist=None, max_entries=2000000, max_seconds=120.0,
               service_allowlist=None, exclude_paths=(), listener_allowlist=None, suid_baseline=(),
               service_exceptions=(), listener_ports=(), listener_processes=()):
    ctx = Context(inspector, privileged, suid_allowlist, max_entries, max_seconds, service_allowlist, exclude_paths,
                  listener_allowlist, suid_baseline, service_exceptions, listener_ports, listener_processes)
    results = ssh_results(ctx, target)
    results.append(evaluate(FILE_RULES[0], target, ctx, lambda: ssh_directory(ctx)))
    results.extend(granular_check(FILE_RULES[1], target, lambda: host_key_offenders(ctx), "SSH host keys"))
    results.append(evaluate(ACCOUNT_RULES[0], target, ctx, lambda: uid_zero(ctx)))
    results.append(evaluate(ACCOUNT_RULES[1], target, ctx, lambda: empty_passwords(ctx)))
    results.extend(granular_check(ACCOUNT_RULES[2], target, lambda: service_shell_offenders(ctx),
                                  "service accounts with interactive shells"))
    results.append(evaluate(ACCOUNT_RULES[3], target, ctx, lambda: sudo_nopasswd(ctx)))
    results.extend(evaluate(rule, target, ctx, lambda key=key: sysctl_value(ctx, key)) for rule, key in zip(SYSCTL_RULES, SYSCTL_KEYS))
    if profile in ("standard", "deep"):
        results.extend(granular_check(FILE_RULES[2], target, lambda: cron_offenders(ctx), "unsafe cron paths"))
        results.extend(granular_check(NETWORK_RULES[0], target, lambda: listener_offenders(ctx), "exposed listeners",
                                      overflow_subject=f"tcp{OVERFLOW_SUFFIX}"))
        results.append(evaluate(NETWORK_RULES[1], target, ctx, lambda: firewall(ctx)))
        results.extend(evaluate(rule, target, ctx, lambda path=rule.subject: mount_options(ctx, path)) for rule in MOUNT_RULES)
        results.extend(evaluate(rule, target, ctx, fn) for rule, fn in zip(SERVICE_RULES,
                       (lambda: mac_enforcement(ctx), lambda: auditd(ctx), lambda: automatic_updates(ctx))))
        for index, (rule, noun) in enumerate(zip(WALK_RULES, ("SUID/SGID files", "world-writable directories"))):
            results.extend(granular_check(rule, target, lambda index=index: walk_offenders(ctx, index), noun))
    return results


# Severities a rule can report when they depend on provenance, firewall policy or configuration.
VARIABLE_SEVERITIES = {
    "sys.ssh.weak_algorithms": ("low", "high"),
    "sys.network.exposed_listeners": ("low", "medium"),
    "sys.network.firewall": ("medium", "high"),
    "sys.files.unexpected_suid_sgid": ("low", "medium", "high"),
}
GRANULAR_SUBJECTS = {
    "sys.ssh.host_key_permissions": "<path>",
    "sys.files.cron_permissions": "<path>",
    "sys.accounts.service_shells": "<account>",
    "sys.network.exposed_listeners": "tcp:<addr>:<port>",
    "sys.files.unexpected_suid_sgid": "<path>",
    "sys.files.world_writable_directories": "<path>",
}
PROFILE_LABELS = {"basic": "profiles: basic, standard, deep", "standard": "profiles: standard, deep",
                  "deep": "profile: deep"}


def rule_specs():
    return [CheckSpec(check_id=rule.check_id, module=MODULE, title=rule.description, severity=rule.severity,
                      confidence=rule.confidence, requires_root=rule.privileged,
                      enabled_by=PROFILE_LABELS[rule.profile], verify=rule.verify, remediation=rule.remediation,
                      references=rule.references, severities=VARIABLE_SEVERITIES.get(rule.check_id, ()),
                      subject=GRANULAR_SUBJECTS.get(rule.check_id, rule.subject))
            for rule in all_rules("deep")]
