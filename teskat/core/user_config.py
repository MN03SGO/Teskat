"""Strict TOML user configuration with source tracking and precedence."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import tomllib
from typing import Any

from cybermirror.core import safe_files

VALID_PROFILES = ("basic", "standard", "deep")
HSTS_MAX_AGE_FLOOR = 15552000
VALID_SEVERITIES = ("informational", "low", "medium", "high", "critical")

ALLOWED_KEYS: dict[str, str] = {
    "profile": "str",
    "fail_on": "str",
    "db": "str",
    "scope": "str",
    "service_shell_exceptions": "list_str",
    "suid_baseline": "list_str",
    "allowed_listener_ports": "list_int",
    "allowed_listener_processes": "list_str",
    "walk_pruned_names": "list_str",
    "walk_max_entries": "int",
    "walk_max_seconds": "float",
    "cert_warn_days": "int",
    "cert_critical_days": "int",
    "hsts_min_max_age": "int",
}

DEFAULTS: dict[str, Any] = {
    "profile": "standard",
    "fail_on": None,
    "db": None,
    "scope": None,
    "service_shell_exceptions": [],
    "suid_baseline": [],
    "allowed_listener_ports": [],
    "allowed_listener_processes": [],
    "walk_pruned_names": [],
    "walk_max_entries": 2000000,
    "walk_max_seconds": 120.0,
    "cert_warn_days": 14,
    "cert_critical_days": 7,
    "hsts_min_max_age": 31536000,
}

ENV_MAP: dict[str, str] = {
    "profile": "CYBERMIRROR_PROFILE",
    "fail_on": "CYBERMIRROR_FAIL_ON",
    "db": "CYBERMIRROR_DB",
    "scope": "CYBERMIRROR_SCOPE",
    "walk_max_entries": "CYBERMIRROR_WALK_MAX_ENTRIES",
    "walk_max_seconds": "CYBERMIRROR_WALK_MAX_SECONDS",
}


class UserConfigError(ValueError):
    """Invalid user configuration file or value."""


@dataclass
class LoadedConfig:
    path: Path
    values: dict[str, Any]
    sources: dict[str, str]
    warnings: list[str]


def default_config_path() -> Path:
    override = os.environ.get("CYBERMIRROR_CONFIG")
    if override:
        return Path(override).expanduser()
    base = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")).expanduser()
    return base / "cybermirror" / "config.toml"


def _find_key_line(text: str, key: str) -> int | None:
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")
    for lineno, raw in enumerate(text.splitlines(), 1):
        if pattern.match(raw):
            return lineno
    return None


def _check_world_writable(path: Path) -> str | None:
    try:
        mode = path.stat().st_mode
    except OSError:
        return None
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        return (f"Warning: config file is group- or world-writable ({oct(stat.S_IMODE(mode))}); "
                f"other users could change scan settings: {path}; run chmod go-w {path}")
    return None


def _validate_value(key: str, value: Any, path: Path, text: str) -> Any:
    expected = ALLOWED_KEYS[key]
    line = _find_key_line(text, key)
    loc = f" on line {line}" if line else ""
    if expected == "str":
        if not isinstance(value, str) or not value.strip():
            raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: expected non-empty string")
        if key == "profile" and value not in VALID_PROFILES:
            raise UserConfigError(f"Invalid value for 'profile'{loc} in {path}: must be one of {', '.join(VALID_PROFILES)}")
        if key == "fail_on" and value not in VALID_SEVERITIES:
            raise UserConfigError(f"Invalid value for 'fail_on'{loc} in {path}: must be one of {', '.join(VALID_SEVERITIES)}")
        return value.strip()
    if expected == "int":
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: expected positive integer")
        return value
    if expected == "float":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: expected positive number")
        return float(value)
    if expected == "list_str":
        if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
            raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: expected list of non-empty strings")
        return [item.strip() for item in value]
    if expected == "list_int":
        if not isinstance(value, list):
            raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: expected list of ports or ranges")
        ports: list[int] = []
        for item in value:
            if isinstance(item, bool):
                raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: expected port (1-65535) or range (e.g. '1714-1764')")
            if isinstance(item, int):
                if not 1 <= item <= 65535:
                    raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: port {item} out of range (1-65535)")
                ports.append(item)
            elif isinstance(item, str):
                text_item = item.strip()
                if "-" in text_item:
                    parts = text_item.split("-", 1)
                    if not all(p.strip().isdecimal() for p in parts):
                        raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: invalid port range '{item}'")
                    start, end = int(parts[0].strip()), int(parts[1].strip())
                    if not (1 <= start <= end <= 65535):
                        raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: invalid port range '{item}'")
                    ports.extend(range(start, end + 1))
                elif text_item.isdecimal() and 1 <= int(text_item) <= 65535:
                    ports.append(int(text_item))
                else:
                    raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: invalid port '{item}'")
            else:
                raise UserConfigError(f"Invalid value for '{key}'{loc} in {path}: expected port (1-65535) or range (e.g. '1714-1764')")
        return sorted(set(ports))
    return value


def load_user_config(path: Path | None = None, cli_overrides: dict[str, Any] | None = None) -> LoadedConfig:
    """Load config with precedence: CLI > environment > config.toml > defaults."""
    cfg_path = path if path is not None else default_config_path()
    values = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULTS.items()}
    sources = {k: "default" for k in DEFAULTS}
    warnings: list[str] = []

    if safe_files.exists(cfg_path):
        if safe_files.is_symlink(cfg_path):
            raise UserConfigError(f"Config file must not be a symbolic link: {cfg_path}")
        warning = _check_world_writable(cfg_path)
        if warning:
            warnings.append(warning)
        try:
            text = safe_files.read_text(cfg_path)
        except safe_files.SymlinkError as exc:
            raise UserConfigError(f"Config file must not be a symbolic link: {cfg_path}") from exc
        except (OSError, UnicodeError) as exc:
            raise UserConfigError(f"Cannot read config file {cfg_path}: {exc}") from exc
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise UserConfigError(f"Invalid TOML in {cfg_path}: {exc}") from exc
        for key, raw_value in data.items():
            if key not in ALLOWED_KEYS:
                line = _find_key_line(text, key)
                loc = f"line {line}" if line else "unknown line"
                raise UserConfigError(f"Unknown configuration key '{key}' on {loc} in {cfg_path}")
            values[key] = _validate_value(key, raw_value, cfg_path, text)
            sources[key] = f"config:{cfg_path}"

    for key, env_name in ENV_MAP.items():
        env_val = os.environ.get(env_name)
        if env_val is None or env_val == "":
            continue
        if key in ("profile",) and env_val not in VALID_PROFILES:
            raise UserConfigError(f"Invalid {env_name}: must be one of {', '.join(VALID_PROFILES)}")
        if key in ("fail_on",) and env_val not in VALID_SEVERITIES:
            raise UserConfigError(f"Invalid {env_name}: must be one of {', '.join(VALID_SEVERITIES)}")
        if key == "walk_max_entries":
            if not env_val.isdecimal() or int(env_val) < 1:
                raise UserConfigError(f"Invalid {env_name}: expected positive integer")
            values[key] = int(env_val)
        elif key == "walk_max_seconds":
            try:
                parsed = float(env_val)
            except ValueError as exc:
                raise UserConfigError(f"Invalid {env_name}: expected positive number") from exc
            if parsed <= 0:
                raise UserConfigError(f"Invalid {env_name}: expected positive number")
            values[key] = parsed
        else:
            values[key] = env_val
        sources[key] = f"env:{env_name}"

    if cli_overrides:
        for key, val in cli_overrides.items():
            if val is not None and key in values:
                values[key] = val
                sources[key] = "cli"

    if values["hsts_min_max_age"] < HSTS_MAX_AGE_FLOOR:
        raise UserConfigError(
            f"Invalid value for 'hsts_min_max_age' in {cfg_path}: must be at least {HSTS_MAX_AGE_FLOOR} (180 days)"
        )
    if values["cert_critical_days"] > values["cert_warn_days"]:
        raise UserConfigError(
            f"Invalid certificate thresholds in {cfg_path}: cert_critical_days ({values['cert_critical_days']}) "
            f"must not exceed cert_warn_days ({values['cert_warn_days']})"
        )

    return LoadedConfig(path=cfg_path, values=values, sources=sources, warnings=warnings)

