"""Validated, serializable audit results."""
from datetime import datetime, timezone
from enum import Enum
from hashlib import sha256
import socket
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def local_host_target() -> str:
    """Identify this machine without resolving its hostname on the network."""
    return f"host:{socket.gethostname().lower()}"


# Subject suffix of the summary result emitted when a granular check exceeds its result cap.
OVERFLOW_SUFFIX = ":overflow"


class Severity(str, Enum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    id: str = Field(default_factory=lambda: str(uuid4()), min_length=1)
    module: str = Field(min_length=1)
    check_id: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    schema_version: int = Field(default=1, ge=1, le=1)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    severity: Severity
    target: str = Field(min_length=1)
    evidence: str = ""
    remediation: str = ""
    note: str = ""
    confidence: Literal["high", "medium", "low"] = "medium"
    verify: str = ""
    references: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=utc_now)

    @field_validator("timestamp")
    @classmethod
    def timezone_required(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc)


class ModuleError(BaseModel):
    module: str
    message: str


class CheckResult(BaseModel):
    """The outcome of one identified check, with a finding only on failure."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    module: str = Field(min_length=1)
    check_id: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    status: Literal["pass", "fail", "unknown"]
    finding: Finding | None = None
    detail: str = ""
    severity: Severity = Severity.INFORMATIONAL
    confidence: Literal["high", "medium", "low"] = "medium"
    evidence: str = ""
    remediation: str = ""
    verify: str = ""
    references: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_finding(self):
        if (self.status == "fail") != (self.finding is not None):
            raise ValueError("A finding is required exactly when status is fail")
        if self.finding and (self.finding.module, self.finding.check_id, self.finding.subject) != (
            self.module, self.check_id, self.subject
        ):
            raise ValueError("Finding identity must match the check")
        return self


class ModuleIssue(BaseModel):
    """A partial check failure that leaves other results usable."""
    message: str


class ModuleMetadata(BaseModel):
    """Report context from a module (e.g. a crawl summary); never a finding or check result."""
    model_config = ConfigDict(extra="forbid")

    key: str = Field(min_length=1)
    value: Any


class ModuleRun(BaseModel):
    module: str
    status: Literal["ok", "error", "skipped"]
    error: str | None = None


class AuditResult(BaseModel):
    schema_version: int = Field(default=1, ge=1, le=1)
    target: str = Field(min_length=1)
    test_root: str | None = None
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)
    findings: list[Finding] = Field(default_factory=list)
    check_results: list[CheckResult] = Field(default_factory=list)
    errors: list[ModuleError] = Field(default_factory=list)
    module_runs: list[ModuleRun] = Field(default_factory=list)
    metadata: dict[str, dict[str, Any]] = Field(default_factory=dict)


def normalize_target(target: str) -> str:
    """Normalize URL hosts, default ports and trailing slashes; preserve path case."""
    if target.startswith("test-root:"):
        return "test-root:" + target[len("test-root:"):].rstrip("/")
    if "://" not in target:
        return target.lower().rstrip("/")
    parts = urlsplit(target)
    if not parts.hostname or parts.username is not None or parts.password is not None:
        raise ValueError("Target must have a host and no credentials")
    scheme = parts.scheme.lower()
    host = parts.hostname.encode("idna").decode("ascii").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    authority = host if port is None or (scheme, port) in (("http", 80), ("https", 443)) else f"{host}:{port}"
    return urlunsplit((scheme, authority, parts.path.rstrip("/"), parts.query, parts.fragment))


def fingerprint(finding: Finding) -> str:
    """Hash a stable, unambiguous identity without mutable finding details."""
    return check_fingerprint(finding.module, finding.check_id, finding.target, finding.subject)


def check_fingerprint(module: str, check_id: str, target: str, subject: str) -> str:
    identity = [module, check_id, normalize_target(target), subject]
    return sha256("|".join(identity).encode("utf-8")).hexdigest()
