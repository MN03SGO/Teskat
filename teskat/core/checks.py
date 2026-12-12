"""Construct consistently identified check results and describe available checks."""
from dataclasses import dataclass

from cybermirror.core.models import CheckResult, Finding


def check(module: str, target: str, check_id: str, subject: str, status: str, *,
          title: str = "", description: str = "", severity: str = "informational",
          evidence: str = "", remediation: str = "", detail: str = "",
          confidence: str = "medium", verify: str = "", references: tuple[str, ...] = (), note: str = "") -> CheckResult:
    finding = None
    if status == "fail":
        finding = Finding(module=module, target=target, check_id=check_id, subject=subject,
                          title=title, description=description, severity=severity,
                          evidence=evidence, remediation=remediation, confidence=confidence,
                          verify=verify, references=list(references), note=note)
    return CheckResult(module=module, check_id=check_id, subject=subject, status=status,
                       finding=finding, detail=detail, severity=severity, confidence=confidence,
                       evidence=evidence, remediation=remediation, verify=verify, references=list(references))


@dataclass(frozen=True)
class CheckSpec:
    """Static description of a check, used by `cybermirror checks list` and the README."""
    check_id: str
    module: str
    title: str
    severity: str
    confidence: str
    requires_root: bool
    enabled_by: str
    verify: str
    remediation: str
    references: tuple[str, ...]
    severities: tuple[str, ...] = ()  # Every severity the check can report, when it varies.
    subject: str = ""

    def severity_text(self) -> str:
        values = self.severities or (self.severity,)
        return f"{self.severity} (varies: {', '.join(values)})" if len(values) > 1 else self.severity

    def to_dict(self) -> dict:
        return {"check_id": self.check_id, "module": self.module, "title": self.title,
                "severity": self.severity, "possible_severities": list(self.severities or (self.severity,)),
                "confidence": self.confidence, "requires_root": self.requires_root,
                "enabled_by": self.enabled_by, "subject": self.subject, "verify": self.verify,
                "remediation": self.remediation, "references": list(self.references)}
