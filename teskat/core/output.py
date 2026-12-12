"""Render audit results for terminal use and pipelines."""
import json
import re

from cybermirror import __version__
from cybermirror.core.models import AuditResult, Severity, fingerprint

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_MD_ESCAPE_RE = re.compile(r"([\\`*\[\]()<>#|])")


def sanitize_text(value: str) -> str:
    """Strip ANSI escape sequences and neutralize C0/C1 control characters."""
    cleaned = _ANSI_RE.sub(lambda m: repr(m.group(0))[1:-1], value)
    cleaned = _CONTROL_RE.sub(lambda m: f"\\x{ord(m.group(0)):02x}", cleaned)
    return cleaned


def _escape_inline(value: str) -> str:
    """Escape untrusted text for single-line terminal display."""
    cleaned = sanitize_text(value)
    return cleaned.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")


def _escape_markdown(value: str) -> str:
    """Escape untrusted text so it cannot inject Markdown structure or HTML."""
    cleaned = _escape_inline(value)
    return _MD_ESCAPE_RE.sub(r"\\\1", cleaned)


def _sanitize_json_obj(obj):
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, list):
        return [_sanitize_json_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {sanitize_text(str(k)): _sanitize_json_obj(v) for k, v in obj.items()}
    return obj


def _format_metadata_value(value) -> str:
    if isinstance(value, dict):
        return "; ".join(f"{key}: {_format_metadata_value(item)}" for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return ", ".join(_format_metadata_value(item) for item in value)
    return str(value)


def _metadata_entries(result: AuditResult) -> list[tuple[str, str]]:
    return [(f"{module}.{key}", _format_metadata_value(value))
            for module, entries in result.metadata.items() for key, value in entries.items()]


def render(
    result: AuditResult,
    output_format: str,
    *,
    include_results: bool = False,
    suppressions: list | None = None,
    show_suppressed: bool = False,
) -> str:
    from cybermirror.core.suppressions import partition_findings

    warning = "WARNING: this is not an audit of the real system"
    unknown = [item for item in result.check_results if item.status == "unknown"]
    active_findings, suppressed_pairs = partition_findings(result.findings, suppressions or [])
    suppressed_count = len(suppressed_pairs)

    if output_format == "json":
        payload = _sanitize_json_obj(result.model_dump(mode="json"))
        if suppressed_count:
            payload["suppressed_count"] = suppressed_count
            if not show_suppressed:
                suppressed_ids = {(f.check_id, f.subject, f.target) for f, _ in suppressed_pairs}
                payload["findings"] = [
                    item for item in payload["findings"]
                    if (item["check_id"], item["subject"], item["target"]) not in suppressed_ids
                ]
            else:
                sup_map = {(f.check_id, f.subject, f.target): s.to_dict() for f, s in suppressed_pairs}
                for item in payload["findings"]:
                    key = (item["check_id"], item["subject"], item["target"])
                    if key in sup_map:
                        item["suppressed"] = True
                        item["suppression"] = _sanitize_json_obj(sup_map[key])
        return json.dumps(payload, ensure_ascii=False, indent=2)

    if output_format == "jsonl":
        lines = []
        for item in active_findings:
            row = item.model_dump(mode="json")
            row["type"] = "finding"
            lines.append(json.dumps(_sanitize_json_obj(row), ensure_ascii=False))
        if show_suppressed:
            for item, sup in suppressed_pairs:
                row = item.model_dump(mode="json")
                row["type"] = "finding"
                row["suppressed"] = True
                row["suppression"] = sup.to_dict()
                lines.append(json.dumps(_sanitize_json_obj(row), ensure_ascii=False))
        if include_results:
            for item in result.check_results:
                if item.status in ("unknown", "pass"):
                    lines.append(json.dumps(_sanitize_json_obj({
                        "type": "check_result",
                        "target": result.target,
                        "status": item.status,
                        "check": item.model_dump(mode="json"),
                    }), ensure_ascii=False))
        if result.metadata:
            lines.insert(0, json.dumps(_sanitize_json_obj({"type": "report_metadata", "target": result.target,
                                                           "metadata": result.metadata}), ensure_ascii=False))
        if result.test_root is not None:
            lines.insert(0, json.dumps(_sanitize_json_obj({"type": "audit_metadata", "target": result.target,
                                                           "test_root": result.test_root, "warning": warning}),
                                       ensure_ascii=False))
        return "\n".join(lines)

    if output_format == "sarif":
        rules = {}
        results = []
        levels = {"informational": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}

        def add_sarif_result(item, sup=None):
            rules.setdefault(item.check_id, {"id": item.check_id, "shortDescription": {"text": sanitize_text(item.title)}})
            entry = {"ruleId": item.check_id, "level": levels[item.severity.value],
                     "message": {"text": sanitize_text(item.description)},
                     "partialFingerprints": {"cybermirror/v1": fingerprint(item)},
                     "properties": {"target": sanitize_text(item.target), "subject": sanitize_text(item.subject),
                                    "evidence": sanitize_text(item.evidence), "remediation": sanitize_text(item.remediation),
                                    "confidence": item.confidence, "verify": sanitize_text(item.verify),
                                    "references": [sanitize_text(ref) for ref in item.references],
                                    "note": sanitize_text(item.note)}}
            if sup is not None:
                entry["suppressions"] = [{
                    "kind": "inSource",
                    "status": "accepted",
                    "justification": sanitize_text(sup.reason),
                }]
            results.append(entry)

        for item in active_findings:
            add_sarif_result(item)
        for item, sup in suppressed_pairs:
            add_sarif_result(item, sup)

        payload = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                   "runs": [{"tool": {"driver": {"name": "CyberMirror", "version": __version__,
                                                 "rules": list(rules.values())}}, "results": results}]}
        if result.test_root is not None or unknown:
            run = payload["runs"][0]
            notifications = [{"level": "warning",
                              "message": {"text": sanitize_text(f"{item.check_id} ({item.subject}): {item.detail}")}}
                             for item in unknown]
            if result.test_root is not None:
                notifications.insert(0, {"level": "warning", "message": {"text": warning}})
                run["properties"] = {"test_root": sanitize_text(result.test_root), "target": sanitize_text(result.target)}
            success = not result.errors and all(module.status != "error" for module in result.module_runs)
            run["invocations"] = [{"executionSuccessful": success, "toolExecutionNotifications": notifications}]
        if result.metadata:
            payload["runs"][0].setdefault("properties", {})["metadata"] = _sanitize_json_obj(result.metadata)
        return json.dumps(payload, ensure_ascii=False, indent=2)

    if output_format == "md":
        summary_suffix = f" | {suppressed_count} suppressed" if suppressed_count else ""
        lines = ["# CyberMirror audit", "", f"Target: `{_escape_markdown(result.target)}`{summary_suffix}", ""]
        if result.test_root is not None:
            lines.extend([f"> **{warning}** (`{_escape_markdown(result.test_root)}`)", ""])
        for item in active_findings:
            lines.extend([f"## {_escape_markdown(item.title)} ({item.severity.value})", "", _escape_markdown(item.description), "",
                          f"Evidence: {_escape_markdown(item.evidence)}", "", f"Remediation: {_escape_markdown(item.remediation)}", "",
                          f"Confidence: {item.confidence}", "", f"Verify: {_escape_markdown(item.verify)}", "",
                          f"References: {', '.join(_escape_markdown(ref) for ref in item.references)}", ""])
            if item.note:
                lines.extend([f"Note: {_escape_markdown(item.note)}", ""])
        if show_suppressed and suppressed_pairs:
            lines.extend(["## Suppressed findings", ""])
            for item, sup in suppressed_pairs:
                lines.extend([
                    f"### [SUPPRESSED] {_escape_markdown(item.title)} ({item.severity.value})",
                    "",
                    f"Reason: {_escape_markdown(sup.reason)} (expires {sup.expires.isoformat()})",
                    "",
                ])
        if unknown:
            lines.extend(["## Unknown checks", ""])
            lines.extend(f"- {_escape_markdown(item.check_id)} ({_escape_markdown(item.subject)}): {_escape_markdown(item.detail)}"
                         for item in unknown)
            lines.append("")
        if result.metadata:
            lines.extend(["## Report metadata", ""])
            lines.extend(f"- {_escape_markdown(key)}: {_escape_markdown(value)}" for key, value in _metadata_entries(result))
        return "\n".join(lines).rstrip()

    if output_format != "text":
        raise ValueError(f"Unsupported format: {output_format}")
    sup_text = f" | {suppressed_count} suppressed" if suppressed_count else ""
    lines = [
        f"Target: {_escape_inline(result.target)}",
        f"Findings: {len(active_findings)} | Module errors: {len(result.errors)}{sup_text}",
    ]
    if result.test_root is not None:
        lines.append(f"{warning}: {_escape_inline(result.test_root)}")
    for severity in reversed(list(Severity)):
        group = [item for item in active_findings if item.severity == severity]
        if group:
            lines.append(f"\n{severity.value.upper()} ({len(group)})")
            for item in group:
                lines.append(f"  - {_escape_inline(item.title)}: {_escape_inline(item.description)}")
                if item.evidence:
                    lines.append(f"    Evidence: {_escape_inline(item.evidence)}")
                if item.remediation:
                    lines.append(f"    Remediation: {_escape_inline(item.remediation)}")
                if item.verify:
                    lines.append(f"    Verify: {_escape_inline(item.verify)}")
                lines.append(f"    Confidence: {item.confidence}")
                if item.references:
                    lines.append(f"    References: {', '.join(_escape_inline(ref) for ref in item.references)}")
                if item.note:
                    lines.append(f"    Note: {_escape_inline(item.note)}")
    if show_suppressed and suppressed_pairs:
        lines.append(f"\nSUPPRESSED ({len(suppressed_pairs)})")
        for item, sup in suppressed_pairs:
            lines.append(f"  - [SUPPRESSED] {_escape_inline(item.title)} ({item.check_id} / {_escape_inline(item.subject)})")
            lines.append(f"    Reason: {_escape_inline(sup.reason)} (expires {sup.expires.isoformat()})")
    if unknown:
        lines.append("\nUNKNOWN CHECKS")
        lines.extend(f"  - {_escape_inline(item.check_id)} ({_escape_inline(item.subject)}): {_escape_inline(item.detail)}"
                     for item in unknown)
    if result.metadata:
        lines.append("\nREPORT METADATA")
        lines.extend(f"  - {_escape_inline(key)}: {_escape_inline(value)}" for key, value in _metadata_entries(result))
    return "\n".join(lines)
