"""Compare stored runs without assuming failed checks were resolved."""
import json
from pathlib import Path

from cybermirror.core.models import OVERFLOW_SUFFIX, normalize_target
from cybermirror.core.storage import connect


def history(path: Path | None = None, target: str | None = None, limit: int = 20) -> list[dict]:
    db = connect(path)
    try:
        if target:
            rows = db.execute("SELECT * FROM runs WHERE target = ? ORDER BY id DESC LIMIT ?",
                              (normalize_target(target), limit)).fetchall()
        else:
            rows = db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]
    finally:
        db.close()


def compare(path: Path | None = None, older: str | None = None, newer: str | None = None,
            target: str | None = None, suppressions: list | None = None) -> dict:
    db = connect(path)
    try:
        if bool(older) != bool(newer):
            raise ValueError("Provide both run IDs or labels, or neither")

        normalized = normalize_target(target) if target else None

        def get_run(identifier):
            if identifier.isdecimal():
                rows = db.execute("SELECT * FROM runs WHERE id = ?", (int(identifier),)).fetchall()
                if not rows:
                    raise ValueError(f"Run ID does not exist: {identifier}")
            else:
                if normalized:
                    rows = db.execute("SELECT * FROM runs WHERE label = ? AND target = ? ORDER BY id DESC",
                                      (identifier, normalized)).fetchall()
                else:
                    rows = db.execute("SELECT * FROM runs WHERE label = ? ORDER BY id DESC", (identifier,)).fetchall()
                if not rows:
                    raise ValueError(f"No run exists with label: {identifier}")
                if len(rows) > 1:
                    raise ValueError(f"Label is ambiguous: {identifier}")
            return rows[0]

        if older and newer:
            a, b = get_run(older), get_run(newer)
        else:
            if normalized is None:
                last = db.execute("SELECT target FROM runs ORDER BY id DESC LIMIT 1").fetchone()
                if last is None:
                    raise ValueError("No runs found")
                normalized = last[0]
            rows = db.execute("SELECT * FROM runs WHERE target = ? ORDER BY id DESC LIMIT 2", (normalized,)).fetchall()
            if len(rows) != 2:
                raise ValueError("Two runs for the same target are required")
            b, a = rows
        if a["target"] != b["target"] or (normalized and a["target"] != normalized):
            raise ValueError("Runs must have the same requested target")
        if a["id"] >= b["id"]:
            raise ValueError("The first run must precede the second")

        def findings(run_id):
            rows = db.execute("SELECT * FROM findings WHERE run_id = ? ORDER BY id", (run_id,)).fetchall()
            return {row["fingerprint"]: dict(row) for row in rows}

        def checks(run_id):
            rows = db.execute("SELECT * FROM check_results WHERE run_id = ?", (run_id,)).fetchall()
            results = {row["fingerprint"]: dict(row) for row in rows}
            for item in results.values():
                item["metadata"] = json.loads(item["metadata"])
            return results

        first, second = findings(a["id"]), findings(b["id"])
        first_checks, second_checks = checks(a["id"]), checks(b["id"])
        module_rows = db.execute("SELECT module, status, error FROM module_runs WHERE run_id = ?", (b["id"],)).fetchall()
        module_errors = [dict(row) for row in module_rows if row["status"] == "error"]
        newer_by_check: dict[tuple[str, str], list[dict]] = {}
        for item in second_checks.values():
            newer_by_check.setdefault((item["module"], item["check_id"]), []).append(item)

        # Runs saved before per-subject results aggregated several items under one subject; across
        # formats a missing or extra subject says nothing about whether an item was fixed or is new.
        mixed_formats = a["result_format"] != b["result_format"]
        older_failed_checks = {(item["module"], item["check_id"]) for item in first_checks.values()
                               if item["status"] == "fail"}

        def fully_covered(check):
            """The newer run evaluated every subject of this check, so a missing subject is resolved."""
            if mixed_formats:
                return False
            rows = newer_by_check.get((check["module"], check["check_id"]), [])
            return bool(rows) and all(row["status"] != "unknown" and not row["subject"].endswith(OVERFLOW_SUFFIX)
                                      for row in rows)

        changes = []
        for fp in sorted(first_checks.keys() | second_checks.keys()):
            before_check, after_check = first_checks.get(fp), second_checks.get(fp)
            old_status = before_check["status"] if before_check else None
            new_status = after_check["status"] if after_check else None
            if old_status != "fail" and new_status != "fail":
                continue
            before, after = first.get(fp), second.get(fp)
            if old_status == "fail" and new_status == "fail":
                status = "persistent"
            elif old_status == "fail" and new_status == "pass":
                status = "resolved"
            elif old_status == "fail" and new_status is None and fully_covered(before_check):
                status = "resolved"
            elif old_status == "fail":
                status = "unknown"
            elif old_status == "pass" and new_status == "fail":
                status = "regression"
            elif (old_status is None and mixed_formats
                  and (after_check["module"], after_check["check_id"]) in older_failed_checks):
                status = "unknown"
            else:
                status = "new"
            # Legacy informational findings may share the identity of a passing check.
            before = before if old_status == "fail" else None
            after = after if new_status == "fail" else None
            for row in (before, after):
                if row is not None:
                    row["data"] = json.loads(row["data"])
            suppression = None
            if suppressions and (after_check or before_check):
                ref = after_check or before_check
                for entry in suppressions:
                    if entry.matches(ref["check_id"], ref["subject"], a["target"]):
                        suppression = entry
                        break
            if suppression is not None and status in ("new", "persistent", "regression", "resolved"):
                status = "suppressed"
            changes.append({"status": status, "fingerprint": fp, "before": before, "after": after,
                            "before_check": before_check, "after_check": after_check,
                            "suppression": suppression.to_dict() if suppression is not None else None,
                            "severity_changed": bool(before and after and before["severity"] != after["severity"])})
        return {"target": a["target"], "older": dict(a), "newer": dict(b), "changes": changes,
                "module_errors": module_errors}
    finally:
        db.close()
