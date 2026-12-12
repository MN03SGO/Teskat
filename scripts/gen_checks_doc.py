#!/usr/bin/env python3
"""Regenerate the checks table in the READMEs from `teskat checks list --format md`.

Usage: python scripts/gen_checks_doc.py [--check]
With --check, exit 1 if a README is out of date instead of writing it.
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from teskat.modules.catalog import all_check_specs, render_checks  # noqa: E402

START = "<!-- checks:start -->"
END = "<!-- checks:end -->"
READMES = ("README.md", "README.en.md")


def expected(text: str) -> str:
    """Return the README text with the generated table between the markers."""
    if START not in text or END not in text:
        raise ValueError(f"Missing {START} / {END} markers")
    head, rest = text.split(START, 1)
    _old, tail = rest.split(END, 1)
    table = render_checks(all_check_specs(), "md")
    return f"{head}{START}\n{table}\n{END}{tail}"


def main(argv: list[str]) -> int:
    check_only = "--check" in argv
    stale = []
    for name in READMES:
        path = ROOT / name
        if not path.exists():
            continue
        current = path.read_text(encoding="utf-8")
        updated = expected(current)
        if updated != current:
            stale.append(name)
            if not check_only:
                path.write_text(updated, encoding="utf-8")
    if check_only and stale:
        print("Out of date: " + ", ".join(stale) + ". Run: python scripts/gen_checks_doc.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
