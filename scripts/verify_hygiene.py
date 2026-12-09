#!/usr/bin/env python3
"""Verify IncidentIQ repository hygiene: no tracked .env secrets and valid Markdown links."""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys


def main() -> int:
    tracked = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
    env_files = [f for f in tracked if re.search(r"(^|/)\.env($|\.(?!example$))", f)]
    if env_files:
        print(f"ERROR: Tracked secret/env files found: {env_files}", file=sys.stderr)
        return 1

    link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    broken: list[str] = []
    for md in sorted(pathlib.Path(".").rglob("*.md")):
        if any(part in ("node_modules", ".venv", "venv", "dist") for part in md.parts):
            continue
        if md.name == "AGENTS.md":
            continue
        text = md.read_text(encoding="utf-8")
        for target in link_re.findall(text):
            if target.startswith(("http://", "https://", "#")):
                continue
            target_path = (md.parent / target.split("#", 1)[0]).resolve()
            if not target_path.exists():
                broken.append(f"{md}: {target}")

    if broken:
        print(f"ERROR: Broken relative Markdown links: {broken}", file=sys.stderr)
        return 1

    print(f"Repository hygiene checks passed ({len(tracked)} tracked files checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
