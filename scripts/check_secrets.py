#!/usr/bin/env python
"""Refuse to let credentials reach a commit.

Run manually, or wire it in as a pre-commit hook:

    git config core.hooksPath .githooks

Checks two things: that files which should never be tracked aren't, and that no
tracked file contains something shaped like a live credential.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

# Paths that must never be tracked, whatever .gitignore currently says.
FORBIDDEN = (
    ".azure/",
    ".backup/",
    ".garminconnect/",
    "garmin_tokens.json",
    "docs/body-composition/",
    "training/",
)

# Shapes of things that are secret. Deliberately conservative — a false positive
# costs a moment, a false negative publishes a credential.
PATTERNS = {
    "Entra client secret": re.compile(r"\b[A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{31,}"),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    # A storage key is 64 random bytes, so 88 base64 characters ending in exactly "==".
    "Azure storage key": re.compile(r"\b[A-Za-z0-9+/]{86}=="),
    "connection string": re.compile(r"AccountKey=[A-Za-z0-9+/=]{20,}"),
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "assigned secret": re.compile(
        r"(?i)\b(secret|password|passwd|token|api[_-]?key)\s*[:=]\s*['\"][^'\"\s${}<]{16,}['\"]"
    ),
}

# Files that legitimately discuss credentials without containing one.
ALLOWLIST = {
    ".env.example",            # a template of empty keys
    "scripts/check_secrets.py",  # contains the patterns themselves
    ".gitignore",
    # A hardcoded fixture, never valid anywhere. The gate tests need a literal
    # secret to test against; the value is meaningless outside the test process.
    "tests/test_http_gate.py",
}


def tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True, text=True, check=False,
    )
    return [f for f in out.stdout.split("\n") if f.strip()]


def main() -> int:
    problems: list[str] = []
    files = tracked_files()

    for f in files:
        if any(f.startswith(p) or f == p.rstrip("/") for p in FORBIDDEN):
            problems.append(f"{f}: matches a path that must never be committed")

    for f in files:
        if f in ALLOWLIST:
            continue
        path = Path(f)
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for label, pattern in PATTERNS.items():
            match = pattern.search(text)
            if match:
                line = text[: match.start()].count("\n") + 1
                problems.append(f"{f}:{line}: looks like a {label}")

    if problems:
        print("Refusing to proceed — possible credentials found:\n", file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        print(
            "\nIf a match is a false positive, add the file to ALLOWLIST in "
            "scripts/check_secrets.py and say why.",
            file=sys.stderr,
        )
        return 1

    print(f"checked {len(files)} files — no credentials found")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
