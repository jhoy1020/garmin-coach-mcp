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
    # Matches both a quoted assignment and a bare `.env`-style one. The unquoted form
    # is the shape this project's own secrets take (GARMIN_COACH_SECRET=<43 chars>),
    # and the previous pattern required quotes, so it could never have caught them.
    #
    # The leading `^.*?` rather than `\b` before the keyword is deliberate: it lets
    # GARMIN_COACH_SECRET= match while leaving `secretRef: 'entra-client-secret'` in
    # the Bicep alone. The unquoted branch needs both a 20-char floor and the
    # end-of-line anchor, or it fires on ordinary config lines.
    "assigned secret": re.compile(
        r"(?im)^.*?(secret|password|passwd|token|api[_-]?key)\s*[:=]\s*"
        r"(?:['\"][^'\"\s${}<>]{16,}['\"]|[A-Za-z0-9+/=_~.-]{20,})\s*$"
    ),
}

# Shapes of things that are not credentials but should not be published either. This
# repository is public, and the failure mode it kept hitting was not a leaked key — it
# was a developer's home directory, a real resource-group name and a real region baked
# into copy-paste commands, which are useless to a reader and identifying for the author.
#
# Reported separately from PATTERNS so a hit reads as "personal data", not "credential",
# but still blocking: a warning nobody must act on is a warning nobody acts on.
PERSONAL_PATTERNS = {
    "Windows home directory": re.compile(
        r"(?i)[a-z]:\\users\\(?!<|\{|\$|%|user\b|username\b|you\b|public\b)[a-z0-9._-]+"
    ),
    "POSIX home directory": re.compile(
        r"/(?:home|Users)/(?!<|\$|\{|user\b|username\b|you\b)[a-z][a-z0-9._-]*"
    ),
    "absolute path into a checkout": re.compile(r"(?i)[a-z]:\\[^\s\"'<>|]*garmin-coach-mcp"),
    "resource group name": re.compile(r"\brg-(?!<|\$|\{)[a-z0-9][a-z0-9-]{2,}"),
    "Azure region in a command": re.compile(
        r"(?i)(?:--location|--region|\s-l)\s+(?!<|\$|\{)(?:east|west|north|south|central|canada|brazil|uk|france|germany|norway|switzerland|sweden|poland|italy|spain|australia|japan|korea|india|uae|qatar|israel|southafrica)[a-z0-9]*"
    ),
    "Container Apps FQDN": re.compile(
        r"(?<![<\w-])[a-z0-9-]+\.[a-z0-9-]+\.azurecontainerapps\.io"
    ),
    "bare GUID": re.compile(
        r"(?<![<\w-])(?!00000000-)(?!7f951dda-)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\w>-])"
    ),
    "email address": re.compile(
        r"(?i)\b(?!noreply@|you@example|user@example|someone@example)[a-z0-9._%+-]+@(?!example\.(?:com|org|net)\b)[a-z0-9.-]+\.[a-z]{2,}"
    ),
    "hardcoded credential expiry": re.compile(r"(?i)expir\w*[^.\n]{0,40}\b20\d\d-\d\d-\d\d"),
}

# Opt out on a single line, in a way that shows up in a diff and demands a reason.
PERSONAL_PRAGMA = "check-secrets: allow personal"

# Files that legitimately discuss credentials without containing one.
ALLOWLIST = {
    ".env.example",            # a template of empty keys
    "scripts/check_secrets.py",  # contains the patterns themselves
    # Contains one deliberate example of every shape the scanner looks for — that is
    # what it tests. Exempting it is unavoidable; the file is also the reason a change
    # to any pattern has to stay honest.
    "tests/test_check_secrets.py",
    ".gitignore",
    # Hardcoded fixtures, never valid anywhere. These tests need literal secret-shaped
    # strings to test against; the values are meaningless outside the test process.
    # Listed individually rather than allowlisting `tests/` wholesale, so a new test
    # file carrying a real credential is still caught.
    "tests/test_http_gate.py",
    "tests/test_oauth_broker.py",
    "tests/test_config_guards.py",
}


def tracked_files() -> list[str]:
    """List files to scan, or exit non-zero.

    Fails closed on purpose. Previously the return code was ignored, so running outside
    a git repository — or with git missing — printed "checked 0 files, no credentials
    found" and exited 0. As a pre-commit hook that is worse than having no hook: it
    reports success it did not earn. A scanner that cannot enumerate its inputs has not
    found nothing; it has found out nothing.
    """
    try:
        out = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            capture_output=True, text=True, check=False,
        )
    except OSError as exc:
        raise SystemExit(f"check_secrets: could not run git: {exc}")
    if out.returncode != 0:
        raise SystemExit(
            f"check_secrets: git failed ({out.returncode}): {out.stderr.strip()}"
        )
    files = [f for f in out.stdout.split("\n") if f.strip()]
    if not files:
        raise SystemExit("check_secrets: git listed no files — refusing to pass vacuously")
    return files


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

        # Personal data is checked per line so a single justified exception doesn't
        # require exempting the whole file.
        for lineno, line_text in enumerate(text.splitlines(), start=1):
            if PERSONAL_PRAGMA in line_text:
                continue
            for label, pattern in PERSONAL_PATTERNS.items():
                match = pattern.search(line_text)
                if match:
                    problems.append(
                        f"{f}:{lineno}: possible personal data "
                        f"({label}): {match.group(0)[:60]}"
                    )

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
