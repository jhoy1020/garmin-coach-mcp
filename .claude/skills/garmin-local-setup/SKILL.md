---
name: garmin-local-setup
description: Set up or troubleshoot the garmin-coach-mcp server on the user's own machine — virtualenv, Garmin login, and MCP client registration. Use when the user has just cloned this repo, says "set up garmin coach", "connect my Garmin", or "install this MCP server"; when a tool returns garmin_not_authenticated; or when garmin-coach is missing from `claude mcp list`.
---

# Local setup

Gets a fresh clone to a working MCP server. Takes about two minutes, most of it the
Garmin login.

## The whole thing is one command

```
python scripts/setup_local.py
```

Or the shims, which just find a Python first: `.\scripts\setup.ps1` / `./scripts/setup.sh`.

It does five things, each detect-then-act, so re-running is safe and prints `SKIP`
rather than redoing work:

1. checks Python is 3.10+
2. creates `.venv` and installs the package into it
3. runs the one-time Garmin login
4. registers the server with Claude Code **using this checkout's own path**
5. enables the pre-commit credential scanner

Then verify:

```
python scripts/doctor.py
```

Eight checks. The one that matters most is `garmin connection` — it actually calls
Garmin and reports the account name, which is the only proof the stored token still
works.

## The password rule

**Never accept the user's Garmin password in the conversation, and never offer to type
it for them.** Step 3 spawns the login as a child process with the real terminal
attached, so the password goes straight to Garmin. In Claude Code, tell the user to run
it themselves with a leading `!`:

```
!python scripts/setup_local.py
```

If they paste a password to you anyway, tell them plainly to change it — it is now in a
conversation transcript.

They will be asked for: Garmin email, password (hidden), and an MFA code if their
account has two-factor enabled.

## Registering with a client other than Claude Code

If the `claude` CLI is not on PATH, the script prints both the exact
`claude mcp add` line and a `claude_desktop_config.json` block. Both use this
checkout's interpreter path, computed at runtime — do not hand-write these, and never
copy a path out of the docs.

## Common failures

| Symptom | Cause | Fix |
|---|---|---|
| `garmin_not_authenticated` | no token, or it expired | `python scripts/setup_local.py --force-login` |
| `garmin-coach` missing from `claude mcp list` | never registered | `python scripts/setup_local.py` |
| Registered, but tools fail after moving the folder | the registration points at the old path | `python scripts/setup_local.py --force` |
| Strength tools return nothing | the workout must be logged as a **Strength** activity *with weights* on the watch | not a bug |
| `doctor` says the token was rejected | Garmin invalidated it | `--force-login` |

`doctor.py` names the fix for each failure it reports, so run it first and read the
`->` line rather than guessing.

## After it works

Restart Claude Code so it picks up the registration, then just ask a question — see the
`garmin-coach-usage` skill for what the tools can answer.

If the user wants this from their phone, that is a different job: the
`garmin-azure-deploy` skill. Mention it costs about $5/month and takes ~20 minutes, so
they can decline.
