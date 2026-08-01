# Agent instructions

Full context: [CLAUDE.md](CLAUDE.md). The essentials are inlined here because a pointer
is easy to skip.

## This repository is public

Never write into a tracked file: a real username or absolute path, a real resource group
/ region / FQDN, a tenant / subscription / client / object GUID, an email, or a
credential expiry date. Use `<placeholder>` in docs; derive paths at runtime in code.

`python scripts/check_secrets.py` enforces this, runs as a pre-commit hook, and runs in
CI. Run it before proposing a commit.

## Secrets

- They live in exactly two gitignored places: `.azure/<env>/.env` and `~/.garminconnect`.
- **Do not run `azd env get-values`** — it prints three live credentials into the
  transcript. Use `python scripts/doctor.py`, which redacts.
- **Never ask the user for their Garmin password.** Hand them
  `python scripts/setup_local.py` and let them type it into their own terminal.

## Use the scripts

Do not hand out `az`/`azd` command lines. If a script cannot do it, extend the script.

| Task | Command |
|---|---|
| Set up locally | `python scripts/setup_local.py` |
| Diagnose | `python scripts/doctor.py` (`--remote`, `--json`) |
| Deploy | `python scripts/deploy.py` |
| Entra app | `python scripts/entra_app.py` |
| Seed the Garmin token | `python scripts/seed_token.py` |
| Rotate secrets | `python scripts/rotate_secrets.py --help` |

## Rails

Confirm before `azd down`, `az ad app delete`, `az containerapp delete`, `git push
--force`, or a history rewrite.

Never, without an explicit informed request: set `GARMIN_COACH_ALLOWED_REDIRECT_HOSTS=*`,
remove the `aud` check, disable DNS-rebinding protection, or enable access logging while
a shared secret is set.

`create_strength_workout`, `schedule_workout` and `delete_workout` change a real Garmin
calendar. Confirm first.

## Conventions

Python 3.10+; `scripts/` is stdlib-only. Comments in this codebase explain *why* and are
load-bearing — do not strip them. Security fixes land with a test verified to fail
without the fix.
