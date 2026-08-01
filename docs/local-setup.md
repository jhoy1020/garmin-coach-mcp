# Local setup

Run the server on your own machine, where Claude Code launches it as a subprocess.
Nothing listens on a socket, so nothing needs authenticating.

About two minutes, most of it the Garmin login.

## Prerequisites

- **Python 3.10+** — check with `python --version`. If that opens the Microsoft Store,
  install from [python.org](https://www.python.org/downloads/) and check again.
- **Git**
- **A Garmin Connect account** with some activity data
- **Claude Code** — optional; the setup script prints manual instructions for other MCP
  clients

## Setup

```powershell
git clone https://github.com/jhoy1020/garmin-coach-mcp.git
cd garmin-coach-mcp
.\scripts\setup.ps1
```

```bash
git clone https://github.com/jhoy1020/garmin-coach-mcp.git
cd garmin-coach-mcp
./scripts/setup.sh
```

Both are shims that locate a Python and run `scripts/setup_local.py`. There is nothing
to edit and no path to fill in — every path is derived from wherever you cloned it.

### What it does

| Step | Detail |
|---|---|
| Checks Python | 3.10+ required |
| Creates `.venv` | reuses an existing one |
| Installs the package | `pip install -e .`; `--dev` also installs pytest |
| **Garmin login** | interactive — see below |
| Registers with Claude Code | using this checkout's own interpreter path |
| Enables the commit scanner | so credentials can't reach a commit |

Each step detects before acting, so re-running prints `SKIP` rather than redoing work.

### The Garmin login

You will be asked for:

1. your **Garmin email**
2. your **Garmin password** — hidden as you type
3. an **MFA code**, if your Garmin account has two-factor enabled

This runs as a separate process with your terminal attached, so the password goes
straight to Garmin. **It never passes through the setup script, and it must never be
typed into a chat.** Working through Claude Code, run it yourself with a leading `!`:

```
!python scripts/setup_local.py
```

On success the token is cached in `~/.garminconnect`. You will not need to do it again
until Garmin expires it, which happens every few weeks.

## Verify

```
python scripts/doctor.py
```

Eight checks. The one that matters is `garmin connection` — it actually calls Garmin and
reports your account name, which is the only real proof the token works.

```
  PASS  python             3.12
  PASS  venv               <repo>/.venv/bin/python
  PASS  package            0.2.0
  PASS  login command      <repo>/.venv/bin/garmin-coach-login
  PASS  garmin token       ~/.garminconnect (updated 0d ago)
  PASS  garmin connection  connected as <your name>
  PASS  mcp registration   points at this checkout
  PASS  commit scanner     enabled
```

Then **restart Claude Code** so it picks up the registration.

## Use it

Just ask — Claude picks the tool. Things that work well:

**Your data**
- "Show my last 5 Garmin activities."
- "How was my sleep and recovery last night?"
- "Chart my resting heart rate over the last 8 weeks."

**Strength progression**
- "What were my bench press weights this month — am I progressing?"
- "What weight should I do next for squats?"

**Write a workout to your watch**
- "Make a push-day workout: 3×10 bench at 60kg, 3×8 overhead press at 35kg, and schedule
  it for tomorrow."
- Then check the **Garmin Connect app**. Not right? Say "delete that workout."

Type `/mcp` in a session to list the tools. `garmin_status` is a good first call — it
confirms the connection and shows whose account is attached.

## Quick reference

| I want to… | Command |
|---|---|
| Set up, or repair anything | `python scripts/setup_local.py` |
| Log in again after expiry | `python scripts/setup_local.py --force-login` |
| Re-register after moving the folder | `python scripts/setup_local.py --force` |
| Find out what's wrong | `python scripts/doctor.py` |
| Install test dependencies | `python scripts/setup_local.py --dev` |
| Run the tests | `python -m pytest` |

## Not working?

[troubleshooting.md](troubleshooting.md) is organised by what you actually see.
`doctor.py` also prints a `->` fix line under every failure it reports.

## Want it on your phone?

That needs a hosted deployment: [remote-setup.md](remote-setup.md). Roughly $5/month and
about twenty minutes.
