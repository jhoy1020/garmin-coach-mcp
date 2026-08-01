# How to run & use your Garmin Coach — on your PC

A friendly, no-jargon walkthrough. **Total setup time: ~2 minutes, done once.**

> This is the **local** setup: Claude Code on your PC. To reach the same server from
> your phone with the PC switched off, see [remote-setup.md](remote-setup.md). Local
> mode is the default, so nothing below changes when you add the hosted deployment.

---

## The one thing to understand first

You **don't** start this server yourself and leave it running. It's an *MCP server* —
Claude Code launches it automatically in the background whenever you ask a Garmin
question, and shuts it down when done. It's already registered and connected.

So there's really only **one** manual step you ever do: **log in to Garmin once.**

```
┌─────────────┐   asks about Garmin   ┌──────────────────┐   reads   ┌─────────┐
│ Claude Code │ ────────────────────▶ │ garmin-coach     │ ────────▶ │ Garmin  │
│  (you type) │ ◀──────────────────── │ (auto-launched)  │ ◀──────── │ Connect │
└─────────────┘      answer           └──────────────────┘   token   └─────────┘
```

---

## Step 1 — Log in to Garmin (one time)

In this Claude Code prompt, type the following and press Enter (the leading `!` runs it
as a command so your password goes straight to Garmin, not through the chat):

```
!<repo>\.venv\Scripts\garmin-coach-login.exe
```

You'll be asked for:
1. **Garmin email**
2. **Garmin password** (hidden as you type)
3. **MFA / 2FA code** — only if your Garmin account has two-factor turned on

On success you'll see `[OK] Logged in as <your name>.` A login token is now saved at
`C:\Users\<user>\.garminconnect`. You won't need to do this again unless it expires
(then just re-run the same command).

---

## Step 2 — Reload so Claude sees the connection

If Claude Code was already open, reload it (close and reopen, or run `/mcp` and let it
reconnect). You can confirm it's live any time with:

```
!claude mcp list
```

Look for: `garmin-coach: ... ✔ Connected`.

---

## Step 3 — Just ask

Now talk to Claude normally. It will call the right tool for you. Examples:

**Look at your data**
- "Show my last 5 Garmin activities."
- "How was my sleep and recovery last night?"
- "Chart my resting heart rate over the last 8 weeks."

**Strength & progressive overload**
- "What were my bench press weights this month — am I progressing?"
- "What weight should I do next for squats?"

**Create a workout on your watch** (optional)
- "Make a push-day strength workout: 3×10 bench at 60kg, 3×8 overhead press at 35kg,
  and schedule it for tomorrow."
- Then check the **Garmin Connect app** to see it. Not right? Say "delete that workout."

---

## Quick reference

| I want to… | Do this |
|------------|---------|
| Log in / fix an expired login | `!<repo>\.venv\Scripts\garmin-coach-login.exe` |
| Check it's connected | `!claude mcp list` |
| Use it | Just ask Claude a Garmin question |
| See available tools in a session | type `/mcp` |

---

## Troubleshooting

- **"garmin_not_authenticated"** → your token is missing or expired. Re-run the login
  command in Step 1.
- **`garmin-coach` not in `claude mcp list`** → re-add it:
  ```
  !claude mcp add garmin-coach -s user -- <repo>\.venv\Scripts\python.exe -m garmin_coach_mcp.server
  ```
- **Strength tools return nothing** → the workout must be logged as a *Strength*
  activity **with weights** on your watch for the data to exist.
- **A created workout looks wrong** → ask Claude to "list my workouts" then "delete
  workout &lt;id&gt;". Workout creation uses Garmin's unofficial format, so treat it as
  best-effort.

---

## Good to know

- **Privacy:** everything runs on your PC. Only a refreshable token is stored locally —
  never your password.
- **Unofficial API:** this uses `python-garminconnect`, which isn't sanctioned by
  Garmin. It works well but could break if Garmin changes their backend.
