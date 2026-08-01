---
name: garmin-coach-usage
description: Answer questions about the user's Garmin data using the garmin-coach MCP tools — activities, per-set strength history, sleep and recovery, trends, and creating or scheduling workouts. Use when the user asks about their workouts, sleep, recovery, resting heart rate, lifting progress, or wants a workout put on their watch.
---

# Using the Garmin tools

## Which tool answers what

| Question | Tool |
|---|---|
| "Is this connected?" / "whose account?" | `garmin_status` |
| "What have I done lately?" | `list_activities` |
| "Details of that session?" | `get_activity` |
| "What did I actually lift?" | `get_exercise_sets` |
| "Is my bench going up?" | `get_strength_history` |
| "How did I sleep? Am I recovered?" | `get_recovery` |
| "How is my resting HR trending?" | `get_trends` |
| "What weight next?" | `suggest_next_weight` |
| Create / schedule / delete a workout | `create_strength_workout`, `schedule_workout`, `delete_workout` |

Start with `garmin_status` if anything looks wrong — it distinguishes "not authenticated"
from "no data".

## What data actually exists

- **Strength history needs sets logged with weights on the watch.** If the user recorded
  a lifting session as a generic "Cardio" or "Other" activity, or logged no weights,
  these tools correctly return nothing. Say that rather than implying a bug.
- Sleep and body-battery need the watch worn overnight.
- Garmin's API is **unofficial**. A backend change can break a tool without warning;
  that is a known, accepted limitation of the project.

## Be careful with these

**`suggest_next_weight` is a heuristic, not coaching.** It extrapolates from recent
sets. It knows nothing about how the user slept, whether they are injured, or what their
programme is. Present it as a starting point and let them judge.

**The three write tools change a real Garmin calendar.**

- Confirm before calling them.
- `create_strength_workout` builds Garmin's **unofficial** workout schema. Always tell
  the user to open the Garmin Connect app and check it looks right.
- Always mention `delete_workout` as the undo, and keep the returned `workout_id` handy
  so you can offer it concretely.
- If `GARMIN_COACH_READONLY` is set they will not be in the tool list at all — that is
  configuration, not a failure.

## Dates and "today"

Tools that resolve "today" use the **server's** clock. Locally that is the user's
machine. Hosted, it is the container's `TZ` — which defaults to UTC and will resolve to
tomorrow from late afternoon onward, returning empty results, unless
`GARMIN_COACH_TIMEZONE` is set. If "today" looks empty in the evening on a hosted
deployment, that is the first thing to check.

## Limits

`get_trends` and `get_strength_history` clamp their arguments, and `list_activities` /
`list_workouts` clamp `limit`. Each data point is one request against an unofficial API,
and hammering it gets the account rate-limited — so a request for "daily resting HR for
the past year" comes back sampled, not refused. Say the series was widened rather than
presenting it as complete daily data.

## When a tool fails

- `garmin_not_authenticated` → the token is missing or expired. `python
  scripts/setup_local.py --force-login`, and for a hosted deployment
  `python scripts/seed_token.py` afterwards.
- Anything else returns a generic message plus a `detail` field naming the exception
  class. `GarminConnectTooManyRequestsError` means back off; the full detail is in the
  server log, deliberately not in the response.
