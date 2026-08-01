"""Pure analysis and shaping of Garmin Connect payloads.

Deliberately free of network, MCP and transport concerns: everything here takes
plain dicts and returns plain dicts, so the numbers that become real training
decisions (1RM estimates, next-weight suggestions) can be unit-tested directly.

``collect_strength_sessions`` is the one exception — it needs a logged-in client to
walk activities — but the parsing and the suggestion rule it feeds are pure.
"""

from __future__ import annotations

import datetime as _dt
from collections import Counter
from typing import Any

# --------------------------------------------------------------------------- #
# units
# --------------------------------------------------------------------------- #
LB_PER_KG = 2.2046226

# Sets below this fraction of a session's top load are treated as warm-ups and
# excluded when deciding what the working weight was.
WARMUP_THRESHOLD = 0.8

# Both arguments to the strength tools come from the model, and each collected
# session costs one extra Garmin request. "Every bench session for the last five
# years" is the shape of request that gets a personal account rate-limited, so the
# window is clamped rather than trusted.
MAX_HISTORY_WEEKS = 52
MAX_HISTORY_SESSIONS = 50


def kg_to_lb(kg: float) -> float:
    """Kilograms to pounds, rounded the way the tools report it."""
    return round(kg * LB_PER_KG, 1)


def grams_to_weight(grams: float | None) -> dict[str, float] | None:
    """Garmin's gram-denominated load as kg/lb, or None when nothing was logged."""
    if not grams:
        return None
    kg = round(grams / 1000.0, 2)
    return {"kg": kg, "lb": kg_to_lb(kg)}


def _hours(seconds: float | None) -> float | None:
    """Seconds to hours, reporting zero as "not recorded" rather than 0.0."""
    return round((seconds or 0) / 3600.0, 2) or None


def _minutes(seconds: float | None) -> float | None:
    return round(seconds / 60.0, 1) if seconds else None


def _km(metres: float | None) -> float | None:
    return round(metres / 1000.0, 2) if metres else None


def epley_1rm(weight_kg: float | None, reps: int | None) -> float | None:
    """Estimated one-rep max via the Epley formula."""
    if not weight_kg or not reps:
        return None
    return round(weight_kg * (1 + reps / 30.0), 1)


# --------------------------------------------------------------------------- #
# activity / recovery shaping
# --------------------------------------------------------------------------- #
def summarize_activity(a: dict[str, Any]) -> dict[str, Any]:
    """One entry in the activity list, denoised to the fields worth reading."""
    return {
        "activity_id": a.get("activityId"),
        "name": a.get("activityName"),
        "type": (a.get("activityType") or {}).get("typeKey"),
        "start": a.get("startTimeLocal"),
        "duration_min": _minutes(a.get("duration")),
        "distance_km": _km(a.get("distance")),
        "calories": a.get("calories"),
        "avg_hr": a.get("averageHR"),
        "max_hr": a.get("maxHR"),
    }


def summarize_activity_detail(activity_id: str, a: Any) -> dict[str, Any]:
    """The single-activity view. Tolerates a non-dict payload from Garmin."""
    a = a if isinstance(a, dict) else {}
    summary = a.get("summaryDTO") or {}
    return {
        "activity_id": activity_id,
        "name": a.get("activityName"),
        "type": (a.get("activityTypeDTO") or {}).get("typeKey"),
        "start": summary.get("startTimeLocal"),
        "duration_min": _minutes(summary.get("duration")),
        "distance_km": _km(summary.get("distance")),
        "calories": summary.get("calories"),
        "avg_hr": summary.get("averageHR"),
        "max_hr": summary.get("maxHR"),
        "avg_speed_mps": summary.get("averageSpeed"),
        "elevation_gain_m": summary.get("elevationGain"),
        "training_effect": summary.get("trainingEffect"),
        "avg_power": summary.get("averagePower"),
    }


def summarize_sleep(raw: Any) -> dict[str, Any]:
    """Sleep stages and score for one night."""
    dto = (raw or {}).get("dailySleepDTO") or {}
    overall = (dto.get("sleepScores") or {}).get("overall") or {}
    return {
        "total_sleep_hours": _hours(dto.get("sleepTimeSeconds")),
        "deep_hours": _hours(dto.get("deepSleepSeconds")),
        "light_hours": _hours(dto.get("lightSleepSeconds")),
        "rem_hours": _hours(dto.get("remSleepSeconds")),
        "awake_hours": _hours(dto.get("awakeSleepSeconds")),
        "sleep_score": overall.get("value"),
        "sleep_quality": overall.get("qualifierKey"),
    }


def summarize_stats(raw: Any) -> dict[str, Any]:
    """The daily-summary numbers worth reporting alongside sleep."""
    stats = raw or {}
    return {
        "resting_hr": stats.get("restingHeartRate"),
        "steps": stats.get("totalSteps"),
        "calories": stats.get("totalKilocalories"),
        "avg_stress": stats.get("averageStressLevel"),
        "body_battery_high": stats.get("bodyBatteryHighestValue"),
        "body_battery_low": stats.get("bodyBatteryLowestValue"),
    }


def summarize_readiness(raw: Any) -> dict[str, Any]:
    """Training readiness. Garmin returns a single-element list, or sometimes a dict."""
    if isinstance(raw, list):
        first = raw[0] if raw else {}
    elif isinstance(raw, dict):
        first = raw
    else:
        first = {}
    return {
        "score": first.get("score"),
        "level": first.get("level"),
        "feedback": first.get("feedbackShort"),
    }


# --------------------------------------------------------------------------- #
# daily-metric trends
# --------------------------------------------------------------------------- #
# Metric key -> field in the get_stats() daily summary.
TREND_METRICS = {
    "resting_hr": "restingHeartRate",
    "steps": "totalSteps",
    "calories": "totalKilocalories",
    "stress": "averageStressLevel",
    "body_battery_high": "bodyBatteryHighestValue",
    "body_battery_low": "bodyBatteryLowestValue",
    "floors_climbed": "floorsAscended",
}

MAX_TREND_WEEKS = 26
MAX_TREND_POINTS = 60

# Same policy as the trend and history clamps above: these arguments come from the
# model, and each one becomes a request against an unofficial API.
MAX_ACTIVITY_LIMIT = 100
MAX_WORKOUT_LIMIT = 100


def clamp_limit(value: Any, maximum: int) -> int:
    """Bound a model-supplied result count to [1, maximum]."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 1
    return min(max(1, number), maximum)


def clamp_trend_window(weeks: int, sample_days: int) -> tuple[int, int]:
    """Bound a trend request to a sane number of Garmin calls.

    One request per point, so the point count IS the request count. Both arguments
    come from the model, and "daily resting HR for the past year" would otherwise be
    365 sequential calls against an unofficial API. Returns the clamped
    ``(weeks, sample_days)``: the window shrinks to ``MAX_TREND_WEEKS`` and, if that
    still exceeds ``MAX_TREND_POINTS``, the interval is widened rather than the
    series being silently cut short.
    """
    weeks = min(max(1, weeks), MAX_TREND_WEEKS)
    sample_days = max(1, sample_days)
    total_days = weeks * 7
    if total_days // sample_days > MAX_TREND_POINTS:
        sample_days = max(1, total_days // MAX_TREND_POINTS)
    return weeks, sample_days


def summarize_series(series: list[dict[str, Any]]) -> dict[str, Any]:
    """Min/max/first/last over a collected trend series."""
    values = [p["value"] for p in series]
    return {
        "count": len(values),
        "min": min(values) if values else None,
        "max": max(values) if values else None,
        "first": values[0] if values else None,
        "last": values[-1] if values else None,
    }


# --------------------------------------------------------------------------- #
# strength parsing
# --------------------------------------------------------------------------- #
def parse_exercise_sets(raw: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Flatten Garmin's exerciseSets payload into a list of active work sets.

    Accepts None: Garmin returns a JSON null for activities logged without sets,
    and this runs in a loop over many activities, so one such activity must not
    take down the whole batch.
    """
    out: list[dict[str, Any]] = []
    for s in (raw or {}).get("exerciseSets") or []:
        if (s.get("setType") or "").upper() != "ACTIVE":
            continue  # skip rest periods
        exercises = s.get("exercises") or []
        name = category = None
        if exercises:
            name = exercises[0].get("name") or exercises[0].get("category")
            category = exercises[0].get("category")
        weight = grams_to_weight(s.get("weight"))
        reps = s.get("repetitionCount")
        out.append(
            {
                "exercise": name,
                "category": category,
                "reps": reps,
                "weight": weight,
                "est_1rm_kg": epley_1rm(weight["kg"] if weight else None, reps),
                "duration_sec": s.get("duration"),
            }
        )
    return out


# --------------------------------------------------------------------------- #
# session collection (needs a logged-in client)
# --------------------------------------------------------------------------- #
def collect_strength_sessions(
    client: Any,
    exercise_name: str | None = None,
    weeks: int = 8,
    max_sessions: int = 20,
) -> list[dict[str, Any]]:
    """Return recent strength sessions (newest-first), each with its parsed sets.

    Args:
        client: A logged-in ``Garmin`` client.
        exercise_name: Case-insensitive substring filter on the exercise name.
        weeks: How far back to look, clamped to ``MAX_HISTORY_WEEKS``.
        max_sessions: Cap on sessions fetched, clamped to ``MAX_HISTORY_SESSIONS``.
            Each session costs one extra Garmin request.
    """
    weeks = min(max(1, weeks), MAX_HISTORY_WEEKS)
    max_sessions = min(max(1, max_sessions), MAX_HISTORY_SESSIONS)

    end = _dt.date.today()
    start = end - _dt.timedelta(days=weeks * 7)
    activities = client.get_activities_by_date(start.isoformat(), end.isoformat()) or []
    strength = [
        a for a in activities
        if "strength" in ((a.get("activityType") or {}).get("typeKey") or "").lower()
    ]
    # Sort explicitly rather than inheriting Garmin's default ordering. Every
    # suggestion treats sessions[0] as "your last session", so an upstream change to
    # that undocumented default would silently base advice on the oldest session in
    # the window instead of the newest.
    strength.sort(key=lambda a: a.get("startTimeLocal") or "", reverse=True)
    strength = strength[:max_sessions]

    needle = exercise_name.lower() if exercise_name else None
    sessions: list[dict[str, Any]] = []
    for a in strength:
        aid = a.get("activityId")
        sets = parse_exercise_sets(client.get_activity_exercise_sets(aid))
        if needle:
            sets = [s for s in sets if s.get("exercise") and needle in s["exercise"].lower()]
        if not sets:
            continue
        top = max(
            (s for s in sets if s.get("weight")),
            key=lambda s: s["weight"]["kg"],
            default=None,
        )
        sessions.append(
            {
                "date": (a.get("startTimeLocal") or "")[:10],
                "activity_id": aid,
                "name": a.get("activityName"),
                "sets": sets,
                "top_set": top,
                "best_est_1rm_kg": max(
                    (s["est_1rm_kg"] for s in sets if s.get("est_1rm_kg")), default=None
                ),
            }
        )
    return sessions


# --------------------------------------------------------------------------- #
# progressive-overload suggestion (pure function — unit-testable)
# --------------------------------------------------------------------------- #
def _working_weight(weighted: list[dict[str, Any]]) -> tuple[float, float]:
    """Infer the session's working load. Returns ``(working_weight, top_weight)``.

    This used to be ``statistics.mode()``, which was wrong in a way that produced
    confidently bad advice: since Python 3.8 mode() returns the FIRST mode on
    multimodal data rather than raising, so the fallback below it was unreachable.
    A session of 60x12, 60x12, 80x12, 80x12 picked 60 and then recommended adding
    load to 62.5 — a de-load, described as progress, after you pressed 80 for two
    sets of twelve. It misfired on every ramp and every session with as many
    warm-up sets as work sets.

    Two rules fix it: drop anything well below the session's top load (that's a
    warm-up, not a work set), then break count ties toward the heavier weight.
    """
    all_weights = [s["weight"]["kg"] for s in weighted]
    top_weight = max(all_weights)
    work_weights = [w for w in all_weights if w >= top_weight * WARMUP_THRESHOLD]

    counts = Counter(work_weights)
    most_repeated = max(counts.values())
    return max(w for w, n in counts.items() if n == most_repeated), top_weight


def _est_1rm_trend(sessions: list[dict[str, Any]]) -> str:
    """Direction of estimated 1RM across the window, oldest -> newest."""
    e1rms = [s["best_est_1rm_kg"] for s in reversed(sessions) if s.get("best_est_1rm_kg")]
    if len(e1rms) < 2:
        return "insufficient_data"
    if e1rms[-1] > e1rms[0]:
        return "increasing"
    if e1rms[-1] < e1rms[0]:
        return "decreasing"
    return "flat"


def suggest_next_weight_logic(
    sessions: list[dict[str, Any]],
    reps_low: int = 8,
    reps_high: int = 12,
    increment_kg: float = 2.5,
) -> dict[str, Any]:
    """Given strength sessions (newest-first) for ONE exercise, recommend the next load.

    Double-progression rule:
      - all working sets at/above the top of the rep range  -> add a weight increment,
        reset target reps to the bottom of the range.
      - working sets inside the range                       -> keep the weight, add a rep.
      - working sets below the range                        -> repeat the weight, aim for
        the bottom of the range (no increase).

    Args:
        sessions: Output of :func:`collect_strength_sessions`, newest-first.
        reps_low: Bottom of the target rep range.
        reps_high: Top of the target rep range.
        increment_kg: Load added when the range is graduated.

    Returns:
        A recommendation dict, or a dict with an ``error`` key. Refusing is
        deliberate: a plausible-but-wrong number here becomes a real lifting
        decision, so bad inputs must not produce a confident answer.
    """
    if reps_low < 1 or reps_high < reps_low:
        return {
            "error": "invalid_rep_range",
            "message": f"reps_low must be >= 1 and <= reps_high (got {reps_low}-{reps_high}).",
        }
    if increment_kg <= 0:
        return {
            "error": "invalid_increment",
            "message": (
                f"increment_kg must be positive (got {increment_kg}); a zero or negative "
                "increment would report a de-load as progress."
            ),
        }

    sessions = [s for s in sessions if s.get("sets")]
    if not sessions:
        return {"error": "no_data", "message": "No matching strength sets found to base a suggestion on."}

    last = sessions[0]
    weighted = [s for s in last["sets"] if s.get("weight")]
    if not weighted:
        return {
            "error": "no_weight_logged",
            "message": "The most recent session has sets but no logged weights, so load can't be progressed.",
            "last_session": {"date": last["date"], "sets": last["sets"]},
        }

    working_weight, top_weight = _working_weight(weighted)

    working_sets = [s for s in weighted if s["weight"]["kg"] == working_weight and s.get("reps")]
    reps_at_working = [s["reps"] for s in working_sets]
    if not reps_at_working:
        # Fall back to other work sets, never to warm-ups: reps logged on a light
        # ramp set say nothing about whether the working load is ready to go up.
        reps_at_working = [
            s["reps"] for s in weighted
            if s.get("reps") and s["weight"]["kg"] >= top_weight * WARMUP_THRESHOLD
        ]
    min_reps = min(reps_at_working) if reps_at_working else None
    max_reps = max(reps_at_working) if reps_at_working else None

    if min_reps is None:
        rec_weight, target_reps = working_weight, reps_low
        rationale = "Reps weren't recorded; repeat the same weight."
    elif min_reps >= reps_high:
        rec_weight = round(working_weight + increment_kg, 2)
        target_reps = reps_low
        rationale = (
            f"Hit {reps_high}+ reps on every working set at {working_weight} kg — "
            f"add {increment_kg} kg and restart at {reps_low} reps."
        )
    elif min_reps >= reps_low:
        rec_weight = working_weight
        target_reps = min(reps_high, (max_reps or reps_low) + 1)
        rationale = (
            f"Inside the {reps_low}-{reps_high} rep range at {working_weight} kg — "
            f"keep the weight and aim for {target_reps} reps."
        )
    else:
        rec_weight = working_weight
        target_reps = reps_low
        rationale = (
            f"Below {reps_low} reps at {working_weight} kg — repeat the weight and "
            f"build back to {reps_low} clean reps before adding load."
        )

    return {
        "last_session": {
            "date": last["date"],
            "working_weight_kg": working_weight,
            "reps_per_working_set": reps_at_working,
            "top_set": last.get("top_set"),
        },
        "recommendation": {
            "weight_kg": rec_weight,
            "weight_lb": kg_to_lb(rec_weight),
            "target_reps": target_reps,
            "rationale": rationale,
        },
        "rep_range": [reps_low, reps_high],
        "increment_kg": increment_kg,
        "est_1rm_trend": _est_1rm_trend(sessions),
        "sessions_considered": len(sessions),
        "note": "Guideline only — factor in recovery, sleep, and how the last session felt. "
                "Deload if progress has stalled for several sessions.",
    }
