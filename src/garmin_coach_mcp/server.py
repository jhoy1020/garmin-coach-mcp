"""Garmin Coach MCP server.

Exposes tools so Claude can answer questions about your Garmin data: recent
activities, per-set strength history (progressive overload), sleep/recovery, and
simple trends. Every tool returns compact, denoised JSON.

Three tools write back to Garmin (create/schedule/delete workouts). They are gathered
via @_write_tool and registered in main(), so GARMIN_COACH_READONLY can omit them.

Runs over stdio by default; set GARMIN_COACH_TRANSPORT=http for the hosted deployment.
"""

from __future__ import annotations

import datetime as _dt
import logging
import sys
from typing import Any

from garminconnect import GarminConnectTooManyRequestsError
from mcp.server.fastmcp import FastMCP

from . import analysis, config, http_app
from .garmin_client import GarminAuthError, get_client
from .strength_workout import build_strength_workout

logger = logging.getLogger(__name__)

# Transport security has to be decided at construction time, so it is read from the
# environment here rather than from load_settings() in main(). Unset locally, which
# leaves FastMCP's localhost-only default in place.
mcp = FastMCP("garmin-coach", **http_app.fastmcp_security_kwargs())

# Tools that change state on Garmin's side. They are declared like any other tool but
# registered late, in main(), so GARMIN_COACH_READONLY can leave them off the manifest
# entirely — a hosted deployment that only answers questions should not advertise the
# ability to write to your calendar.
_WRITE_TOOLS: list[Any] = []


def _write_tool(fn: Any) -> Any:
    _WRITE_TOOLS.append(fn)
    return fn


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _today() -> str:
    return _dt.date.today().isoformat()


def _days_ago(days: int) -> str:
    return (_dt.date.today() - _dt.timedelta(days=days)).isoformat()


def _auth_error(exc: GarminAuthError) -> dict[str, Any]:
    # GarminAuthError is already written for a remote reader — garmin_client keeps
    # paths and upstream text out of it — so this one is safe to pass through.
    return {"error": "garmin_not_authenticated", "message": str(exc)}


def _tool_error(code: str, message: str, exc: Exception) -> dict[str, Any]:
    """Log the real failure; return something safe to hand a remote caller.

    garminconnect raises exceptions whose text can carry request URLs, tokens and
    whole response bodies. The exception *class* is the part that is actually useful
    for diagnosis — "GarminConnectTooManyRequestsError" vs "ConnectionError" — so
    that is what crosses the boundary.
    """
    logger.exception("%s", code)
    return {"error": code, "message": message, "detail": type(exc).__name__}


def _summarize_activity(a: dict[str, Any]) -> dict[str, Any]:
    atype = (a.get("activityType") or {}).get("typeKey")
    return {
        "activity_id": a.get("activityId"),
        "name": a.get("activityName"),
        "type": atype,
        "start": a.get("startTimeLocal"),
        "duration_min": round(a.get("duration", 0) / 60.0, 1) if a.get("duration") else None,
        "distance_km": round(a.get("distance", 0) / 1000.0, 2) if a.get("distance") else None,
        "calories": a.get("calories"),
        "avg_hr": a.get("averageHR"),
        "max_hr": a.get("maxHR"),
    }


# --------------------------------------------------------------------------- #
# tools
# --------------------------------------------------------------------------- #
@mcp.tool()
def garmin_status() -> dict[str, Any]:
    """Check that the Garmin connection works and show whose account is connected.

    Use this first to confirm authentication before other tools.
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)
    return {
        "connected": True,
        "name": client.full_name or client.display_name,
    }


@mcp.tool()
def list_activities(limit: int = 10, activity_type: str | None = None) -> Any:
    """List your most recent Garmin activities.

    Args:
        limit: How many recent activities to return (default 10).
        activity_type: Optional Garmin type key filter, e.g. "running",
            "strength_training", "cycling". Omit for all types.
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)

    limit = analysis.clamp_limit(limit, analysis.MAX_ACTIVITY_LIMIT)
    acts = client.get_activities(0, limit, activity_type)
    if isinstance(acts, dict):
        acts = acts.get("activities") or acts.get("activityList") or []
    return [_summarize_activity(a) for a in acts]


@mcp.tool()
def get_activity(activity_id: str) -> Any:
    """Get detailed metrics for a single activity by its ID.

    Args:
        activity_id: The activityId from list_activities.
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)

    a = client.get_activity(str(activity_id))
    summary = a.get("summaryDTO", {}) if isinstance(a, dict) else {}
    return {
        "activity_id": activity_id,
        "name": (a.get("activityName") if isinstance(a, dict) else None),
        "type": ((a.get("activityTypeDTO") or {}).get("typeKey") if isinstance(a, dict) else None),
        "start": summary.get("startTimeLocal"),
        "duration_min": round(summary.get("duration", 0) / 60.0, 1) if summary.get("duration") else None,
        "distance_km": round(summary.get("distance", 0) / 1000.0, 2) if summary.get("distance") else None,
        "calories": summary.get("calories"),
        "avg_hr": summary.get("averageHR"),
        "max_hr": summary.get("maxHR"),
        "avg_speed_mps": summary.get("averageSpeed"),
        "elevation_gain_m": summary.get("elevationGain"),
        "training_effect": summary.get("trainingEffect"),
        "avg_power": summary.get("averagePower"),
    }


@mcp.tool()
def get_exercise_sets(activity_id: str) -> Any:
    """Get the per-set strength breakdown (exercise, reps, weight, est. 1RM) for one activity.

    Only meaningful for strength_training activities logged with sets on the watch.

    Args:
        activity_id: The activityId of a strength workout.
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)

    raw = client.get_activity_exercise_sets(activity_id)
    sets = analysis.parse_exercise_sets(raw)
    return {"activity_id": activity_id, "set_count": len(sets), "sets": sets}


@mcp.tool()
def get_strength_history(exercise_name: str | None = None, weeks: int = 8, max_sessions: int = 20) -> Any:
    """Progressive-overload view: strength sets grouped by session over recent weeks.

    Walks your recent strength_training activities, pulls their sets, and returns
    per-session weight x reps so you can see whether a lift is going up.

    Args:
        exercise_name: Optional case-insensitive substring to filter to one lift
            (e.g. "bench", "squat"). Omit to include all exercises.
        weeks: How many weeks back to look (default 8).
        max_sessions: Cap on how many strength sessions to fetch (default 20).
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)

    sessions = analysis.collect_strength_sessions(client, exercise_name, weeks, max_sessions)
    return {
        "exercise_filter": exercise_name,
        "weeks": weeks,
        "session_count": len(sessions),
        "sessions": sessions,
        "note": "Sessions ordered newest-first as returned by Garmin. Data exists only "
                "for strength workouts logged with sets/weights on the watch.",
    }


@mcp.tool()
def get_recovery(date: str | None = None) -> Any:
    """Get sleep, daily stats, and training readiness for one day (default today).

    Args:
        date: YYYY-MM-DD. Defaults to today.
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)

    cdate = date or _today()

    # Sleep
    sleep_out: dict[str, Any] = {}
    try:
        sleep = client.get_sleep_data(cdate) or {}
        dto = sleep.get("dailySleepDTO", {}) or {}
        scores = dto.get("sleepScores", {}) or {}
        sleep_out = {
            "total_sleep_hours": round((dto.get("sleepTimeSeconds") or 0) / 3600.0, 2) or None,
            "deep_hours": round((dto.get("deepSleepSeconds") or 0) / 3600.0, 2) or None,
            "light_hours": round((dto.get("lightSleepSeconds") or 0) / 3600.0, 2) or None,
            "rem_hours": round((dto.get("remSleepSeconds") or 0) / 3600.0, 2) or None,
            "awake_hours": round((dto.get("awakeSleepSeconds") or 0) / 3600.0, 2) or None,
            "sleep_score": (scores.get("overall") or {}).get("value"),
            "sleep_quality": (scores.get("overall") or {}).get("qualifierKey"),
        }
    except Exception as exc:  # noqa: BLE001
        sleep_out = {"error": f"sleep unavailable: {exc}"}

    # Daily stats
    stats_out: dict[str, Any] = {}
    try:
        stats = client.get_stats(cdate) or {}
        stats_out = {
            "resting_hr": stats.get("restingHeartRate"),
            "steps": stats.get("totalSteps"),
            "calories": stats.get("totalKilocalories"),
            "avg_stress": stats.get("averageStressLevel"),
            "body_battery_high": stats.get("bodyBatteryHighestValue"),
            "body_battery_low": stats.get("bodyBatteryLowestValue"),
        }
    except Exception as exc:  # noqa: BLE001
        stats_out = {"error": f"stats unavailable: {exc}"}

    # Training readiness
    readiness_out: dict[str, Any] = {}
    try:
        tr = client.get_training_readiness(cdate) or []
        first = tr[0] if isinstance(tr, list) and tr else (tr if isinstance(tr, dict) else {})
        readiness_out = {
            "score": first.get("score"),
            "level": first.get("level"),
            "feedback": first.get("feedbackShort"),
        }
    except Exception as exc:  # noqa: BLE001
        readiness_out = {"error": f"readiness unavailable: {exc}"}

    return {"date": cdate, "sleep": sleep_out, "stats": stats_out, "training_readiness": readiness_out}


# Metric key -> field in get_stats() daily summary
_TREND_METRICS = {
    "resting_hr": "restingHeartRate",
    "steps": "totalSteps",
    "calories": "totalKilocalories",
    "stress": "averageStressLevel",
    "body_battery_high": "bodyBatteryHighestValue",
    "body_battery_low": "bodyBatteryLowestValue",
    "floors_climbed": "floorsAscended",
}


@mcp.tool()
def get_trends(metric: str, weeks: int = 8, sample_days: int = 7) -> Any:
    """Time series of a daily health metric to answer 'how am I trending?'.

    Args:
        metric: One of resting_hr, steps, calories, stress, body_battery_high,
            body_battery_low, floors_climbed.
        weeks: How many weeks back to sample (default 8, max 26).
        sample_days: Sampling interval in days (default 7 = weekly). The series is
            capped at 60 points; a finer interval over a long window is widened
            automatically rather than making hundreds of requests.
    """
    key = _TREND_METRICS.get(metric)
    if key is None:
        return {"error": "unknown_metric", "supported": sorted(_TREND_METRICS)}

    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)

    # One Garmin request per point, so the point count IS the request count. Both
    # arguments come from the model, and "daily resting HR for the past year" would
    # otherwise be 365 sequential calls against an unofficial API — the shape of
    # request that gets an account rate-limited. Clamp rather than trust.
    weeks, sample_days = analysis.clamp_trend_window(weeks, sample_days)
    total_days = weeks * 7

    series: list[dict[str, Any]] = []
    truncated: str | None = None
    for offset in range(total_days, -1, -sample_days):
        cdate = _days_ago(offset)
        try:
            stats = client.get_stats(cdate) or {}
            value = stats.get(key)
        except GarminConnectTooManyRequestsError:
            # Stop immediately. Continuing to hammer an API that has just asked us to
            # back off is how a personal Garmin account gets blocked, and recovering
            # from that is far more expensive than returning a short series.
            truncated = "rate_limited"
            break
        except Exception:  # noqa: BLE001 - one missing day shouldn't fail the series
            value = None
        if value is not None:
            series.append({"date": cdate, "value": value})

    values = [p["value"] for p in series]
    return {
        "metric": metric,
        "weeks": weeks,
        "sample_days": sample_days,
        "points": series,
        "summary": {
            "count": len(values),
            "min": min(values) if values else None,
            "max": max(values) if values else None,
            "first": values[0] if values else None,
            "last": values[-1] if values else None,
        },
    }


# --------------------------------------------------------------------------- #
# write / coaching tools
# --------------------------------------------------------------------------- #
@mcp.tool()
def suggest_next_weight(
    exercise_name: str,
    reps_low: int = 8,
    reps_high: int = 12,
    increment_kg: float = 2.5,
    weeks: int = 8,
) -> Any:
    """Recommend the next weight & reps for a lift using progressive overload.

    Reads your recent strength history for the exercise and applies a double-progression
    rule. This is read-only (it does not change anything on Garmin).

    Args:
        exercise_name: Case-insensitive substring of the lift, e.g. "bench", "squat".
        reps_low: Bottom of your target rep range (default 8).
        reps_high: Top of your target rep range (default 12).
        increment_kg: Weight jump when you graduate the range (default 2.5).
        weeks: How many weeks of history to consider (default 8).
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)

    sessions = analysis.collect_strength_sessions(client, exercise_name, weeks)
    result = analysis.suggest_next_weight_logic(sessions, reps_low, reps_high, increment_kg)
    result["exercise"] = exercise_name
    return result


@_write_tool
def create_strength_workout(
    name: str,
    exercises: list[dict[str, Any]],
    schedule_date: str | None = None,
) -> Any:
    """Create a strength workout in Garmin Connect (and optionally schedule it).

    EXPERIMENTAL: built from Garmin's unofficial workout schema. After creating, open
    the Garmin Connect app to confirm it looks right; use delete_workout to undo.

    Args:
        name: Workout name shown on the watch / in Garmin Connect.
        exercises: List of exercises. Each item:
            {"name": "Bench Press", "sets": 3, "reps": 10, "weight_kg": 60,
             "rest_seconds": 90, "category": "BENCH_PRESS" (optional Garmin key)}
        schedule_date: Optional YYYY-MM-DD to place it on your Garmin calendar.
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)

    try:
        payload = build_strength_workout(name, exercises)
    except ValueError as exc:
        return {"error": "invalid_input", "message": str(exc)}

    try:
        created = client.upload_workout(payload)
    except Exception as exc:  # noqa: BLE001
        return _tool_error("upload_failed", "Garmin rejected the workout upload.", exc)

    workout_id = created.get("workoutId") if isinstance(created, dict) else None
    out: dict[str, Any] = {
        "created": True,
        "workout_id": workout_id,
        "name": name,
        "note": "Verify in the Garmin Connect app. Undo with delete_workout.",
    }

    if schedule_date and workout_id:
        try:
            client.schedule_workout(workout_id, schedule_date)
            out["scheduled_for"] = schedule_date
        except Exception as exc:  # noqa: BLE001
            out["schedule_error"] = _tool_error(
                "schedule_error", "Workout created, but scheduling failed.", exc
            )["message"]

    return out


@_write_tool
def schedule_workout(workout_id: str, date: str) -> Any:
    """Schedule an existing Garmin workout onto your calendar.

    Args:
        workout_id: The workout's ID (from create_strength_workout or list_workouts).
        date: Target date, YYYY-MM-DD.
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)
    try:
        client.schedule_workout(workout_id, date)
    except Exception as exc:  # noqa: BLE001
        return _tool_error("schedule_failed", "Garmin rejected the schedule request.", exc)
    return {"scheduled": True, "workout_id": workout_id, "date": date}


@mcp.tool()
def list_workouts(limit: int = 20) -> Any:
    """List saved Garmin workouts (name + id), newest first.

    Args:
        limit: How many workouts to return (default 20).
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)
    limit = analysis.clamp_limit(limit, analysis.MAX_WORKOUT_LIMIT)
    workouts = client.get_workouts(0, limit) or []
    return [
        {
            "workout_id": w.get("workoutId"),
            "name": w.get("workoutName"),
            "sport": (w.get("sportType") or {}).get("sportTypeKey"),
            "updated": w.get("updateDate"),
        }
        for w in workouts
    ]


@_write_tool
def delete_workout(workout_id: str) -> Any:
    """Delete a saved Garmin workout (undo a created workout).

    Args:
        workout_id: The workout's ID from list_workouts / create_strength_workout.
    """
    try:
        client = get_client()
    except GarminAuthError as exc:
        return _auth_error(exc)
    try:
        client.delete_workout(workout_id)
    except Exception as exc:  # noqa: BLE001
        return _tool_error("delete_failed", "Garmin rejected the delete request.", exc)
    return {"deleted": True, "workout_id": workout_id}


def main() -> None:
    """Entry point. Runs over stdio locally, or streamable-HTTP when hosted.

    Transport is chosen by GARMIN_COACH_TRANSPORT and defaults to stdio, so running
    this without any environment set behaves exactly as it always has.
    """
    try:
        settings = config.load_settings()
        # Inside the try: load_broker raises ConfigError too, and calling it in the
        # serve() argument list below would let a missing broker secret escape as a
        # traceback instead of the clean message this handler exists to print.
        broker = config.load_broker(settings) if settings.is_http else None
    except config.ConfigError as exc:
        # stderr, not stdout: on stdio the transport owns stdout and any stray write
        # there corrupts the protocol stream.
        print(f"Configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    if not settings.readonly:
        for fn in _WRITE_TOOLS:
            mcp.tool()(fn)

    if settings.is_http:
        http_app.serve(
            mcp,
            host=settings.host,
            port=settings.port,
            secret=settings.secret,
            oauth_config=settings.oauth,
            broker=broker,
            access_log=settings.access_log,
        )
    else:
        mcp.run()


if __name__ == "__main__":
    main()
