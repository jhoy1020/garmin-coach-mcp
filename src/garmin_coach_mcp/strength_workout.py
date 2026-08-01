"""Build a Garmin strength-workout JSON payload for upload_workout().

garminconnect's typed workout builders only cover cardio (running/cycling/...), whose
steps are duration/target based. Strength steps need exercise category + reps + weight,
so we assemble the raw Garmin workout JSON here. Reverse-engineered from Garmin
Connect's workout-service schema; treat as best-effort and verify in the Garmin app.
"""

from __future__ import annotations

from typing import Any

# Sport / step / condition IDs (from garminconnect.workout enums)
_STRENGTH_SPORT = {"sportTypeId": 5, "sportTypeKey": "strength_training"}
_STEP_INTERVAL = {"stepTypeId": 3, "stepTypeKey": "interval"}
_STEP_REST = {"stepTypeId": 5, "stepTypeKey": "rest"}
_STEP_REPEAT = {"stepTypeId": 6, "stepTypeKey": "repeat"}
_COND_REPS = {"conditionTypeId": 10, "conditionTypeKey": "reps"}
_COND_TIME = {"conditionTypeId": 2, "conditionTypeKey": "time"}
_KG = {"unitKey": "kilogram"}

# Bounds on model-supplied values. These aren't safety limits on the lifter, they are
# limits on what we will send to Garmin: an LLM that emits reps=1000000000 should get a
# readable error back, not have that number uploaded to a real account.
MAX_EXERCISES = 30
MAX_SETS = 20
MAX_REPS = 100
MAX_REST_SECONDS = 3600
MAX_WEIGHT_KG = 500.0


def _bounded(value: Any, *, default: int, low: int, high: int, label: str) -> int:
    """Coerce a model-supplied count to an int within [low, high], or raise."""
    if value is None or value == "":
        return default
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be a whole number, got {value!r}.") from exc
    if not low <= number <= high:
        raise ValueError(f"{label} must be between {low} and {high}, got {number}.")
    return number


def _label(value: Any) -> str | None:
    """Accept a short string for a Garmin category/exercise key, or nothing."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"expected a string, got {type(value).__name__}.")
    text = value.strip()
    if len(text) > 100:
        raise ValueError("exercise category/name is too long.")
    return text or None


def _exercise_step(order: int, reps: int, weight_kg: float | None,
                   category: str, exercise_name: str | None) -> dict[str, Any]:
    step: dict[str, Any] = {
        "type": "ExecutableStepDTO",
        "stepOrder": order,
        "stepType": _STEP_INTERVAL,
        "endCondition": _COND_REPS,
        "endConditionValue": float(reps),
        "category": category,
    }
    if exercise_name:
        step["exerciseName"] = exercise_name
    if weight_kg:
        step["weightValue"] = float(weight_kg)
        step["weightDisplayUnit"] = _KG
    return step


def _rest_step(order: int, seconds: int) -> dict[str, Any]:
    return {
        "type": "ExecutableStepDTO",
        "stepOrder": order,
        "stepType": _STEP_REST,
        "endCondition": _COND_TIME,
        "endConditionValue": float(seconds),
    }


def build_strength_workout(name: str, exercises: list[dict[str, Any]]) -> dict[str, Any]:
    """Assemble the workout payload.

    Args:
        name: Workout name shown in Garmin Connect / on the watch.
        exercises: list of dicts, each:
            {
              "name": "Bench Press",        # required, display/label
              "category": "BENCH_PRESS",    # optional Garmin category key; default "OTHER"
              "exercise_name": "BARBELL_BENCH_PRESS",  # optional Garmin exercise key
              "sets": 3, "reps": 10,        # required
              "weight_kg": 60,              # optional
              "rest_seconds": 90            # optional (default 90)
            }
    """
    if not isinstance(exercises, list):
        raise ValueError("exercises must be a list of objects.")
    if not exercises:
        raise ValueError("At least one exercise is required.")
    if len(exercises) > MAX_EXERCISES:
        raise ValueError(f"At most {MAX_EXERCISES} exercises per workout.")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("A workout name is required.")
    name = name.strip()[:100]

    steps: list[dict[str, Any]] = []
    order = 1
    for ex in exercises:
        # Every value here originates in the model, so nothing is assumed about shape
        # or magnitude. Raise ValueError rather than letting an AttributeError or an
        # absurd rep count reach Garmin — the caller turns ValueError into a readable
        # error, and anything else into an unhandled traceback.
        if not isinstance(ex, dict):
            raise ValueError(f"Each exercise must be an object, got {type(ex).__name__}.")
        sets = _bounded(ex.get("sets"), default=1, low=1, high=MAX_SETS, label="sets")
        reps = _bounded(ex.get("reps"), default=1, low=1, high=MAX_REPS, label="reps")
        rest = _bounded(
            ex.get("rest_seconds"), default=90, low=0, high=MAX_REST_SECONDS, label="rest_seconds"
        )
        weight = ex.get("weight_kg")
        if weight is not None:
            try:
                weight = float(weight)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"weight_kg must be a number, got {weight!r}.") from exc
            if not 0 <= weight <= MAX_WEIGHT_KG:
                raise ValueError(f"weight_kg must be between 0 and {MAX_WEIGHT_KG}.")
        category = _label(ex.get("category")) or "OTHER"
        exercise_name = _label(ex.get("exercise_name"))

        # One repeat group per exercise: [work set, rest] x sets
        child_order = 1
        child_steps = [_exercise_step(child_order, reps, weight, category, exercise_name)]
        child_order += 1
        if rest > 0:
            child_steps.append(_rest_step(child_order, rest))

        steps.append(
            {
                "type": "RepeatGroupDTO",
                "stepOrder": order,
                "stepType": _STEP_REPEAT,
                "numberOfIterations": sets,
                "smartRepeat": False,
                "workoutSteps": child_steps,
            }
        )
        order += 1

    return {
        "workoutName": name,
        "sportType": _STRENGTH_SPORT,
        "workoutSegments": [
            {
                "segmentOrder": 1,
                "sportType": _STRENGTH_SPORT,
                "workoutSteps": steps,
            }
        ],
    }
