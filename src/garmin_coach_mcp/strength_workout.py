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
    if not exercises:
        raise ValueError("At least one exercise is required.")

    steps: list[dict[str, Any]] = []
    order = 1
    for ex in exercises:
        sets = int(ex.get("sets") or 1)
        reps = int(ex.get("reps") or 1)
        weight = ex.get("weight_kg")
        rest = int(ex.get("rest_seconds") or 90)
        category = ex.get("category") or "OTHER"
        exercise_name = ex.get("exercise_name")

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
