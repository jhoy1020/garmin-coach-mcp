"""Tests for strength-workout input validation.

The `exercises` argument is the only free-form structured input in the whole tool
surface, and its source is a language model. The caller turns ValueError into a readable
error and lets anything else escape as a traceback, so "raises ValueError" is the
contract being pinned here — not merely "rejects".

Run with pytest, or directly: `python tests/test_strength_workout.py`
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from garmin_coach_mcp import strength_workout  # noqa: E402

GOOD = [{"name": "Bench Press", "sets": 3, "reps": 10, "weight_kg": 60}]


def _raises_value_error(name, exercises) -> bool:
    try:
        strength_workout.build_strength_workout(name, exercises)
    except ValueError:
        return True
    except Exception:  # noqa: BLE001 - anything else reaches the caller as a traceback
        return False
    return False


def test_a_well_formed_workout_builds() -> None:
    payload = strength_workout.build_strength_workout("Push Day", GOOD)
    group = payload["workoutSegments"][0]["workoutSteps"][0]
    assert payload["workoutName"] == "Push Day"
    assert group["numberOfIterations"] == 3
    assert group["workoutSteps"][0]["endConditionValue"] == 10.0


def test_non_object_exercise_raises_value_error() -> None:
    """This used to be an AttributeError from `ex.get`, i.e. an unhandled traceback."""
    assert _raises_value_error("W", ["not-a-dict"])
    assert _raises_value_error("W", [None])
    assert _raises_value_error("W", [["nested"]])


def test_exercises_must_be_a_list() -> None:
    assert _raises_value_error("W", {"name": "Bench"})
    assert _raises_value_error("W", "Bench Press")
    assert _raises_value_error("W", [])


def test_absurd_counts_are_refused_rather_than_uploaded() -> None:
    """An LLM emitting reps=1_000_000_000 should get an error, not a real workout."""
    assert _raises_value_error("W", [{"sets": 1_000_000_000, "reps": 1}])
    assert _raises_value_error("W", [{"sets": 1, "reps": 1_000_000_000}])
    assert _raises_value_error("W", [{"sets": 1, "reps": 1, "rest_seconds": 999_999}])
    assert _raises_value_error("W", [{"sets": -5, "reps": 10}])


def test_non_numeric_values_raise_value_error() -> None:
    assert _raises_value_error("W", [{"sets": "abc", "reps": 1}])
    assert _raises_value_error("W", [{"sets": 1, "reps": {}}])
    assert _raises_value_error("W", [{"sets": 1, "reps": 1, "weight_kg": "heavy"}])


def test_category_must_be_a_short_string() -> None:
    assert _raises_value_error("W", [{"sets": 1, "reps": 1, "category": 42}])
    assert _raises_value_error("W", [{"sets": 1, "reps": 1, "category": "X" * 500}])


def test_name_is_required() -> None:
    assert _raises_value_error("", GOOD)
    assert _raises_value_error("   ", GOOD)
    assert _raises_value_error(None, GOOD)


def test_omitted_optional_fields_fall_back_to_defaults() -> None:
    payload = strength_workout.build_strength_workout("W", [{"sets": 2, "reps": 5}])
    group = payload["workoutSegments"][0]["workoutSteps"][0]
    # Default 90s rest is appended as a second child step.
    assert group["workoutSteps"][1]["endConditionValue"] == 90.0
    assert group["workoutSteps"][0]["category"] == "OTHER"


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL {name}: {exc!r}")
        else:
            print(f"ok   {name}")
    print("\n" + ("all passed" if not failures else f"{failures} failed"))
    raise SystemExit(1 if failures else 0)
