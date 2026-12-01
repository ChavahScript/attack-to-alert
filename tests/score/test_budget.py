"""The budget file and the constants of the code are the same numbers (EVALUATION 3)."""

from __future__ import annotations

import yaml

from tests.support import ROOT, needs

needs("evalkit/budget.yaml", "harness/lab_day.py")

from evalkit import runs, score  # noqa: E402
from harness import lab_day, rows  # noqa: E402

BUDGET = yaml.safe_load((ROOT / "evalkit" / "budget.yaml").read_text(encoding="utf-8"))


def test_the_constants_are_those_of_the_file() -> None:
    assert BUDGET["alerts_per_lab_day"] == score.PER_DAY
    assert BUDGET["alert_may_open_after_end_s"] * 1000 == score.AFTER_END
    assert BUDGET["lab_day_hours"] == lab_day.HOURS
    seeds = BUDGET["benign_seeds"]
    assert (*seeds["tune"], *seeds["test"]) == lab_day.SEEDS
    assert tuple(BUDGET["row_seeds"]) == rows.SEEDS
    assert BUDGET["quick_seed"] == rows.QUICK_SEED
    assert tuple(BUDGET["detection_seeds"]) == runs.OWN_SEEDS
    assert BUDGET["level"] in score.LEVELS
