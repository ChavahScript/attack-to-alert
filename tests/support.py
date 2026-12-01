"""Shared helpers for the tests."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def needs(*paths: str) -> None:
    """Skip the calling test file with one line until every named file exists (TESTING 1).

    Only a missing file skips. A file that exists and does not import is an error, so a
    half-finished module turns the run red.
    """
    missing = [p for p in paths if not (ROOT / p).exists()]
    if missing:
        pytest.skip(f"not built yet: {', '.join(missing)}", allow_module_level=True)
