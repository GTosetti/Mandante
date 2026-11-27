"""Shared fixtures: repository paths and per-test output locations."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def root() -> Path:
    """Repository root, so tests do not depend on the working directory."""
    return ROOT


@pytest.fixture(scope="session")
def data_dir(root: Path) -> Path:
    """Committed synthetic fixtures (tests/data); never real transcripts."""
    return root / "tests" / "data"


@pytest.fixture
def log_path(tmp_path: Path) -> Path:
    """Events log in a directory that does not exist yet, as on a fresh install."""
    return tmp_path / "mandante" / "events.jsonl"


@pytest.fixture
def state_dir(tmp_path: Path) -> Path:
    """Empty hook state directory."""
    path = tmp_path / "mandante" / "state"
    path.mkdir(parents=True)
    return path
