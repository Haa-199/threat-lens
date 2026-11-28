"""Manage explicit, local daily snapshots and a seven-day anomaly baseline."""

from __future__ import annotations

import json
import logging
import os
import tempfile
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from src.ml_plugins.ml_anomaly import MLAnomalyDetector

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class BaselineTrainingStatus:
    training_days: int
    trained: bool
    model_path: Path


def save_daily_snapshot(
    events: list[dict[str, Any]],
    snapshot_directory: str | Path,
    snapshot_date: date | None = None,
) -> Path:
    """Write the first daily snapshot using an atomic local file replacement."""
    directory = Path(snapshot_directory)
    directory.mkdir(parents=True, exist_ok=True)
    chosen_date = snapshot_date or date.today()
    snapshot_path = directory / f"{chosen_date.isoformat()}.json"
    if snapshot_path.exists():
        return snapshot_path
    payload = {
        "date": chosen_date.isoformat(),
        "events": events,
    }
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=directory,
            prefix=f".{snapshot_path.stem}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            json.dump(payload, handle, sort_keys=True)
            handle.write("\n")
        os.replace(temporary_path, snapshot_path)
    except OSError:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise
    return snapshot_path


def _read_valid_snapshots(
    snapshot_directory: str | Path,
) -> list[tuple[date, list[dict[str, Any]]]]:
    directory = Path(snapshot_directory)
    if not directory.exists():
        return []
    snapshots: list[tuple[date, list[dict[str, Any]]]] = []
    for path in sorted(directory.glob("*.json")):
        try:
            snapshot_date = date.fromisoformat(path.stem)
            document = json.loads(path.read_text(encoding="utf-8"))
            events = document.get("events") if isinstance(document, dict) else None
            if not isinstance(events, list) or not all(isinstance(item, dict) for item in events):
                raise ValueError("snapshot must contain an events array of objects")
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
            logger.warning("Skipping invalid baseline snapshot %s: %s", path, exc)
            continue
        snapshots.append((snapshot_date, events))
    return snapshots


def count_training_days(snapshot_directory: str | Path, required_days: int = 7) -> int:
    if required_days <= 0:
        raise ValueError("required_days must be greater than zero")
    unique_days = {snapshot_date for snapshot_date, _events in _read_valid_snapshots(snapshot_directory)}
    return min(required_days, len(unique_days))


def train_from_daily_snapshots(
    snapshot_directory: str | Path,
    model_path: str | Path,
    required_days: int = 7,
) -> BaselineTrainingStatus:
    """Fit and persist a model once the required distinct daily files exist."""
    if required_days <= 0:
        raise ValueError("required_days must be greater than zero")
    snapshots = sorted(_read_valid_snapshots(snapshot_directory), key=lambda item: item[0])
    unique_days = {snapshot_date for snapshot_date, _events in snapshots}
    training_days = min(required_days, len(unique_days))
    resolved_model_path = Path(model_path)
    if len(unique_days) < required_days:
        return BaselineTrainingStatus(training_days, False, resolved_model_path)

    latest_snapshot_mtime = max(
        (Path(snapshot_directory) / f"{snapshot_date.isoformat()}.json").stat().st_mtime
        for snapshot_date in unique_days
    )
    if resolved_model_path.is_file() and resolved_model_path.stat().st_mtime >= latest_snapshot_mtime:
        return BaselineTrainingStatus(training_days, False, resolved_model_path)

    last_days = sorted(unique_days)[-required_days:]
    events = [
        event
        for snapshot_date, daily_events in snapshots
        if snapshot_date in last_days
        for event in daily_events
    ]
    detector = MLAnomalyDetector(baseline_days=required_days)
    detector.fit(events)
    if detector._model is None:
        raise ValueError(
            "The seven daily snapshots do not contain enough valid timestamped events to train"
        )
    detector.save(resolved_model_path)
    return BaselineTrainingStatus(training_days, True, resolved_model_path)
