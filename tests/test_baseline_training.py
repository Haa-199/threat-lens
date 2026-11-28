import json
from datetime import UTC, date, datetime, timedelta

from src.ml_plugins.baseline_training import (
    count_training_days,
    save_daily_snapshot,
    train_from_daily_snapshots,
)
from src.ml_plugins.ml_anomaly import MLAnomalyDetector


def test_daily_snapshot_is_stable_and_counts_distinct_valid_dates(tmp_path) -> None:
    snapshot_day = date(2026, 11, 10)
    snapshot_path = save_daily_snapshot([{"pkt_rate": 1}], tmp_path, snapshot_day)
    save_daily_snapshot([{"pkt_rate": 2}], tmp_path, snapshot_day)
    (tmp_path / "not-a-date.json").write_text("{}", encoding="utf-8")

    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert snapshot["events"] == [{"pkt_rate": 1}]
    assert count_training_days(tmp_path) == 1


def test_seven_daily_snapshots_train_and_persist_isolation_forest(tmp_path) -> None:
    today = datetime.now(UTC)
    snapshot_directory = tmp_path / "baseline_history"
    for day_offset in range(7):
        events = [
            {
                "timestamp": (today - timedelta(days=day_offset, minutes=sample)).isoformat(),
                "true_label": "Benign",
                "os_event_code": 4624,
                "pkt_rate": day_offset * 2 + sample,
                "dst_port": 443,
                "raw_payload": "normal event",
            }
            for sample in range(2)
        ]
        save_daily_snapshot(
            events,
            snapshot_directory,
            (today.date() - timedelta(days=day_offset)),
        )

    model_path = tmp_path / "models" / "isolation_forest.pkl"
    status = train_from_daily_snapshots(snapshot_directory, model_path)

    assert status.training_days == 7
    assert status.trained is True
    assert model_path.is_file()
    detector = MLAnomalyDetector.load(model_path)
    assert detector.score({"pkt_rate": 100000, "dst_port": 1}) >= 0
    assert train_from_daily_snapshots(snapshot_directory, model_path).trained is False


def test_baseline_training_waits_for_seven_unique_snapshots(tmp_path) -> None:
    save_daily_snapshot(
        [{"timestamp": datetime.now(UTC).isoformat()}],
        tmp_path / "baseline_history",
        date.today(),
    )

    status = train_from_daily_snapshots(
        tmp_path / "baseline_history",
        tmp_path / "models" / "isolation_forest.pkl",
    )

    assert status.training_days == 1
    assert status.trained is False
    assert not status.model_path.exists()
