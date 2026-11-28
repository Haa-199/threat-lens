"""Seven-day Isolation Forest baseline detector for normalized telemetry."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from src.ml_plugins.base_ml_detector import BaseMLDetector


class MLAnomalyDetector(BaseMLDetector):
    """Score events against a benign, recent Isolation Forest baseline."""

    name = "isolation_forest"

    def __init__(
        self,
        baseline_days: int = 7,
        contamination: float | str = "auto",
        random_state: int = 42,
    ) -> None:
        if baseline_days <= 0:
            raise ValueError("baseline_days must be greater than zero")
        self.baseline_days = baseline_days
        self.contamination = contamination
        self.random_state = random_state
        self._model: IsolationForest | None = None
        self._baseline_scores: np.ndarray | None = None

    def fit(self, events: list[dict[str, Any]], labels: list[str] | None = None) -> None:
        cutoff = datetime.now(UTC) - timedelta(days=self.baseline_days)
        feature_rows = []
        for index, event in enumerate(events):
            timestamp = self._parse_timestamp(event.get("timestamp"))
            if timestamp is None or timestamp < cutoff:
                continue
            label = labels[index] if labels and index < len(labels) else event.get("true_label")
            if label is not None and str(label).casefold() not in {"benign", "normal"}:
                continue
            feature_rows.append(self._features(event))

        self._model = None
        self._baseline_scores = None
        if len(feature_rows) < 2:
            return
        matrix = np.asarray(feature_rows, dtype=float)
        model = IsolationForest(
            n_estimators=100,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        model.fit(matrix)
        self._model = model
        self._baseline_scores = np.sort(model.score_samples(matrix))

    def score(self, event: dict[str, Any]) -> int:
        if self._model is None or self._baseline_scores is None:
            return 0
        raw_score = float(self._model.score_samples(np.asarray([self._features(event)], dtype=float))[0])
        insertion_index = int(np.searchsorted(self._baseline_scores, raw_score, side="left"))
        percentile = insertion_index / max(1, len(self._baseline_scores) - 1)
        return max(0, min(100, int(round((1.0 - percentile) * 100))))

    def predict(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        anomaly_score = self.score(event)
        if anomaly_score <= 85:
            return []
        return [{
            "rule_id": "AEGIS-ML-ANOMALY-001",
            "title": "Behavioral anomaly",
            "category": "Behavioral_Anomaly",
            "base_score": anomaly_score,
            "anomaly_score": anomaly_score,
            "event_id": event.get("event_id"),
            "src_ip": event.get("src_ip"),
            "soc_action": "Review this event against the recent seven-day host baseline.",
        }]

    def save(self, model_path: str | Path) -> None:
        destination = Path(model_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, destination)

    @classmethod
    def load(cls, model_path: str | Path) -> MLAnomalyDetector:
        detector = joblib.load(Path(model_path))
        if not isinstance(detector, cls) or detector._model is None or detector._baseline_scores is None:
            raise ValueError(f"Invalid or untrained IsolationForest model: {model_path}")
        return detector

    @staticmethod
    def _parse_timestamp(value: Any) -> datetime | None:
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)

    @staticmethod
    def _features(event: dict[str, Any]) -> list[float]:
        process = str(event.get("process_name") or "").casefold()
        path = str(event.get("process_path") or "").casefold()
        payload = str(event.get("clean_payload") or event.get("raw_payload") or "")
        return [
            min(1.0, max(0.0, MLAnomalyDetector._number(event.get("os_event_code")) / 10000.0)),
            min(10.0, max(0.0, MLAnomalyDetector._number(event.get("failed_logins")))),
            math.log1p(max(0.0, MLAnomalyDetector._number(event.get("pkt_rate")))),
            min(1.0, max(0.0, MLAnomalyDetector._number(event.get("dst_port")) / 65535.0)),
            math.log1p(len(payload)),
            float("powershell" in process),
            float(any(part in path for part in ("\\temp\\", "\\appdata\\", "\\users\\public\\"))),
            float(bool(event.get("obfuscation_risk_bonus"))),
        ]

    @staticmethod
    def _number(value: Any) -> float:
        try:
            return float(value or 0)
        except (TypeError, ValueError):
            return 0.0
