"""Leak-free Decision Tree and KNN phishing detection ensemble."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GridSearchCV, StratifiedKFold, train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier, export_text

from src.ml_plugins.base_ml_detector import BaseMLDetector
from src.normalizer.feature_extractor import FEATURE_NAMES

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL_DIR = ROOT / "models"
K_VALUES = (1, 3, 5, 7, 9, 11, 13, 15, 17, 19)


def generate_benchmark_dataset(n_samples: int = 1800) -> tuple[np.ndarray, np.ndarray]:
    """Generate a deterministic, explicitly synthetic benchmark with 60/40 labels."""
    if n_samples < 10:
        raise ValueError("n_samples must be at least 10")
    rng = np.random.default_rng(42)
    phishing_count = int(n_samples * 0.4)
    y = np.array([0] * (n_samples - phishing_count) + [1] * phishing_count, dtype=int)
    rng.shuffle(y)
    rows = np.zeros((n_samples, len(FEATURE_NAMES)), dtype=float)
    for i, label in enumerate(y):
        phishing = bool(label)
        # A substantial HTTPS population is intentional: phishing does use TLS.
        rows[i] = [
            rng.binomial(1, 0.61 if phishing else 0.13),
            rng.binomial(1, 0.30 if phishing else 0.025),
            np.clip(rng.normal(93 if phishing else 47, 36 if phishing else 22), 12, 240),
            np.clip(rng.poisson(3.0 if phishing else 1.7), 0, 10),
            rng.binomial(1, 0.075 if phishing else 0.008),
            rng.binomial(1, 0.53 if phishing else 0.18),
            rng.binomial(1, 0.50 if phishing else 0.86),
            np.clip(rng.normal(3.82 if phishing else 3.35, 0.43), 1.5, 5.2),
            np.clip(rng.poisson(2.4 if phishing else 0.35), 0, 13),
            rng.binomial(1, 0.24 if phishing else 0.025),
            rng.binomial(1, 0.045 if phishing else 0.003),
            rng.binomial(1, 0.14 if phishing else 0.01),
        ]
        if phishing and rng.random() < 0.10:
            rows[i, 2:8] = 0.0
            rows[i, 9] = 1.0
            rows[i, 10:12] = 0.0
    return rows, y


class PhishingMLDetector(BaseMLDetector):
    """Train and explain the equally weighted DT/KNN phishing ensemble."""

    name = "phishing_dt_knn"

    def __init__(self, model_dir: str | Path = DEFAULT_MODEL_DIR) -> None:
        self.model_dir = Path(model_dir)
        self.scaler: StandardScaler | None = None
        self.dt_model: DecisionTreeClassifier | None = None
        self.knn_model: KNeighborsClassifier | None = None
        self.best_k: int | None = None
        self.training_metrics: dict[str, Any] = {}
        self._trained = False

    def fit(self, events: list[dict[str, Any]], labels: list[str] | None = None) -> None:
        """Satisfy the shared plugin API using benchmark data when no labels are given."""
        if labels is None:
            self.train()
            return
        raise ValueError("PhishingMLDetector.fit expects benchmark training; use train()")

    def train(self, n_samples: int = 1800, save: bool = True) -> dict[str, Any]:
        """Train models with held-out test data and CV-only K tuning."""
        X, y = generate_benchmark_dataset(n_samples)
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.20, stratify=y, random_state=42
        )
        self.scaler = StandardScaler()
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        self.dt_model = DecisionTreeClassifier(
            criterion="gini", max_depth=4, min_samples_leaf=10, random_state=42
        )
        self.dt_model.fit(X_train, y_train)

        folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        search = GridSearchCV(
            Pipeline([
                ("scaler", StandardScaler()),
                ("knn", KNeighborsClassifier(weights="distance", metric="euclidean")),
            ]),
            {"knn__n_neighbors": [k for k in K_VALUES if k < len(X_train) // 5]},
            scoring="f1",
            cv=folds,
            n_jobs=1,
        )
        search.fit(X_train, y_train)
        self.best_k = int(search.best_params_["knn__n_neighbors"])
        self.knn_model = KNeighborsClassifier(
            n_neighbors=self.best_k, weights="distance", metric="euclidean"
        )
        self.knn_model.fit(X_train_scaled, y_train)

        unscaled = KNeighborsClassifier(
            n_neighbors=self.best_k, weights="distance", metric="euclidean"
        ).fit(X_train, y_train)
        unscaled_predictions = unscaled.predict(X_test)
        knn_predictions = self.knn_model.predict(X_test_scaled)
        dt_predictions = self.dt_model.predict(X_test)
        metrics = {
            "dataset": "synthetic reproducible benchmark; not a measured production dataset",
            "n_samples": n_samples,
            "class_counts": {"legitimate": int((y == 0).sum()), "phishing": int((y == 1).sum())},
            "best_k": self.best_k,
            "knn_f1_unscaled": float(f1_score(y_test, unscaled_predictions, zero_division=0)),
            "knn_f1_scaled": float(f1_score(y_test, knn_predictions, zero_division=0)),
            "knn_scaling_f1_improvement": float(
                f1_score(y_test, knn_predictions, zero_division=0)
                - f1_score(y_test, unscaled_predictions, zero_division=0)
            ),
            "decision_tree": self._model_metrics(y_test, dt_predictions),
            "knn": self._model_metrics(y_test, knn_predictions),
        }
        self.training_metrics = metrics
        self._trained = True
        if save:
            self.save()
        return metrics

    @staticmethod
    def _model_metrics(y_true: np.ndarray, predicted: np.ndarray) -> dict[str, Any]:
        return {
            "accuracy": float(np.mean(y_true == predicted)),
            "classification_report": classification_report(
                y_true, predicted, labels=[0, 1], target_names=["Legitimate", "Phishing"],
                zero_division=0, output_dict=True,
            ),
            "confusion_matrix": confusion_matrix(y_true, predicted, labels=[0, 1]).tolist(),
        }

    def predict_and_explain(self, feature_dict: dict[str, Any]) -> dict[str, Any]:
        """Return both model probabilities, ensemble decision, and indicators."""
        self._require_trained()
        row = np.asarray([[self._number(feature_dict.get(name, 0)) for name in FEATURE_NAMES]])
        dt_prob = self._probability(self.dt_model, row)
        scaled = self.scaler.transform(row)
        knn_prob = self._probability(self.knn_model, scaled)
        decision_tree_path = self.get_decision_path_text(feature_dict)
        neighbor_votes = self._neighbor_votes(scaled)
        ensemble = 0.5 * dt_prob + 0.5 * knn_prob
        triggered = self._triggered(feature_dict)
        mitre_id = "T1566.002" if self._number(feature_dict.get("url_length")) > 0 else "T1566.001"
        mitre_technique = (
            "Spearphishing Link / Credential Harvesting"
            if mitre_id == "T1566.002"
            else "Spearphishing Attachment"
        )
        agreement = "agree" if (dt_prob >= 0.5) == (knn_prob >= 0.5) else "disagree"
        labels = {
            "spf_dkim_fail": "SPF/DKIM Fail",
            "reply_to_mismatch": "Reply-To Mismatch",
            "has_ip_in_url": "IP-Address URL",
            "has_at_or_dash": "Credential Trick/Hyphenated Host",
            "domain_entropy": "High Domain Entropy",
            "urgent_word_count": "Urgency Language",
            "has_html_form_or_attach": "HTML Form/Risky Attachment",
            "is_punycode_idn": "Punycode IDN",
            "is_shortened_url": "URL Shortener",
            "num_dots_in_url": "Subdomain Chaining",
            "is_https": "HTTPS",
        }
        explanation = (
            f"{' + '.join(labels[name] for name in triggered) or 'No strong static indicators'}; "
            f"Decision Tree and KNN {agreement}."
        )
        return {
            "dt_prob": dt_prob,
            "knn_prob": knn_prob,
            "ensemble_prob": ensemble,
            "explanation": explanation,
            "decision_tree_path": decision_tree_path,
            "knn_neighbor_votes": neighbor_votes,
            "triggered_features": triggered,
            "verdict": "Phishing" if ensemble >= 0.5 else "Likely Legitimate",
            "mitre_id": mitre_id,
            "mitre_technique": mitre_technique,
            "best_k": self.best_k,
        }

    def predict(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        """Return an alert candidate if the event's ensemble score meets threshold."""
        from src.normalizer.feature_extractor import PhishingFeatureExtractor

        result = self.predict_and_explain(PhishingFeatureExtractor().extract(event))
        if result["ensemble_prob"] < 0.5:
            return []
        return [{
            "rule_id": "AEGIS-ML-PHISHING-001",
            "title": "ML phishing detection",
            "category": "Phishing_Attack_ML",
            "mitre_id": result["mitre_id"],
            "mitre_technique": result["mitre_technique"],
            "base_score": int(result["ensemble_prob"] * 95),
            "ensemble_prob": result["ensemble_prob"],
            "dt_prob": result["dt_prob"],
            "knn_prob": result["knn_prob"],
            "explanation": result["explanation"],
            "triggered_indicators": result["triggered_features"],
            "event_id": event.get("event_id"),
            "src_ip": event.get("src_ip"),
            "soc_action": "Review sender authentication and destination reputation; do not open the link.",
        }]

    def explain(self, event: dict[str, Any]) -> str:
        """Return a model explanation for an email or host-log event."""
        from src.normalizer.feature_extractor import PhishingFeatureExtractor

        return str(self.predict_and_explain(PhishingFeatureExtractor().extract(event))["explanation"])

    def get_decision_rules_text(self) -> str:
        """Return readable white-box rules from the trained decision tree."""
        self._require_trained()
        return export_text(self.dt_model, feature_names=list(FEATURE_NAMES))

    def get_decision_path_text(self, feature_dict: dict[str, Any]) -> str:
        """Return the feature tests followed by the decision tree for one prediction."""
        self._require_trained()
        row = np.asarray([[self._number(feature_dict.get(name, 0)) for name in FEATURE_NAMES]])
        tree = self.dt_model.tree_
        visited = self.dt_model.decision_path(row).indices
        conditions = []
        for node in visited:
            feature_index = tree.feature[node]
            if feature_index < 0:
                continue
            value = row[0, feature_index]
            threshold = tree.threshold[node]
            operator = "<=" if value <= threshold else ">"
            conditions.append(
                f"{FEATURE_NAMES[feature_index]} {operator} {threshold:.3f} (value {value:.3f})"
            )
        leaf = int(self.dt_model.apply(row)[0])
        leaf_class = int(np.argmax(tree.value[leaf][0]))
        conditions.append(f"leaf={'Phishing' if leaf_class == 1 else 'Legitimate'}")
        return " -> ".join(conditions)

    def get_feature_importance_dict(self) -> dict[str, float]:
        """Return nonzero or zero feature importances keyed by feature name."""
        self._require_trained()
        return dict(zip(FEATURE_NAMES, map(float, self.dt_model.feature_importances_)))

    def save(self) -> None:
        """Persist models, scaler, and benchmark metrics using joblib/JSON."""
        self._require_trained()
        self.model_dir.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.dt_model, self.model_dir / "phishing_dt_model.joblib")
        joblib.dump(self.knn_model, self.model_dir / "phishing_knn_model.joblib")
        joblib.dump(self.scaler, self.model_dir / "phishing_scaler.joblib")
        (self.model_dir / "training_metrics.json").write_text(
            json.dumps(self.training_metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    @classmethod
    def load(cls, model_dir: str | Path = DEFAULT_MODEL_DIR) -> "PhishingMLDetector":
        """Load the persisted three-model artifact set and verify it is complete."""
        directory = Path(model_dir)
        detector = cls(directory)
        detector.dt_model = joblib.load(directory / "phishing_dt_model.joblib")
        detector.knn_model = joblib.load(directory / "phishing_knn_model.joblib")
        detector.scaler = joblib.load(directory / "phishing_scaler.joblib")
        detector.training_metrics = json.loads(
            (directory / "training_metrics.json").read_text(encoding="utf-8")
        )
        detector.best_k = int(detector.training_metrics["best_k"])
        detector._trained = True
        return detector

    @staticmethod
    def _probability(model: Any, row: np.ndarray) -> float:
        probabilities = model.predict_proba(row)[0]
        class_index = list(model.classes_).index(1)
        return float(probabilities[class_index])

    def _neighbor_votes(self, scaled_row: np.ndarray) -> dict[str, float]:
        """Return distance-weighted label totals from the selected nearest neighbors."""
        distances, indices = self.knn_model.kneighbors(
            scaled_row, n_neighbors=self.best_k, return_distance=True
        )
        neighbor_labels = self.knn_model._y[indices[0]]
        neighbor_distances = distances[0]
        if np.any(neighbor_distances == 0):
            weights = (neighbor_distances == 0).astype(float)
        else:
            weights = 1.0 / neighbor_distances
        return {
            "legitimate": float(weights[neighbor_labels == 0].sum()),
            "phishing": float(weights[neighbor_labels == 1].sum()),
        }

    @staticmethod
    def _triggered(features: dict[str, Any]) -> list[str]:
        active = []
        for name in FEATURE_NAMES:
            value = PhishingMLDetector._number(features.get(name, 0))
            if name in {"url_length"}:
                condition = value >= 100
            elif name == "num_dots_in_url":
                condition = value >= 4
            elif name == "domain_entropy":
                condition = value >= 3.8
            elif name == "urgent_word_count":
                condition = value >= 2
            else:
                condition = value >= 1
            if condition:
                active.append(name)
        return active

    @staticmethod
    def _number(value: Any) -> float:
        try:
            result = float(value)
            return result if np.isfinite(result) else 0.0
        except (TypeError, ValueError):
            return 0.0

    def _require_trained(self) -> None:
        if not self._trained or any(
            model is None for model in (self.dt_model, self.knn_model, self.scaler)
        ):
            raise RuntimeError("PhishingMLDetector is not trained; call train() or load() first")
