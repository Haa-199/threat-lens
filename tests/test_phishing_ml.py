"""Tests for phishing feature extraction and supervised model behavior."""

from __future__ import annotations

import math
from collections import Counter

import numpy as np
import pytest
from sklearn.model_selection import train_test_split

from src.collectors.email_eml_collector import EmailEMLCollector
from src.ml_plugins.phishing_dt_knn_detector import (
    PhishingMLDetector,
    generate_benchmark_dataset,
)
from src.normalizer.feature_extractor import (
    FEATURE_NAMES,
    PhishingFeatureExtractor,
    extract_urls_from_text,
)


def _entropy(value: str) -> float:
    """Calculate expected Shannon entropy for an independently checked feature value."""
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def test_extractor_returns_all_twelve_features_for_email() -> None:
    url = "http://user@192.0.2.1/login"
    email = {
        "kind": "email",
        "headers": {
            "From": "CEO <ceo@company.example>",
            "Reply-To": "payments@external.example",
            "Authentication-Results": "spf=fail dkim=pass",
        },
        "body": f"Urgent verify account <form>{url}",
        "attachments": ["statement.xlsm"],
    }

    features = PhishingFeatureExtractor().extract(email)
    expected = {
        "spf_dkim_fail": 1,
        "reply_to_mismatch": 1,
        "url_length": len(url),
        "num_dots_in_url": url.count("."),
        "has_ip_in_url": 1,
        "has_at_or_dash": 1,
        "is_https": 0,
        "domain_entropy": _entropy("192.0.2.1"),
        "urgent_word_count": 4,
        "has_html_form_or_attach": 1,
        "is_punycode_idn": 0,
        "is_shortened_url": 0,
    }

    assert tuple(features) == FEATURE_NAMES
    assert features == pytest.approx(expected)
    assert all(isinstance(value, (int, float)) for value in features.values())


def test_extractor_detects_authentication_idn_shortener_and_url_features() -> None:
    extractor = PhishingFeatureExtractor()

    missing_auth = extractor.extract({
        "kind": "email",
        "from": "sender@example.test",
        "body": "See https://xn--pple-43d.example/login",
    })
    assert missing_auth["spf_dkim_fail"] == 1
    assert missing_auth["is_https"] == 1
    assert missing_auth["is_punycode_idn"] == 1

    host_event = extractor.extract({
        "kind": "host",
        "clean_payload": "Invoke-WebRequest http://bit.ly/verify",
    })
    assert host_event["spf_dkim_fail"] == 0
    assert host_event["is_shortened_url"] == 1
    assert host_event["is_https"] == 0

    chained_domain = extractor.extract({
        "kind": "url",
        "body": "https://login.example.com.verify.example/path",
    })
    assert chained_domain["num_dots_in_url"] == 4
    assert chained_domain["domain_entropy"] > 0

    assert extract_urls_from_text(
        "Invoke-WebRequest redirect=https%3A%2F%2Fexample.test%2Fverify)."
    ) == ["https://example.test/verify"]


def test_benchmark_dataset_is_reproducible_and_balanced() -> None:
    features, labels = generate_benchmark_dataset()
    repeated_features, repeated_labels = generate_benchmark_dataset()

    assert features.shape == (1800, len(FEATURE_NAMES))
    assert int(np.sum(labels == 0)) == 1080
    assert int(np.sum(labels == 1)) == 720
    assert np.array_equal(features, repeated_features)
    assert np.array_equal(labels, repeated_labels)
    assert 0.40 <= float(np.mean(features[labels == 1, 6])) <= 0.50


def test_training_scales_only_training_data_and_improves_knn_f1(tmp_path) -> None:
    detector = PhishingMLDetector(tmp_path)
    metrics = detector.train()
    features, labels = generate_benchmark_dataset()
    X_train, X_test, _, _ = train_test_split(
        features,
        labels,
        test_size=0.20,
        stratify=labels,
        random_state=42,
    )

    assert np.allclose(detector.scaler.mean_, X_train.mean(axis=0))
    assert np.any(np.abs(detector.scaler.mean_ - features.mean(axis=0)) > 1e-3)
    assert np.allclose(
        detector.scaler.transform(X_test),
        (X_test - X_train.mean(axis=0)) / X_train.std(axis=0),
    )
    assert metrics["knn_f1_scaled"] > metrics["knn_f1_unscaled"]
    assert metrics["knn_scaling_f1_improvement"] > 0
    assert metrics["decision_tree"]["accuracy"] >= 0.85
    assert metrics["knn"]["accuracy"] >= 0.90
    assert detector.best_k in {1, 3, 5, 7, 9, 11, 13, 15, 17, 19}


def test_persisted_decision_tree_knn_ensemble_detects_campaign(tmp_path) -> None:
    detector = PhishingMLDetector(tmp_path)
    detector.train()
    restored = PhishingMLDetector.load(tmp_path)
    campaign = EmailEMLCollector.simulated_campaign()
    extractor = PhishingFeatureExtractor()

    assert len(campaign) == 10
    assert sum(record["true_label"] == "Phishing" for record in campaign) == 5
    assert sum(record["true_label"] == "Benign" for record in campaign) == 5
    for artifact in (
        "phishing_dt_model.joblib",
        "phishing_knn_model.joblib",
        "phishing_scaler.joblib",
        "training_metrics.json",
    ):
        assert (tmp_path / artifact).is_file()

    actual = []
    predicted = []
    for record in campaign:
        result = restored.predict_and_explain(extractor.extract(record))
        actual.append(record["true_label"] == "Phishing")
        predicted.append(result["ensemble_prob"] >= 0.5)

        assert 0.0 <= result["dt_prob"] <= 1.0
        assert 0.0 <= result["knn_prob"] <= 1.0
        assert result["ensemble_prob"] == pytest.approx(
            0.5 * result["dt_prob"] + 0.5 * result["knn_prob"]
        )
        assert result["decision_tree_path"]
        assert set(result["knn_neighbor_votes"]) == {"legitimate", "phishing"}

    assert float(np.mean(np.asarray(actual) == np.asarray(predicted))) >= 0.90

    attachment_result = restored.predict_and_explain(extractor.extract(campaign[4]))
    assert attachment_result["ensemble_prob"] >= 0.5
    assert attachment_result["mitre_id"] == "T1566.001"
