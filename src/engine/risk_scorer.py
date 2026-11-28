"""Asset-criticality risk matrix for detection results."""

from __future__ import annotations

from typing import Any


class RiskScorer:
    @staticmethod
    def score(base_score: int | float, asset_weight: int | float) -> int:
        return min(100, max(0, int(base_score * asset_weight)))

    @staticmethod
    def severity(score: int) -> str:
        if score >= 85:
            return "Critical"
        if score >= 65:
            return "High"
        if score >= 40:
            return "Medium"
        return "Low"

    def enrich(self, alert: dict, event: dict) -> dict:
        result = dict(alert)
        result["asset_name"] = event.get("asset_name", "workstation")
        result["asset_weight"] = float(event.get("asset_weight", 1.0))
        base_risk = self.score(result.get("base_score", 0), result["asset_weight"])
        result["obfuscation_risk_bonus"] = int(event.get("obfuscation_risk_bonus") or 0)
        result["risk_score"] = min(100, base_risk + result["obfuscation_risk_bonus"])
        result["severity"] = self.severity(result["risk_score"])
        return result

    def fuse_phishing(
        self,
        candidates: list[dict],
        event: dict,
        prediction: dict,
    ) -> list[dict]:
        """Add a phishing alert whose score blends ML confidence and rule evidence."""
        probability = float(prediction["ensemble_prob"])
        if probability < 0.50:
            return candidates
        ml_base_score = int(probability * 95)
        static_rule_score = max(
            (int(candidate.get("base_score") or 0) for candidate in candidates),
            default=0,
        )
        blended_score = int(round(0.5 * ml_base_score + 0.5 * static_rule_score))
        alert = {
            "rule_id": "AEGIS-ML-PHISHING-001",
            "title": "ML phishing detection",
            "category": "Phishing_Attack_ML",
            "mitre_id": prediction["mitre_id"],
            "mitre_technique": prediction["mitre_technique"],
            "mitre_tactic": "Initial Access",
            "base_score": blended_score,
            "ml_base_score": ml_base_score,
            "static_rule_score": static_rule_score,
            "event_id": event.get("event_id"),
            "src_ip": event.get("src_ip"),
            "ensemble_prob": probability,
            "dt_prob": float(prediction["dt_prob"]),
            "knn_prob": float(prediction["knn_prob"]),
            "explanation": prediction["explanation"],
            "decision_tree_path": prediction.get("decision_tree_path", ""),
            "knn_neighbor_votes": prediction.get("knn_neighbor_votes", {}),
            "triggered_indicators": prediction["triggered_features"],
            "soc_action": "Review sender authentication and destination reputation; do not open the link.",
        }
        return candidates + [alert]

    def evaluate_phishing(
        self,
        candidates: list[dict],
        event: dict,
        detector: Any,
    ) -> list[dict]:
        """Evaluate email/URL telemetry and fuse a phishing prediction with rule scores."""
        from src.normalizer.feature_extractor import (
            PhishingFeatureExtractor,
            extract_urls_from_text,
        )

        payload = " ".join(
            str(event.get(key) or "")
            for key in ("clean_payload", "raw_payload", "body", "command")
        )
        headers = event.get("headers")
        is_email = bool(
            event.get("kind") == "email"
            or event.get("protocol") == "email"
            or (isinstance(headers, dict) and headers.get("From"))
            or "@" in str(event.get("sender") or "")
        )
        if not is_email and not extract_urls_from_text(payload):
            return candidates
        prediction = detector.predict_and_explain(PhishingFeatureExtractor().extract(event))
        return self.fuse_phishing(candidates, event, prediction)