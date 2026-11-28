"""Rich triage display, CSV export, and labeled evaluation metrics."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, precision_recall_fscore_support

try:
    from rich.console import Console
    from rich.table import Table
except ImportError:  # Plain terminal output remains available without optional presentation support.
    Console = None
    Table = None


class ConsoleReporter:
    def __init__(self) -> None:
        self.console = Console() if Console else None

    def display_alerts(self, alerts: list[dict[str, Any]]) -> None:
        if self.console and Table:
            table = Table(title="AegisAI-XDR SOC Alert Triage")
            for heading in ("Severity", "Risk", "Category", "Source", "MITRE", "Action"):
                table.add_column(heading, overflow="fold")
            for alert in alerts:
                table.add_row(
                    alert["severity"], str(alert["risk_score"]), alert["category"],
                    str(alert.get("src_ip") or "-"), alert.get("mitre_id", "-"), alert["soc_action"],
                    style=self._severity_style(alert["severity"]),
                )
            self.console.print(table)
            self._display_phishing_explainability(alerts)
            return
        for alert in alerts:
            print(f"[{alert['severity']}] {alert['category']} risk={alert['risk_score']} src={alert.get('src_ip')}")
        self._display_phishing_explainability(alerts)

    def _display_phishing_explainability(self, alerts: list[dict[str, Any]]) -> None:
        """Display model probabilities and explanations for phishing alerts."""
        phishing_alerts = [
            alert for alert in alerts if alert.get("category") == "Phishing_Attack_ML"
        ]
        if not phishing_alerts:
            return
        headings = ("Event", "DT Prob", "KNN Prob", "Ensemble", "Decision Tree Path",
                    "KNN Neighbor Votes", "Indicators")
        if self.console and Table:
            table = Table(title="Phishing ML Explainability")
            for heading in headings:
                table.add_column(heading, overflow="fold")
            for alert in phishing_alerts:
                table.add_row(
                    str(alert.get("event_id") or "-"),
                    f"{float(alert.get('dt_prob', 0.0)):.3f}",
                    f"{float(alert.get('knn_prob', 0.0)):.3f}",
                    f"{float(alert.get('ensemble_prob', 0.0)):.3f}",
                    str(alert.get("decision_tree_path") or "-"),
                    str(alert.get("knn_neighbor_votes") or "-"),
                    str(alert.get("triggered_indicators") or "-"),
                )
            self.console.print(table)
            return
        for alert in phishing_alerts:
            print(
                f"Phishing ML {alert.get('event_id')}: DT={float(alert.get('dt_prob', 0.0)):.3f} "
                f"KNN={float(alert.get('knn_prob', 0.0)):.3f} "
                f"ensemble={float(alert.get('ensemble_prob', 0.0)):.3f}; "
                f"DT path={alert.get('decision_tree_path') or '-'}; "
                f"KNN votes={alert.get('knn_neighbor_votes') or '-'}; "
                f"indicators={alert.get('triggered_indicators') or '-'}"
            )

    def display_ml_training(
        self,
        metrics: dict[str, Any],
        decision_rules: str,
        artifacts_path: str | Path,
    ) -> None:
        """Display scaling evidence, model metrics, rules, and saved artifact location."""
        print(f"Benchmark dataset: {metrics['dataset']}")
        print(
            f"Samples: {metrics['n_samples']} "
            f"(legitimate={metrics['class_counts']['legitimate']}, "
            f"phishing={metrics['class_counts']['phishing']})"
        )
        print(f"Best K: {metrics['best_k']}")
        print(f"KNN F1 without scaling: {metrics['knn_f1_unscaled']:.4f}")
        print(f"KNN F1 with scaling:    {metrics['knn_f1_scaled']:.4f}")
        print(f"Scaling F1 improvement: {metrics['knn_scaling_f1_improvement']:+.4f}")

        model_names = (("decision_tree", "Decision Tree"), ("knn", "KNN"))
        if self.console and Table:
            table = Table(title="Phishing Model Test Metrics")
            for heading in ("Model", "Accuracy", "Precision", "Recall", "F1", "Confusion Matrix"):
                table.add_column(heading, overflow="fold")
            for key, label in model_names:
                model_metrics = metrics[key]
                phishing_metrics = model_metrics["classification_report"]["Phishing"]
                matrix = model_metrics["confusion_matrix"]
                table.add_row(
                    label,
                    f"{model_metrics['accuracy']:.3f}",
                    f"{phishing_metrics['precision']:.3f}",
                    f"{phishing_metrics['recall']:.3f}",
                    f"{phishing_metrics['f1-score']:.3f}",
                    str(matrix),
                )
            self.console.print(table)
            report_table = Table(title="Classification Report")
            for heading in ("Model", "Class", "Precision", "Recall", "F1", "Support"):
                report_table.add_column(heading)
            for key, label in model_names:
                report = metrics[key]["classification_report"]
                for class_name in ("Legitimate", "Phishing"):
                    class_metrics = report[class_name]
                    report_table.add_row(
                        label,
                        class_name,
                        f"{class_metrics['precision']:.3f}",
                        f"{class_metrics['recall']:.3f}",
                        f"{class_metrics['f1-score']:.3f}",
                        f"{class_metrics['support']:.0f}",
                    )
            self.console.print(report_table)
            self.console.print("Decision Tree rules:")
            self.console.print(decision_rules, markup=False)
            self.console.print(f"Saved model artifacts to {artifacts_path}")
            return

        for key, label in model_names:
            model_metrics = metrics[key]
            phishing_metrics = model_metrics["classification_report"]["Phishing"]
            print(f"\n{label} test metrics:")
            print(
                f"Accuracy={model_metrics['accuracy']:.3f} "
                f"Precision={phishing_metrics['precision']:.3f} "
                f"Recall={phishing_metrics['recall']:.3f} "
                f"F1={phishing_metrics['f1-score']:.3f}"
            )
            print("Confusion matrix (rows=true, columns=predicted; Legitimate, Phishing):")
            print(model_metrics["confusion_matrix"])
            print("Classification report:")
            for class_name in ("Legitimate", "Phishing"):
                class_metrics = model_metrics["classification_report"][class_name]
                print(
                    f"  {class_name:<12} precision={class_metrics['precision']:.3f} "
                    f"recall={class_metrics['recall']:.3f} "
                    f"f1={class_metrics['f1-score']:.3f} "
                    f"support={class_metrics['support']:.0f}"
                )
        print("\nDecision Tree rules:\n" + decision_rules)
        print(f"Saved model artifacts to {artifacts_path}")

    def display_phishing_scan(self, rows: list[dict[str, Any]]) -> None:
        """Render the phishing-specific triage table, with a plain-text fallback."""
        headings = (
            "Sender",
            "URL",
            "DT_Prob",
            "KNN_Prob",
            "Ensemble_Verdict",
            "Severity",
            "Triggered_Indicators",
            "DT_Rule_Path",
            "KNN_Neighbor_Votes",
        )
        if self.console and Table:
            table = Table(title="AegisAI-XDR Phishing Triage")
            for heading in headings:
                table.add_column(heading, overflow="fold")
            for row in rows:
                table.add_row(*(str(row.get(key, "-")) for key in headings),
                              style=self._severity_style(str(row.get("Severity", "Low"))))
            self.console.print(table)
            return
        print(" | ".join(headings))
        for row in rows:
            print(" | ".join(str(row.get(key, "-")) for key in headings))

    def export_csv(self, events: list[dict[str, Any]], alerts: list[dict[str, Any]], path: str | Path) -> None:
        alert_map: dict[str, list[str]] = {}
        for alert in alerts:
            alert_map.setdefault(str(alert.get("event_id")), []).append(alert["category"])
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        columns = list(events[0].keys()) if events else []
        if "decoded_payload" in columns:
            columns[columns.index("decoded_payload")] = "Decoded Payload"
        for column in ("Decoded Payload", "predicted_alerts"):
            if column not in columns:
                columns.append(column)
        with destination.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            for event in events:
                row = dict(event)
                row.pop("decoded_payload", None)
                row["Decoded Payload"] = event.get("decoded_payload", "")
                row["predicted_alerts"] = json.dumps(alert_map.get(str(event["event_id"]), []))
                writer.writerow(row)

    @staticmethod
    def export_json(events: list[dict[str, Any]], alerts: list[dict[str, Any]], path: str | Path) -> None:
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("w", encoding="utf-8") as handle:
            json.dump({"events": events, "alerts": alerts}, handle, indent=2, sort_keys=True)
            handle.write("\n")

    @staticmethod
    def evaluate(events: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> dict[str, Any]:
        alert_map: dict[str, list[str]] = {}
        for alert in alerts:
            alert_map.setdefault(str(alert.get("event_id")), []).append(alert["category"])
        labeled = [event for event in events if event.get("true_label") is not None]
        actual = ["Benign" if event["true_label"] == "Benign" else "Attack" for event in labeled]
        predicted = ["Attack" if alert_map.get(str(event["event_id"])) else "Benign" for event in labeled]
        precision, recall, f1, _ = precision_recall_fscore_support(
            actual, predicted, labels=["Attack"], average="binary", pos_label="Attack", zero_division=0
        )
        report = classification_report(
            actual, predicted, labels=["Benign", "Attack"], target_names=["Benign", "Attack"],
            zero_division=0, output_dict=False,
        )
        matrix = confusion_matrix(actual, predicted, labels=["Benign", "Attack"])
        misclassified = []
        for event, truth, prediction in zip(labeled, actual, predicted):
            if truth != prediction:
                misclassified.append({
                    "event_id": event["event_id"],
                    "true_label": event["true_label"],
                    "kind": "False Positive" if prediction == "Attack" else "False Negative",
                    "predicted_alerts": alert_map.get(str(event["event_id"]), []),
                    "payload": event.get("raw_payload", ""),
                })
        return {
            "accuracy": accuracy_score(actual, predicted) if actual else 0.0,
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
            "classification_report": report,
            "confusion_matrix": matrix,
            "misclassified": misclassified,
            "sample_count": len(labeled),
        }

    def display_evaluation(self, result: dict[str, Any]) -> None:
        print(f"Accuracy:  {result['accuracy']:.3f}")
        print(f"Precision: {result['precision']:.3f}")
        print(f"Recall:    {result['recall']:.3f}")
        print(f"F1:        {result['f1']:.3f}")
        print("\nClassification report:\n" + result["classification_report"])
        print("Confusion matrix (rows=true, columns=predicted; Benign, Attack):")
        print(result["confusion_matrix"])
        print("\nMisclassified events:")
        if not result["misclassified"]:
            print("None")
        for item in result["misclassified"]:
            print(f"- {item['kind']}: {item['event_id']} true={item['true_label']} "
                  f"alerts={item['predicted_alerts']} payload={item['payload']}")
        print("\nRule-based systems match known indicators; an unseen business-logic flaw may have no signature. "
              "A traffic-volume heuristic can also flag a benign flash crowd. These labeled cases illustrate "
              "false negatives and false positives, not a production accuracy guarantee.")

    @staticmethod
    def _severity_style(severity: str) -> str:
        return {"Critical": "bold white on red", "High": "bold red", "Medium": "yellow", "Low": "green"}.get(
            severity, "white"
        )