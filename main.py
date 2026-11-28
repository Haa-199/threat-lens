"""AegisAI-XDR Week 2 command-line entry point."""

from __future__ import annotations

import argparse
import platform
from pathlib import Path
from typing import Any

import yaml

from src.collectors.attack_simulator import build_simulated_events
from src.collectors.linux_collector import LinuxCollector
from src.collectors.network_collector import NetworkCollector
from src.collectors.windows_collector import WindowsCollector
from src.engine.atomic_engine import AtomicEngine
from src.engine.behavioral_engine import BehavioralEngine
from src.engine.correlation_engine import CorrelationEngine
from src.engine.risk_scorer import RiskScorer
from src.ml_plugins.baseline_training import save_daily_snapshot, train_from_daily_snapshots
from src.ml_plugins.ml_anomaly import MLAnomalyDetector
from src.ml_plugins.phishing_dt_knn_detector import PhishingMLDetector
from src.normalizer.feature_extractor import PhishingFeatureExtractor, extract_urls_from_text
from src.normalizer.parser import EventParser
from src.notifier.console_reporter import ConsoleReporter
from src.storage.db_manager import DatabaseManager
from src.collectors.email_eml_collector import EmailEMLCollector

ROOT = Path(__file__).resolve().parent


def load_settings() -> dict[str, Any]:
    with (ROOT / "config/settings.yaml").open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def detect_alerts(
    raw_events: list[dict[str, Any]],
    settings: dict[str, Any],
    baseline_events: list[dict[str, Any]] | None = None,
    anomaly_model_path: str | Path | None = None,
) -> tuple[list[dict], list[dict]]:
    assets = settings["assets"]
    parser = EventParser(assets.get("criticality_weights"), assets.get("default_weight", 1.0))
    normalized = []
    for raw in raw_events:
        event = parser.parse(raw).to_dict()
        for key in ("kind", "headers", "body", "sender", "subject", "attachments", "from"):
            if key in raw:
                event[key] = raw[key]
        normalized.append(event)
    normalized.sort(key=lambda event: event["timestamp"])
    atomic = AtomicEngine(ROOT / settings["app"]["rules_path"])
    correlation_config = settings["correlation"]
    correlation = CorrelationEngine(
        int(correlation_config.get("time_window_seconds", 300)),
        bool(correlation_config.get("static_traffic_tuning", True)),
    )
    scorer = RiskScorer()
    behavioral = BehavioralEngine()
    phishing_detector = None
    if any(
        event.get("kind") == "email"
        or event.get("protocol") == "email"
        or extract_urls_from_text(str(event.get("clean_payload", "")))
        for event in normalized
    ):
        model_dir = ROOT / "models"
        try:
            phishing_detector = PhishingMLDetector.load(model_dir)
        except FileNotFoundError:
            phishing_detector = PhishingMLDetector(model_dir)
            phishing_detector.train(save=False)
    model_path = Path(anomaly_model_path) if anomaly_model_path is not None else None
    if model_path is not None and model_path.is_file():
        anomaly_detector = MLAnomalyDetector.load(model_path)
    else:
        anomaly_detector = MLAnomalyDetector()
        anomaly_detector.fit(baseline_events or [])
    alerts = []
    for event in normalized:
        event["anomaly_score"] = anomaly_detector.score(event)
        candidates = (
            atomic.match(event)
            + correlation.process(event)
            + behavioral.process(event)
        )
        if event.get("threat_severity") == "Critical":
            candidates.append({
                "rule_id": "AEGIS-THREAT-INTEL-001",
                "title": "Threat intelligence match",
                "category": "Threat_Intel_Match",
                "base_score": 100,
                "soc_action": "Investigate the remote endpoint and isolate the host if the connection is unauthorized.",
                "event_id": event["event_id"],
                "src_ip": event.get("src_ip"),
                "dst_ip": event.get("dst_ip"),
            })
        correlated = [
            candidate
            for candidate in candidates
            if int(candidate.get("base_score") or 0) > 70
        ]
        if event["anomaly_score"] > 85 and correlated:
            strongest = max(correlated, key=lambda candidate: int(candidate.get("base_score") or 0))
            strongest["rule_score"] = int(strongest.get("base_score") or 0)
            strongest["base_score"] = 100
            strongest["title"] = f"{strongest.get('title', strongest.get('category'))} + ML anomaly"
            strongest["is_correlated_alert"] = True
            strongest["detection_sources"] = ["rule", "isolation_forest"]
            strongest["anomaly_score"] = event["anomaly_score"]
            strongest["soc_action"] = (
                f"{strongest.get('soc_action', 'Investigate the event')} "
                f"ML anomaly score: {event['anomaly_score']}/100."
            )
        if phishing_detector is not None:
            candidates = scorer.evaluate_phishing(candidates, event, phishing_detector)
        alerts.extend(scorer.enrich(candidate, event) for candidate in candidates)
    return normalized, alerts


def collect_live(limit: int, settings: dict[str, Any]) -> list[dict[str, Any]]:
    system = platform.system().lower()
    if system == "windows":
        collector = WindowsCollector()
    elif system == "linux":
        paths = tuple(settings["collector"].get("linux_log_paths", []))
        collector = LinuxCollector(paths)
    else:
        raise RuntimeError(f"Live collection is not supported on {platform.system()}")
    return list(collector.collect(limit)) + list(NetworkCollector().collect(limit))

def run_silent_collection() -> None:
    import time
    import subprocess
    import sys
    from src.collectors.windows_collector import WindowsCollector
    
    print("[*] Starting silent monitor for 5 minutes... (Lock your screen now)")
    end_time = time.time() + 300  
    failed_logins_count = 0
    
    try:
        collector = WindowsCollector()
    except Exception as e:
        print(f"[!] Error starting collector: {e}")
        return
        
    while time.time() < end_time:
        try:
            events = list(collector.collect(100))
            
            for event in events:
                eid = event.get('event_id') or event.get('EventID')
                # Normalize event IDs to text for consistent comparisons.
                if str(eid) == '4625':
                    failed_logins_count += 1
                    print(f"[!] Alert: Failed login detected! Total: {failed_logins_count}")
            
            if failed_logins_count >= 3:
                print("[*] 3 Fails reached! Triggering GUI popup...")
                subprocess.Popen([sys.executable, "main.py", "--gui"])
                sys.exit(0)
                
            time.sleep(5)
        except Exception as e:
            print(f"[!] Error during loop: {e}")
            time.sleep(5)
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local host and network detection pipeline")
    parser.add_argument("--gui", action="store_true", help="Launch the dark-mode SOC dashboard")
    parser.add_argument("--collect-only", action="store_true", help="Run silently in background")
    parser.add_argument("--mode", choices=("live", "simulate", "evaluate", "scan-phish"), default="live")
    parser.add_argument("--train-ml", action="store_true", help="Train and evaluate the phishing DT/KNN models")
    scan_input = parser.add_mutually_exclusive_group()
    scan_input.add_argument("--target-url", help="Score one URL without making a network request")
    scan_input.add_argument("--eml-file", metavar="PATH", help="Parse and score one .eml file")
    parser.add_argument("--limit", type=int, default=100, help="Maximum raw events to collect")
    parser.add_argument("--export-csv", metavar="PATH", help="Export normalized events and predictions to CSV")
    parser.add_argument("--export-json", metavar="PATH", help="Export normalized events and alerts to JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.train_ml:
        detector = PhishingMLDetector(ROOT / "models")
        metrics = detector.train()
        ConsoleReporter().display_ml_training(
            metrics,
            detector.get_decision_rules_text(),
            detector.model_dir,
        )
        return 0

    if args.collect_only:
        run_silent_collection()
        return 0

    if args.gui:
        settings = load_settings()
        database_path = ROOT / settings["app"].get("database_path", "aegis_soc.db")
        try:
            from src.gui.app import AegisDashboard
        except ImportError as exc:
            raise SystemExit(
                "The dashboard requires customtkinter and matplotlib. "
                "Install project dependencies with: python -m pip install -r requirements.txt"
            ) from exc

        AegisDashboard(database_path=database_path).mainloop()
        return 0
    if args.mode == "scan-phish" or args.target_url or args.eml_file:
        return _run_phishing_scan(args)
    if args.limit <= 0:
        raise SystemExit("--limit must be greater than zero")
    settings = load_settings()
    try:
        database_path = ROOT / settings["app"].get("database_path", "aegis_soc.db")
        database = DatabaseManager(database_path)
        baseline_events = database.load_events()
        raw_events = collect_live(args.limit, settings) if args.mode == "live" else build_simulated_events()
        data_directory = ROOT / "data"
        normalized, alerts = detect_alerts(
            raw_events,
            settings,
            baseline_events,
            data_directory / "models" / "isolation_forest.pkl",
        )
    except (OSError, RuntimeError, ValueError) as exc:
        raise SystemExit(f"AegisAI-XDR could not complete {args.mode} mode: {exc}") from exc

    try:
        database.save_batch(normalized, alerts)
        if args.mode == "live":
            snapshot_directory = ROOT / "data" / "baseline_history"
            save_daily_snapshot(raw_events, snapshot_directory)
            train_from_daily_snapshots(
                snapshot_directory,
                ROOT / "data" / "models" / "isolation_forest.pkl",
            )
    except (OSError, RuntimeError, ValueError) as exc:
        raise SystemExit(f"AegisAI-XDR could not persist or train its baseline: {exc}") from exc
    reporter = ConsoleReporter()
    reporter.display_alerts(alerts)
    print(f"Processed {len(normalized)} events; generated {len(alerts)} alerts.")

    if args.mode == "evaluate":
        reporter.display_evaluation(reporter.evaluate(normalized, alerts))
        phishing_event_ids = {
            str(alert.get("event_id"))
            for alert in alerts
            if alert.get("category") == "Phishing_Attack_ML"
        }
        week2_event_ids = {
            str(alert.get("event_id"))
            for alert in alerts
            if alert.get("category") != "Phishing_Attack_ML"
        }
        labeled_phishing = {
            str(event.get("event_id"))
            for event in normalized
            if str(event.get("true_label", "")).casefold() == "phishing"
        }
        ml_only = sorted(phishing_event_ids - week2_event_ids)
        print(
            f"\nWeek 3 ML phishing detections: {len(phishing_event_ids)}/{len(labeled_phishing)} "
            f"labeled phishing events."
        )
        print(f"Phishing events missed by Week 2 detections but caught by ML: {ml_only or 'None'}")
    if args.export_csv:
        reporter.export_csv(normalized, alerts, args.export_csv)
        print(f"CSV export written to {args.export_csv}")
    if args.export_json:
        reporter.export_json(normalized, alerts, args.export_json)
        print(f"JSON export written to {args.export_json}")
    return 0


def _run_phishing_scan(args: argparse.Namespace) -> int:
    """Scan a local fixture campaign, one EML file, or one supplied URL."""
    model_dir = ROOT / "models"
    try:
        detector = PhishingMLDetector.load(model_dir)
    except FileNotFoundError:
        detector = PhishingMLDetector(model_dir)
        detector.train()
    if args.target_url:
        urls = extract_urls_from_text(args.target_url)
        if not urls:
            raise SystemExit("--target-url must contain a supported HTTP(S) or www URL")
        records = [{
            "event_id": "TARGET-URL",
            "kind": "url",
            "body": urls[0],
            "sender": "-",
        }]
    else:
        try:
            records = (
                [EmailEMLCollector.parse_file(args.eml_file)]
                if args.eml_file
                else EmailEMLCollector.simulated_campaign()
            )
        except (OSError, ValueError) as exc:
            raise SystemExit(f"Could not read the phishing scan input: {exc}") from exc

    extractor = PhishingFeatureExtractor()
    scorer = RiskScorer()
    rows = []
    for record in records:
        result = detector.predict_and_explain(extractor.extract(record))
        score = scorer.score(result["ensemble_prob"] * 95, record.get("asset_weight", 1.0))
        record_body = str(record.get("body", ""))
        rows.append({
            "Sender": record.get("sender") or record.get("from", "-"),
            "URL": (extract_urls_from_text(record_body) or ["-"])[0],
            "DT_Prob": f"{result['dt_prob']:.3f}",
            "KNN_Prob": f"{result['knn_prob']:.3f}",
            "Ensemble_Verdict": f"{result['verdict']} ({result['ensemble_prob']:.3f})",
            "Severity": scorer.severity(score),
            "Triggered_Indicators": result["explanation"],
            "DT_Rule_Path": result["decision_tree_path"],
            "KNN_Neighbor_Votes": result["knn_neighbor_votes"],
        })
    ConsoleReporter().display_phishing_scan(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())