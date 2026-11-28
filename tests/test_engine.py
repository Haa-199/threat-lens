import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from src.collectors.attack_simulator import build_simulated_events
from src.collectors.linux_collector import LinuxCollector
from src.engine.atomic_engine import AtomicEngine
from src.engine.correlation_engine import CorrelationEngine
from src.engine.risk_scorer import RiskScorer
from src.normalizer.parser import EventParser, deobfuscate_payload
from src.notifier.console_reporter import ConsoleReporter

ROOT = Path(__file__).resolve().parents[1]


def test_deobfuscation_handles_double_encoding_comments_and_base64() -> None:
    assert "UNION SELECT" in deobfuscate_payload("id=1%2527%2520UnIoN%2520SeLeCt")
    assert "UNION SELECT" in deobfuscate_payload("UNI/**/ON SELECT")
    events = build_simulated_events()
    powershell = next(event for event in events if event["true_label"] == "Suspicious_PowerShell")
    assert "AEGIS SIMULATION MARKER" in deobfuscate_payload(powershell["raw_payload"])


def test_atomic_rules_detect_normalized_attack_payloads() -> None:
    engine = AtomicEngine(ROOT / "config/rules/sigma_host_network.yaml")
    parser = EventParser()
    for raw in build_simulated_events():
        event = parser.parse(raw).to_dict()
        if raw["true_label"] in {"SQL_Injection", "XSS_Attack", "Path_Traversal", "Command_Injection"}:
            assert any(alert["category"] == raw["true_label"] for alert in engine.match(event))


def test_correlation_detects_single_account_and_distributed_spray() -> None:
    parser = EventParser()
    engine = CorrelationEngine(window_seconds=300)
    events = [parser.parse(raw).to_dict() for raw in build_simulated_events()]
    alerts = engine.process_batch(events)
    categories = {alert["category"] for alert in alerts}
    assert "Single_Account_Brute_Force" in categories
    assert "Password_Spraying" in categories
    assert "DDoS_SYN_Flood" in categories
    assert "Traffic_Spike_Warning" in categories


def test_correlation_batch_orders_events_and_json_export_round_trips(tmp_path: Path) -> None:
    parser = EventParser()
    events = [
        parser.parse(raw).to_dict()
        for raw in build_simulated_events()
        if raw["true_label"] == "SSH_Brute_Force"
    ]
    alerts = CorrelationEngine().process_batch(list(reversed(events)))
    assert any(alert["category"] == "Single_Account_Brute_Force" for alert in alerts)

    destination = tmp_path / "nested" / "events.json"
    ConsoleReporter.export_json(events, alerts, destination)
    exported = json.loads(destination.read_text(encoding="utf-8"))
    assert exported == {"events": events, "alerts": alerts}


def test_linux_collector_parses_syslog_time_and_warns_when_no_log_is_readable(tmp_path: Path) -> None:
    timestamp = LinuxCollector._parse_timestamp(
        "Jan  2 03:04:05 host sshd[123]: Failed password for user from 192.0.2.1"
    )
    assert timestamp is not None
    assert datetime.fromisoformat(timestamp).tzinfo is not None

    events = list(LinuxCollector((str(tmp_path / "missing.log"),)).collect(limit=5))
    assert len(events) == 1
    assert events[0]["collector_warning"]


def test_risk_score_caps_and_severity_thresholds() -> None:
    scorer = RiskScorer()
    assert scorer.score(78, 1.5) == 100
    assert scorer.severity(85) == "Critical"
    assert scorer.severity(65) == "High"
    assert scorer.severity(40) == "Medium"
    assert scorer.severity(39) == "Low"


def test_parser_and_correlation_handle_missing_or_invalid_input() -> None:
    parser = EventParser(asset_weights={"server": 2.0}, default_weight=1.2)
    parsed = parser.parse({
        "event_id": None,
        "timestamp": "not-a-date",
        "asset_name": "server",
        "asset_weight": "bad-value",
        "raw_payload": None,
    })
    assert parsed.event_id
    assert parsed.asset_weight == 2.0
    assert parsed.clean_payload == ""
    assert datetime.now(UTC) - CorrelationEngine._parse_time(None) < timedelta(seconds=5)


def test_evaluation_reports_known_false_positive_and_zero_day_false_negative() -> None:
    raw_events = build_simulated_events()
    parser = EventParser()
    events = [parser.parse(raw).to_dict() for raw in raw_events]
    atomic = AtomicEngine(ROOT / "config/rules/sigma_host_network.yaml")
    correlation = CorrelationEngine()
    alerts = []
    for event in events:
        alerts.extend(atomic.match(event))
        alerts.extend(correlation.process(event))
    scorer = RiskScorer()
    enriched = [scorer.enrich(alert, next(event for event in events if event["event_id"] == alert["event_id"]))
                for alert in alerts]
    result = ConsoleReporter.evaluate(events, enriched)
    kinds = {item["kind"] for item in result["misclassified"]}
    assert "False Positive" in kinds
    assert any(item["true_label"] == "Zero_Day_Business_Logic" and item["kind"] == "False Negative"
               for item in result["misclassified"])
    assert 0.0 <= result["precision"] <= 1.0
    assert 0.0 <= result["recall"] <= 1.0
    assert 0.0 <= result["f1"] <= 1.0
    assert result["sample_count"] >= 18