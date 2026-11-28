import socket
from types import SimpleNamespace

import pytest

from main import detect_alerts, load_settings
from src.collectors.network_collector import NetworkCollector
from src.collectors.windows_collector import WindowsCollector
from src.normalizer.parser import EventParser


def test_network_collector_marks_threat_ip_and_captures_process(monkeypatch) -> None:
    connection = SimpleNamespace(
        raddr=("203.0.113.10", 443),
        pid=123,
        type=socket.SOCK_STREAM,
        status="ESTABLISHED",
    )
    monkeypatch.setattr(
        "src.collectors.network_collector.psutil.net_connections",
        lambda kind: [connection],
    )
    monkeypatch.setattr(
        "src.collectors.network_collector.psutil.Process",
        lambda pid: SimpleNamespace(name=lambda: "browser.exe"),
    )

    event = next(iter(NetworkCollector(threat_ips={"203.0.113.10"}).collect()))

    assert event["dst_ip"] == "203.0.113.10"
    assert event["dst_port"] == 443
    assert event["process_name"] == "browser.exe"
    assert event["threat_intel_match"] is True
    assert event["threat_severity"] == "Critical"
    assert EventParser().parse(event).threat_severity == "Critical"


def test_network_collector_parses_public_feed_formats() -> None:
    ipsum_ips = NetworkCollector._parse_ipsum(
        "# comment\n203.0.113.4 5\nnot-an-ip 2\n2001:db8::1 3\n"
    )
    feodo_ips = NetworkCollector._parse_feodo_tracker(
        "# comment\n2025-01-01,198.51.100.8,443,malware\n"
    )

    assert ipsum_ips == {"203.0.113.4", "2001:db8::1"}
    assert feodo_ips == {"198.51.100.8"}


def test_network_collector_logs_failed_feeds_as_skipped(monkeypatch, caplog) -> None:
    collector = NetworkCollector()

    def fail_feed(url: str) -> str:
        raise OSError("feed unavailable")

    monkeypatch.setattr(collector, "_fetch_feed", fail_feed)

    assert collector._load_threat_ips() == set()
    assert "Feed skipped: IPsum" in caplog.text
    assert "Feed skipped: Feodo Tracker" in caplog.text


def test_threat_intel_match_survives_normalization_as_critical_alert() -> None:
    raw_event = {
        "timestamp": "2025-01-01T00:00:00+00:00",
        "dst_ip": "203.0.113.10",
        "threat_severity": "Critical",
        "raw_payload": "test connection",
    }

    events, alerts = detect_alerts([raw_event], load_settings())

    assert events[0]["threat_severity"] == "Critical"
    assert any(
        alert["category"] == "Threat_Intel_Match" and alert["severity"] == "Critical"
        for alert in alerts
    )


@pytest.mark.parametrize(
    ("event_code", "mitre_id", "technique", "tactic"),
    [
        (4624, "T1078", "Valid Accounts", "Initial Access"),
        (4625, "T1110", "Brute Force", "Credential Access"),
        (4688, "T1059", "Command and Scripting Interpreter", "Execution"),
    ],
)
def test_windows_collector_maps_requested_event_ids_to_mitre(
    event_code: int,
    mitre_id: str,
    technique: str,
    tactic: str,
) -> None:
    event = WindowsCollector._with_mitre_mapping({"os_event_code": event_code})

    assert event["mitre_id"] == mitre_id
    assert event["mitre_technique"] == technique
    assert event["mitre_tactic"] == tactic
    normalized = EventParser().parse(event)
    assert normalized.mitre_id == mitre_id
