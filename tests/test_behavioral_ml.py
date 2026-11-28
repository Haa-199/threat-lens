import base64
from datetime import UTC, datetime, timedelta

from main import detect_alerts, load_settings
from src.engine.atomic_engine import AtomicEngine
from src.engine.behavioral_engine import BehavioralEngine
from src.engine.risk_scorer import RiskScorer
from src.ml_plugins.ml_anomaly import MLAnomalyDetector
from src.normalizer.parser import EventParser
from src.notifier.console_reporter import ConsoleReporter
from src.collectors.windows_collector import WindowsCollector


ROOT_RULES = "config/rules/sigma_host_network.yaml"


def test_parser_decodes_long_powershell_base64_and_exposes_csv_column(tmp_path) -> None:
    command = "Write-Output 'LONG BASE64 DECODE MARKER' " * 12
    encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    parsed = EventParser().parse({
        "process_name": "powershell.exe",
        "raw_payload": f"$script = '{encoded}'",
    })

    assert len(encoded) > 200
    assert "LONG BASE64 DECODE MARKER" in parsed.decoded_payload
    assert parsed.to_dict()["obfuscation_risk_bonus"] == 0

    destination = tmp_path / "events.csv"
    ConsoleReporter().export_csv([parsed.to_dict()], [], destination)
    assert "Decoded Payload" in destination.read_text(encoding="utf-8").splitlines()[0]


def test_parser_decodes_encoded_flag_detects_obfuscation_and_adds_risk() -> None:
    command = "Write-Output 'ENCODED FLAG MARKER'"
    encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    event = EventParser().parse({
        "raw_payload": f"powershell.exe -enc {encoded}",
    }).to_dict()
    reversed_event = EventParser().parse({"raw_payload": "llehsrewop"}).to_dict()
    concatenated_event = EventParser().parse({
        "raw_payload": "'a' + 'b' + 'c' + 'd' + 'e' + 'f'",
    }).to_dict()

    assert "ENCODED FLAG MARKER" in event["decoded_payload"]
    assert reversed_event["obfuscation_risk_bonus"] == 20
    assert concatenated_event["obfuscation_risk_bonus"] == 20
    assert RiskScorer().enrich(
        {"base_score": 50}, reversed_event
    )["risk_score"] == 70


def test_atomic_engine_filters_event_4104_false_positives_and_whitelists() -> None:
    engine = AtomicEngine(ROOT_RULES)

    assert engine.match({"os_event_code": 4104, "clean_payload": "ordinary powershell script"}) == []
    assert engine.match({
        "os_event_code": 4104,
        "clean_payload": "ordinary powershell script with Bypass",
    })[0]["category"] == "Suspicious_PowerShell"
    assert engine.match({
        "clean_payload": "UNION SELECT account FROM users",
        "process_name": "powershell.exe",
    }) == []
    assert engine.match({
        "clean_payload": "UNION SELECT account FROM users",
        "process_path": r"D:\Antygravtiy\tool.exe",
    }) == []


def test_behavioral_engine_tracks_office_parent_and_flags_user_writable_paths() -> None:
    engine = BehavioralEngine()
    assert engine.process({"pid": 42, "process_name": "winword.exe"}) == []

    alerts = engine.process({
        "event_id": "child-event",
        "pid": 43,
        "parent_pid": 42,
        "process_name": "powershell.exe",
        "process_path": r"C:\Users\alice\AppData\Roaming\powershell.exe",
    })

    assert {alert["category"] for alert in alerts} == {"Macro_Attack", "Suspicious_Execution_Path"}
    assert next(alert for alert in alerts if alert["category"] == "Macro_Attack")["base_score"] == 100


def test_windows_collector_extracts_process_tree_fields_from_event_4688() -> None:
    event = WindowsCollector._process_creation_fields((
        "S-1-5-18", "SYSTEM", "NT AUTHORITY", "0x3e7",
        "0x1234", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "%%1938", "0x5678", "powershell.exe -NoProfile", "S-1-0-0",
        "-", "-", "0x0", r"C:\Program Files\Microsoft Office\WINWORD.EXE",
    ))

    assert event["process_name"] == "powershell.exe"
    assert event["pid"] == 0x1234
    assert event["parent_pid"] == 0x5678
    assert event["parent_process"] == "WINWORD.EXE"


def test_ml_detector_trains_only_on_last_seven_days_and_returns_bounded_score() -> None:
    now = datetime.now(UTC)
    events = [
        {
            "timestamp": (now - timedelta(days=8)).isoformat(),
            "true_label": "Benign",
            "pkt_rate": 999999,
        }
    ]
    events.extend({
        "timestamp": (now - timedelta(hours=index)).isoformat(),
        "true_label": "Benign",
        "pkt_rate": index,
        "dst_port": 443,
    } for index in range(1, 16))
    detector = MLAnomalyDetector()
    detector.fit(events)

    assert detector._baseline_scores is not None
    assert len(detector._baseline_scores) == 15
    score = detector.score({"pkt_rate": 999999, "dst_port": 1})
    assert 0 <= score <= 100


def test_main_merges_high_rule_and_anomaly_scores(monkeypatch) -> None:
    class FixedAnomalyDetector:
        def __init__(self) -> None:
            pass

        def fit(self, events) -> None:
            pass

        def score(self, event) -> int:
            return 90

    monkeypatch.setattr("main.MLAnomalyDetector", FixedAnomalyDetector)

    _, alerts = detect_alerts(
        [{"raw_payload": "UNION SELECT account FROM users"}],
        load_settings(),
    )

    assert len(alerts) == 1
    assert alerts[0]["category"] == "SQL_Injection"
    assert alerts[0]["is_correlated_alert"] is True
    assert alerts[0]["anomaly_score"] == 90
    assert alerts[0]["severity"] == "Critical"
