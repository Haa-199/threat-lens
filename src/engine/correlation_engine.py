"""Sliding-window stateful correlation for authentication and traffic events."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from typing import Any


class CorrelationEngine:
    def __init__(self, window_seconds: int = 300, static_traffic_tuning: bool = True) -> None:
        self.window = timedelta(seconds=window_seconds)
        self.static_traffic_tuning = static_traffic_tuning
        self._events: deque[dict[str, Any]] = deque()
        self._alerted_at: dict[tuple[str, str], datetime] = {}

    def process(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        timestamp = self._parse_time(event.get("timestamp"))
        cutoff = timestamp - self.window
        while self._events and self._parse_time(self._events[0]["timestamp"]) < cutoff:
            self._events.popleft()
        self._events.append(event)
        self._alerted_at = {key: when for key, when in self._alerted_at.items() if when >= cutoff}

        alerts: list[dict[str, Any]] = []
        if event.get("failed_logins", 0) and event.get("src_ip"):
            failures_by_user: dict[str, int] = defaultdict(int)
            total_failures = 0
            for recent in self._events:
                if recent.get("src_ip") != event.get("src_ip") or not recent.get("failed_logins", 0):
                    continue
                total_failures += int(recent.get("failed_logins", 0))
                failures_by_user[str(recent.get("user") or "unknown")] += int(recent.get("failed_logins", 0))
            if max(failures_by_user.values(), default=0) >= 5:
                alert = self._make_alert(event, "Single_Account_Brute_Force", "T1110", 78,
                                         "Five or more failed logins targeted one account.")
                if alert:
                    alerts.append(alert)
            if total_failures >= 5 and len(failures_by_user) >= 2:
                alert = self._make_alert(event, "Password_Spraying", "T1110.003", 82,
                                         "Repeated failures from one source targeted multiple accounts.")
                if alert:
                    alerts.append(alert)

        payload = str(event.get("clean_payload", ""))
        if int(event.get("pkt_rate") or 0) > 5000 or "SYN_FLOOD" in payload:
            if self.static_traffic_tuning and self._is_static_file_request(event):
                alert = self._make_alert(event, "Traffic_Spike_Warning", "T1498", 48,
                                         "High request rate targets a static asset; validate against a CDN/traffic baseline.")
            else:
                alert = self._make_alert(event, "DDoS_SYN_Flood", "T1498", 85,
                                         "High packet rate or explicit SYN flood indicator detected.")
            if alert:
                alerts.append(alert)
        return alerts

    def process_batch(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        ordered_events = sorted(events, key=lambda event: self._parse_time(event.get("timestamp")))
        return [alert for event in ordered_events for alert in self.process(event)]

    def _make_alert(
        self, event: dict[str, Any], category: str, mitre_id: str, base_score: int, description: str
    ) -> dict[str, Any] | None:
        key = (str(event.get("src_ip") or event.get("host_name")), category)
        timestamp = self._parse_time(event.get("timestamp"))
        previous = self._alerted_at.get(key)
        if previous is not None and timestamp - previous < self.window:
            return None
        self._alerted_at[key] = timestamp
        return {
            "rule_id": f"CORR-{category.upper()}",
            "title": category.replace("_", " "),
            "category": category,
            "mitre_id": mitre_id,
            "mitre_tactic": "Credential Access" if mitre_id.startswith("T1110") else "Impact",
            "base_score": base_score,
            "soc_action": description,
            "event_id": event.get("event_id"),
            "src_ip": event.get("src_ip"),
        }

    @staticmethod
    def _is_static_file_request(event: dict[str, Any]) -> bool:
        path = str(event.get("request_path") or event.get("clean_payload", "")).lower().split("?", 1)[0]
        return str(event.get("method") or "GET").upper() == "GET" and path.endswith((".pdf", ".png"))

    @staticmethod
    def _parse_time(value: Any) -> datetime:
        if value in (None, ""):
            return datetime.now(UTC)
        if isinstance(value, datetime):
            parsed = value
        else:
            try:
                parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except ValueError:
                try:
                    parsed = datetime.fromtimestamp(float(value), tz=UTC)
                except (TypeError, ValueError):
                    return datetime.now(UTC)
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)