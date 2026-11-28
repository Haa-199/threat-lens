"""SQLite persistence for normalized events and derived alerts."""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any


class DatabaseManager:
    def __init__(self, database_path: str | Path = "aegis_soc.db") -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS events (event_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, "
                "host_name TEXT NOT NULL, true_label TEXT, payload_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS alerts (alert_id TEXT PRIMARY KEY, event_id TEXT, "
                "timestamp TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, "
                "risk_score INTEGER NOT NULL, alert_json TEXT NOT NULL, "
                "FOREIGN KEY(event_id) REFERENCES events(event_id))"
            )

    def save_batch(self, events: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> None:
        by_id = {str(event.get("event_id") or ""): event for event in events}
        with self._connect() as connection:
            connection.executemany(
                "INSERT OR REPLACE INTO events VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        str(event.get("event_id") or ""),
                        str(event.get("timestamp") or ""),
                        str(event.get("host_name") or "unknown-host"),
                        event.get("true_label"),
                        json.dumps(event, sort_keys=True),
                    )
                    for event in events
                ],
            )
            for alert in alerts:
                alert_id = str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(alert, sort_keys=True)))
                event = by_id.get(str(alert.get("event_id") or ""), {})
                connection.execute(
                    "INSERT OR REPLACE INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        alert_id,
                        alert.get("event_id"),
                        event.get("timestamp", ""),
                        alert.get("category", "Unknown"),
                        alert.get("severity", "Low"),
                        int(alert.get("risk_score") or 0),
                        json.dumps(alert, sort_keys=True),
                    ),
                )

    def load_events(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute("SELECT payload_json FROM events ORDER BY timestamp, event_id").fetchall()
        return [json.loads(row[0]) for row in rows]

    def load_alerts(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute("SELECT alert_json FROM alerts ORDER BY timestamp, alert_id").fetchall()
        return [json.loads(row[0]) for row in rows]