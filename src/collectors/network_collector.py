"""Collect active network connections and enrich them with public threat feeds."""

from __future__ import annotations

import csv
import ipaddress
import logging
import platform
import socket
import urllib.request
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

import psutil

from src.collectors.base_collector import BaseCollector

logger = logging.getLogger(__name__)


class NetworkCollector(BaseCollector):
    """Read active IP connections and mark remote endpoints found in threat feeds."""

    IPSUM_URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
    FEODO_TRACKER_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
    FEED_TIMEOUT_SECONDS = 5.0
    MAX_FEED_BYTES = 10_000_000

    def __init__(
        self,
        threat_ips: set[str] | None = None,
        feed_timeout: float = FEED_TIMEOUT_SECONDS,
    ) -> None:
        self._threat_ips = self._normalize_ips(threat_ips) if threat_ips is not None else None
        self._feed_timeout = feed_timeout

    def collect(self, limit: int = 100) -> Iterator[Mapping[str, Any]]:
        if limit <= 0:
            return
        if self._threat_ips is None:
            self._threat_ips = self._load_threat_ips()

        try:
            connections = psutil.net_connections(kind="inet")
        except (OSError, psutil.Error) as exc:
            raise RuntimeError(f"Unable to read network connections: {exc}") from exc

        process_names: dict[int, str | None] = {}
        timestamp = datetime.now(UTC).isoformat()
        yielded = 0
        for connection in connections:
            remote = connection.raddr
            remote_ip, remote_port = self._remote_endpoint(remote)
            if remote_ip is None:
                continue

            pid = connection.pid
            if pid is not None and pid not in process_names:
                try:
                    process_names[pid] = psutil.Process(pid).name()
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                    process_names[pid] = None

            is_threat = remote_ip in self._threat_ips
            process_name = process_names.get(pid) if pid is not None else None
            protocol = "tcp" if connection.type == socket.SOCK_STREAM else "udp"
            payload = (
                f"{protocol.upper()} connection to {remote_ip}:{remote_port}; "
                f"process={process_name or 'unknown'}; pid={pid or 'unknown'}"
            )
            yield {
                "timestamp": timestamp,
                "host_name": platform.node(),
                "channel": "network",
                "os_event_code": 0,
                "dst_ip": remote_ip,
                "dst_port": remote_port,
                "process_name": process_name,
                "pid": pid,
                "protocol": protocol,
                "connection_status": connection.status,
                "threat_intel_match": is_threat,
                "threat_severity": "Critical" if is_threat else None,
                "raw_payload": payload,
                "message": payload,
            }
            yielded += 1
            if yielded >= limit:
                return

    def _load_threat_ips(self) -> set[str]:
        feeds = (
            ("IPsum", self.IPSUM_URL, self._parse_ipsum),
            ("Feodo Tracker", self.FEODO_TRACKER_URL, self._parse_feodo_tracker),
        )
        indicators: set[str] = set()
        for name, url, parser in feeds:
            try:
                indicators.update(parser(self._fetch_feed(url)))
            except (OSError, UnicodeError, csv.Error, ValueError) as exc:
                logger.warning("Feed skipped: %s (%s)", name, exc)
        return indicators

    def _fetch_feed(self, url: str) -> str:
        with urllib.request.urlopen(url, timeout=self._feed_timeout) as response:
            content = response.read(self.MAX_FEED_BYTES + 1)
        if len(content) > self.MAX_FEED_BYTES:
            raise ValueError(f"Feed exceeds {self.MAX_FEED_BYTES} bytes")
        return content.decode("utf-8-sig")

    @classmethod
    def _parse_ipsum(cls, content: str) -> set[str]:
        indicators: set[str] = set()
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            ip = cls._valid_ip(stripped.split()[0].split(",")[0])
            if ip is not None:
                indicators.add(ip)
        return indicators

    @classmethod
    def _parse_feodo_tracker(cls, content: str) -> set[str]:
        indicators: set[str] = set()
        rows = csv.reader(
            line for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")
        )
        for row in rows:
            for value in row:
                ip = cls._valid_ip(value.strip())
                if ip is not None:
                    indicators.add(ip)
        return indicators

    @classmethod
    def _normalize_ips(cls, ips: set[str] | None) -> set[str]:
        if ips is None:
            return set()
        return {ip for value in ips if (ip := cls._valid_ip(value)) is not None}

    @staticmethod
    def _valid_ip(value: str) -> str | None:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None

    @staticmethod
    def _remote_endpoint(remote: Any) -> tuple[str | None, int | None]:
        if not remote:
            return None, None
        ip = getattr(remote, "ip", None)
        port = getattr(remote, "port", None)
        if ip is None and isinstance(remote, tuple) and len(remote) >= 2:
            ip, port = remote[0], remote[1]
        if ip is None:
            return None, None
        try:
            return str(ipaddress.ip_address(str(ip))), int(port)
        except (TypeError, ValueError):
            return None, None
