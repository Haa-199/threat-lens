"""Read recent authentication and syslog records on Linux."""

from __future__ import annotations

import platform
import re
from collections import deque
from collections.abc import Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from src.collectors.base_collector import BaseCollector


class LinuxCollector(BaseCollector):
    _ssh_failure = re.compile(r"Failed password for (?:invalid user )?(\S+) from ([\w.:%-]+)", re.I)
    _ssh_success = re.compile(r"Accepted \S+ for (\S+) from ([\w.:%-]+)", re.I)
    _syslog_timestamp = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

    def __init__(self, log_paths: tuple[str, ...] | None = None) -> None:
        self.log_paths = log_paths or ("/var/log/auth.log", "/var/log/syslog")

    def collect(self, limit: int = 100) -> Iterator[Mapping[str, Any]]:
        if limit <= 0:
            return
        readable_file = False
        yielded = 0
        for log_path in self.log_paths:
            path = Path(log_path)
            if not path.is_file():
                continue
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    lines = deque(handle, maxlen=limit)
            except (OSError, PermissionError):
                continue
            readable_file = True
            for line in lines:
                match = self._ssh_failure.search(line)
                event_code = 4625 if match else 0
                user = match.group(1) if match else None
                src_ip = match.group(2) if match else None
                if not match:
                    match = self._ssh_success.search(line)
                    if match:
                        event_code = 4624
                        user, src_ip = match.group(1), match.group(2)
                yield {
                    "timestamp": self._parse_timestamp(line),
                    "host_name": platform.node(),
                    "os_event_code": event_code,
                    "channel": str(path),
                    "user": user,
                    "src_ip": src_ip,
                    "failed_logins": 1 if event_code == 4625 else 0,
                    "protocol": "ssh" if event_code in (4624, 4625) else None,
                    "raw_payload": line.rstrip(),
                    "message": line.rstrip(),
                }
                yielded += 1
                if yielded >= limit:
                    return
        if not readable_file:
            yield {
                "timestamp": None,
                "host_name": platform.node(),
                "os_event_code": 0,
                "raw_payload": "No readable /var/log/auth.log or /var/log/syslog found",
                "message": "No readable /var/log/auth.log or /var/log/syslog found",
                "collector_warning": "Run with suitable permissions or configure the system journal reader.",
            }

    @classmethod
    def _parse_timestamp(cls, line: str) -> str | None:
        match = cls._syslog_timestamp.match(line)
        if not match:
            return None
        now = datetime.now().astimezone()
        try:
            parsed = datetime.strptime(f"{now.year} {match.group(1)}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        parsed = parsed.replace(tzinfo=now.tzinfo)
        if parsed > now.replace(microsecond=0):
            try:
                parsed = datetime.strptime(
                    f"{now.year - 1} {match.group(1)}", "%Y %b %d %H:%M:%S"
                ).replace(tzinfo=now.tzinfo)
            except ValueError:
                return None
        return parsed.isoformat()