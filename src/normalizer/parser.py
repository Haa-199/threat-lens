"""Normalize heterogeneous host and network records to one event schema."""

from __future__ import annotations

import base64
import binascii
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

_ENCODED_COMMAND = re.compile(r"(?:-enc(?:odedcommand)?\s+)([A-Za-z0-9+/=]+)", re.I)
_LONG_BASE64 = re.compile(
    r"(?<![A-Za-z0-9+/=])(?=[A-Za-z0-9+/=]{201,}(?![A-Za-z0-9+/=]))"
    r"[A-Za-z0-9+/]{4,}={0,2}(?![A-Za-z0-9+/=])"
)
_COMMENT_BLOCK = re.compile(r"/\*.*?\*/|<!--.*?-->", re.S)
_REVERSED_INDICATORS = (
    "llehsrewop",
    "daolnwod",
    "noisserpxe",
    "ztakimim",
    "tpircsy",
)


def deobfuscate_payload(payload: str | None, *, is_powershell: bool = False) -> str:
    """Decode URL wrappers and PowerShell Base64 while retaining source text."""
    if payload is None:
        return ""
    decoded = str(payload)
    decoded = unquote(unquote(decoded))
    encoded_values = [match.group(1) for match in _ENCODED_COMMAND.finditer(decoded)]
    if is_powershell:
        encoded_values.extend(match.group(0) for match in _LONG_BASE64.finditer(decoded))
    decoded_values = []
    for encoded in dict.fromkeys(encoded_values):
        try:
            raw_bytes = base64.b64decode(encoded, validate=True)
            try:
                command = raw_bytes.decode("utf-8")
                if "\x00" in command:
                    raise UnicodeDecodeError("utf-8", raw_bytes, 0, len(raw_bytes), "UTF-16 data")
            except UnicodeDecodeError:
                command = raw_bytes.decode("utf-16le")
            decoded_values.append(command)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    if decoded_values:
        decoded = f"{decoded} {' '.join(decoded_values)}"
    decoded = _COMMENT_BLOCK.sub("", decoded)
    return " ".join(decoded.split()).upper()


def is_obfuscated_payload(payload: str | None) -> bool:
    """Recognize common reversed indicators and excessive string concatenation."""
    if not payload:
        return False
    normalized = str(payload).casefold()
    if any(indicator in normalized for indicator in _REVERSED_INDICATORS):
        return True
    return len(re.findall(r"(?<!\+)\+(?!\+)", normalized)) >= 5


@dataclass(slots=True)
class NormalizedEvent:
    event_id: str
    timestamp: str
    host_name: str
    dst_ip: str | None
    asset_name: str
    asset_weight: float
    src_ip: str | None
    dst_port: int | None
    protocol: str | None
    user: str | None
    process_name: str | None
    os_event_code: int
    failed_logins: int
    pkt_rate: int
    raw_payload: str
    clean_payload: str
    true_label: str | None
    decoded_payload: str = ""
    obfuscation_risk_bonus: int = 0
    process_path: str | None = None
    pid: int | None = None
    parent_pid: int | None = None
    parent_process: str | None = None
    anomaly_score: int = 0
    threat_severity: str | None = None
    mitre_id: str | None = None
    mitre_technique: str | None = None
    mitre_tactic: str | None = None
    method: str | None = None
    request_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EventParser:
    def __init__(self, asset_weights: dict[str, float] | None = None, default_weight: float = 1.0) -> None:
        self.asset_weights = asset_weights or {}
        self.default_weight = default_weight

    def parse(self, raw: dict[str, Any] | None) -> NormalizedEvent:
        source = raw or {}
        host_name = str(source.get("host_name") or "unknown-host")
        asset_name = str(source.get("asset_name") or "workstation")
        payload = str(source.get("raw_payload") or source.get("message") or "")
        timestamp = self._timestamp(source.get("timestamp"))
        try:
            event_code = int(source.get("os_event_code") or source.get("event_code") or 0)
        except (TypeError, ValueError):
            event_code = 0
        try:
            dst_port = int(source.get("dst_port")) if source.get("dst_port") is not None else None
        except (TypeError, ValueError):
            dst_port = None
        asset_weight = source.get("asset_weight", self.asset_weights.get(asset_name, self.default_weight))
        try:
            weight_value = float(asset_weight)
        except (TypeError, ValueError):
            weight_value = float(self.asset_weights.get(asset_name, self.default_weight))
        process_name = source.get("process_name")
        process_path = source.get("process_path") or source.get("image_path") or source.get("executable_path")
        process_context = " ".join(
            str(value or "")
            for value in (process_name, process_path, source.get("source"), payload)
        ).casefold()
        decoded_payload = deobfuscate_payload(
            payload,
            is_powershell=event_code == 4104 or "powershell" in process_context,
        )
        obfuscated = is_obfuscated_payload(decoded_payload)
        return NormalizedEvent(
            event_id=str(source.get("event_id") or uuid.uuid4()),
            timestamp=timestamp,
            host_name=host_name,
            dst_ip=self._optional_str(source.get("dst_ip")),
            asset_name=asset_name,
            asset_weight=weight_value,
            src_ip=self._optional_str(source.get("src_ip")),
            dst_port=dst_port,
            protocol=self._optional_str(source.get("protocol")),
            user=self._optional_str(source.get("user")),
            process_name=self._optional_str(process_name or process_path or source.get("source")),
            os_event_code=event_code,
            failed_logins=int(source.get("failed_logins") or (event_code == 4625)),
            pkt_rate=int(source.get("pkt_rate") or 0),
            raw_payload=payload,
            clean_payload=decoded_payload,
            true_label=self._optional_str(source.get("true_label") or source.get("label")),
            decoded_payload=decoded_payload,
            obfuscation_risk_bonus=20 if obfuscated else 0,
            process_path=self._optional_str(process_path),
            pid=self._optional_int(source.get("pid")),
            parent_pid=self._optional_int(source.get("parent_pid")),
            parent_process=self._optional_str(source.get("parent_process")),
            anomaly_score=max(0, min(100, self._optional_int(source.get("anomaly_score")) or 0)),
            threat_severity=self._optional_str(source.get("threat_severity")),
            mitre_id=self._optional_str(source.get("mitre_id")),
            mitre_technique=self._optional_str(source.get("mitre_technique")),
            mitre_tactic=self._optional_str(source.get("mitre_tactic")),
            method=self._optional_str(source.get("method")),
            request_path=self._optional_str(source.get("request_path")),
        )

    @staticmethod
    def _optional_str(value: Any) -> str | None:
        return None if value is None else str(value)

    @staticmethod
    def _optional_int(value: Any) -> int | None:
        if value is None:
            return None
        try:
            return int(str(value), 0)
        except (TypeError, ValueError):
            try:
                return int(value)
            except (TypeError, ValueError):
                return None

    @staticmethod
    def _timestamp(value: Any) -> str:
        if isinstance(value, datetime):
            parsed = value
        elif value:
            try:
                parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except ValueError:
                return datetime.now(UTC).isoformat()
        else:
            return datetime.now(UTC).isoformat()
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).isoformat()