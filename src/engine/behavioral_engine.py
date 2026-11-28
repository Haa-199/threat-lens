"""Stateful process-tree and suspicious execution-path detections."""

from __future__ import annotations

import ntpath
from collections.abc import Mapping
from typing import Any


class BehavioralEngine:
    """Track process identities and identify high-risk parent/child behavior."""

    OFFICE_PROCESSES = {"winword.exe", "excel.exe"}
    POWERSHELL_PROCESSES = {"powershell.exe", "pwsh.exe"}

    def __init__(self) -> None:
        self._processes: dict[int, str] = {}

    def process(self, event: Mapping[str, Any]) -> list[dict[str, Any]]:
        process_path = str(
            event.get("process_path")
            or event.get("image_path")
            or event.get("executable_path")
            or event.get("process_name")
            or ""
        )
        process_name = ntpath.basename(process_path).casefold()
        pid = self._to_pid(event.get("pid"))
        parent_pid = self._to_pid(event.get("parent_pid"))
        explicit_parent = str(event.get("parent_process") or event.get("parent_process_path") or "")
        parent_name = ntpath.basename(explicit_parent).casefold()
        if not parent_name and parent_pid is not None:
            parent_name = self._processes.get(parent_pid, "")

        if pid is not None and process_name:
            self._processes[pid] = process_name

        alerts: list[dict[str, Any]] = []
        if process_name in self.POWERSHELL_PROCESSES and parent_name in self.OFFICE_PROCESSES:
            alerts.append(self._alert(
                event,
                rule_id="AEGIS-BEHAVIOR-MACRO-001",
                title="Office application spawned PowerShell",
                category="Macro_Attack",
                base_score=100,
                description=f"{parent_name} spawned {process_name}",
            ))

        suspicious_location = self._suspicious_location(process_path)
        if suspicious_location:
            alerts.append(self._alert(
                event,
                rule_id="AEGIS-BEHAVIOR-PATH-001",
                title="Execution from a user-writable location",
                category="Suspicious_Execution_Path",
                base_score=80,
                description=f"Process executed from {process_path}",
            ))
        return alerts

    @staticmethod
    def _suspicious_location(path: str) -> bool:
        if not path:
            return False
        normalized = ntpath.normcase(path.replace("/", "\\"))
        components = {component for component in normalized.split("\\") if component}
        return (
            "%temp%" in normalized
            or "%appdata%" in normalized
            or "temp" in components
            or "appdata" in components
            or normalized.startswith(ntpath.normcase(r"C:\Users\Public") + "\\")
            or normalized == ntpath.normcase(r"C:\Users\Public")
        )

    @staticmethod
    def _to_pid(value: Any) -> int | None:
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
    def _alert(
        event: Mapping[str, Any],
        *,
        rule_id: str,
        title: str,
        category: str,
        base_score: int,
        description: str,
    ) -> dict[str, Any]:
        return {
            "rule_id": rule_id,
            "title": title,
            "category": category,
            "base_score": base_score,
            "mitre_id": "T1059.001" if category == "Macro_Attack" else "T1204.002",
            "mitre_tactic": "Execution",
            "soc_action": description,
            "event_id": event.get("event_id"),
            "src_ip": event.get("src_ip"),
        }
