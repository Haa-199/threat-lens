"""Precompiled, externalized Sigma-style atomic rule matcher."""

from __future__ import annotations

import re
import ntpath
from pathlib import Path
from typing import Any

import yaml

_SUSPICIOUS_4104_INDICATORS = (
    "downloadstring",
    "iex",
    "mimikatz",
    "bypass",
    "hidden",
    "frombase64string",
)
_WHITELISTED_PROCESSES = {"python.exe", "powershell.exe"}
_WHITELISTED_DIRECTORY = ntpath.normcase(r"D:\Antygravtiy").rstrip("\\")


class AtomicEngine:
    def __init__(self, rules_path: str | Path) -> None:
        with Path(rules_path).open("r", encoding="utf-8") as handle:
            document = yaml.safe_load(handle) or {}
        self.rules: list[dict[str, Any]] = []
        for rule in document.get("rules", []):
            if not isinstance(rule, dict):
                continue
            compiled = dict(rule)
            compiled["_compiled_patterns"] = []
            for pattern in rule.get("regex_patterns", []):
                try:
                    compiled["_compiled_patterns"].append(re.compile(str(pattern), re.IGNORECASE))
                except re.error:
                    continue
            compiled["_event_codes"] = set()
            for code in rule.get("os_event_codes", []):
                try:
                    compiled["_event_codes"].add(int(code))
                except (TypeError, ValueError):
                    continue
            self.rules.append(compiled)

    def match(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        payload = str(event.get("clean_payload", ""))
        try:
            event_code = int(event.get("os_event_code") or 0)
        except (TypeError, ValueError):
            event_code = 0
        if event_code == 4104 and not self._has_suspicious_4104_indicator(payload):
            return []
        suspicious_4104 = event_code == 4104 and self._has_suspicious_4104_indicator(payload)
        if self._is_whitelisted(event) and not suspicious_4104:
            return []
        matches = []
        for rule in self.rules:
            if (
                (event_code in rule["_event_codes"] and event_code != 4104)
                or (suspicious_4104 and 4104 in rule["_event_codes"])
                or any(
                pattern.search(payload) for pattern in rule["_compiled_patterns"]
                )
            ):
                match = {key: value for key, value in rule.items() if not key.startswith("_")}
                match["event_id"] = event.get("event_id")
                match["src_ip"] = event.get("src_ip")
                matches.append(match)
        return matches

    @staticmethod
    def _has_suspicious_4104_indicator(payload: str) -> bool:
        lowered = payload.casefold()
        return any(
            re.search(rf"(?<!\w){re.escape(indicator)}(?!\w)", lowered)
            for indicator in _SUSPICIOUS_4104_INDICATORS
        )

    @staticmethod
    def _is_whitelisted(event: dict[str, Any]) -> bool:
        process = ntpath.basename(
            str(event.get("process_name") or event.get("source") or "")
        ).casefold()
        if process in _WHITELISTED_PROCESSES:
            return True
        path = str(
            event.get("process_path")
            or event.get("image_path")
            or event.get("executable_path")
            or ""
        )
        normalized_path = ntpath.normcase(ntpath.normpath(path))
        return normalized_path == _WHITELISTED_DIRECTORY or normalized_path.startswith(
            _WHITELISTED_DIRECTORY + "\\"
        )