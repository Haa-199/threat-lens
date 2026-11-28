"""Read-only Windows Event Log collector with a PowerShell fallback."""

from __future__ import annotations

import json
import ntpath
import subprocess
from collections.abc import Iterator, Mapping
from typing import Any

from src.collectors.base_collector import BaseCollector


class WindowsCollector(BaseCollector):
    channels = (
        "Security",
        "System",
        "Microsoft-Windows-PowerShell/Operational",
    )
    event_ids = (4624, 4625, 4688, 4104, 1102, 7045)
    mitre_mappings = {
        4624: {
            "mitre_id": "T1078",
            "mitre_technique": "Valid Accounts",
            "mitre_tactic": "Initial Access",
        },
        4625: {
            "mitre_id": "T1110",
            "mitre_technique": "Brute Force",
            "mitre_tactic": "Credential Access",
        },
        4688: {
            "mitre_id": "T1059",
            "mitre_technique": "Command and Scripting Interpreter",
            "mitre_tactic": "Execution",
        },
    }

    def collect(self, limit: int = 100) -> Iterator[Mapping[str, Any]]:
        if limit <= 0:
            return
        try:
            yield from self._collect_win32(limit)
            return
        except (ImportError, OSError, RuntimeError):
            pass
        yield from self._collect_powershell(limit)

    def _collect_win32(self, limit: int) -> Iterator[Mapping[str, Any]]:
        import win32evtlog

        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        count = 0
        for channel in self.channels:
            handle = None
            try:
                handle = win32evtlog.OpenEventLog("localhost", channel)
                while count < limit:
                    records = win32evtlog.ReadEventLog(handle, flags, 0)
                    if not records:
                        break
                    for record in records:
                        event_code = record.EventID & 0xFFFF
                        if event_code not in self.event_ids:
                            continue
                        inserts = record.StringInserts or ()
                        event = {
                            "timestamp": record.TimeGenerated.isoformat(),
                            "host_name": record.ComputerName,
                            "os_event_code": event_code,
                            "channel": channel,
                            "source": record.SourceName,
                            "raw_payload": " ".join(inserts),
                            "message": " ".join(inserts),
                        }
                        if event_code == 4688:
                            event.update(self._process_creation_fields(inserts))
                        yield self._with_mitre_mapping(event)
                        count += 1
                        if count >= limit:
                            return
            except Exception as exc:
                raise RuntimeError(f"Unable to read Windows event channel {channel}: {exc}") from exc
            finally:
                if handle is not None:
                    win32evtlog.CloseEventLog(handle)

    def _collect_powershell(self, limit: int) -> Iterator[Mapping[str, Any]]:
        script = (
            "$ids = 4624,4625,4688,4104,1102,7045; "
            "$logs = 'Security','System','Microsoft-Windows-PowerShell/Operational'; "
            "$events = foreach ($log in $logs) { "
            "Get-WinEvent -FilterHashtable @{LogName=$log; Id=$ids} "
            f"-MaxEvents {limit} -ErrorAction SilentlyContinue | ForEach-Object {{ "
            "$xml = [xml]$_.ToXml(); $data = @{}; "
            "foreach ($item in $xml.Event.EventData.Data) { $data[[string]$item.Name] = [string]$item.'#text' }; "
            "$processPath = $data['NewProcessName']; "
            "$parentPath = $data['ParentProcessName']; "
            "if (-not $parentPath) { $parentPath = $data['CreatorProcessName'] }; "
            "$pidValue = $null; $parentPidValue = $null; "
            "if ($data['NewProcessId']) { try { $pidValue = [Convert]::ToInt64($data['NewProcessId'].Replace('0x',''),16) } catch {} }; "
            "$parentPid = $data['CreatorProcessId']; if (-not $parentPid) { $parentPid = $data['ProcessId'] }; "
            "if ($parentPid) { try { $parentPidValue = [Convert]::ToInt64($parentPid.Replace('0x',''),16) } catch {} }; "
            "[PSCustomObject]@{ timestamp=$_.TimeCreated.ToUniversalTime().ToString('o'); "
            "host_name=$_.MachineName; os_event_code=$_.Id; channel=$_.LogName; "
            "source=$_.ProviderName; process_name=[System.IO.Path]::GetFileName($processPath); "
            "process_path=$processPath; pid=$pidValue; parent_process=[System.IO.Path]::GetFileName($parentPath); "
            "parent_process_path=$parentPath; parent_pid=$parentPidValue; "
            "raw_payload=$_.Message; message=$_.Message } } }; "
            "$events | ConvertTo-Json -Depth 4 -Compress"
        )
        command = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=45,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"PowerShell Event Log fallback failed: {exc}") from exc
        if result.returncode != 0:
            detail = result.stderr.strip() or "Event Log access was denied or unavailable"
            raise RuntimeError(detail)
        if not result.stdout.strip():
            return
        try:
            events = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError("PowerShell returned invalid Event Log JSON") from exc
        if isinstance(events, dict):
            events = [events]
        for event in events[:limit]:
            yield self._with_mitre_mapping(event)

    @classmethod
    def _with_mitre_mapping(cls, event: Mapping[str, Any]) -> dict[str, Any]:
        enriched = dict(event)
        try:
            event_code = int(enriched.get("os_event_code") or 0)
        except (TypeError, ValueError):
            return enriched
        enriched.update(cls.mitre_mappings.get(event_code, {}))
        return enriched

    @staticmethod
    def _process_creation_fields(inserts: tuple[str, ...]) -> dict[str, Any]:
        if len(inserts) < 8:
            return {}

        def parse_hex_pid(value: str) -> int | None:
            try:
                return int(value.strip().removeprefix("0x").removeprefix("0X"), 16)
            except ValueError:
                return None

        process_path = inserts[5].strip() or None
        parent_path = inserts[13].strip() if len(inserts) > 13 else ""
        parent_pid_value = inserts[7].strip()
        return {
            "process_name": ntpath.basename(process_path) if process_path else None,
            "process_path": process_path,
            "pid": parse_hex_pid(inserts[4]),
            "parent_process": ntpath.basename(parent_path) if parent_path else None,
            "parent_process_path": parent_path or None,
            "parent_pid": parse_hex_pid(parent_pid_value),
        }