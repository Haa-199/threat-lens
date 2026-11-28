"""Deterministic, inert telemetry fixtures for evaluation and demonstrations."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from typing import Any


def build_simulated_events() -> list[dict[str, Any]]:
    """Return labeled event records; payloads are data and are never executed."""
    start = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
    events: list[dict[str, Any]] = []

    def add(
        label: str,
        payload: str,
        *,
        offset: int = 0,
        code: int = 0,
        user: str | None = None,
        src_ip: str = "198.51.100.10",
        failed: int = 0,
        path: str = "/",
        method: str = "GET",
        pkt_rate: int = 20,
        protocol: str = "http",
        email_headers: dict[str, str] | None = None,
        email_body: str | None = None,
        email_attachments: tuple[str, ...] = (),
        mitre_id: str | None = None,
        mitre_technique: str | None = None,
    ) -> None:
        event = {
            "event_id": f"SIM-{len(events) + 1:03d}",
            "timestamp": (start + timedelta(seconds=offset)).isoformat(),
            "host_name": "aegis-lab-host",
            "asset_name": "server",
            "src_ip": src_ip,
            "dst_ip": "192.0.2.20",
            "dst_port": 25 if protocol == "email" else 443 if protocol == "http" else 22,
            "protocol": protocol,
            "user": user,
            "os_event_code": code,
            "failed_logins": failed,
            "pkt_rate": pkt_rate,
            "method": method,
            "request_path": path,
            "raw_payload": payload,
            "true_label": label,
        }
        if protocol == "email":
            event.update({
                "kind": "email",
                "headers": email_headers or {},
                "body": email_body or payload,
                "attachments": list(email_attachments),
            })
        if mitre_id:
            event["mitre_id"] = mitre_id
            event["mitre_tactic"] = "Initial Access"
        if mitre_technique:
            event["mitre_technique"] = mitre_technique
        events.append(event)

    add("Benign", "GET /health HTTP/1.1 200", offset=1)
    add("Benign", "Successful SSH login", offset=2, code=4624, user="analyst", protocol="ssh", src_ip="203.0.113.8")

    for attempt in range(5):
        add("SSH_Brute_Force", "Failed password for root", offset=10 + attempt, code=4625,
            user="root", src_ip="203.0.113.40", failed=1, protocol="ssh")
    for attempt in range(5):
        add("RDP_Brute_Force", "Remote logon failure", offset=20 + attempt, code=4625,
            user="administrator", src_ip="203.0.113.41", failed=1, protocol="rdp")

    add("SQL_Injection", "id=1%2527%2520UnIoN%2520SeLeCt%2520password%2520FROM%2520users", offset=40)
    add("SQL_Injection", "id=1 UNI/**/ON SELECT password FROM users", offset=41)
    add("XSS_Attack", "q=<script>alert(1)</script>", offset=42)
    add("Path_Traversal", "file=../../etc/passwd", offset=43)
    add("Command_Injection", "name=test; id", offset=44)
    add("Malware_Exploit", "SMB exploit indicator: ETERNALBLUE", offset=45, protocol="smb")
    encoded = base64.b64encode("Write-Output 'Aegis simulation marker'".encode("utf-16le")).decode("ascii")
    add("Suspicious_PowerShell", f"powershell.exe -EncodedCommand {encoded}", offset=46, code=4104, protocol="host")
    add("Audit_Log_Tampering", "Security audit event log cleared", offset=47, code=1102, protocol="host")
    add("Service_Persistence", "A new service was installed: AegisLabSvc", offset=48, code=7045, protocol="host")

    # Six failures over three accounts model low-and-slow password spraying.
    for user_index, user_name in enumerate(("alice", "bob", "carol")):
        for attempt in range(2):
            add("Password_Spraying", "Failed SSH authentication", offset=60 + user_index * 2 + attempt,
                code=4625, user=user_name, src_ip="203.0.113.77", failed=1, protocol="ssh")

    add("DDoS_SYN_Flood", "SYN_FLOOD observed", offset=80, pkt_rate=7000, protocol="network")
    add("Benign", "GET /downloads/annual-report.pdf HTTP/1.1 200", offset=81,
        path="/downloads/annual-report.pdf", pkt_rate=9000)
    add("Zero_Day_Business_Logic", "POST /transfer amount=-5000 account=demo", offset=82,
        path="/transfer", method="POST")
    add("Benign", "Routine scheduled inventory check", offset=83, code=4688, protocol="host")
    add("Benign", "GET /assets/logo.png HTTP/1.1 200", offset=84, path="/assets/logo.png", pkt_rate=30)

    phishing_events = [
        ("security@micros0ft-verify.example", "SPF=fail DKIM=fail",
         "Urgent verify account immediately "
         "https%3A%2F%2Flogin.microsoft.com.verify-acct.example%2Flogin", (),
         "T1566.002", "Spearphishing Link"),
        ("support@xn--pple-43d.example", "SPF=fail DKIM=pass",
         "Unauthorized login; confirm password at http://xn--pple-43d.example/login", (),
         "T1566.002", "Spearphishing Link"),
        ("billing@invoice-alert.example", "SPF=pass DKIM=fail",
         "Invoice suspended https://bit.ly/secure-invoice", ("invoice.docm",),
         "T1566.002", "Spearphishing Link"),
        ("ceo@aegis-example.com", "SPF=fail DKIM=fail",
         "Urgent account security transfer; verify immediately https://rb.gy/finance", (),
         "T1566.002", "Spearphishing Link"),
        ("bank@account-security.example", "SPF=fail DKIM=fail",
         "Your account is locked http://192.168.45.12/login", (),
         "T1566.002", "Spearphishing Link"),
        ("it@storage-update.example", "SPF=fail DKIM=fail",
         "Your account is suspended. Verify immediately to retrieve https://secure.storage-update.example/confirm",
         ("report.xlsm",), "T1566.002", "Spearphishing Link"),
        ("password@verify-account.example", "SPF=fail DKIM=fail",
         "Your password was suspended https://login.verify-account.example/auth", (),
         "T1566.002", "Spearphishing Link"),
        ("delivery@secure-documents.example", "SPF=fail DKIM=fail",
         "Urgent: verify your account before opening the attached document", ("statement.zip",),
         "T1566.001", "Spearphishing Attachment"),
    ]
    for index, (
        sender, authentication, body, attachments, mitre_id, mitre_technique
    ) in enumerate(phishing_events, 1):
        headers = {"From": sender, "Authentication-Results": authentication}
        if index == 4:
            headers["Reply-To"] = "finance@unrelated.example"
        payload = f"From: {sender} Authentication-Results: {authentication} {body}"
        add(
            "Phishing", payload, offset=90 + index, protocol="email", src_ip="203.0.113.90",
            email_headers=headers, email_body=body, email_attachments=attachments,
            mitre_id=mitre_id, mitre_technique=mitre_technique,
        )
    return events