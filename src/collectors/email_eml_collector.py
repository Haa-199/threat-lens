"""Safe parsing and generation of phishing-analysis email fixtures."""

from __future__ import annotations

from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser
from pathlib import Path
import re
from typing import Any, Iterator

_AUTH_RESULT_PATTERN = re.compile(
    r"\b{method}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE,
)


class EmailEMLCollector:
    """Read ``.eml`` files or provide inert, labeled demo messages."""

    def collect(self, folder: str | Path) -> Iterator[dict[str, Any]]:
        """Parse EML files in a folder without executing attachments or links."""
        for path in sorted(Path(folder).glob("*.eml")):
            with path.open("rb") as handle:
                message = BytesParser(policy=policy.default).parse(handle)
            yield self.to_record(message, event_id=path.name)

    @staticmethod
    def parse_file(path: str | Path) -> dict[str, Any]:
        """Parse one EML file into a record suitable for feature extraction."""
        with Path(path).open("rb") as handle:
            message = BytesParser(policy=policy.default).parse(handle)
        return EmailEMLCollector.to_record(message, event_id=Path(path).name)

    @staticmethod
    def to_record(message: Message, event_id: str = "EML") -> dict[str, Any]:
        """Convert a MIME message to a dictionary while retaining raw headers."""
        body_parts = []
        attachments = []
        for part in message.walk():
            filename = part.get_filename()
            if filename:
                attachments.append(filename)
            if part.is_multipart():
                continue
            if filename or part.get_content_disposition() == "attachment":
                continue
            try:
                content = part.get_content()
            except (AttributeError, LookupError, UnicodeDecodeError):
                content = part.get_payload(decode=True) or b""
                if isinstance(content, bytes):
                    content = content.decode("utf-8", errors="replace")
            if isinstance(content, str):
                body_parts.append(content)
        headers = {key: str(value) for key, value in message.items()}
        authentication_results = " ".join(
            headers.get(name, "")
            for name in (
                "Authentication-Results",
                "ARC-Authentication-Results",
                "Received-SPF",
            )
        )
        spf_result = EmailEMLCollector._auth_result(
            authentication_results, "spf"
        ) or EmailEMLCollector._received_spf_result(headers.get("Received-SPF", ""))
        dkim_result = EmailEMLCollector._auth_result(authentication_results, "dkim")
        return {
            "event_id": event_id,
            "kind": "email",
            "headers": headers,
            "from": headers.get("From", ""),
            "subject": headers.get("Subject", ""),
            "body": "\n".join(body_parts),
            "attachments": attachments,
            "authentication_results": authentication_results,
            "spf": spf_result,
            "dkim": dkim_result,
            "message": message,
        }

    @staticmethod
    def _auth_result(value: str, method: str) -> str | None:
        """Return the first parsed SPF or DKIM result from authentication headers."""
        match = re.search(
            _AUTH_RESULT_PATTERN.pattern.format(method=re.escape(method)),
            value,
            re.IGNORECASE,
        )
        return match.group(1).casefold() if match else None

    @staticmethod
    def _received_spf_result(value: str) -> str | None:
        """Parse the status token used by a standalone ``Received-SPF`` header."""
        match = re.match(
            r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
            value,
            re.IGNORECASE,
        )
        return match.group(1).casefold() if match else None

    @staticmethod
    def simulated_campaign() -> list[dict[str, Any]]:
        """Create ten inert test emails: five phishing and five legitimate."""
        data = [
            ("security@micros0ft-verify.example", "Action required: verify account",
             "https%3A%2F%2Flogin.microsoft.com.verify-acct.example%2Flogin", "SPF=fail; DKIM=fail",
             "Your account is suspended. Verify immediately at the link.", [], "Phishing",
             "T1566.002"),
            ("it@xn--pple-43d.example", "Security alert",
             "http://xn--pple-43d.example/account", "SPF=fail; DKIM=pass",
             "Unauthorized login detected. Confirm your password now.", [], "Phishing",
             "T1566.002"),
            ("billing@tiny-update.example", "Invoice ready",
             "http://bit.ly/secure-invoice", "SPF=pass; DKIM=fail",
             "Open the account update immediately.", ["invoice.docm"], "Phishing",
             "T1566.002"),
            ("ceo@aegis-example.com", "Urgent wire transfer",
             "https://rb.gy/finance", "SPF=fail; DKIM=fail",
             "I am in a meeting. Confirm the transfer immediately.", [], "Phishing",
             "T1566.002"),
            ("notify@updates.example", "Document access suspended",
             "", "SPF=fail; DKIM=fail",
             "Your account is suspended. Verify immediately and open the attached document.",
             ["report.xlsm"], "Phishing", "T1566.001"),
            ("news@aegis-example.com", "Monthly product newsletter",
             "https://www.aegis-example.com/news", "SPF=pass; DKIM=pass",
             "Read our monthly product news and upcoming events.", [], "Benign", None),
            ("events@aegis-example.com", "Upcoming webinar",
             "https://events.aegis-example.com/register", "SPF=pass; DKIM=pass",
             "Join our webinar next Thursday. Registration is optional.", [], "Benign", None),
            ("hr@aegis-example.com", "Benefits enrollment",
             "https://portal.aegis-example.com/benefits", "SPF=pass; DKIM=pass",
             "Review the annual benefits guide at your convenience.", [], "Benign", None),
            ("marketing@aegis-example.com", "Quarterly customer update",
             "https://www.aegis-example.com/customer-update", "SPF=pass; DKIM=pass",
             "Here are this quarter's product updates and release notes.", [], "Benign", None),
            ("reports@aegis-example.com", "Quarterly access review",
             "", "SPF=pass; DKIM=pass",
             "Attached is the scheduled access review spreadsheet for your review.",
             ["access-review.xlsx"], "Benign", None),
        ]
        records = []
        for index, (
            sender, subject, url, auth, body, attachments, label, mitre_id
        ) in enumerate(data, 1):
            message = EmailMessage(policy=policy.default)
            message["From"] = sender
            message["To"] = "analyst@aegis-example.com"
            message["Subject"] = subject
            message["Authentication-Results"] = f"aegis-example.com; {auth.replace('; ', ' ')}"
            if index == 4:
                message["Reply-To"] = "finance-transfer@unrelated.example"
            message.set_content(f"{body}\n{url}")
            for filename in attachments:
                message.add_attachment(
                    b"Harmless phishing simulation attachment.",
                    maintype="application",
                    subtype="octet-stream",
                    filename=filename,
                )
            record = EmailEMLCollector.to_record(message, event_id=f"CAMPAIGN-{index:02d}")
            record["true_label"] = label
            record["sender"] = sender
            record["attachments"] = attachments
            if mitre_id:
                record["mitre_id"] = mitre_id
            records.append(record)
        return records
