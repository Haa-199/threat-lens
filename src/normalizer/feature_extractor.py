"""Deterministic extraction of phishing and URL security features."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from email.message import Message
from typing import Any
from urllib.parse import unquote, urlsplit

FEATURE_NAMES = (
    "spf_dkim_fail",
    "reply_to_mismatch",
    "url_length",
    "num_dots_in_url",
    "has_ip_in_url",
    "has_at_or_dash",
    "is_https",
    "domain_entropy",
    "urgent_word_count",
    "has_html_form_or_attach",
    "is_punycode_idn",
    "is_shortened_url",
)

_URL_PATTERN = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
_TRAILING_URL_PUNCTUATION = ".,;:!?)]}"
_URGENT_WORDS = {
    "urgent", "verify", "suspended", "account", "password", "immediately",
    "unauthorized", "login", "update", "bank", "security", "confirm", "locked",
}
_RISKY_EXTENSIONS = (".exe", ".scr", ".docm", ".xlsm", ".zip", ".iso")
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy"}


def extract_urls_from_text(text: str) -> list[str]:
    """Extract unique HTTP(S) or ``www`` URLs while trimming surrounding punctuation."""
    found = []
    seen = set()
    decoded_text = str(text or "")
    for _ in range(2):
        decoded_text = unquote(decoded_text)
    for match in _URL_PATTERN.finditer(decoded_text):
        url = match.group(0).rstrip(_TRAILING_URL_PUNCTUATION)
        if url.casefold().startswith("www."):
            url = f"http://{url}"
        if url and url not in seen:
            found.append(url)
            seen.add(url)
    return found


class PhishingFeatureExtractor:
    """Extract the fixed 12-feature phishing vector from emails or host events."""

    feature_names = FEATURE_NAMES

    def extract(self, source: dict[str, Any] | Message | Any) -> dict[str, float | int]:
        """Return a feature dictionary from an email, MIME object, or telemetry event."""
        headers, body, text, is_email = self._content(source)
        url = (extract_urls_from_text(text) or [""])[0]
        try:
            parsed_url = urlsplit(url if "://" in url else "")
            hostname = (parsed_url.hostname or "").rstrip(".").casefold()
        except ValueError:
            parsed_url = urlsplit("")
            hostname = ""
        try:
            is_ip = int(isinstance(ipaddress.ip_address(hostname), ipaddress.IPv4Address))
        except ValueError:
            is_ip = 0

        from_domain = self._domain(headers.get("from", ""))
        mismatch = False
        for header in ("reply-to", "return-path"):
            value = headers.get(header)
            if value:
                reply_domain = self._domain(value)
                if from_domain and reply_domain and from_domain != reply_domain:
                    mismatch = True
                    break

        auth = " ".join(
            headers.get(key, "")
            for key in ("authentication-results", "received-spf", "arc-authentication-results")
        ).casefold()
        explicit_spf = str(headers.get("spf", "")).casefold()
        explicit_dkim = str(headers.get("dkim", "")).casefold()
        spf_known = bool(explicit_spf) or bool(re.search(r"\bspf\s*=", auth))
        dkim_known = bool(explicit_dkim) or bool(re.search(r"\bdkim\s*=", auth))
        spf_pass = bool(re.search(r"\bpass\b", explicit_spf)) or bool(
            re.search(r"\bspf\s*=\s*pass\b", auth)
        )
        dkim_pass = bool(re.search(r"\bpass\b", explicit_dkim)) or bool(
            re.search(r"\bdkim\s*=\s*pass\b", auth)
        )

        lowered_text = text.casefold()
        tokens = re.findall(r"[a-z]+", lowered_text)
        attachment_names = " ".join(headers.get("_attachments", "").casefold().split())
        has_risky_attachment = any(extension in attachment_names for extension in _RISKY_EXTENSIONS)
        return {
            "spf_dkim_fail": int(
                is_email and ((not spf_known or not spf_pass) or (not dkim_known or not dkim_pass))
            ),
            "reply_to_mismatch": int(mismatch),
            "url_length": len(url),
            "num_dots_in_url": url.count("."),
            "has_ip_in_url": is_ip,
            "has_at_or_dash": int("@" in url or "-" in hostname),
            "is_https": int(parsed_url.scheme.casefold() == "https"),
            "domain_entropy": self._entropy(hostname),
            "urgent_word_count": sum(1 for word in tokens if word in _URGENT_WORDS),
            "has_html_form_or_attach": int(
                any(marker in lowered_text for marker in ("<form", "<input"))
                or has_risky_attachment
            ),
            "is_punycode_idn": int("xn--" in hostname),
            "is_shortened_url": int(hostname in _SHORTENERS),
        }

    @classmethod
    def _content(
        cls, source: dict[str, Any] | Message | Any
    ) -> tuple[dict[str, str], str, str, bool]:
        if isinstance(source, Message):
            headers = {key.casefold(): str(value) for key, value in source.items()}
            parts = []
            attachments = []
            for part in source.walk():
                filename = part.get_filename()
                if filename:
                    attachments.append(filename)
                if part.is_multipart():
                    continue
                try:
                    payload = part.get_content()
                except (AttributeError, LookupError, UnicodeDecodeError):
                    payload = part.get_payload(decode=True) or b""
                    if isinstance(payload, bytes):
                        payload = payload.decode("utf-8", errors="replace")
                if isinstance(payload, str):
                    parts.append(payload)
            headers["_attachments"] = " ".join(attachments)
            body = "\n".join(parts)
            return headers, body, " ".join((*headers.values(), body)), True
        source = source if isinstance(source, dict) else {}
        headers_value = source.get("headers", {})
        headers = {}
        if isinstance(headers_value, dict):
            headers.update({str(key).casefold(): str(value) for key, value in headers_value.items()})
        for key in ("from", "reply-to", "return-path", "authentication-results", "received-spf", "spf", "dkim"):
            if source.get(key) is not None:
                headers[key] = str(source[key])
        body = str(source.get("body") or source.get("text") or "")
        payload = str(source.get("clean_payload") or source.get("raw_payload") or "")
        text = " ".join((body or payload, str(source.get("command") or ""), " ".join(headers.values())))
        attachments = source.get("attachments", [])
        if isinstance(attachments, (list, tuple)):
            headers["_attachments"] = " ".join(str(item) for item in attachments)
        is_email = bool(
            source.get("kind") == "email"
            or "@" in str(source.get("sender") or "")
            or "@" in str(source.get("from") or "")
            or headers.get("from")
        )
        return headers, body, text, is_email

    @staticmethod
    def _domain(value: str) -> str:
        from email.utils import parseaddr

        address = parseaddr(value)[1].casefold()
        return address.rsplit("@", 1)[-1].strip(" >") if "@" in address else ""

    @staticmethod
    def _entropy(value: str) -> float:
        if not value:
            return 0.0
        counts = Counter(value)
        length = len(value)
        return -sum((count / length) * math.log2(count / length) for count in counts.values())
