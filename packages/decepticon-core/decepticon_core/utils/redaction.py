"""Structural secret redaction for reports and exports.

This is a *presentation-layer* scrubber: it is meant for generated
reports, markdown narratives and exported summaries. It must never be
applied to raw evidence capture, which stays immutable and verbatim.

Unlike :mod:`decepticon.telemetry.redact` (stable identifier masking for
the training corpus), this module removes credentials while keeping the
document readable: ``Authorization: Bearer <secret>`` becomes
``Authorization: Bearer [REDACTED]``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

__all__ = [
    "DEFAULT_REGEX_PATTERNS",
    "Redactor",
    "SENSITIVE_HEADERS",
    "SENSITIVE_KEY_PATTERNS",
    "default_redactor",
    "redact_dict",
    "redact_headers",
    "redact_json_or_text",
    "redact_text",
]

# Header names whose values are always redacted (case-insensitive).
SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "x-goog-api-key",
        "session",
        "token",
        "secret",
    }
)

# Object keys whose values are redacted (case-insensitive substring match).
SENSITIVE_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"passw(?:or)?d", re.IGNORECASE),
    re.compile(r"secret", re.IGNORECASE),
    re.compile(r"(?:api[_-]?key|apikey)", re.IGNORECASE),
    re.compile(r"(?:access|refresh|auth|session|bearer|id)[_-]?token", re.IGNORECASE),
    re.compile(r"(?:private[_-]?key|privkey)", re.IGNORECASE),
    re.compile(r"session[_-]?id", re.IGNORECASE),
    re.compile(r"client[_-]?secret", re.IGNORECASE),
    re.compile(r"credit[_-]?card", re.IGNORECASE),
    re.compile(r"cvv", re.IGNORECASE),
    re.compile(r"ssn", re.IGNORECASE),
)

# (compiled pattern, replacement) applied to free text.
DEFAULT_REGEX_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization: Bearer <token>
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED]"),
    # Authorization: Basic <base64>
    (re.compile(r"(Basic\s+)[A-Za-z0-9+/=]+", re.IGNORECASE), r"\1[REDACTED]"),
    # JWT: eyJ....
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"),
        "[REDACTED_JWT]",
    ),
    # PEM private keys (PKCS#1, PKCS#8, EC, OpenSSH, GPG).
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # AWS access key IDs.
    (re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    # Google API keys.
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    # GitHub tokens.
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    # Slack tokens.
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    # key=value / "key": "value" forms.
    (
        re.compile(
            r"""(["\']?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)["\']?\s*[:=]\s*["\'])([^"\'\s&,]+)(["\']?)""",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
    # Cookie-style key=value pairs.
    (
        re.compile(
            r"\b(session[_-]?id|session|token|auth|jwt|sid|phpsessid|jsessionid|remember[_-]?token)=([^;\s]+)",
            re.IGNORECASE,
        ),
        r"\1=[REDACTED]",
    ),
)


class Redactor:
    """Configurable, recursive secret redactor."""

    def __init__(
        self,
        enabled: bool = True,
        custom_patterns: Iterable[str] | None = None,
    ) -> None:
        self.enabled = enabled
        self.patterns: list[tuple[re.Pattern[str], str]] = list(DEFAULT_REGEX_PATTERNS)
        for raw in custom_patterns or ():
            try:
                self.patterns.append((re.compile(raw, re.IGNORECASE), "[REDACTED]"))
            except re.error:
                # A bad operator-supplied pattern must not break reporting.
                continue

    def is_sensitive_key(self, key: object) -> bool:
        clean = str(key).strip().lower()
        if clean in SENSITIVE_HEADERS:
            return True
        return any(p.search(clean) for p in SENSITIVE_KEY_PATTERNS)

    def redact_text(self, text: str | None) -> str | None:
        if not self.enabled or not text:
            return text
        redacted = text
        for pattern, replacement in self.patterns:
            redacted = pattern.sub(replacement, redacted)
        return redacted

    def redact_headers(self, headers: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled or not headers:
            return headers
        clean: dict[str, Any] = {}
        for key, value in headers.items():
            lower = str(key).lower()
            if lower == "authorization":
                val = str(value)
                if val.lower().startswith("bearer "):
                    clean[key] = "Bearer [REDACTED]"
                elif val.lower().startswith("basic "):
                    clean[key] = "Basic [REDACTED]"
                else:
                    clean[key] = "[REDACTED]"
            elif lower in ("cookie", "set-cookie"):
                val = str(value)
                redacted = self.redact_text(val) or val
                if redacted == val and "=" in val:
                    redacted = re.sub(r"(=)[^;\s]+", r"=[REDACTED]", val)
                clean[key] = redacted
            elif self.is_sensitive_key(key):
                clean[key] = "[REDACTED]"
            elif isinstance(value, str):
                clean[key] = self.redact_text(value)
            else:
                clean[key] = value
        return clean

    def redact_dict(self, data: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled or not data:
            return data
        clean: dict[str, Any] = {}
        for key, value in data.items():
            if self.is_sensitive_key(key):
                clean[key] = "[REDACTED]"
            elif isinstance(value, dict):
                clean[key] = self.redact_dict(value)
            elif isinstance(value, list):
                clean[key] = self.redact_list(value)
            elif isinstance(value, str):
                clean[key] = self.redact_text(value)
            else:
                clean[key] = value
        return clean

    def redact_list(self, items: list[Any]) -> list[Any]:
        clean: list[Any] = []
        for item in items:
            if isinstance(item, dict):
                clean.append(self.redact_dict(item))
            elif isinstance(item, list):
                clean.append(self.redact_list(item))
            elif isinstance(item, str):
                clean.append(self.redact_text(item))
            else:
                clean.append(item)
        return clean

    def redact_json_or_text(self, content: str | None) -> str | None:
        """Redact JSON structurally when possible, otherwise as plain text."""
        if not self.enabled or not content:
            return content
        trimmed = content.strip()
        if (trimmed.startswith("{") and trimmed.endswith("}")) or (
            trimmed.startswith("[") and trimmed.endswith("]")
        ):
            try:
                parsed = json.loads(trimmed)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                return json.dumps(self.redact_dict(parsed), indent=2, ensure_ascii=False)
            if isinstance(parsed, list):
                return json.dumps(self.redact_list(parsed), indent=2, ensure_ascii=False)
        return self.redact_text(content)


default_redactor = Redactor()


def redact_text(text: str | None) -> str | None:
    return default_redactor.redact_text(text)


def redact_headers(headers: dict[str, Any]) -> dict[str, Any]:
    return default_redactor.redact_headers(headers)


def redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    return default_redactor.redact_dict(data)


def redact_json_or_text(content: str | None) -> str | None:
    return default_redactor.redact_json_or_text(content)
