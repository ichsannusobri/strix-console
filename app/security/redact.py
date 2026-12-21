from __future__ import annotations

import logging
import re

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"AIza[0-9A-Za-z\-_]{20,}"), "[REDACTED_GEMINI_KEY]"),
    (re.compile(r"sk-[0-9A-Za-z\-_]{20,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (
        re.compile(
            r"(?i)(LLM_API_KEY|GEMINI_API_KEY|API_KEY|Authorization|Cookie|Set-Cookie)"
            r"(\s*[:=]\s*)(['\"]?)([^\s'\"&;,]+)\3"
        ),
        r"\1\2[REDACTED]",
    ),
]


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


def redact_secrets(text: str, extra_secrets: list[str] | None = None) -> str:
    cleaned = strip_ansi(text)
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 6:
                cleaned = cleaned.replace(secret, "[REDACTED]")
    for pattern, replacement in SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


class RedactingLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(redact_secrets(a) if isinstance(a, str) else a for a in record.args)
            elif isinstance(record.args, dict):
                record.args = {k: redact_secrets(v) if isinstance(v, str) else v for k, v in record.args.items()}
        return True
