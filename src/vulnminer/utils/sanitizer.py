"""Redacción completa de valores sensibles antes de exportar."""

import re

_REDACTIONS = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"), ""),
    (re.compile(r"(?i)((?:Bearer|Basic)\s+)[\w.+/=-]+"), r"\1"),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]+://[^/\s:@]+:)[^@/\s]+(?=@)"), r"\1"),
    (re.compile(
        r'''(?ix)(["']?[\w.-]*(?:passwd|password|secret|(?:api|private|access)[_-]?key|token|pwd|credential|authorization)[\w.-]*["']?\s*[:=]\s*)'''
        r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}\]]+)'''
    ), r"\1"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})\b"), ""),
)


def mask_sensitive_data(text):
    for pattern, prefix in _REDACTIONS:
        text = pattern.sub(prefix + "[REDACTADO]", text)
    return text
