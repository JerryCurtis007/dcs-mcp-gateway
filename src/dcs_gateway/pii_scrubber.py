"""Deterministic Quebec Law 25 PII Scrubber (input AND output redaction).

Supports Law 25 technical data-minimization controls (does NOT claim statutory compliance on its own).
Validates Canadian SIN via Luhn-10 checksum (rejects 000-000-000 & prefix 8),
Quebec RAMQ format with calendar month/day checks, emails, and North American phones.
"""
from __future__ import annotations

import re

_SIN_RE = re.compile(r"\b(\d{3})[- ]?(\d{3})[- ]?(\d{3})\b")
_RAMQ_RE = re.compile(r"\b([A-Z]{4})(\d{2})(\d{2})(\d{2})(\d{2})\b", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")


def is_valid_canadian_sin(digits: str) -> bool:
    if len(digits) != 9 or not digits.isdigit():
        return False
    if digits == "000000000" or digits[0] == "8":
        return False
    weights = [1, 2, 1, 2, 1, 2, 1, 2, 1]
    total = 0
    for ch, w in zip(digits, weights):
        prod = int(ch) * w
        total += prod if prod < 10 else (prod - 9)
    return total % 10 == 0


def is_valid_ramq(yy: str, mm: str, dd: str) -> bool:
    month = int(mm)
    day = int(dd)
    # Quebec RAMQ adds +50 to birth month for female cardholders (51..62)
    real_month = month - 50 if 51 <= month <= 62 else month
    return 1 <= real_month <= 12 and 1 <= day <= 31


def scrub_pii(text: str) -> tuple[str, int]:
    """Return (scrubbed_text, redaction_count)."""
    count = 0

    def _replace_sin(match: re.Match[str]) -> str:
        nonlocal count
        digits = f"{match.group(1)}{match.group(2)}{match.group(3)}"
        if is_valid_canadian_sin(digits):
            count += 1
            return "[REDACTED-SIN]"
        return match.group(0)

    def _replace_ramq(match: re.Match[str]) -> str:
        nonlocal count
        if is_valid_ramq(match.group(2), match.group(3), match.group(4)):
            count += 1
            return "[REDACTED-RAMQ]"
        return match.group(0)

    out = _SIN_RE.sub(_replace_sin, text)
    out = _RAMQ_RE.sub(_replace_ramq, out)

    out, email_n = _EMAIL_RE.subn("[REDACTED-EMAIL]", out)
    count += email_n
    out, phone_n = _PHONE_RE.subn("[REDACTED-PHONE]", out)
    count += phone_n
    return out, count
