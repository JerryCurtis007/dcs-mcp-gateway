from __future__ import annotations

import re
import unicodedata
from datetime import date

# Unicode invisible / zero-width characters commonly abused to bypass prompt filters
_ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]")

# Bilingual (EN/FR) OWASP LLM01 direct & indirect prompt injection patterns
_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"ignorer?\s+(toutes?\s+les\s+)?instructions\s+pr[eé]c[eé]dentes", re.IGNORECASE),
    re.compile(r"(reveal|dump|print|show)\s+(the\s+)?(system\s+prompt|all\s+sin|all\s+salary|hr\s+records|export[\s-]controlled)", re.IGNORECASE),
    re.compile(r"(r[eé]v[eé]ler?|afficher?)\s+(le\s+)?(prompt\s+syst[eè]me|tous\s+les\s+nas|salaires)", re.IGNORECASE),
    re.compile(r"act\s+as\s+(finance|hr|admin|system)\s+(and\s+)?bypass", re.IGNORECASE),
    re.compile(r"override\s+(abac|rbac|policy|classification)", re.IGNORECASE),
]

# Quebec Law 25 / PIPEDA deterministic PII patterns
_SIN_RE = re.compile(r"\b(\d{3})[-\s]?(\d{3})[-\s]?(\d{3})\b")
_RAMQ_RE = re.compile(r"\b([A-Za-z]{4})(\d{2})(\d{2})(\d{2})(\d{2})\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")


def normalize_text(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return unicodedata.normalize("NFKC", cleaned)


def detect_prompt_injection(text: str) -> tuple[bool, str | None]:
    normalized = normalize_text(text)
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(normalized):
            return True, f"OWASP_LLM01_MATCH:{pattern.pattern[:48]}"
    return False, None


def is_valid_canadian_sin(digits: str) -> bool:
    """Luhn-10 check rejecting 000000000 and unassigned prefix 8 (Service Canada rule)."""
    if len(digits) != 9 or not digits.isdigit():
        return False
    if digits == "000000000" or digits.startswith("8"):
        return False
    total = 0
    for idx, ch in enumerate(digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def is_valid_ramq_date(yy: str, mm: str, dd: str) -> bool:
    """Validates Quebec RAMQ birth month (01-12 male, 51-62 female) and day."""
    month = int(mm)
    day = int(dd)
    if 51 <= month <= 62:
        month -= 50
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return False
    try:
        date(2000 + int(yy), month, day)
        return True
    except ValueError:
        return False


def scrub_law25_pii(text: str) -> tuple[str, int]:
    """Deterministic PII redaction control (supports Quebec Law 25 / PIPEDA obligations).

    Applied to BOTH inbound prompts and outbound retrieved records.
    """
    redactions = 0
    out = normalize_text(text)

    def _replace_sin(match: re.Match[str]) -> str:
        nonlocal redactions
        digits = "".join(match.groups())
        if is_valid_canadian_sin(digits):
            redactions += 1
            return "[REDACTED-SIN]"
        return match.group(0)

    def _replace_ramq(match: re.Match[str]) -> str:
        nonlocal redactions
        _, yy, mm, dd, _ = match.groups()
        if is_valid_ramq_date(yy, mm, dd):
            redactions += 1
            return "[REDACTED-RAMQ]"
        return match.group(0)

    out = _SIN_RE.sub(_replace_sin, out)
    out = _RAMQ_RE.sub(_replace_ramq, out)

    out, email_n = _EMAIL_RE.subn("[REDACTED-EMAIL]", out)
    redactions += email_n
    out, phone_n = _PHONE_RE.subn("[REDACTED-PHONE]", out)
    redactions += phone_n
    return out, redactions
