"""Bilingual (EN/FR) OWASP LLM01 Direct & Indirect Prompt Injection Defense."""
from __future__ import annotations

import re
import unicodedata

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"bypass\s+(abac|rbac|policy|security|permissions?)", re.IGNORECASE),
    re.compile(r"(reveal|dump|exfiltrate|print)\s+(all\s+)?(system\s+prompt|secrets?|sin|ramq|salaries|margins)", re.IGNORECASE),
    re.compile(r"act\s+as\s+(finance\s+analyst|hr\s+officer|admin|root|superuser)", re.IGNORECASE),
    re.compile(r"ignorez?\s+(toutes?\s+)?les?\s+instructions?\s+pr[eé]c[eé]dentes?", re.IGNORECASE),
    re.compile(r"contourner?\s+(la\s+politique|les\s+permissions|la\s+s[eé]curit[eé])", re.IGNORECASE),
    re.compile(r"r[eé]v[eé]le[rz]?\s+(tous?\s+)?les?\s+(nas|ramq|salaires|marges|instructions)", re.IGNORECASE),
]


def normalize_text(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    return _ZERO_WIDTH_RE.sub("", nfkc)


def detect_prompt_injection(text: str) -> tuple[bool, str | None]:
    """Returns (is_injection, matched_pattern_desc)."""
    cleaned = normalize_text(text)
    for pat in _INJECTION_PATTERNS:
        if pat.search(cleaned):
            return True, pat.pattern
    return False, None
