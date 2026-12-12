"""The language agents write report text in (``--report-language`` / ``STRIX_REPORT_LANGUAGE``).

The value reaches every agent's system prompt, so it is validated strictly: a
language name or code, nothing that could carry instructions. English is the
default and adds no prompt text.
"""

from __future__ import annotations

import re
from typing import Any


REPORT_LANGUAGE_ENV = "STRIX_REPORT_LANGUAGE"

# Letters (any script), spaces, hyphens and parentheses, such as "German",
# "pt-BR", "English (UK)", "Deutsch" or "日本語". Up to 40 characters.
_LANGUAGE_RE = re.compile(r"[^\W\d_](?:[^\W\d_]|[ ()\-]){0,39}")

_CODES: dict[str, str] = {
    "ar": "Arabic",
    "cs": "Czech",
    "da": "Danish",
    "de": "German",
    "el": "Greek",
    "es": "Spanish",
    "fi": "Finnish",
    "fr": "French",
    "he": "Hebrew",
    "hi": "Hindi",
    "hu": "Hungarian",
    "id": "Indonesian",
    "it": "Italian",
    "ja": "Japanese",
    "ko": "Korean",
    "nl": "Dutch",
    "no": "Norwegian",
    "pl": "Polish",
    "pt": "Portuguese",
    "pt-br": "Brazilian Portuguese",
    "ro": "Romanian",
    "ru": "Russian",
    "sv": "Swedish",
    "th": "Thai",
    "tr": "Turkish",
    "uk": "Ukrainian",
    "vi": "Vietnamese",
    "zh": "Chinese",
    "zh-cn": "Simplified Chinese",
    "zh-tw": "Traditional Chinese",
}

_ENGLISH = {"english", "en", "en-us", "en-gb"}


def normalize_report_language(value: Any) -> str | None:
    """The language name to put in the prompt, or ``None`` for the English default.

    Raises :class:`ValueError` for anything that is not a plausible language
    name or code (digits, punctuation, line breaks, over 40 characters).
    """
    if value is None:
        return None
    raw = str(value)
    if any(ch in raw for ch in "\r\n\t"):
        raise ValueError("a language name cannot contain line breaks or tabs")
    text = " ".join(raw.split())
    if not text:
        return None
    if _LANGUAGE_RE.fullmatch(text) is None:
        raise ValueError(
            f"{text[:60]!r} is not a language name or code (for example: German, de, pt-BR)"
        )
    lowered = text.lower()
    if lowered in _ENGLISH:
        return None
    return _CODES.get(lowered, text)
