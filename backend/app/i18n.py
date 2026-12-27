"""Tiny language negotiation for the API: Arabic (default) or English."""
from __future__ import annotations

from fastapi import Header

SUPPORTED = ("ar", "en")
DEFAULT = "ar"
_BASE = {"ar": "ar", "en": "en"}


def normalize_lang(value: str | None) -> str:
    """Pick the first supported language tag from Accept-Language / ?lang=."""
    if not value:
        return DEFAULT
    for part in str(value).split(","):
        tag = part.split(";")[0].strip().lower()
        if not tag:
            continue
        base = tag.split("-")[0]
        if base in _BASE:
            return _BASE[base]
    return DEFAULT


def get_lang(lang: str | None = None, accept_language: str | None = Header(default=None)) -> str:
    """FastAPI dependency: ?lang=en wins, otherwise Accept-Language, otherwise Arabic."""
    return normalize_lang(lang or accept_language)
