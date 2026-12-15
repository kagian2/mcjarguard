"""Translations for the app window.

Catalogs live in mcjarguard/locale/<code>.json as {"English text": "translation"}. Anything missing falls back to
English, so a partial translation is always safe. The language follows the system unless "language" is set in the
settings. To add a language: copy locale/es.json, translate the values, and add it to LANGUAGES.
"""
from __future__ import annotations

import json
import locale
import os
import sys

LANGUAGES = {"": "System language", "en": "English", "es": "Español", "pt_BR": "Português (Brasil)",
             "de": "Deutsch", "fr": "Français", "ru": "Русский", "pl": "Polski"}
_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "locale")
_cat: dict[str, str] = {}
current = "en"


def system_language() -> str:
    codes = []
    if sys.platform == "win32":
        try:
            import ctypes
            codes.append(locale.windows_locale.get(ctypes.windll.kernel32.GetUserDefaultUILanguage(), ""))
        except Exception:  # noqa: BLE001
            pass
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        if os.environ.get(var):
            codes.append(os.environ[var].split(":")[0])
    try:
        codes.append(locale.getlocale()[0] or "")
    except ValueError:
        pass
    for c in codes:
        c = c.split(".")[0].replace("-", "_")
        if c in LANGUAGES and c:
            return c
        if c[:2] == "pt":
            return "pt_BR"
        if c[:2] in LANGUAGES:
            return c[:2]
    return "en"


def set_language(code: str = "") -> str:
    """Load a catalog ("" = follow the system). Returns the language actually used."""
    global _cat, current
    code = code or system_language()
    _cat = {}
    if code != "en":
        try:
            with open(os.path.join(_DIR, code + ".json"), encoding="utf-8") as f:
                _cat = {k: v for k, v in json.load(f).items() if isinstance(v, str) and v}
        except (OSError, ValueError):
            code = "en"
    current = code
    return code


def T(text: str) -> str:
    """Translate a UI string (English is the key)."""
    return _cat.get(text, text)
