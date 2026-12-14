"""Colour themes for the MCJarGuard GUI (and the HTML report)."""
from __future__ import annotations

_DARK_VERDICTS = {"CLEAN": "#3fb950", "LOW RISK": "#58a6ff", "SUSPICIOUS": "#d29922",
                  "LIKELY MALICIOUS": "#f0883e", "MALICIOUS": "#f85149"}
_LIGHT_VERDICTS = {"CLEAN": "#1a7f37", "LOW RISK": "#0969da", "SUSPICIOUS": "#9a6700",
                   "LIKELY MALICIOUS": "#bc4c00", "MALICIOUS": "#cf222e"}


def _sev(v: dict, muted: str) -> dict:
    return {"critical": v["MALICIOUS"], "high": v["LIKELY MALICIOUS"], "medium": v["SUSPICIOUS"],
            "low": v["LOW RISK"], "info": muted}


THEMES: dict[str, dict] = {
    "Midnight": dict(
        dark=True, bg="#0d1117", panel="#161b22", panel2="#1c2128", border="#30363d", fg="#c9d1d9",
        muted="#8b949e", head="#f0f6fc", accent="#2f81f7", accent_hi="#4493f8", accent_fg="#ffffff",
        select="#1f3a63", hover="#262c36", stripe="#141a21", log_bg="#0a0d12", ev="#e3b341",
        verdicts=_DARK_VERDICTS),
    "Obsidian": dict(
        dark=True, bg="#000000", panel="#0c0c10", panel2="#15151c", border="#26262f", fg="#d4d4dc",
        muted="#7c7c8a", head="#ffffff", accent="#8b5cf6", accent_hi="#a78bfa", accent_fg="#ffffff",
        select="#2e1f5e", hover="#1d1d27", stripe="#08080b", log_bg="#000000", ev="#f5c46b",
        verdicts={"CLEAN": "#4ade80", "LOW RISK": "#60a5fa", "SUSPICIOUS": "#facc15",
                  "LIKELY MALICIOUS": "#fb923c", "MALICIOUS": "#f43f5e"}),
    "Emerald": dict(
        dark=True, bg="#07130f", panel="#0d1f19", panel2="#132a22", border="#1f3d32", fg="#cfe9de",
        muted="#7fa595", head="#ecfdf5", accent="#10b981", accent_hi="#34d399", accent_fg="#04120d",
        select="#115e45", hover="#183a2f", stripe="#0b1a15", log_bg="#050e0b", ev="#fcd34d",
        verdicts={"CLEAN": "#34d399", "LOW RISK": "#38bdf8", "SUSPICIOUS": "#fbbf24",
                  "LIKELY MALICIOUS": "#fb923c", "MALICIOUS": "#f87171"}),
    "Arctic": dict(
        dark=True, bg="#242933", panel="#2e3440", panel2="#3b4252", border="#434c5e", fg="#e5e9f0",
        muted="#9aa5b8", head="#eceff4", accent="#88c0d0", accent_hi="#8fbcbb", accent_fg="#1d232c",
        select="#4c566a", hover="#434c5e", stripe="#2a303b", log_bg="#1f242d", ev="#ebcb8b",
        verdicts={"CLEAN": "#a3be8c", "LOW RISK": "#81a1c1", "SUSPICIOUS": "#ebcb8b",
                  "LIKELY MALICIOUS": "#d08770", "MALICIOUS": "#bf616a"}),
    "Ember": dict(
        dark=True, bg="#140d0b", panel="#1f1512", panel2="#2a1d18", border="#3d2a22", fg="#f1ddd3",
        muted="#a88b7e", head="#fff4ee", accent="#f97316", accent_hi="#fb923c", accent_fg="#1a0d05",
        select="#5a2a12", hover="#33231d", stripe="#1a110e", log_bg="#0e0907", ev="#fde047",
        verdicts={"CLEAN": "#86efac", "LOW RISK": "#7dd3fc", "SUSPICIOUS": "#fde047",
                  "LIKELY MALICIOUS": "#fdba74", "MALICIOUS": "#f87171"}),
    "Daylight": dict(
        dark=False, bg="#f6f8fa", panel="#ffffff", panel2="#eef1f4", border="#d0d7de", fg="#1f2328",
        muted="#59636e", head="#0d1117", accent="#0969da", accent_hi="#1f7ff0", accent_fg="#ffffff",
        select="#cfe3ff", hover="#e4e8ec", stripe="#f6f8fa", log_bg="#ffffff", ev="#9a6700",
        verdicts=_LIGHT_VERDICTS),
    "Sandstone": dict(
        dark=False, bg="#f4efe6", panel="#fffbf4", panel2="#efe7da", border="#d9ccb8", fg="#3b3127",
        muted="#7a6a58", head="#241c14", accent="#b45309", accent_hi="#d97706", accent_fg="#ffffff",
        select="#f5dcb5", hover="#e9dfcf", stripe="#f8f2e8", log_bg="#fffbf4", ev="#92400e",
        verdicts={"CLEAN": "#15803d", "LOW RISK": "#1d4ed8", "SUSPICIOUS": "#a16207",
                  "LIKELY MALICIOUS": "#c2410c", "MALICIOUS": "#b91c1c"}),
    "High contrast": dict(
        dark=True, bg="#000000", panel="#000000", panel2="#111111", border="#ffffff", fg="#ffffff",
        muted="#d0d0d0", head="#ffffff", accent="#ffff00", accent_hi="#ffff66", accent_fg="#000000",
        select="#0000aa", hover="#222222", stripe="#0a0a0a", log_bg="#000000", ev="#00ffff",
        verdicts={"CLEAN": "#00ff00", "LOW RISK": "#00ffff", "SUSPICIOUS": "#ffff00",
                  "LIKELY MALICIOUS": "#ff9900", "MALICIOUS": "#ff3333"}),
}
for _t in THEMES.values():
    _t["severities"] = _sev(_t["verdicts"], _t["muted"])

DEFAULT = "Midnight"


def get(name: str) -> dict:
    return THEMES.get(name) or THEMES[DEFAULT]
