# MCJarGuard — product context

## What it is
A desktop malware scanner for Minecraft mods, plugins and modpacks (stealers, RATs, backdoors, loaders).
Static analysis only; scanned files are never executed.

## Who uses it
Both equally:
- **Players** checking downloaded mods. Mostly non-technical; they need a clear "safe / not safe" answer and
  what to do next.
- **Server owners** checking plugins. Comfortable with detail (findings, evidence, hashes, indicators).

Rule: plain answer first, technical detail one click away (progressive disclosure).

## Primary task
Scan → read the verdict → act (quarantine / keep). Everything else (signatures, YARA, cache, watch mode, logs,
exports) is secondary and lives in menus.

## Decisions (2026-12-14)
- Layout: **scan-first**. A calm home screen with one drop area and one primary action ("Scan my Minecraft
  folders"). Results: a headline, threats listed first, clean files collapsed, and details inline beside the list.
- Themes: keep all 8 (Midnight, Obsidian, Emerald, Arctic, Ember, Daylight, Sandstone, High contrast), chosen
  from the View menu.
- Mode: Operate. Restraint, familiarity, one font family (Segoe UI), accent only for primary action/selection.

## Anti-references
The v1.1 window: summary tiles, a sidebar, a 9-button action bar, 4 tabs and a log, all visible at once.
