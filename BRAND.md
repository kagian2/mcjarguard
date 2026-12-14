# MCJarGuard brand

## Name and voice
- **MCJarGuard**: one word, capital M, C, J and G. "MC" for Minecraft, "JarGuard" because it guards the Java .jar files that mods and plugins ship as. In the logo the "JarGuard" half is set in mint.
- Tagline: **Scan your mods before they scan you.**
- Short description: *Free, open-source malware scanner for Minecraft mods, plugins and modpacks.*
- Voice: friendly, calm, direct. Talk to players and server owners, not security analysts. Say "steals your
  account" rather than "credential exfiltration", and lead with what to do. No fear-mongering, no "100% protection".
- Always include, where it fits: *Not an official Minecraft product. Not approved by or associated with Mojang or Microsoft.*

## Logo
The shield (protection) holds an isometric block (Minecraft content) crossed by a scan beam.
- Files: `mcjarguard/assets/logo.svg`, `logo-{16..256}.png`, `icon-*.png`, `mcjarguard.ico`. Regenerate with
  `python tools/make_logo.py`.
- Leave clear space of at least half the shield's width around it. Don't recolour, outline, stretch or put it on busy
  photos. On light backgrounds use it as is; the shield carries its own dark interior.

## Colour
| Token | Hex | Use |
|---|---|---|
| Ink | `#0a0f1f` | page background |
| Ink 2 / 3 | `#111833` / `#19224a` | raised surfaces, chips |
| Line | `#27315e` | borders, dividers |
| Text / Soft | `#eef2ff` / `#b4bde0` | body text / secondary text |
| **Mint** | `#3ee8b5` | primary actions, "clean", brand accent |
| Aqua | `#3fd0f7` | links, info |
| Sun | `#ffd36b` | focus rings, warnings |
| Coral | `#ff6b88` | threats only |

The desktop app keeps its own eight themes (`mcjarguard/themes.py`); Midnight is the default and matches the site.

## Type
- Display: **Fredoka** (600) for headings and buttons. Its round terminals carry the "bubbly" feel.
- Text: **Nunito** (400/700/800).
- Code: Cascadia Code / JetBrains Mono / system monospace.
- The desktop app uses Segoe UI for native feel on Windows.

## Shape and motion
- Pill buttons, 22–32 px radii, soft offset shadows (never hard block shadows).
- Bubbles are the motif: glossy, translucent, brand-tinted, and they react to the pointer and pop on click.
- Motion springs (`cubic-bezier(.34,1.56,.64,1)`) on hover and press; everything respects
  `prefers-reduced-motion`.

## Assets
- `website/assets/img/og.png`: Open Graph card (1200×630)
- `docs/images/social-preview.png`: GitHub social preview (1280×640). Upload it under Settings → General → Social preview.
- Both are rendered from `website/src/social.html` by `python tools/make_social.py`.
