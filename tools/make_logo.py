"""Render the MCJarGuard logo (shield + scanned block) to mcjarguard/assets/. Requires Pillow.

    python tools/make_logo.py
"""
import os

from PIL import Image, ImageDraw, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "mcjarguard", "assets")
S = 1024  # master size; everything is drawn at 4x and downsampled for clean edges
K = 4


def _bez(p0, p1, p2, p3, n=40):
    pts = []
    for i in range(n + 1):
        t = i / n
        a = (1 - t) ** 3
        b = 3 * (1 - t) ** 2 * t
        c = 3 * (1 - t) * t ** 2
        d = t ** 3
        pts.append((a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0], a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]))
    return pts


def shield(cx=512, top=92, w=660, h=840):
    """Shield outline as a polygon (1024 space)."""
    l, r = cx - w / 2, cx + w / 2
    shoulder = top + 70
    bottom = top + h
    pts = []
    pts += _bez((cx, top), (cx + 120, top + 55), (r - 90, shoulder - 20), (r, shoulder))
    pts += _bez((r, shoulder), (r + 10, top + 420), (r - 60, top + 640), (cx, bottom))
    pts += _bez((cx, bottom), (l + 60, top + 640), (l - 10, top + 420), (l, shoulder))
    pts += _bez((l, shoulder), (l + 90, shoulder - 20), (cx - 120, top + 55), (cx, top))
    return pts


def scale(pts, f, cx=512, cy=512):
    return [(cx + (x - cx) * f, cy + (y - cy) * f) for x, y in pts]


def up(pts):
    return [(x * K, y * K) for x, y in pts]


def gradient(size, c1, c2, diagonal=True):
    import numpy as np
    w, h = size
    ys, xs = np.mgrid[0:h, 0:w].astype(np.float32)
    t = (xs / w) * 0.45 + (ys / h) * 0.55 if diagonal else ys / h
    arr = np.empty((h, w, 4), np.uint8)
    for i in range(3):
        arr[..., i] = (c1[i] + (c2[i] - c1[i]) * t).astype(np.uint8)
    arr[..., 3] = 255
    return Image.fromarray(arr, "RGBA")


def hexrgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def render_mark(accent1="#34d399", accent2="#06b6d4", inner="#0b1220") -> Image.Image:
    big = S * K
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    sh = shield()
    # soft glow behind the shield
    glow = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    ImageDraw.Draw(glow).polygon(up(scale(sh, 1.02)), fill=hexrgb(accent2) + (110,))
    glow = glow.filter(ImageFilter.GaussianBlur(28 * K))
    img.alpha_composite(glow)
    # gradient rim
    mask = Image.new("L", (big, big), 0)
    ImageDraw.Draw(mask).polygon(up(sh), fill=255)
    img.paste(gradient((big, big), hexrgb(accent1), hexrgb(accent2)), (0, 0), mask)
    # dark inner shield
    inner_pts = up(scale(sh, 0.84, 512, 500))
    imask = Image.new("L", (big, big), 0)
    ImageDraw.Draw(imask).polygon(inner_pts, fill=255)
    img.paste(gradient((big, big), hexrgb("#111c2e"), hexrgb(inner), diagonal=False), (0, 0), imask)

    d = ImageDraw.Draw(img)
    # isometric block
    cx, cy, a, hgt = 512, 470, 168, 190
    top = [(cx, cy - a * 0.58), (cx + a, cy), (cx, cy + a * 0.58), (cx - a, cy)]
    left = [(cx - a, cy), (cx, cy + a * 0.58), (cx, cy + a * 0.58 + hgt), (cx - a, cy + hgt)]
    right = [(cx, cy + a * 0.58), (cx + a, cy), (cx + a, cy + hgt), (cx, cy + a * 0.58 + hgt)]
    d.polygon(up(top), fill=hexrgb("#6ee7b7"))
    d.polygon(up(left), fill=hexrgb("#10b981"))
    d.polygon(up(right), fill=hexrgb("#047857"))
    # pixel grid on the faces (2x2) - gives the "block" feel
    lw = 7 * K
    gc = hexrgb("#0b1220") + (90,)
    ov = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    od = ImageDraw.Draw(ov)

    def lerp(p, q, t):
        return (p[0] + (q[0] - p[0]) * t, p[1] + (q[1] - p[1]) * t)

    for face in (top, left, right):
        for t in (0.5,):
            od.line(up([lerp(face[0], face[1], t), lerp(face[3], face[2], t)]), fill=gc, width=lw)
            od.line(up([lerp(face[0], face[3], t), lerp(face[1], face[2], t)]), fill=gc, width=lw)
    img.alpha_composite(ov)
    # crisp edges between faces
    edge = hexrgb("#0b1220") + (160,)
    d = ImageDraw.Draw(img)
    d.line(up([top[1], top[2], top[3]]), fill=edge, width=5 * K)
    d.line(up([top[2], left[2]]), fill=edge, width=5 * K)

    # scan beam: translucent sweep + bright line, clipped to the inner shield
    beam_y = 590
    sweep = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    sd = ImageDraw.Draw(sweep)
    for i in range(150):
        alpha = int(70 * (i / 150) ** 2)
        y = (beam_y - 150 + i) * K
        sd.rectangle([0, y, big, y + K], fill=hexrgb(accent2) + (alpha,))
    line = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    ld = ImageDraw.Draw(line)
    ld.rectangle([0, (beam_y - 6) * K, big, (beam_y + 6) * K], fill=hexrgb("#a5f3fc") + (255,))
    line_glow = line.filter(ImageFilter.GaussianBlur(14 * K))
    beam = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    beam.alpha_composite(sweep)
    beam.alpha_composite(line_glow)
    beam.alpha_composite(line_glow)
    ld2 = ImageDraw.Draw(beam)
    ld2.rectangle([0, (beam_y - 4) * K, big, (beam_y + 4) * K], fill=(236, 254, 255, 255))
    clip = Image.new("L", (big, big), 0)
    ImageDraw.Draw(clip).polygon(up(scale(sh, 0.84, 512, 500)), fill=255)
    beam.putalpha(Image.composite(beam.getchannel("A"), Image.new("L", (big, big), 0), clip))
    img.alpha_composite(beam)
    return img.resize((S, S), Image.LANCZOS)


def render_icon(mark: Image.Image, bg1="#1e293b", bg2="#020617") -> Image.Image:
    """App icon: mark on a rounded-square tile."""
    big = S * K
    tile = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    m = Image.new("L", (big, big), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, big - 1, big - 1], radius=230 * K, fill=255)
    tile.paste(gradient((big, big), hexrgb(bg1), hexrgb(bg2), diagonal=False), (0, 0), m)
    tile = tile.resize((S, S), Image.LANCZOS)
    inner = mark.resize((int(S * 0.82), int(S * 0.82)), Image.LANCZOS)
    off = (S - inner.width) // 2
    tile.alpha_composite(inner, (off, off + 8))
    return tile


SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="256" height="256">
  <defs>
    <linearGradient id="rim" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#34d399"/><stop offset="1" stop-color="#06b6d4"/></linearGradient>
    <linearGradient id="in" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#111c2e"/><stop offset="1" stop-color="#0b1220"/></linearGradient>
    <linearGradient id="sweep" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#06b6d4" stop-opacity="0"/><stop offset="1" stop-color="#06b6d4" stop-opacity=".28"/></linearGradient>
    <clipPath id="c"><path d="{inner}"/></clipPath>
    <filter id="g"><feGaussianBlur stdDeviation="14"/></filter>
  </defs>
  <path d="{outer}" fill="url(#rim)"/>
  <path d="{inner}" fill="url(#in)"/>
  <polygon points="{top}" fill="#6ee7b7"/><polygon points="{left}" fill="#10b981"/><polygon points="{right}" fill="#047857"/>
  <g clip-path="url(#c)">
    <rect x="0" y="440" width="1024" height="150" fill="url(#sweep)"/>
    <rect x="0" y="584" width="1024" height="12" fill="#a5f3fc" filter="url(#g)"/>
    <rect x="0" y="586" width="1024" height="8" fill="#ecfeff"/>
  </g>
</svg>
"""


def _path(pts):
    return "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts) + " Z"


def main():
    os.makedirs(OUT, exist_ok=True)
    mark = render_mark()
    icon = render_icon(mark)
    mark.save(os.path.join(OUT, "logo.png"))
    for n in (16, 24, 32, 48, 64, 128, 256):
        icon.resize((n, n), Image.LANCZOS).save(os.path.join(OUT, f"icon-{n}.png"))
        mark.resize((n, n), Image.LANCZOS).save(os.path.join(OUT, f"logo-{n}.png"))
    icon.save(os.path.join(OUT, "mcjarguard.ico"), sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128),
                                                     (256, 256)])
    sh = shield()
    cx, cy, a, hgt = 512, 470, 168, 190
    top = [(cx, cy - a * 0.58), (cx + a, cy), (cx, cy + a * 0.58), (cx - a, cy)]
    left = [(cx - a, cy), (cx, cy + a * 0.58), (cx, cy + a * 0.58 + hgt), (cx - a, cy + hgt)]
    right = [(cx, cy + a * 0.58), (cx + a, cy), (cx + a, cy + hgt), (cx, cy + a * 0.58 + hgt)]
    pts = lambda p: " ".join(f"{x:.1f},{y:.1f}" for x, y in p)  # noqa: E731
    with open(os.path.join(OUT, "logo.svg"), "w", encoding="utf-8") as f:
        f.write(SVG.format(outer=_path(sh), inner=_path(scale(sh, 0.84, 512, 500)), top=pts(top), left=pts(left),
                           right=pts(right)))
    print("written to", OUT)


if __name__ == "__main__":
    main()
