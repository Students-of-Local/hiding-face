#!/usr/bin/env python3
"""Programmatic studio-grade brand generator and verifier for Hiding Face.

Constructs natural diagonal cartoon hands from rotated local-frame geometry
studied from Neon visual references:
- Round sunny yellow face (#FFD21E) with smooth tangerine contour (#ED8700)
- Soft rosy cheeks + happy charcoal grin (#252936) with coral tongue (#F43F5E)
- Left hand: cozy diagonal 4-finger + thumb mitten entering from lower-left
  cheek (~48 deg) covering the left eye
- Right hand: diagonal 4-finger + thumb mitten entering from lower-right cheek
  with upper two fingers parted from lower two fingers, opening a clean V-gap
  around one playful dark peeking eye.

Pure flat vector SVG primitives only: zero filters, zero gradients, zero <text>.
"""

from __future__ import annotations

import math
import re
import subprocess
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
BRAND_DIR = ROOT / "assets" / "brand"
SCRATCH_DIR = ROOT / ".brand-proof"

YELLOW = "#FFD21E"
TANGERINE = "#ED8700"
BLUSH = "#FFA047"
INK = "#252936"
TONGUE = "#F45263"
PAPER = "#FFFFFF"
DARK_BG = "#0E1116"
SLATE_MUTED = "#A7B2C4"

FORBIDDEN_PATTERNS = [
    r"<filter\b",
    r"<feGaussianBlur\b",
    r"<feDropShadow\b",
    r"<linearGradient\b",
    r"<radialGradient\b",
    r"<text\b",
    r"<tspan\b",
    r"<image\b",
    r"<script\b",
    r"https?://(?!www\.w3\.org/2000/svg)",
    r"data:",
]


def _tx(ox: float, oy: float, lx: float, ly: float, deg: float, mirror_x: bool = False) -> tuple[int, int]:
    """Transform local hand coords (lx, ly) by rotation deg around origin (ox, oy)."""
    if mirror_x:
        lx = -lx
    rad = math.radians(deg)
    rx = lx * math.cos(rad) - ly * math.sin(rad)
    ry = lx * math.sin(rad) + ly * math.cos(rad)
    return round(ox + rx), round(oy + ry)


def _line(p1: tuple[int, int], p2: tuple[int, int]) -> str:
    return f"M{p1[0]} {p1[1]}L{p2[0]} {p2[1]}"


def _closed_hand_geometry(ox: float, oy: float, deg: float, mirror_x: bool = False) -> tuple[str, str, str]:
    palm_pts = [
        _tx(ox, oy, -21, -8, deg, mirror_x),
        _tx(ox, oy, 21, -8, deg, mirror_x),
        _tx(ox, oy, 18, 22, deg, mirror_x),
        _tx(ox, oy, -18, 22, deg, mirror_x),
    ]
    palm_d = f"M{palm_pts[0][0]} {palm_pts[0][1]}L{palm_pts[1][0]} {palm_pts[1][1]}L{palm_pts[2][0]} {palm_pts[2][1]}L{palm_pts[3][0]} {palm_pts[3][1]}Z"
    segs = [
        (_tx(ox, oy, -22, 10, deg, mirror_x), _tx(ox, oy, -38, -22, deg, mirror_x)),
        (_tx(ox, oy, -21, 6, deg, mirror_x), _tx(ox, oy, -21, -50, deg, mirror_x)),
        (_tx(ox, oy, -7, 6, deg, mirror_x), _tx(ox, oy, -7, -56, deg, mirror_x)),
        (_tx(ox, oy, 7, 6, deg, mirror_x), _tx(ox, oy, 7, -53, deg, mirror_x)),
        (_tx(ox, oy, 21, 6, deg, mirror_x), _tx(ox, oy, 21, -43, deg, mirror_x)),
    ]
    creases = [
        (_tx(ox, oy, -14, -6, deg, mirror_x), _tx(ox, oy, -14, -46, deg, mirror_x)),
        (_tx(ox, oy, 0, -6, deg, mirror_x), _tx(ox, oy, 0, -50, deg, mirror_x)),
        (_tx(ox, oy, 14, -6, deg, mirror_x), _tx(ox, oy, 14, -42, deg, mirror_x)),
    ]
    return palm_d, " ".join(_line(a, b) for a, b in segs), " ".join(_line(a, b) for a, b in creases)


def _peeking_hand_geometry(ox: float, oy: float, deg: float, mirror_x: bool = True) -> tuple[str, str, str]:
    palm_pts = [
        _tx(ox, oy, -19, -4, deg, mirror_x),
        _tx(ox, oy, 19, -2, deg, mirror_x),
        _tx(ox, oy, 17, 22, deg, mirror_x),
        _tx(ox, oy, -17, 22, deg, mirror_x),
    ]
    palm_d = f"M{palm_pts[0][0]} {palm_pts[0][1]}L{palm_pts[1][0]} {palm_pts[1][1]}L{palm_pts[2][0]} {palm_pts[2][1]}L{palm_pts[3][0]} {palm_pts[3][1]}Z"
    segs = [
        (_tx(ox, oy, -21, 10, deg, mirror_x), _tx(ox, oy, -38, -20, deg, mirror_x)),
        (_tx(ox, oy, -20, 4, deg, mirror_x), _tx(ox, oy, -23, -51, deg, mirror_x)),
        (_tx(ox, oy, -7, 2, deg, mirror_x), _tx(ox, oy, -10, -56, deg, mirror_x)),
        (_tx(ox, oy, 6, 4, deg, mirror_x), _tx(ox, oy, 38, -36, deg, mirror_x)),
        (_tx(ox, oy, 16, 12, deg, mirror_x), _tx(ox, oy, 46, -24, deg, mirror_x)),
    ]
    creases = [
        (_tx(ox, oy, -14, -8, deg, mirror_x), _tx(ox, oy, -16, -47, deg, mirror_x)),
        (_tx(ox, oy, 15, 2, deg, mirror_x), _tx(ox, oy, 41, -29, deg, mirror_x)),
    ]
    return palm_d, " ".join(_line(a, b) for a, b in segs), " ".join(_line(a, b) for a, b in creases)


def build_primary_svg() -> str:
    """Studio-grade flat-vector parody mark on a 256x256 integer grid (< 2 KB)."""
    lp, lf, lc = _closed_hand_geometry(ox=60, oy=148, deg=46.0, mirror_x=False)
    rp, rf, rc = _peeking_hand_geometry(ox=196, oy=148, deg=-46.0, mirror_x=True)
    palms = f"{lp} {rp}"
    fingers = f"{lf} {rf}"
    creases = f"{lc} {rc}"

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
        'width="256" height="256" role="img" '
        'aria-label="Hiding Face logo: smiling yellow face hiding behind two diagonal hands with one eye peeking through parted fingers">'
        f'<circle cx="128" cy="128" r="96" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="14"/>'
        f'<ellipse cx="74" cy="176" rx="14" ry="10" fill="{BLUSH}"/>'
        f'<ellipse cx="182" cy="176" rx="14" ry="10" fill="{BLUSH}"/>'
        f'<path fill="{INK}" d="M92 174C107 182 149 182 164 174C161 200 147 212 128 212C109 212 95 200 92 174Z"/>'
        f'<path fill="{TONGUE}" d="M111 202C116 193 123 193 128 197C133 193 140 193 145 202C138 209 118 209 111 202Z"/>'
        f'<ellipse cx="152" cy="112" rx="11" ry="13" fill="{INK}"/>'
        f'<circle cx="148" cy="107" r="4" fill="{PAPER}"/>'
        # Unified tangerine silhouette + sunny yellow fill + parallel finger creases
        f'<path d="{palms}" fill="{TANGERINE}" stroke="{TANGERINE}" stroke-width="27" stroke-linejoin="round"/>'
        f'<path d="{fingers}" fill="none" stroke="{TANGERINE}" stroke-width="27" stroke-linecap="round"/>'
        f'<path d="{palms}" fill="{YELLOW}" stroke="{YELLOW}" stroke-width="15" stroke-linejoin="round"/>'
        f'<path d="{fingers}" fill="none" stroke="{YELLOW}" stroke-width="15" stroke-linecap="round"/>'
        f'<path d="{creases}" fill="none" stroke="{TANGERINE}" stroke-width="5" stroke-linecap="round"/>'
        "</svg>"
    )


def build_mono_svg() -> str:
    """Single-ink currentColor mark (< 1 KB) preserving the diagonal peeking-hand silhouette."""
    def _hand_d(ox: float, oy: float, deg: float, mirror_x: bool, peek: bool) -> str:
        pts = [
            _tx(ox, oy, -19, -4, deg, mirror_x),
            _tx(ox, oy, 19, -4, deg, mirror_x),
            _tx(ox, oy, 17, 22, deg, mirror_x),
            _tx(ox, oy, -17, 22, deg, mirror_x),
        ]
        palm = f"M{pts[0][0]} {pts[0][1]}L{pts[1][0]} {pts[1][1]}L{pts[2][0]} {pts[2][1]}L{pts[3][0]} {pts[3][1]}Z"
        if not peek:
            segs = [
                (_tx(ox, oy, -21, 10, deg, mirror_x), _tx(ox, oy, -37, -20, deg, mirror_x)),
                (_tx(ox, oy, -20, 4, deg, mirror_x), _tx(ox, oy, -20, -49, deg, mirror_x)),
                (_tx(ox, oy, -6, 4, deg, mirror_x), _tx(ox, oy, -6, -55, deg, mirror_x)),
                (_tx(ox, oy, 8, 4, deg, mirror_x), _tx(ox, oy, 8, -51, deg, mirror_x)),
                (_tx(ox, oy, 20, 4, deg, mirror_x), _tx(ox, oy, 20, -42, deg, mirror_x)),
            ]
        else:
            segs = [
                (_tx(ox, oy, -21, 10, deg, mirror_x), _tx(ox, oy, -37, -20, deg, mirror_x)),
                (_tx(ox, oy, -20, 4, deg, mirror_x), _tx(ox, oy, -23, -50, deg, mirror_x)),
                (_tx(ox, oy, -7, 2, deg, mirror_x), _tx(ox, oy, -10, -55, deg, mirror_x)),
                (_tx(ox, oy, 6, 4, deg, mirror_x), _tx(ox, oy, 38, -36, deg, mirror_x)),
                (_tx(ox, oy, 16, 12, deg, mirror_x), _tx(ox, oy, 46, -24, deg, mirror_x)),
            ]
        return palm, " ".join(_line(a, b) for a, b in segs)

    lp, lf = _hand_d(60, 148, 46.0, False, False)
    rp, rf = _hand_d(196, 148, -46.0, True, True)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
        'width="256" height="256" role="img" aria-label="Hiding Face monochrome mark">'
        '<path fill="none" stroke="currentColor" stroke-width="14" stroke-linecap="round" '
        'd="M58 64A96 96 0 0 1 198 64 M76 208A96 96 0 0 0 180 208"/>'
        '<path fill="currentColor" d="M94 176C108 184 148 184 162 176C159 199 146 210 128 210C110 210 97 199 94 176Z"/>'
        '<ellipse cx="152" cy="112" rx="10" ry="12" fill="currentColor"/>'
        f'<path d="{lp} {rp}" fill="currentColor" stroke="currentColor" stroke-width="18" stroke-linejoin="round"/>'
        f'<path d="{lf} {rf}" fill="none" stroke="currentColor" stroke-width="16" stroke-linecap="round"/>'
        "</svg>"
    )


def build_favicon_svg() -> str:
    """Optically simplified 64x64 mark (< 1 KB) tuned for 16px and 32px browser tabs."""
    def _s(ox: float, oy: float, deg: float, mirror_x: bool, pts: list[tuple[float, float, float, float]]) -> str:
        return " ".join(
            _line(_tx(ox, oy, x1, y1, deg, mirror_x), _tx(ox, oy, x2, y2, deg, mirror_x))
            for x1, y1, x2, y2 in pts
        )

    lf = _s(15, 37, 46.0, False, [(-5, 2, -9, -5), (-5, 1, -5, -13), (0, 1, 0, -14), (5, 1, 5, -11)])
    rf = _s(49, 37, -46.0, True, [(-5, 2, -9, -5), (-4, 1, -5, -13), (2, 1, 10, -8)])
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
        'width="64" height="64" role="img" aria-label="Hiding Face icon">'
        f'<circle cx="32" cy="32" r="25" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="4.5"/>'
        f'<path fill="{INK}" d="M23 44C27 46 37 46 41 44C40 50 36 53 32 53C28 53 24 50 23 44Z"/>'
        f'<circle cx="38" cy="28" r="3.5" fill="{INK}"/>'
        f'<circle cx="36.8" cy="26.8" r="1.2" fill="{PAPER}"/>'
        f'<path d="{lf} {rf}" fill="none" stroke="{TANGERINE}" stroke-width="9" stroke-linecap="round"/>'
        f'<path d="{lf} {rf}" fill="none" stroke="{YELLOW}" stroke-width="5" stroke-linecap="round"/>'
        "</svg>"
    )


def validate_svg(path: Path, max_bytes: int) -> None:
    raw = path.read_text(encoding="utf-8")
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"{path.name} exceeds byte budget: {size} > {max_bytes}")
    for pat in FORBIDDEN_PATTERNS:
        if re.search(pat, raw, re.IGNORECASE):
            raise ValueError(f"{path.name} matched forbidden pattern: {pat}")
    res = subprocess.run(["xmllint", "--noout", str(path)], capture_output=True, text=True)
    if res.returncode != 0:
        raise ValueError(f"xmllint failed for {path.name}: {res.stderr.strip()}")
    for req in ('xmlns="http://www.w3.org/2000/svg"', 'viewBox="', 'role="img"', 'aria-label="'):
        if req not in raw:
            raise ValueError(f"{path.name} missing required attribute {req}")


def render_svg_png(svg_path: Path, out_png: Path, size: int) -> Image.Image:
    subprocess.run(
        ["rsvg-convert", "-w", str(size), "-h", str(size), str(svg_path), "-o", str(out_png)],
        check=True,
    )
    return Image.open(out_png).convert("RGBA")


def render_mono_variant(mono_svg: Path, color: str, size: int, tmp_dir: Path) -> Image.Image:
    content = mono_svg.read_text(encoding="utf-8").replace("currentColor", color)
    tmp_svg = tmp_dir / f"mono-{color.lstrip('#')}-{size}.svg"
    tmp_png = tmp_dir / f"mono-{color.lstrip('#')}-{size}.png"
    tmp_svg.write_text(content, encoding="utf-8")
    return render_svg_png(tmp_svg, tmp_png, size)


def load_font(bold: bool, size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        [
            "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/TTF/LiberationSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/noto/NotoSans-Bold.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/TTF/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        ]
    )
    for c in candidates:
        if Path(c).exists():
            return ImageFont.truetype(c, size)
    pattern = "Liberation Sans:style=Bold" if bold else "Liberation Sans:style=Regular"
    out = subprocess.run(["fc-match", "-f", "%{file}", pattern], capture_output=True, text=True)
    font_path = out.stdout.strip()
    if font_path and Path(font_path).exists():
        return ImageFont.truetype(font_path, size)
    return ImageFont.load_default()


def build_apple_touch_icon(primary_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    canvas = Image.new("RGBA", (180, 180), DARK_BG)
    mark = render_svg_png(primary_svg, tmp_dir / "apple-mark.png", 154)
    canvas.alpha_composite(mark, (13, 13))
    canvas.convert("RGB").save(out_path, format="PNG", optimize=True)


def build_og_image(primary_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    """1200x630 Open Graph card (<300 KB, >=60px margin, readable at 300px thumb)."""
    w, h = 1200, 630
    img = Image.new("RGBA", (w, h), DARK_BG)
    draw = ImageDraw.Draw(img)

    draw.rectangle([0, 0, 16, h], fill=YELLOW)
    draw.rectangle([80, 520, 1120, 522], fill="#242C3D")

    mark_size = 284
    mark = render_svg_png(primary_svg, tmp_dir / "og-mark.png", mark_size)
    tile_x, tile_y = 828, 142
    draw.rounded_rectangle(
        [tile_x - 24, tile_y - 24, tile_x + mark_size + 24, tile_y + mark_size + 24],
        radius=28,
        fill="#171D2B",
        outline="#2A3347",
        width=2,
    )
    img.alpha_composite(mark, (tile_x, tile_y))

    f_title = load_font(bold=True, size=84)
    f_sub = load_font(bold=False, size=34)
    f_fact = load_font(bold=True, size=24)
    f_org = load_font(bold=False, size=24)

    draw.text((80, 136), "Hiding Face", font=f_title, fill="#FFFFFF")
    draw.text((80, 248), "Peer-to-peer AI model distribution", font=f_sub, fill="#E6ECF5")
    draw.text((80, 296), "built for TRACE Act compliance", font=f_sub, fill="#E6ECF5")
    draw.text((80, 344), "with zero PII on peers or hubs.", font=f_sub, fill=YELLOW)

    draw.text(
        (80, 548),
        "Merkle P2P  ·  Adaptive Policy Packs  ·  Ed25519 Blinded Attestations",
        font=f_fact,
        fill=SLATE_MUTED,
    )
    draw.text((926, 548), "Students of Local", font=f_org, fill="#FFFFFF")

    img.convert("RGB").save(out_path, format="PNG", optimize=True)
    size = out_path.stat().st_size
    if size >= 300_000:
        raise ValueError(f"og-image.png exceeds 300 KB budget: {size} bytes")


def build_proof_strip(primary_svg: Path, mono_svg: Path, favicon_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    sizes = [16, 32, 48, 64, 180]
    row_h = 220
    width = 1120
    rows = [
        ("Primary on Light", PAPER, "#1F2430", "primary"),
        ("Primary on Dark", DARK_BG, "#FFFFFF", "primary"),
        ("Favicon on Light", "#ECEFF4", "#1F2430", "favicon"),
        ("Mono Black on White", PAPER, "#1F2430", "mono_dark"),
        ("Mono White on Dark", DARK_BG, "#FFFFFF", "mono_light"),
    ]
    canvas = Image.new("RGBA", (width, row_h * len(rows)), PAPER)
    draw = ImageDraw.Draw(canvas)
    label_font = load_font(bold=True, size=20)
    size_font = load_font(bold=False, size=14)

    for idx, (label, bg, fg, kind) in enumerate(rows):
        y0 = idx * row_h
        draw.rectangle([0, y0, width, y0 + row_h], fill=bg)
        draw.text((24, y0 + 16), label, font=label_font, fill=fg)
        x = 260
        for s in sizes:
            if kind == "primary":
                icon = render_svg_png(primary_svg, tmp_dir / f"prim-{s}.png", s)
            elif kind == "favicon":
                icon = render_svg_png(favicon_svg, tmp_dir / f"fav-{s}.png", s)
            elif kind == "mono_dark":
                icon = render_mono_variant(mono_svg, "#1F2430", s, tmp_dir)
            else:
                icon = render_mono_variant(mono_svg, "#FFFFFF", s, tmp_dir)
            cy = y0 + (row_h - s) // 2 + 8
            canvas.alpha_composite(icon, (x, cy))
            draw.text((x, y0 + row_h - 24), f"{s}px", font=size_font, fill=fg)
            x += max(s + 48, 96)

    canvas.convert("RGB").save(out_path, format="PNG", optimize=True)


def main() -> int:
    BRAND_DIR.mkdir(parents=True, exist_ok=True)
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)

    primary_path = BRAND_DIR / "primary.svg"
    mono_path = BRAND_DIR / "mono.svg"
    favicon_path = BRAND_DIR / "favicon.svg"
    apple_path = BRAND_DIR / "apple-touch-icon.png"
    og_path = BRAND_DIR / "og-image.png"
    proof_path = SCRATCH_DIR / "proof-strip.png"

    primary_path.write_text(build_primary_svg(), encoding="utf-8")
    mono_path.write_text(build_mono_svg(), encoding="utf-8")
    favicon_path.write_text(build_favicon_svg(), encoding="utf-8")

    validate_svg(primary_path, max_bytes=2048)
    validate_svg(mono_path, max_bytes=1024)
    validate_svg(favicon_path, max_bytes=1024)

    build_apple_touch_icon(primary_path, apple_path, SCRATCH_DIR)
    build_og_image(primary_path, og_path, SCRATCH_DIR)
    build_proof_strip(primary_path, mono_path, favicon_path, proof_path, SCRATCH_DIR)
    render_svg_png(primary_path, SCRATCH_DIR / "closeup-512.png", 512)

    print(
        f"OK brand assets generated:\n"
        f"  primary.svg: {primary_path.stat().st_size} bytes\n"
        f"  mono.svg:    {mono_path.stat().st_size} bytes\n"
        f"  favicon.svg: {favicon_path.stat().st_size} bytes\n"
        f"  apple-touch-icon.png: {apple_path.stat().st_size} bytes\n"
        f"  og-image.png: {og_path.stat().st_size} bytes\n"
        f"  proof-strip: {proof_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
