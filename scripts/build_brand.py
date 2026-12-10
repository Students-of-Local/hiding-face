#!/usr/bin/env python3
"""Programmatic studio-grade brand generator and verifier for Hiding Face.

Constructs each hand as ONE continuous, closed cubic Bezier contour in local
coordinates and rotates it smoothly into place around the cheek pivot:
- Zero boxy palm elbows or detached thumb bumps
- Exact uniform finger widths with semicircular Bezier tips
- Natural rounded palm heel flowing continuously into the thumb and pinky
- Clean V-parting between upper and lower finger pairs on the peeking hand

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


def _pt(ox: float, oy: float, lx: float, ly: float, deg: float, mirror_x: bool = False, scale: float = 1.0) -> str:
    lx *= scale
    ly *= scale
    if mirror_x:
        lx = -lx
    rad = math.radians(deg)
    rx = lx * math.cos(rad) - ly * math.sin(rad)
    ry = lx * math.sin(rad) + ly * math.cos(rad)
    return f"{round(ox + rx)} {round(oy + ry)}"


def _transform_path(
    cmds: list[tuple[str, list[tuple[float, float]]]],
    ox: float,
    oy: float,
    deg: float,
    mirror_x: bool = False,
    scale: float = 1.0,
) -> str:
    out: list[str] = []
    for op, pts in cmds:
        if op == "Z":
            out.append("Z")
        else:
            coords = " ".join(_pt(ox, oy, x, y, deg, mirror_x, scale) for x, y in pts)
            out.append(f"{op}{coords}")
    return "".join(out)


def _closed_hand_cmds() -> list[tuple[str, list[tuple[float, float]]]]:
    """Single continuous closed Bezier path for a cozy 5-digit cartoon hand.

    Local frame: heel at y=+29, fingers pointing along -Y, thumb on -X side.
    Every finger is 12.5 units wide with smooth semicircular rounded tips and
    clean interior valleys forming natural finger creases.
    """
    return [
        # Start at bottom-center of smooth rounded palm heel
        ("M", [(0, 29)]),
        # Smooth outer heel curve rising seamlessly into the thumb (zero wrist bump)
        ("C", [(-18, 29), (-29, 19), (-30, 3)]),
        ("L", [(-34, -13)]),
        ("C", [(-36, -24), (-22, -26), (-20, -15)]),
        ("L", [(-19, -4)]),
        # Index finger (x = -19 .. -6.5)
        ("L", [(-20, -47)]),
        ("C", [(-20, -57), (-6.5, -57), (-6.5, -47)]),
        ("L", [(-6.5, -13)]),
        # Middle finger (x = -6.5 .. +6)
        ("L", [(-6.5, -53)]),
        ("C", [(-6.5, -63), (6, -63), (6, -53)]),
        ("L", [(6, -13)]),
        # Ring finger (x = +6 .. +18.5)
        ("L", [(6, -49)]),
        ("C", [(6, -59), (18.5, -59), (18.5, -49)]),
        ("L", [(18.5, -11)]),
        # Pinky finger (x = +18.5 .. +30)
        ("L", [(18.5, -39)]),
        ("C", [(18.5, -49), (30, -49), (30, -39)]),
        ("L", [(30, 3)]),
        # Smooth rounded lower-right heel back to bottom-center
        ("C", [(30, 19), (19, 29), (0, 29)]),
        ("Z", []),
    ]


def _peeking_hand_cmds() -> list[tuple[str, list[tuple[float, float]]]]:
    """Single continuous closed Bezier path for a natural peeking hand.

    Same cozy hand proportions as _closed_hand_cmds() (zero crab-claw bend):
    index and middle stay softly upward (-8 deg), ring and pinky fan gently
    downward (+14 deg) with natural shorter pinky length, creating an organic
    peeking gap centered cleanly over the eye without clipping the smile.
    """
    return [
        # Bottom-center of smooth rounded palm heel
        ("M", [(0, 29)]),
        # Smooth outer heel curve into natural thumb
        ("C", [(-18, 29), (-29, 19), (-30, 3)]),
        ("L", [(-34, -12)]),
        ("C", [(-36, -23), (-22, -25), (-20, -14)]),
        ("L", [(-19, -4)]),
        # Upper pair: Index finger tilted gently -10 deg
        ("L", [(-26, -46)]),
        ("C", [(-27, -56), (-14, -58), (-13, -48)]),
        ("L", [(-8, -14)]),
        # Upper pair: Middle finger parallel beside index
        ("L", [(-14, -52)]),
        ("C", [(-15, -62), (-2, -64), (-1, -54)]),
        # Clean, natural rounded finger web between middle and ring fingers
        ("L", [(3, -12)]),
        ("C", [(4, -7), (9, -6), (12, -10)]),
        # Lower pair: Ring finger fanned gently +16 deg (natural human hand spread)
        ("L", [(26, -45)]),
        ("C", [(30, -54), (42, -49), (38, -40)]),
        ("L", [(20, -6)]),
        # Lower pair: Pinky finger naturally shorter beside ring finger
        ("L", [(35, -33)]),
        ("C", [(39, -42), (50, -37), (46, -28)]),
        ("L", [(31, 4)]),
        # Smooth rounded lower heel returning seamlessly to bottom-center
        ("C", [(26, 20), (16, 29), (0, 29)]),
        ("Z", []),
    ]


def build_primary_svg() -> str:
    """Studio-grade flat-vector parody mark on a 256x256 integer grid (< 2 KB)."""
    left_hand = _transform_path(_closed_hand_cmds(), ox=59, oy=150, deg=45.0, mirror_x=False, scale=1.08)
    right_hand = _transform_path(_peeking_hand_cmds(), ox=197, oy=150, deg=-45.0, mirror_x=True, scale=1.08)

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
        'width="256" height="256" role="img" '
        'aria-label="Hiding Face logo: smiling yellow face hiding behind two smooth curved hands with one eye peeking through parted fingers">'
        # Sunny yellow round face with warm tangerine contour
        f'<circle cx="128" cy="128" r="96" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="13"/>'
        # Soft rosy blush cheeks peeking beneath both palms
        f'<ellipse cx="75" cy="177" rx="14" ry="10" fill="{BLUSH}"/>'
        f'<ellipse cx="181" cy="177" rx="14" ry="10" fill="{BLUSH}"/>'
        # Compact happy charcoal smile + coral tongue cleanly centered below hands
        f'<path fill="{INK}" d="M93 175C108 183 148 183 163 175C160 200 146 212 128 212C110 212 96 200 93 175Z"/>'
        f'<path fill="{TONGUE}" d="M111 202C116 193 123 193 128 197C133 193 140 193 145 202C138 209 118 209 111 202Z"/>'
        # Playful peeking dark eye centered cleanly inside the natural parted-finger gap
        f'<ellipse cx="149" cy="119" rx="10" ry="12" fill="{INK}"/>'
        f'<circle cx="146" cy="115" r="3.6" fill="{PAPER}"/>'
        # Single-contour smooth Bezier cartoon hands (zero jagged seams or wrist elbows)
        f'<path d="{left_hand} {right_hand}" fill="{YELLOW}" stroke="{TANGERINE}" '
        'stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>'
        "</svg>"
    )


def build_mono_svg() -> str:
    """Single-ink currentColor mark (< 1 KB) using the same smooth Bezier hands."""
    lh = _transform_path(_closed_hand_cmds(), ox=59, oy=150, deg=45.0, mirror_x=False, scale=1.08)
    rh = _transform_path(_peeking_hand_cmds(), ox=197, oy=150, deg=-45.0, mirror_x=True, scale=1.08)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
        'width="256" height="256" role="img" aria-label="Hiding Face monochrome mark">'
        '<path fill="none" stroke="currentColor" stroke-width="13" stroke-linecap="round" '
        'd="M58 64A96 96 0 0 1 198 64 M76 208A96 96 0 0 0 180 208"/>'
        '<path fill="currentColor" d="M94 176C108 184 148 184 162 176C159 199 146 210 128 210C110 210 97 199 94 176Z"/>'
        '<ellipse cx="149" cy="119" rx="9.5" ry="11" fill="currentColor"/>'
        f'<path d="{lh} {rh}" fill="currentColor"/>'
        "</svg>"
    )


def build_favicon_svg() -> str:
    """Optically simplified 64x64 mark (< 1 KB) tuned for 16px and 32px browser tabs."""
    lh = _transform_path(_closed_hand_cmds(), ox=15, oy=38, deg=45.0, mirror_x=False, scale=0.27)
    rh = _transform_path(_peeking_hand_cmds(), ox=49, oy=38, deg=-45.0, mirror_x=True, scale=0.27)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
        'width="64" height="64" role="img" aria-label="Hiding Face icon">'
        f'<circle cx="32" cy="32" r="25" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="4"/>'
        f'<path fill="{INK}" d="M23 44C27 46 37 46 41 44C40 50 36 53 32 53C28 53 24 50 23 44Z"/>'
        f'<circle cx="37.5" cy="30" r="3" fill="{INK}"/>'
        f'<circle cx="36.5" cy="29" r="1.1" fill="{PAPER}"/>'
        f'<path d="{lh} {rh}" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="2.2" stroke-linejoin="round"/>'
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
