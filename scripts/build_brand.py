#!/usr/bin/env python3
"""Programmatic studio-grade brand generator and verifier for Hiding Face.

Ultra-clean, uncluttered flat-vector parody mark on a 256x256 integer grid:
sunny yellow face with smooth tangerine contour, wide cheerful smile, and
two plump, minimal rounded hands raised over the eyes -- left hand cleanly
parted for one calm peeking eye, right hand snugly closed.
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

# Warm friendly emoji-logo palette
YELLOW = "#FFD21E"
TANGERINE = "#F08B00"
BLUSH = "#FFA21A"
INK = "#252936"
TONGUE = "#F43F5E"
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


def _seg(px: float, py: float, deg: float, r0: float, r1: float) -> str:
    rad = math.radians(deg)
    x1 = round(px + math.sin(rad) * r0)
    y1 = round(py - math.cos(rad) * r0)
    x2 = round(px + math.sin(rad) * r1)
    y2 = round(py - math.cos(rad) * r1)
    return f"M{x1} {y1}L{x2} {y2}"


def _plump_hand(
    px: float,
    py: float,
    fingers: list[tuple[float, float]],
    palm_rx: int,
    palm_ry: int,
    finger_w: int,
    outline_w: int,
    creases: list[tuple[float, float, float]],
) -> str:
    """Build one smooth, plush, zero-clutter mitten hand with zero waist pinch."""
    d = " ".join(_seg(px, py, deg, 0, length) for deg, length in fingers)
    parts = [
        # Outer tangerine silhouette
        f'<ellipse cx="{round(px)}" cy="{round(py)}" rx="{palm_rx + outline_w}" ry="{palm_ry + outline_w}" fill="{TANGERINE}"/>',
        f'<path d="{d}" fill="none" stroke="{TANGERINE}" stroke-width="{finger_w + 2 * outline_w}" stroke-linecap="round"/>',
        # Plush sunny yellow interior
        f'<ellipse cx="{round(px)}" cy="{round(py)}" rx="{palm_rx}" ry="{palm_ry}" fill="{YELLOW}"/>',
        f'<path d="{d}" fill="none" stroke="{YELLOW}" stroke-width="{finger_w}" stroke-linecap="round"/>',
    ]
    if creases:
        cd = " ".join(_seg(px, py, deg, r0, r1) for deg, r0, r1 in creases)
        parts.append(f'<path d="{cd}" fill="none" stroke="{TANGERINE}" stroke-width="7" stroke-linecap="round"/>')
    return "".join(parts)


def build_primary_svg() -> str:
    """Clean, uncluttered studio mark on a 256x256 integer grid."""
    # Left hand (viewer's left): 3 plump fingers with a clean open V-window framing the peeking eye at (89, 78)
    left_hand = _plump_hand(
        px=70,
        py=142,
        fingers=[(-32.0, 56.0), (-12.0, 62.0), (40.0, 58.0)],
        palm_rx=31,
        palm_ry=25,
        finger_w=22,
        outline_w=8,
        creases=[(-22.0, 18.0, 44.0)],
    )
    # Right hand (viewer's right): 3 plump fingers snugly covering the right eye
    right_hand = _plump_hand(
        px=186,
        py=142,
        fingers=[(-24.0, 60.0), (0.0, 64.0), (24.0, 56.0)],
        palm_rx=31,
        palm_ry=25,
        finger_w=22,
        outline_w=8,
        creases=[(-12.0, 18.0, 46.0), (12.0, 18.0, 44.0)],
    )

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
        'width="256" height="256" role="img" '
        'aria-label="Hiding Face logo: smiling yellow face hiding behind two plump hands with one peeking eye">'
        # Clean sunny yellow face with rich tangerine contour
        f'<circle cx="128" cy="128" r="98" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="16"/>'
        # Soft rosy blush dots cleanly below palms
        f'<circle cx="64" cy="178" r="11" fill="{BLUSH}"/>'
        f'<circle cx="192" cy="178" r="11" fill="{BLUSH}"/>'
        # Wide cheerful smile + coral tongue with generous breathing room below hands
        f'<path fill="{INK}" d="M88 174C105 184 151 184 168 174C165 203 149 216 128 216C107 216 91 203 88 174Z"/>'
        f'<path fill="{TONGUE}" d="M109 205C115 194 123 194 128 200C133 194 141 194 147 205C139 213 117 213 109 205Z"/>'
        # Adorable peeking eye centered cleanly inside the open V-window of the left hand
        f'<circle cx="90" cy="82" r="13" fill="{INK}"/>'
        f'<circle cx="94" cy="77" r="4.5" fill="{PAPER}"/>'
        # Two plump, uncluttered raised hands
        f"{left_hand}"
        f"{right_hand}"
        "</svg>"
    )


def build_mono_svg() -> str:
    """Single-ink currentColor mark with clean negative-space separation."""
    left_d = " ".join(_seg(70, 142, deg, 0, length) for deg, length in [(-32.0, 56.0), (-12.0, 62.0), (40.0, 58.0)])
    right_d = " ".join(_seg(186, 142, deg, 0, length) for deg, length in [(-24.0, 60.0), (0.0, 64.0), (24.0, 56.0)])
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
        'width="256" height="256" role="img" '
        'aria-label="Hiding Face monochrome mark">'
        '<path fill="none" stroke="currentColor" stroke-width="16" stroke-linecap="round" '
        'd="M64 52A98 98 0 0 1 192 52"/>'
        '<path fill="none" stroke="currentColor" stroke-width="16" stroke-linecap="round" '
        'd="M72 208A98 98 0 0 0 184 208"/>'
        '<path fill="currentColor" d="M90 176C106 185 150 185 166 176C163 201 148 213 128 213C108 213 93 201 90 176Z"/>'
        '<circle cx="90" cy="82" r="12" fill="currentColor"/>'
        '<ellipse cx="70" cy="142" rx="31" ry="25" fill="currentColor"/>'
        f'<path d="{left_d}" fill="none" stroke="currentColor" stroke-width="23" stroke-linecap="round"/>'
        '<ellipse cx="186" cy="142" rx="31" ry="25" fill="currentColor"/>'
        f'<path d="{right_d}" fill="none" stroke="currentColor" stroke-width="23" stroke-linecap="round"/>'
        "</svg>"
    )


def build_favicon_svg() -> str:
    """Optically simplified 64x64 mark (< 1 KB) tuned for 16px and 32px tabs."""
    fingers = " ".join(
        [_seg(17, 36, deg, 0, l) for deg, l in [(-24.0, 15.0), (38.0, 14.0)]]
        + [_seg(47, 36, deg, 0, l) for deg, l in [(-20.0, 15.0), (2.0, 16.0), (24.0, 14.0)]]
    )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
        'width="64" height="64" role="img" aria-label="Hiding Face icon">'
        f'<circle cx="32" cy="32" r="27" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="5"/>'
        f'<path fill="{INK}" d="M22 44C27 47 37 47 42 44C41 52 37 55 32 55C27 55 23 52 22 44Z"/>'
        f'<circle cx="22.5" cy="20" r="4" fill="{INK}"/>'
        f'<circle cx="23.8" cy="18.7" r="1.4" fill="{PAPER}"/>'
        f'<circle cx="17" cy="36" r="8.5" fill="{TANGERINE}"/>'
        f'<circle cx="47" cy="36" r="8.5" fill="{TANGERINE}"/>'
        f'<path d="{fingers}" fill="none" stroke="{TANGERINE}" stroke-width="9.5" stroke-linecap="round"/>'
        f'<circle cx="17" cy="36" r="6" fill="{YELLOW}"/>'
        f'<circle cx="47" cy="36" r="6" fill="{YELLOW}"/>'
        f'<path d="{fingers}" fill="none" stroke="{YELLOW}" stroke-width="5.5" stroke-linecap="round"/>'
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
    mark = render_svg_png(primary_svg, tmp_dir / "apple-mark.png", 152)
    canvas.alpha_composite(mark, (14, 14))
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
