#!/usr/bin/env python3
"""Programmatic brand generator and verifier for Hiding Face.

Generates deterministic, flat-vector SVG marks and raster assets from one
integer-grid geometry source of truth, then runs strict XML, byte-budget,
forbidden-tag, and rendered proof-strip checks.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
BRAND_DIR = ROOT / "assets" / "brand"
SCRATCH_DIR = ROOT / ".brand-proof"

# Palette: obsidian ink + warm amber-gold (high contrast on both #FFFFFF and #0E1116)
INK = "#111622"
GOLD = "#F2A900"
DEEP_GOLD = "#C97E00"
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


def build_primary_svg() -> str:
    """Primary dual-tone mark on a 64x64 integer grid.

    Clean-room parody mark: a round golden face framed in deep ink, with two
    chunky geometric hands raised up over its eyes (hiding its face while
    peeking through the center gap) and a cheeky smile below. High contrast
    on both #FFFFFF and #0E1116, zero gradients/filters/text.
    """
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
        'width="64" height="64" role="img" '
        'aria-label="Hiding Face logo: round golden face with two hands raised over its eyes">'
        # Bold circular face (gold fill + deep ink outer ring for light/dark legibility)
        f'<circle cx="32" cy="31" r="25" fill="{GOLD}" stroke="{INK}" stroke-width="4"/>'
        # Subtle peeking eye arches visible near the upper center gap
        f'<path fill="{INK}" d="M26 22C27 19 30 19 31 22H26Z"/>'
        f'<path fill="{INK}" d="M33 22C34 19 37 19 38 22H33Z"/>'
        # Confident curved smile peeking out below the hands
        f'<path fill="none" stroke="{INK}" stroke-width="4" stroke-linecap="butt" '
        'd="M23 44C26 48 38 48 41 44"/>'
        # Left raised hand covering left eye (clean 3-finger geometric silhouette)
        f'<path fill="{GOLD}" stroke="{INK}" stroke-width="3.5" stroke-linejoin="miter" '
        'd="M11 49L10 27C10 24 14 24 14 27V32L16 20C16 17 20 17 20 20V31'
        'L22 21C22 18 26 18 26 21V37C26 43 22 48 16 50L11 49Z"/>'
        # Right raised hand covering right eye (exact mirror symmetry about x=32)
        f'<path fill="{GOLD}" stroke="{INK}" stroke-width="3.5" stroke-linejoin="miter" '
        'd="M53 49L54 27C54 24 50 24 50 27V32L48 20C48 17 44 17 44 20V31'
        'L42 21C42 18 38 18 38 21V37C38 43 42 48 48 50L53 49Z"/>'
        "</svg>"
    )


def build_mono_svg() -> str:
    """Single-ink currentColor mark with crisp negative-space channels."""
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
        'width="64" height="64" role="img" '
        'aria-label="Hiding Face monochrome mark">'
        # Open circular head arc (top crown + bottom chin, separated from hands)
        '<path fill="none" stroke="currentColor" stroke-width="5" stroke-linecap="butt" '
        'd="M16 14A24 24 0 0 1 48 14"/>'
        '<path fill="none" stroke="currentColor" stroke-width="5" stroke-linecap="butt" '
        'd="M20 52A24 24 0 0 0 44 52"/>'
        # Smile curve
        '<path fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="butt" '
        'd="M24 43C27 47 37 47 40 43"/>'
        # Left solid geometric hand covering eye
        '<path fill="currentColor" '
        'd="M9 48L8 27C8 24 12 24 12 27V33L15 20C15 17 19 17 19 20V32'
        'L22 21C22 18 26 18 26 21V38C26 44 21 49 14 50L9 48Z"/>'
        # Right solid geometric hand covering eye (mirror)
        '<path fill="currentColor" '
        'd="M55 48L56 27C56 24 52 24 52 27V33L49 20C49 17 45 17 45 20V32'
        'L42 21C42 18 38 18 38 21V38C38 44 43 49 50 50L55 48Z"/>'
        "</svg>"
    )


def build_favicon_svg() -> str:
    """Optically simplified 64x64 mark tuned for 16px and 32px browser tabs."""
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
        'width="64" height="64" role="img" '
        'aria-label="Hiding Face icon">'
        f'<rect x="2" y="2" width="60" height="60" rx="14" fill="{INK}"/>'
        f'<circle cx="32" cy="32" r="24" fill="{GOLD}"/>'
        # Bold dark hand silhouettes covering eyes (high contrast at 16px)
        f'<path fill="{INK}" d="M10 46L10 24H15V31H17V18H22V31H24V21H28V38C28 43 23 47 16 48L10 46Z"/>'
        f'<path fill="{INK}" d="M54 46L54 24H49V31H47V18H42V31H40V21H36V38C36 43 41 47 48 48L54 46Z"/>'
        # Crisp dark smile peeking below
        f'<path fill="none" stroke="{INK}" stroke-width="5" stroke-linecap="butt" '
        'd="M23 45C27 49 37 49 41 45"/>'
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
    # Fallback via fc-match
    pattern = "Liberation Sans:style=Bold" if bold else "Liberation Sans:style=Regular"
    out = subprocess.run(["fc-match", "-f", "%{file}", pattern], capture_output=True, text=True)
    font_path = out.stdout.strip()
    if font_path and Path(font_path).exists():
        return ImageFont.truetype(font_path, size)
    return ImageFont.load_default()


def build_apple_touch_icon(favicon_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    canvas = Image.new("RGBA", (180, 180), INK)
    mark = render_svg_png(favicon_svg, tmp_dir / "apple-mark.png", 148)
    canvas.alpha_composite(mark, (16, 16))
    canvas.convert("RGB").save(out_path, format="PNG", optimize=True)


def build_og_image(primary_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    """1200x630 Open Graph card (<300 KB, >=60px margin, readable at 300px thumb)."""
    w, h = 1200, 630
    img = Image.new("RGBA", (w, h), DARK_BG)
    draw = ImageDraw.Draw(img)

    # Clean structural accent bar on the left edge (flat solid color, zero gradients)
    draw.rectangle([0, 0, 16, h], fill=GOLD)

    # Subtle structural divider line at bottom safe margin
    draw.rectangle([80, 520, 1120, 522], fill="#242C3D")

    # Crisp vector brand mark on right side, balanced with >=80px safe margin
    mark_size = 264
    mark = render_svg_png(primary_svg, tmp_dir / "og-mark.png", mark_size)
    # Place inside a clean subtle frame tile on right
    tile_x, tile_y = 840, 152
    draw.rounded_rectangle(
        [tile_x - 24, tile_y - 24, tile_x + mark_size + 24, tile_y + mark_size + 24],
        radius=24,
        fill="#171D2B",
        outline="#2A3347",
        width=2,
    )
    img.alpha_composite(mark, (tile_x, tile_y))

    # Typography (>=60px safe margins, >=52px headline, >=7:1 contrast)
    f_title = load_font(bold=True, size=84)
    f_sub = load_font(bold=False, size=34)
    f_fact = load_font(bold=True, size=24)
    f_org = load_font(bold=False, size=24)

    draw.text((80, 136), "Hiding Face", font=f_title, fill="#FFFFFF")
    draw.text((80, 248), "Peer-to-peer AI model distribution", font=f_sub, fill="#E6ECF5")
    draw.text((80, 296), "built for TRACE Act compliance", font=f_sub, fill="#E6ECF5")
    draw.text((80, 344), "with zero PII on peers or hubs.", font=f_sub, fill=GOLD)

    # Bottom clean fact strip (exact capabilities, zero em/en dashes)
    draw.text((80, 548), "Merkle P2P  ·  Adaptive Policy Packs  ·  Ed25519 Blinded Attestations", font=f_fact, fill=SLATE_MUTED)
    draw.text((926, 548), "Students of Local", font=f_org, fill="#FFFFFF")

    img.convert("RGB").save(out_path, format="PNG", optimize=True)
    size = out_path.stat().st_size
    if size >= 300_000:
        raise ValueError(f"og-image.png exceeds 300 KB budget: {size} bytes")


def build_proof_strip(primary_svg: Path, mono_svg: Path, favicon_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    """Render 16, 32, 48, 64, 180px across light (#FFFFFF) and dark (#0E1116) grounds."""
    sizes = [16, 32, 48, 64, 180]
    row_h = 220
    width = 1120
    rows = [
        ("Primary on Light", PAPER, "#111622", "primary"),
        ("Primary on Dark", DARK_BG, "#FFFFFF", "primary"),
        ("Favicon on Light & Dark", "#ECEFF4", "#111622", "favicon"),
        ("Mono Black on White", PAPER, "#111622", "mono_dark"),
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
                icon = render_mono_variant(mono_svg, "#111622", s, tmp_dir)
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

    build_apple_touch_icon(favicon_path, apple_path, SCRATCH_DIR)
    build_og_image(primary_path, og_path, SCRATCH_DIR)
    build_proof_strip(primary_path, mono_path, favicon_path, proof_path, SCRATCH_DIR)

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
