#!/usr/bin/env python3
"""Programmatic brand generator and verifier for Hiding Face.

Generates deterministic, flat-vector SVG marks and raster assets from one
integer-grid geometry source of truth, then runs strict XML, byte-budget,
forbidden-tag, and rendered proof-strip checks.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
BRAND_DIR = ROOT / "assets" / "brand"
SCRATCH_DIR = ROOT / ".brand-proof"

# Warm friendly parody palette: sunny yellow + rich tangerine outline + deep charcoal ink + coral tongue
YELLOW = "#FFD21E"
TANGERINE = "#EC8A00"
BLUSH = "#FF9E1B"
INK = "#1F2430"
TONGUE = "#F23B50"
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
    """Primary illustrated flat-vector parody mark on a 128x128 integer grid.

    Clean-room legal parody inspired by the warm yellow emoji-face style:
    a sunny yellow round face with a rich tangerine outline, rosy cheeks,
    a wide happy cheeky smile, and two plump fanned tangerine-outlined hands
    raised across the eyes -- with the left hand's fingers parted so one
    playful eye peeks right through while the right hand hides the other eye.
    Pure flat vector paths/primitives, zero gradients/filters/text.
    """
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" '
        'width="128" height="128" role="img" '
        'aria-label="Hiding Face logo: smiling yellow face hiding behind two raised hands with one eye peeking through parted fingers">'
        # Round sunny yellow face with smooth tangerine contour
        f'<circle cx="64" cy="64" r="48" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="8"/>'
        # Soft rosy blush cheeks peeking out below the hands
        f'<circle cx="31" cy="83" r="6" fill="{BLUSH}"/>'
        f'<circle cx="97" cy="83" r="6" fill="{BLUSH}"/>'
        # Wide happy cheeky smile sitting cleanly below both palms
        f'<path fill="{INK}" d="M41 81C50 86 78 86 87 81C85 98 76 105 64 105C52 105 43 98 41 81Z"/>'
        f'<path fill="{TONGUE}" d="M54 99C57 93 62 93 64 96C66 93 71 93 74 99C70 103 58 103 54 99Z"/>'
        # Playful peeking eye centered cleanly inside the parted-finger window
        f'<circle cx="43" cy="50" r="10.5" fill="{PAPER}" stroke="{INK}" stroke-width="3.5"/>'
        f'<circle cx="44" cy="50" r="5" fill="{INK}"/>'
        f'<circle cx="46" cy="48" r="2" fill="{PAPER}"/>'
        # Left hand (viewer's left): plump fanned hand raised over left eye with clean V-window around (43,50)
        f'<path fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="6" stroke-linecap="round" stroke-linejoin="round" '
        'd="M16 74C10 69 9 59 13 48L18 35C20 29 28 31 27 37L24 49'
        'L29 31C31 25 38 27 37 33L31 58'
        'C33 63 50 63 52 57L55 31C56 25 64 26 63 33L60 61'
        'C59 75 49 84 34 84C24 84 19 80 16 74Z"/>'
        # Soft rounded finger crease on left outer fingers
        f'<path fill="none" stroke="{TANGERINE}" stroke-width="4.5" stroke-linecap="round" d="M23 52L21 63"/>'
        # Right hand (viewer's right): plump fanned 4-finger hand snugly covering right eye
        f'<path fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="6" stroke-linecap="round" stroke-linejoin="round" '
        'd="M67 59L68 32C68 25 76 25 77 32L77 48'
        'L81 26C83 20 91 22 90 29L87 49'
        'L95 29C97 23 105 26 102 33L97 52'
        'L106 38C109 32 116 36 113 43L106 68'
        'C102 80 91 85 79 83C70 81 66 72 67 59Z"/>'
        # Soft rounded finger creases on right hand matching the friendly hand style
        f'<path fill="none" stroke="{TANGERINE}" stroke-width="4.5" stroke-linecap="round" '
        'd="M77 48L76 62 M87 49L85 63 M97 52L94 64"/>'
        "</svg>"
    )


def build_mono_svg() -> str:
    """Single-ink currentColor mark preserving the peeking-eye + raised-hands silhouette."""
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" '
        'width="128" height="128" role="img" '
        'aria-label="Hiding Face monochrome mark">'
        # Open top and bottom head arcs
        '<path fill="none" stroke="currentColor" stroke-width="9" stroke-linecap="round" '
        'd="M32 25A48 48 0 0 1 96 25"/>'
        '<path fill="none" stroke="currentColor" stroke-width="9" stroke-linecap="round" '
        'd="M38 106A48 48 0 0 0 90 106"/>'
        # Wide smile cleanly below hands
        '<path fill="currentColor" d="M43 84C51 89 77 89 85 84C83 97 75 103 64 103C53 103 45 97 43 84Z"/>'
        # Peeking eye dot inside parted left hand
        '<circle cx="43" cy="50" r="7.5" fill="currentColor"/>'
        # Left hand silhouette (parted around eye)
        '<path fill="currentColor" '
        'd="M12 72C7 66 7 56 11 45L17 33C19 27 28 29 27 36L24 49L29 30C31 24 39 26 38 33L32 58'
        'C34 63 50 63 52 57L55 30C56 24 64 25 63 32L60 62C59 75 49 84 34 84C23 84 16 79 12 72Z"/>'
        # Right hand silhouette (covering right eye)
        '<path fill="currentColor" '
        'd="M67 60L68 31C68 24 76 24 77 31L77 47L81 25C83 19 91 21 90 28L87 48'
        'L95 28C97 22 106 25 103 32L97 52L106 38C109 32 117 36 114 43L106 69'
        'C102 80 91 85 79 83C70 81 66 72 67 60Z"/>'
        "</svg>"
    )


def build_favicon_svg() -> str:
    """Optically simplified 64x64 mark tuned for crisp 16px and 32px browser tabs."""
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
        'width="64" height="64" role="img" '
        'aria-label="Hiding Face icon">'
        f'<circle cx="32" cy="32" r="28" fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="5"/>'
        # Bold peeking eye on left
        f'<circle cx="22" cy="25" r="6" fill="{PAPER}" stroke="{INK}" stroke-width="2.5"/>'
        f'<circle cx="22.5" cy="25" r="3" fill="{INK}"/>'
        # Wide bold smile cleanly below hands
        f'<path fill="{INK}" d="M20 42C26 45 38 45 44 42C43 51 38 55 32 55C26 55 21 51 20 42Z"/>'
        # Simplified chunky left hand parted around eye
        f'<path fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="3.5" stroke-linejoin="round" '
        'd="M7 36L10 18C11 14 16 15 16 20L15 29C17 32 25 32 26 29L28 16C29 12 33 13 33 18L30 33'
        'C30 39 24 43 16 42C10 42 7 39 7 36Z"/>'
        # Simplified chunky right hand covering right eye
        f'<path fill="{YELLOW}" stroke="{TANGERINE}" stroke-width="3.5" stroke-linejoin="round" '
        'd="M34 31L35 16C36 12 41 12 41 17L42 24L45 14C46 10 51 12 50 16L48 26'
        'L53 19C55 16 59 18 57 22L53 36C51 41 45 44 39 42C35 41 33 37 34 31Z"/>'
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
    mark = render_svg_png(primary_svg, tmp_dir / "apple-mark.png", 148)
    canvas.alpha_composite(mark, (16, 16))
    canvas.convert("RGB").save(out_path, format="PNG", optimize=True)


def build_og_image(primary_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    """1200x630 Open Graph card (<300 KB, >=60px margin, readable at 300px thumb)."""
    w, h = 1200, 630
    img = Image.new("RGBA", (w, h), DARK_BG)
    draw = ImageDraw.Draw(img)

    # Bold sunny-yellow vertical accent bar on left edge (zero gradients)
    draw.rectangle([0, 0, 16, h], fill=YELLOW)

    # Structural divider at bottom safe margin
    draw.rectangle([80, 520, 1120, 522], fill="#242C3D")

    # Crisp vector brand mark on right inside clean framed badge
    mark_size = 276
    mark = render_svg_png(primary_svg, tmp_dir / "og-mark.png", mark_size)
    tile_x, tile_y = 834, 146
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
    """Render 16, 32, 48, 64, 180px across light (#FFFFFF) and dark (#0E1116) grounds."""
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
