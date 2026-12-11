#!/usr/bin/env python3
"""Programmatic brand generator and verifier for Isidore.

Named for St. Isidore of Seville (Archbishop, Doctor of the Church, author of
the Etymologiae, and patron saint of the Internet, programmers, and open
knowledge).

Geometry:
- Circular liturgical seal in deep sapphire-obsidian (#141C2E) framed by an
  illuminated-gold rim (#EAB338) and outer dark keyline for >= 4.5:1 contrast
  on both light (#FFFFFF) and dark (#0E1116) grounds.
- Inside: St. Isidore's iconic silhouette — an unbroken circular golden
  Saint's Halo (nimbus) crowning a crisp pointed vellum Bishop's Miter inlaid
  with a bold Latin Cross, rising above the two angled pages of his open Codex.
- Pure flat vector SVG primitives only: zero filters, zero gradients, zero <text>.
"""

from __future__ import annotations

import math
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
BRAND_DIR = ROOT / "assets" / "brand"
SCRATCH_DIR = ROOT / ".brand-proof"

# Liturgical manuscript palette: deep sapphire-obsidian, illuminated gold, warm vellum
NAVY = "#141C2E"
GOLD = "#EAB338"
VELLUM = "#FAF6EC"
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


def _arc_path(cx: float, cy: float, r: float, start_deg: float, end_deg: float) -> str:
    """SVG circular arc from start_deg to end_deg (0 deg = +X, 90 deg = +Y)."""
    a1 = math.radians(start_deg)
    a2 = math.radians(end_deg)
    x1 = round(cx + r * math.cos(a1))
    y1 = round(cy + r * math.sin(a1))
    x2 = round(cx + r * math.cos(a2))
    y2 = round(cy + r * math.sin(a2))
    large = 1 if abs(end_deg - start_deg) > 180 else 0
    sweep = 1 if end_deg > start_deg else 0
    return f"M{x1} {y1}A{round(r)} {round(r)} 0 {large} {sweep} {x2} {y2}"


def build_primary_svg() -> str:
    """Primary St. Isidore seal on a 256x256 integer grid (<= 2 KB).

    Three cleanly separated iconographic elements:
    1. Continuous golden Saint's Halo (nimbus) crowning the silhouette
    2. Pointed vellum Bishop's Miter with an inlaid gold Latin Cross
    3. Symmetric open Codex leaves below with a crisp negative-space spine
    """
    # Continuous saint's halo arch framing the miter from left shoulder around top to right shoulder
    halo_arc = _arc_path(128, 108, 70, 162, 378)

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
        'width="256" height="256" role="img" '
        'aria-label="Isidore logo: circular navy seal featuring St. Isidore golden saint halo, vellum bishop miter with gold cross, and open codex">'
        # Outer dark ring + inner illuminated gold rim for crisp contrast on light and dark grounds
        f'<circle cx="128" cy="128" r="122" fill="{NAVY}"/>'
        f'<circle cx="128" cy="128" r="112" fill="none" stroke="{GOLD}" stroke-width="8"/>'
        # Continuous Saint's Halo arch (nimbus)
        f'<path fill="none" stroke="{GOLD}" stroke-width="11" stroke-linecap="butt" d="{halo_arc}"/>'
        # Pointed Bishop's Miter in warm vellum (gothic arch curves into flat base band)
        f'<path fill="{VELLUM}" d="M128 54C102 69 84 96 86 138H170C172 96 154 69 128 54Z"/>'
        # Bold Latin Cross inlaid inside the miter + gold circulus band along miter base
        f'<path fill="{NAVY}" d="M122 76H134V97H150V109H134V128H122V109H106V97H122Z"/>'
        f'<rect x="86" y="138" width="84" height="10" fill="{GOLD}"/>'
        # Open Codex (two crisp angled vellum pages separated by a 16-unit spine channel)
        f'<path fill="{VELLUM}" '
        'd="M56 158L120 172V212L56 198Z M200 158L136 172V212L200 198Z"/>'
        "</svg>"
    )


def build_mono_svg() -> str:
    """Single-ink currentColor mark (<= 1 KB): halo, miter with cutout cross, open codex."""
    halo_arc = _arc_path(128, 106, 84, 162, 378)

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
        'width="256" height="256" role="img" '
        'aria-label="Isidore monochrome mark: St. Isidore halo, bishop miter with cross, and open codex">'
        f'<path fill="none" stroke="currentColor" stroke-width="14" stroke-linecap="butt" d="{halo_arc}"/>'
        # Miter silhouette with evenodd carved Latin Cross cutout + open codex pages
        '<path fill="currentColor" fill-rule="evenodd" '
        'd="M128 42C96 60 76 94 78 148H178C180 94 160 60 128 42Z '
        'M120 72H136V98H156V114H136V136H120V114H100V98H120Z '
        'M38 164L118 182V230L38 212Z M218 164L138 182V230L218 212Z"/>'
        "</svg>"
    )


def build_favicon_svg() -> str:
    """Optically simplified 64x64 mark (<= 1 KB) tuned for 16px and 32px tabs."""
    halo_arc = _arc_path(32, 28, 17, 165, 375)

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" '
        'width="64" height="64" role="img" aria-label="Isidore icon">'
        f'<circle cx="32" cy="32" r="30" fill="{NAVY}"/>'
        f'<circle cx="32" cy="32" r="27" fill="none" stroke="{GOLD}" stroke-width="2.5"/>'
        f'<path fill="none" stroke="{GOLD}" stroke-width="3" stroke-linecap="butt" d="{halo_arc}"/>'
        f'<path fill="{VELLUM}" d="M32 15C26 19 21 25 22 36H42C43 25 38 19 32 15Z"/>'
        f'<path fill="{NAVY}" d="M30 20H34V25H39V29H34V34H30V29H25V25H30Z"/>'
        f'<path fill="{VELLUM}" d="M13 40L30 44V54L13 50Z M51 40L34 44V54L51 50Z"/>'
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
    if shutil.which("xmllint"):
        res = subprocess.run(["xmllint", "--noout", str(path)], capture_output=True, text=True)
        if res.returncode != 0:
            raise ValueError(f"xmllint failed for {path.name}: {res.stderr.strip()}")
    for req in ('xmlns="http://www.w3.org/2000/svg"', 'viewBox="', 'role="img"', 'aria-label="'):
        if req not in raw:
            raise ValueError(f"{path.name} missing required attribute {req}")


def _find_chrome() -> str | None:
    for candidate in (
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/usr/bin/chromium",
        "/usr/bin/google-chrome",
        shutil.which("chromium") or "",
        shutil.which("google-chrome") or "",
    ):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def render_svg_png(svg_path: Path, out_png: Path, size: int) -> Image.Image:
    if shutil.which("rsvg-convert"):
        subprocess.run(
            ["rsvg-convert", "-w", str(size), "-h", str(size), str(svg_path), "-o", str(out_png)],
            check=True,
        )
        return Image.open(out_png).convert("RGBA")

    chrome = _find_chrome()
    if chrome:
        svg_raw = svg_path.read_text(encoding="utf-8")
        with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as fh:
            html_path = Path(fh.name)
            fh.write(
                f"<!doctype html><html><body style='margin:0;padding:0;background:transparent;"
                f"width:{size}px;height:{size}px;overflow:hidden;'>"
                f"<div style='width:{size}px;height:{size}px;'>{svg_raw}</div>"
                f"<style>svg{{width:{size}px;height:{size}px;display:block;}}</style></body></html>"
            )
        try:
            subprocess.run(
                [
                    chrome,
                    "--headless=new",
                    "--disable-gpu",
                    "--hide-scrollbars",
                    "--default-background-color=00000000",
                    "--force-device-scale-factor=1",
                    f"--window-size={size},{size}",
                    f"--screenshot={out_png}",
                    html_path.as_uri(),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        finally:
            html_path.unlink(missing_ok=True)
        return Image.open(out_png).convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)

    raise RuntimeError("No SVG renderer available (need rsvg-convert or headless Chrome/Chromium)")


def render_mono_variant(mono_svg: Path, color: str, size: int, tmp_dir: Path) -> Image.Image:
    content = mono_svg.read_text(encoding="utf-8").replace("currentColor", color)
    tmp_svg = tmp_dir / f"mono-{color.lstrip('#')}-{size}.svg"
    tmp_png = tmp_dir / f"mono-{color.lstrip('#')}-{size}.png"
    tmp_svg.write_text(content, encoding="utf-8")
    return render_svg_png(tmp_svg, tmp_png, size)


def load_font(bold: bool, size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        [
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/TTF/LiberationSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/noto/NotoSans-Bold.ttf",
        ]
        if bold
        else [
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/TTF/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        ]
    )
    for c in candidates:
        if Path(c).exists():
            return ImageFont.truetype(c, size)
    if shutil.which("fc-match"):
        pattern = "Liberation Sans:style=Bold" if bold else "Liberation Sans:style=Regular"
        out = subprocess.run(["fc-match", "-f", "%{file}", pattern], capture_output=True, text=True)
        font_path = out.stdout.strip()
        if font_path and Path(font_path).exists():
            return ImageFont.truetype(font_path, size)
    return ImageFont.load_default()


def build_apple_touch_icon(primary_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    canvas = Image.new("RGBA", (180, 180), DARK_BG)
    mark = render_svg_png(primary_svg, tmp_dir / "apple-mark.png", 156)
    canvas.alpha_composite(mark, (12, 12))
    canvas.convert("RGB").save(out_path, format="PNG", optimize=True)


def build_og_image(primary_svg: Path, out_path: Path, tmp_dir: Path) -> None:
    """1200x630 Open Graph card (<300 KB, >=60px margin, readable at 300px thumb)."""
    w, h = 1200, 630
    img = Image.new("RGBA", (w, h), DARK_BG)
    draw = ImageDraw.Draw(img)

    draw.rectangle([0, 0, 16, h], fill=GOLD)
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

    f_title = load_font(bold=True, size=88)
    f_sub = load_font(bold=False, size=34)
    f_fact = load_font(bold=True, size=24)
    f_org = load_font(bold=False, size=24)

    draw.text((80, 132), "Isidore", font=f_title, fill="#FFFFFF")
    draw.text((80, 248), "Self-hosted P2P AI model verification,", font=f_sub, fill="#E6ECF5")
    draw.text((80, 296), "adaptive compliance, and crypto-paid", font=f_sub, fill="#E6ECF5")
    draw.text((80, 344), "inference framework. Zero PII, zero hub.", font=f_sub, fill=GOLD)

    draw.text(
        (80, 548),
        "Merkle P2P  ·  HTTP 402 Inference  ·  Post-Quantum ML-DSA-65",
        font=f_fact,
        fill=SLATE_MUTED,
    )
    draw.text((926, 548), "Students of Local", font=f_org, fill="#FFFFFF")

    img.convert("RGB").save(out_path, format="PNG", optimize=True)
    size = out_path.stat().st_size
    if size >= 300_000:
        raise ValueError(f"og-image.png exceeds 300 KB budget: {size} bytes")


def build_proof_strip(
    primary_svg: Path, mono_svg: Path, favicon_svg: Path, out_path: Path, tmp_dir: Path
) -> None:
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
