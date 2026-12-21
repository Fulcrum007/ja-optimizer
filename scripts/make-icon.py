"""Generate the JA Performance Suite application icon assets.

Requires Pillow. The icon is a navy rounded tile with a cyan performance gauge,
a bold F monogram, and the author name "Fulcrum007".
"""

from pathlib import Path
import math
import sys

from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageOps

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
ASSETS.mkdir(exist_ok=True)

MASTER = 1024


def font(name: str, size: int) -> ImageFont.FreeTypeFont:
    for path in (
        Path(r"C:\Windows\Fonts") / name,
        Path("/usr/share/fonts/truetype/dejavu") / name,
    ):
        if path.exists():
            return ImageFont.truetype(str(path), size)
    return ImageFont.load_default()


def rounded_mask(size: int, radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, size - 1, size - 1), radius=radius, fill=255
    )
    return mask


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def build_master() -> Image.Image:
    # Vertical navy gradient.
    top = (7, 17, 33)
    bottom = (15, 43, 78)
    gradient = Image.new("RGBA", (MASTER, MASTER))
    px = gradient.load()
    for y in range(MASTER):
        t = y / (MASTER - 1)
        c = lerp(top, bottom, t)
        for x in range(MASTER):
            # A soft diagonal sheen adds depth without looking flat.
            sheen = max(0.0, 1.0 - abs((x / MASTER) - (0.25 + y / MASTER * 0.45)) * 5.0)
            c2 = lerp(c, (22, 62, 106), 0.28 * sheen)
            px[x, y] = (*c2, 255)

    mask = rounded_mask(MASTER, 214)
    canvas = Image.new("RGBA", (MASTER, MASTER), (0, 0, 0, 0))
    canvas.paste(gradient, (0, 0), mask)

    # Outer glow and rim.
    glow = Image.new("RGBA", (MASTER, MASTER), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.rounded_rectangle((18, 18, MASTER - 19, MASTER - 19), radius=206, outline=(40, 196, 255, 150), width=14)
    glow = glow.filter(ImageFilter.GaussianBlur(18))
    canvas = Image.alpha_composite(canvas, glow)

    rim = ImageDraw.Draw(canvas)
    rim.rounded_rectangle((16, 16, MASTER - 17, MASTER - 17), radius=208, outline=(74, 214, 255, 140), width=6)
    rim.rounded_rectangle((34, 34, MASTER - 35, MASTER - 35), radius=190, outline=(255, 255, 255, 20), width=3)

    # Performance gauge, open at the bottom.
    arc_layer = Image.new("RGBA", (MASTER, MASTER), (0, 0, 0, 0))
    ad = ImageDraw.Draw(arc_layer)
    cx, cy, r = 512, 505, 318
    box = (cx - r, cy - r, cx + r, cy + r)
    ad.arc(box, 152, 388, fill=(25, 52, 84, 255), width=46)
    colors = [(34, 211, 238), (56, 189, 248), (59, 130, 246), (129, 140, 248)]
    steps = 48
    start, end = 152, 388
    for i in range(steps):
        a0 = start + (end - start) * i / steps
        a1 = start + (end - start) * (i + 1) / steps + 0.6
        t = i / (steps - 1)
        idx = t * (len(colors) - 1)
        lo = int(idx)
        hi = min(lo + 1, len(colors) - 1)
        c = lerp(colors[lo], colors[hi], idx - lo)
        ad.arc(box, a0, a1, fill=(*c, 255), width=34)
    # Tick marks around the outer rim.
    for i in range(13):
        angle = math.radians(start + (end - start) * i / 12)
        long_tick = i in (0, 3, 6, 9, 12)
        r0 = r + 58
        r1 = r + (92 if long_tick else 76)
        p0 = (cx + math.cos(angle) * r0, cy + math.sin(angle) * r0)
        p1 = (cx + math.cos(angle) * r1, cy + math.sin(angle) * r1)
        ad.line((p0, p1), fill=(125, 211, 252, 190 if long_tick else 105), width=7 if long_tick else 4)
    # A glowing needle pointing to the high end.
    needle_angle = math.radians(344)
    tip = (cx + math.cos(needle_angle) * 250, cy + math.sin(needle_angle) * 250)
    base_a = (cx - math.sin(needle_angle) * 16, cy + math.cos(needle_angle) * 16)
    base_b = (cx + math.sin(needle_angle) * 16, cy - math.cos(needle_angle) * 16)
    ad.polygon([tip, base_a, base_b], fill=(240, 249, 255, 255))
    ad.ellipse((cx - 32, cy - 32, cx + 32, cy + 32), fill=(14, 39, 68, 255), outline=(125, 211, 252, 255), width=8)
    ad.ellipse((cx - 12, cy - 12, cx + 12, cy + 12), fill=(255, 255, 255, 255))

    needle_glow = arc_layer.filter(ImageFilter.GaussianBlur(10))
    canvas = Image.alpha_composite(canvas, needle_glow)
    canvas = Image.alpha_composite(canvas, arc_layer)

    # Bold F monogram.
    f_font = font("bahnschrift.ttf", 340)
    draw = ImageDraw.Draw(canvas)
    bbox = draw.textbbox((0, 0), "F", font=f_font)
    fw = bbox[2] - bbox[0]
    fh = bbox[3] - bbox[1]
    fx = cx - fw / 2 - bbox[0]
    fy = 300 - fh / 2 - bbox[1]
    # Shadow + white face.
    draw.text((fx + 8, fy + 10), "F", font=f_font, fill=(0, 0, 0, 130))
    draw.text((fx, fy), "F", font=f_font, fill=(245, 251, 255, 255))
    # Cyan slash accent across the lower stem.
    draw.line((fx + 24, fy + fh - 42, fx + fw + 34, fy + fh - 82), fill=(34, 211, 238, 255), width=20)

    # Name plate.
    name_font = font("segoeuib.ttf", 104)
    name = "Fulcrum007"
    nb = draw.textbbox((0, 0), name, font=name_font)
    nw = nb[2] - nb[0]
    nx = (MASTER - nw) / 2 - nb[0]
    ny = 782
    draw.text((nx + 5, ny + 6), name, font=name_font, fill=(0, 0, 0, 130))
    draw.text((nx, ny), name, font=name_font, fill=(248, 252, 255, 255))
    tag_font = font("segoeui.ttf", 30)
    tag = "PERFORMANCE SUITE"
    # Manual letter spacing for a polished small-caps line.
    widths = [draw.textlength(ch, font=tag_font) for ch in tag]
    gap = 9
    total = sum(widths) + gap * (len(tag) - 1)
    x = (MASTER - total) / 2
    for ch, w in zip(tag, widths):
        draw.text((x, 906), ch, font=tag_font, fill=(125, 211, 252, 210))
        x += w + gap
    draw.line((360, 956, 664, 956), fill=(34, 211, 238, 160), width=5)

    return canvas


def make_small(master: Image.Image, size: int) -> Image.Image:
    # For tiny sizes keep the gauge + a large F/007 mark, which stays legible.
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    scale = size / MASTER
    bg = master.resize((size, size), Image.LANCZOS)
    canvas.paste(bg, (0, 0))
    if size <= 48:
        # Overlay a simplified, high-contrast F7 mark in the center.
        canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        mask = rounded_mask(size, max(4, int(size * 0.21)))
        grad = Image.new("RGBA", (size, size), (10, 24, 44, 255))
        canvas.paste(grad, (0, 0), mask)
        d = ImageDraw.Draw(canvas)
        d.rounded_rectangle((1, 1, size - 2, size - 2), radius=max(4, int(size * 0.21)), outline=(56, 189, 248, 230), width=max(1, int(size * 0.055)))
        f = font("bahnschrift.ttf", int(size * 0.74))
        text = "F7"
        b = d.textbbox((0, 0), text, font=f)
        d.text(((size - (b[2] - b[0])) / 2 - b[0], (size - (b[3] - b[1])) / 2 - b[1] - size * 0.02), text, font=f, fill=(245, 251, 255, 255))
        d.line((size * 0.24, size * 0.78, size * 0.76, size * 0.68), fill=(34, 211, 238, 255), width=max(2, int(size * 0.08)))
    return canvas


def main():
    master = build_master()
    master.save(ASSETS / "ja-optimizer-1024.png")
    icon_images = []
    for size in (256, 128, 64, 48, 32, 24, 16):
        if size <= 48:
            img = make_small(master, size)
        else:
            img = master.resize((size, size), Image.LANCZOS)
        icon_images.append((size, img))
        if size == 256:
            img.save(ASSETS / "ja-optimizer-256.png")
        if size == 64:
            (ASSETS / "icon64.rgba").write_bytes(img.convert("RGBA").tobytes())
        if size == 128:
            (ASSETS / "icon128.rgba").write_bytes(img.convert("RGBA").tobytes())

    # Build a multi-resolution ICO with per-size images.
    ico_path = ASSETS / "ja-optimizer.ico"
    largest = icon_images[0][1]
    extra = [img for _, img in icon_images[1:]]
    try:
        largest.save(
            ico_path,
            format="ICO",
            sizes=[(s, s) for s, _ in icon_images],
            append_images=extra,
        )
    except Exception:
        # Fallback: let Pillow downscale the largest image.
        largest.save(ico_path, format="ICO", sizes=[(s, s) for s, _ in icon_images])
    print(f"Wrote {ico_path}")


if __name__ == "__main__":
    sys.exit(main())
